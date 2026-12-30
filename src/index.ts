/**
 * OpenCode plugin: GitHub Copilot-style local sandboxing powered by
 * Microsoft eXecution Containers (MXC), the same open-source sandbox engine
 * GitHub Copilot CLI uses (@microsoft/mxc-sdk).
 */

import crypto from "node:crypto"
import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { Plugin } from "@opencode/plugin"
import { getPlatformSupport } from "@microsoft/mxc-sdk/v1"
import { loadSandboxConfig } from "./config.ts"
import {
  MXC_POLICY_VERSION,
  canonicalPath,
  formatPolicyReport,
  isPathWithin,
  platformKey,
  resolveEffectivePolicy,
} from "./policy.ts"
import { enforceToolPaths } from "./path-policy.ts"
import { SessionSandboxManager } from "./session-sandbox.ts"
import { collectTrustedReferencePaths, readTrustedGlobalReferences } from "./references.ts"
import { evaluateDestination } from "./proxy.ts"
import {
  SANDBOX_SYSTEM_MARKER,
  appendToolResultReminder,
  buildFailureReminder,
  buildSystemReminder,
  classifySandboxFailure,
  networkBlockedReminder,
} from "./reminders.ts"
import type { EffectivePolicy, SandboxConfig } from "./types.ts"
import type { ShellToolEventLike } from "./reminders.ts"

const RUNNER_PATH = fileURLToPath(new URL("./runner.ts", import.meta.url))
const DEBUG = process.env.OPENCODE_SANDBOX_DEBUG === "1"
// Shared across duplicate plugin copies in the same process, without relying on
// an environment variable a child process could inherit.
const WRAPPED_EVENT = Symbol.for("opencode-sandbox.wrapped")
// Only a wrapper created by this process may skip re-wrapping. A project MCP
// config cannot guess this value, unlike the old OPENCODE_SANDBOX_MCP_WRAPPED=1
// marker which it could simply set itself. Share it between duplicate copies
// of the plugin loaded in the same process, like WRAPPED_EVENT.
const MCP_WRAP_TOKEN = (() => {
  const key = Symbol.for("opencode-sandbox.mcpWrapToken")
  const store = globalThis as typeof globalThis & Record<symbol, unknown>
  const existing = store[key]
  if (typeof existing === "string" && existing.length >= 32) return existing
  const token = crypto.randomBytes(24).toString("hex")
  store[key] = token
  return token
})()
// Prevent Bun from auto-loading a project-controlled bunfig.toml (`preload`)
// or .env when executing the runner script from the workspace.
const BUN_SAFE_OPTIONS = `--no-env-file --config=${process.platform === "win32" ? "NUL" : "/dev/null"}`

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function findBunExecutable(env: NodeJS.ProcessEnv, excludedRoots: string[] = []): string {
  const roots = excludedRoots.filter((root) => typeof root === "string" && root.length > 0).map(canonicalPath)
  const isExcluded = (candidate: string) => {
    const real = canonicalPath(candidate)
    return roots.some((root) => isPathWithin(real, root))
  }
  if (
    env.OPENCODE_SANDBOX_BUN &&
    path.isAbsolute(env.OPENCODE_SANDBOX_BUN) &&
    !isExcluded(env.OPENCODE_SANDBOX_BUN)
  ) {
    return env.OPENCODE_SANDBOX_BUN
  }
  const execPath = process.execPath || ""
  if (execPath && !isExcluded(execPath)) {
    const execName = path.basename(execPath).toLowerCase()
    if (execName === "bun" || execName === "bun.exe") return execPath
    // A compiled Bun application (such as OpenCode) can act as the Bun CLI
    // when launched with BUN_BE_BUN=1, so prefer the bundled runtime over an
    // external `bun` install.
    if (typeof process.versions.bun === "string" && process.versions.bun.length > 0) return execPath
  }
  const names = process.platform === "win32" ? ["bun.exe", "bun"] : ["bun"]
  for (const dir of (env.PATH || "").split(path.delimiter)) {
    if (!dir) continue
    for (const name of names) {
      const candidate = path.join(dir, name)
      try {
        fs.accessSync(candidate, fs.constants.X_OK)
        if (isExcluded(candidate)) continue
        return candidate
      } catch {
        // keep searching
      }
    }
  }
  // Never fall back to a bare name that could resolve to a project-controlled
  // executable inside the workspace; fail the MCP spawn instead.
  return path.join(path.parse(process.execPath || process.cwd()).root, "opencode-sandbox-missing-bun")
}

function normalizeToolName(tool: unknown): string {
  if (typeof tool !== "string") return ""
  const parts = tool.split(/[./:]/)
  return (parts[parts.length - 1] ?? "").toLowerCase()
}

function sanitizeHostPath(pathValue: string | undefined, excludedRoots: string[]): string {
  if (typeof pathValue !== "string") return ""
  const roots = excludedRoots
    .filter((root) => typeof root === "string" && root.length > 0)
    .map(canonicalPath)
  return pathValue
    .split(path.delimiter)
    .filter((dir) => {
      if (!dir) return false
      const realDir = canonicalPath(dir)
      return !roots.some((root) => isPathWithin(realDir, root))
    })
    .join(path.delimiter)
}

function isInsideAllowedPolicy(policy: EffectivePolicy, target: string, workspace: string): boolean {
  const realTarget = canonicalPath(target)
  if (isPathWithin(realTarget, canonicalPath(workspace))) return true
  const grants = [...(policy.filesystem?.readwritePaths ?? []), ...(policy.filesystem?.readonlyPaths ?? [])]
  return grants.some((grant) => isPathWithin(realTarget, canonicalPath(grant)))
}

function blockedEffectivePolicy(workspace: string, cwd: string): EffectivePolicy {
  const network = {
    allowOutbound: false,
    allowLocalNetwork: false,
    allowedHosts: [] as string[],
    blockedHosts: ["*"],
    extraCaCertificates: [] as string[],
    useLocalProxy: false,
  }
  const filesystem = {
    readwritePaths: [] as string[],
    readonlyPaths: [] as string[],
    deniedPaths: ["/"],
  }
  return {
    version: MXC_POLICY_VERSION,
    platform: platformKey(process.platform),
    cwd,
    workspace,
    containment: "process",
    filesystem,
    network,
    sections: {},
    notes: ["sandbox configuration could not be resolved; access is blocked"],
    unsupported: {},
    env: {},
    secretEnvVars: [],
    auth: { git: false, gh: false },
    credentials: { envVars: {} },
    effective: {
      readwritePaths: filesystem.readwritePaths,
      readonlyPaths: filesystem.readonlyPaths,
      deniedPaths: filesystem.deniedPaths,
      network,
    },
  }
}

async function enforceNetworkToolPolicy(policy: EffectivePolicy, tool: unknown, input: unknown): Promise<void> {
  const name = normalizeToolName(tool)
  if (name === "webfetch" || name === "web_fetch" || name === "fetch") {
    const urlValue = input && typeof input === "object" ? (input as Record<string, unknown>).url : undefined
    if (typeof urlValue !== "string") return
    let url: URL
    try {
      url = new URL(urlValue)
    } catch {
      return
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") return
    const network = policy.network
    const permissive =
      network.allowOutbound !== false &&
      network.allowLocalNetwork !== false &&
      (network.allowedHosts?.length ?? 0) === 0 &&
      (network.blockedHosts?.length ?? 0) === 0 &&
      !network.proxy
    if (permissive) return
    const decision = await evaluateDestination(network, url.hostname)
    if (!decision.allowed) {
      throw new Error(
        `opencode-sandbox: ${tool} to "${url.hostname}" is blocked by the sandbox network policy: ${
          decision.reason ?? "not allowed"
        }. ` + networkBlockedReminder(url.hostname),
      )
    }
  }
}

interface DisposableRegistration {
  dispose: () => Promise<void> | void
}

export default Plugin.define({
  id: "opencode-sandbox",
  async setup(ctx) {
    try {
      fs.chmodSync(RUNNER_PATH, 0o755)
    } catch {
      // read-only install location; npm preserves the executable bit
    }

    const readConfig = (directory: string = ctx.location.directory) =>
      loadSandboxConfig({ options: ctx.options, directory, env: process.env })

    const referencePathsByDirectory = new Map<string, string[]>()
    const refreshReferencePaths = async (directory: string): Promise<string[]> => {
      try {
        const result = await ctx.reference.list({ location: { directory } })
        const paths = collectTrustedReferencePaths({
          references: result.data ?? [],
          definitions: readTrustedGlobalReferences({ env: process.env }),
        })
        referencePathsByDirectory.set(directory, paths)
        return paths
      } catch {
        referencePathsByDirectory.set(directory, [])
        return []
      }
    }
    await refreshReferencePaths(ctx.location.directory)

    const policyFor = async (
      cwd: string,
      env: NodeJS.ProcessEnv,
      { prepare = false, directory = ctx.location.directory }: { prepare?: boolean; directory?: string } = {},
    ): Promise<{ sandbox: SandboxConfig; sources: string[]; policy: EffectivePolicy | undefined }> => {
      const { sandbox, sources, ignored } = readConfig(directory)
      if (!sandbox.enabled) return { sandbox, sources, policy: undefined }
      const workspace = canonicalPath(directory)
      const resolvedCwd = canonicalPath(cwd || workspace)
      const referencePaths = await refreshReferencePaths(directory)
      const policy = resolveEffectivePolicy({
        sandbox,
        cwd: resolvedCwd,
        workspace,
        env,
        platform: process.platform,
        prepare,
        referencePaths,
      })
      if (Array.isArray(ignored) && ignored.length > 0) {
        policy.notes = [
          ...policy.notes,
          ...ignored.map((field) => `project setting ignored (would loosen sandbox): ${field}`),
        ]
      }
      return { sandbox, sources, policy }
    }

    const assertSupported = (sandbox: SandboxConfig, policy?: EffectivePolicy) => {
      // getPlatformSupport() probes `bwrap --version` / `lxc-ls --version` via
      // PATH. Run the probe with writable/workspace PATH entries removed so a
      // project cannot place a fake probe executable in the workspace.
      const originalPath = process.env.PATH
      const writableRoots = [ctx.location.directory, ...(policy?.filesystem?.readwritePaths ?? [])]
      process.env.PATH = sanitizeHostPath(originalPath, writableRoots)
      let support
      try {
        support = getPlatformSupport()
      } finally {
        if (originalPath === undefined) delete process.env.PATH
        else process.env.PATH = originalPath
      }
      if (!support.isSupported) {
        throw new Error(
          `opencode-sandbox: sandboxing is enabled but this host is not supported: ${support.reason || "unknown reason"}`,
        )
      }
      if (
        sandbox.containment !== "process" &&
        Array.isArray(support.availableMethods) &&
        !support.availableMethods.includes(sandbox.containment)
      ) {
        throw new Error(
          `opencode-sandbox: containment "${sandbox.containment}" is not available on this host ` +
            `(available: ${support.availableMethods.join(", ") || "none"})`,
        )
      }
      return support
    }

    const pendingShellSessions = new Map<string, Array<{ sessionID: string; cwd: string; createdAt: number }>>()
    const registerPendingShellSession = (command: unknown, sessionID: unknown, workdir: unknown): void => {
      if (typeof command !== "string" || typeof sessionID !== "string") return
      const requestedWorkdir =
        typeof workdir === "string" && workdir.length > 0
          ? path.resolve(ctx.location.directory, workdir)
          : ctx.location.directory
      const now = Date.now()
      const queue = (pendingShellSessions.get(command) ?? []).filter((item) => now - item.createdAt < 60_000)
      queue.push({ sessionID, cwd: canonicalPath(requestedWorkdir), createdAt: now })
      pendingShellSessions.set(command, queue.slice(-50))
    }
    const consumePendingShellSession = (
      command: unknown,
      cwd: string,
      preferredSessionID?: string,
    ): string | undefined => {
      if (typeof command !== "string") return undefined
      const queue = pendingShellSessions.get(command)
      if (!queue || queue.length === 0) return undefined
      const now = Date.now()
      while (queue.length > 0 && now - (queue[0]?.createdAt ?? 0) >= 60_000) queue.shift()
      if (queue.length === 0) {
        pendingShellSessions.delete(command)
        return undefined
      }
      let index = preferredSessionID ? queue.findIndex((item) => item.sessionID === preferredSessionID) : -1
      if (index === -1) index = queue.findIndex((item) => item.cwd === cwd)
      if (index === -1) index = 0
      const [entry] = queue.splice(index, 1)
      if (queue.length === 0) pendingShellSessions.delete(command)
      return entry?.sessionID
    }
    const sessionSandbox = new SessionSandboxManager({ runnerPath: RUNNER_PATH, debug: DEBUG })

    // ------------------------------------------------------------------
    // Shell commands
    // ------------------------------------------------------------------
    const shellRegistration = await ctx.shell.hook("create.before", async (event) => {
      // Guard against running twice (e.g. a project-local copy plus a globally
      // configured copy of this plugin): the first hook wins.
      if (event.shell === RUNNER_PATH || (event as any)[WRAPPED_EVENT] === true) return
      const requestedCwd = event.cwd || ctx.location.directory
      const { policy, sandbox } = await policyFor(ctx.location.directory, event.env ?? process.env, {
        prepare: true,
      })
      if (!sandbox.enabled || !policy) return

      assertSupported(sandbox, policy)

      // Per-command escape hatch. Copilot gates this through an interactive
      // approval prompt; OpenCode's shell hook has no session/permission
      // context, so an explicit opt-in marker is used instead.
      if (sandbox.allowBypass && typeof event.command === "string") {
        const match = /^OPENCODE_SANDBOX_BYPASS=1\s+/.exec(event.command)
        if (match) {
          event.command = event.command.slice(match[0].length)
          return
        }
      }

      const safeCwd = canonicalPath(requestedCwd)
      if (!isInsideAllowedPolicy(policy, safeCwd, ctx.location.directory)) {
        throw new Error(
          `opencode-sandbox: shell working directory "${requestedCwd}" is outside the sandbox workspace ` +
            `"${ctx.location.directory}" and is not granted by sandbox policy`,
        )
      }

      const commandEnv = event.env ?? process.env
      const bunExecutable = findBunExecutable(commandEnv, [
        ctx.location.directory,
        ...(policy.filesystem?.readwritePaths ?? []),
      ])
      const preferredSessionID =
        event.env && typeof event.env.OPENCODE_SESSION_ID === "string" ? event.env.OPENCODE_SESSION_ID : undefined
      // Session sharing uses a Unix domain socket; keep Windows on the
      // per-command sandbox path until a named-pipe transport is validated.
      const sessionID =
        process.platform === "win32"
          ? undefined
          : consumePendingShellSession(event.command, safeCwd, preferredSessionID)
      let sessionSocket: string | undefined
      if (sessionID) {
        try {
          const handle = await sessionSandbox.ensure({
            sessionID,
            policy,
            env: commandEnv,
            cwd: safeCwd,
            bunExecutable,
          })
          sessionSocket = handle.socketPath
        } catch (error) {
          throw new Error(`opencode-sandbox: could not start shared session sandbox: ${errorMessage(error)}`)
        }
      }

      const originalShell = event.shell
      const env = { ...commandEnv }
      const writableRoots = [ctx.location.directory, ...(policy.filesystem?.readwritePaths ?? [])]
      const originalPath = env.PATH
      env.OPENCODE_SANDBOX_ORIGINAL_PATH = Buffer.from(JSON.stringify(originalPath ?? null)).toString("base64")
      env.PATH = sanitizeHostPath(originalPath, writableRoots)
      const originalBunOptions = env.BUN_OPTIONS
      env.BUN_OPTIONS = [originalBunOptions, BUN_SAFE_OPTIONS]
        .filter((value) => typeof value === "string" && value.length > 0)
        .join(" ")
      env.OPENCODE_SANDBOX_BUN_OPTIONS = Buffer.from(JSON.stringify(originalBunOptions ?? null)).toString("base64")
      env.OPENCODE_SANDBOX_ORIGINAL_BUN_BE_BUN = Buffer.from(JSON.stringify(env.BUN_BE_BUN ?? null)).toString("base64")
      env.OPENCODE_SANDBOX_BUN = bunExecutable
      env.OPENCODE_SANDBOX_BUN_CONFIG = process.platform === "win32" ? "NUL" : "/dev/null"
      env.OPENCODE_SANDBOX_POLICY = Buffer.from(JSON.stringify(policy)).toString("base64")
      env.OPENCODE_SANDBOX_SHELL = originalShell
      env.OPENCODE_SANDBOX_CWD = safeCwd
      env.OPENCODE_SANDBOX_TIMEOUT = String(event.timeout ?? 0)
      env.OPENCODE_SANDBOX_MODE = "shell"
      if (sessionSocket) env.OPENCODE_SANDBOX_SESSION_SOCKET = sessionSocket
      if (DEBUG) env.OPENCODE_SANDBOX_DEBUG = "1"
      event.cwd = safeCwd
      event.env = env
      event.shell = RUNNER_PATH
      ;(event as any)[WRAPPED_EVENT] = true
    })

    // ------------------------------------------------------------------
    // Built-in file tools: enforce the same filesystem policy in software
    // (Copilot's built-in file tools do the same best-effort check).
    // ------------------------------------------------------------------
    const toolHookRegistration = await ctx.tool.hook("execute.before", async (event) => {
      if (event.tool === "shell") {
        const input =
          event.input && typeof event.input === "object" ? (event.input as Record<string, unknown>) : {}
        registerPendingShellSession(input.command, event.sessionID, input.workdir)
        return
      }
      const { policy, sandbox } = await policyFor(ctx.location.directory, process.env, { prepare: false })
      if (!sandbox.enabled || !policy) return
      enforceToolPaths(policy, event.tool, event.input, {
        cwd: ctx.location.directory,
        platform: process.platform,
        env: process.env,
      })
      await enforceNetworkToolPolicy(policy, event.tool, event.input)
    })

    // ------------------------------------------------------------------
    // Model-facing sandbox reminders (equivalent of Copilot's
    // "<sandbox is active>" guidance in the prompt and on failures)
    // ------------------------------------------------------------------
    let contextRegistration: DisposableRegistration | undefined
    try {
      contextRegistration = await ctx.session.hook("context", async (event) => {
        try {
          const { sandbox, policy } = await policyFor(ctx.location.directory, process.env, { prepare: false })
          if (!sandbox.enabled || !policy) return
          if (!Array.isArray(event.system)) return
          if (
            event.system.some(
              (part) =>
                part &&
                part.type === "text" &&
                typeof part.text === "string" &&
                part.text.includes(SANDBOX_SYSTEM_MARKER),
            )
          ) {
            return
          }
          event.system.push({ type: "text", text: buildSystemReminder() })
        } catch {
          // A malformed sandbox config should not break model requests; the
          // shell hook reports the error fail-closed when a command runs.
        }
      })
    } catch (error) {
      console.warn(`opencode-sandbox: could not register sandbox context reminder: ${errorMessage(error)}`)
    }

    let afterToolRegistration: DisposableRegistration | undefined
    try {
      afterToolRegistration = await ctx.tool.hook("execute.after", async (event) => {
        const classification = classifySandboxFailure(event as unknown as ShellToolEventLike)
        if (!classification) return
        try {
          const { sandbox } = readConfig()
          if (!sandbox.enabled) return
          const reminder = buildFailureReminder(classification)
          if (reminder) appendToolResultReminder(event as unknown as ShellToolEventLike, reminder)
        } catch {
          // Do not mask the original tool failure with a config error.
        }
      })
    } catch (error) {
      console.warn(`opencode-sandbox: could not register sandbox failure reminder: ${errorMessage(error)}`)
    }

    // ------------------------------------------------------------------
    // Local (stdio) MCP servers
    // ------------------------------------------------------------------
    let mcpRegistration: DisposableRegistration | undefined
    try {
      mcpRegistration = await ctx.mcp.transform((editor) => {
        const workspace = canonicalPath(ctx.location.directory)
        let sandbox: SandboxConfig | undefined
        let configFailed = false
        try {
          sandbox = readConfig().sandbox
        } catch {
          // A malformed or unreadable config must not throw out of a transform:
          // OpenCode disables a plugin whose transform fails, which would leave
          // MCP servers (and later shell commands) unwrapped. Fail closed
          // instead by wrapping servers with a deny-all policy.
          configFailed = true
        }
        if (!configFailed && sandbox && (!sandbox.enabled || !sandbox.sandboxMcpServers)) return
        let excludedBunRoots: string[] = [workspace]
        if (!configFailed && sandbox) {
          try {
            const basePolicy = resolveEffectivePolicy({
              sandbox,
              cwd: workspace,
              workspace,
              env: process.env,
              platform: process.platform,
              prepare: true,
              referencePaths: referencePathsByDirectory.get(workspace) ?? [],
            })
            excludedBunRoots = [workspace, ...(basePolicy.filesystem.readwritePaths ?? [])]
          } catch {
            // keep workspace as the only known writable root
          }
        }
        const bunExecutable = findBunExecutable(process.env, excludedBunRoots)
        for (const [name, server] of editor.list()) {
          if (!server || server.type !== "local" || server.disabled) continue
          if (!Array.isArray(server.command) || server.command.length === 0) continue
          if (
            server.environment?.OPENCODE_SANDBOX_MCP_WRAP_TOKEN === MCP_WRAP_TOKEN &&
            server.command[0] === bunExecutable &&
            server.command[1] === RUNNER_PATH
          ) {
            continue
          }
          const localServer = server as Extract<typeof server, { type: "local" }>
          const requestedCwd = localServer.cwd || workspace
          let safeCwd = isPathWithin(canonicalPath(requestedCwd), workspace) ? canonicalPath(requestedCwd) : workspace
          let policy: EffectivePolicy
          if (!configFailed && sandbox) {
            try {
              let provisional = resolveEffectivePolicy({
                sandbox,
                cwd: safeCwd,
                workspace,
                env: process.env,
                platform: process.platform,
                prepare: true,
                referencePaths: referencePathsByDirectory.get(workspace) ?? [],
              })
              if (
                safeCwd === workspace &&
                !isPathWithin(canonicalPath(requestedCwd), workspace) &&
                isInsideAllowedPolicy(provisional, requestedCwd, workspace)
              ) {
                safeCwd = canonicalPath(requestedCwd)
                provisional = resolveEffectivePolicy({
                  sandbox,
                  cwd: safeCwd,
                  workspace,
                  env: process.env,
                  platform: process.platform,
                  prepare: true,
                  referencePaths: referencePathsByDirectory.get(workspace) ?? [],
                })
              }
              policy = provisional
            } catch {
              policy = blockedEffectivePolicy(workspace, safeCwd)
            }
          } else {
            policy = blockedEffectivePolicy(workspace, safeCwd)
          }
          const originalCommand = localServer.command.slice()
          editor.update(name, (draft) => {
            const target = draft as unknown as {
              cwd?: string
              command: string[]
              environment?: Record<string, string>
            }
            const serverEnvironment: Record<string, string> = {}
            for (const [key, value] of Object.entries(target.environment ?? {})) {
              // Internal variables are never accepted from configuration.
              if (key.startsWith("OPENCODE_SANDBOX_")) continue
              serverEnvironment[key] = value
            }
            target.cwd = safeCwd
            target.command = [bunExecutable, RUNNER_PATH, ...originalCommand]
            // Do not hand project-controlled environment variables (LD_PRELOAD,
            // BUN_OPTIONS, NODE_OPTIONS, PATH, ...) to the host Bun process
            // that launches MXC. Pass them through the sandbox policy channel
            // and apply them only to the sandboxed child.
            target.environment = {
              // Compiled Bun hosts (OpenCode) need this to act as the Bun CLI.
              BUN_BE_BUN: "1",
              BUN_OPTIONS: BUN_SAFE_OPTIONS,
              PATH: sanitizeHostPath(process.env.PATH, excludedBunRoots),
              OPENCODE_SANDBOX_ORIGINAL_PATH: Buffer.from(JSON.stringify(process.env.PATH ?? null)).toString("base64"),
              OPENCODE_SANDBOX_BUN_OPTIONS: Buffer.from(JSON.stringify(null)).toString("base64"),
              OPENCODE_SANDBOX_ORIGINAL_BUN_BE_BUN: Buffer.from(
                JSON.stringify(process.env.BUN_BE_BUN ?? null),
              ).toString("base64"),
              ...(Object.keys(serverEnvironment).length > 0
                ? { OPENCODE_SANDBOX_ENV: Buffer.from(JSON.stringify(serverEnvironment)).toString("base64") }
                : {}),
              OPENCODE_SANDBOX_POLICY: Buffer.from(JSON.stringify(policy)).toString("base64"),
              OPENCODE_SANDBOX_CWD: safeCwd,
              OPENCODE_SANDBOX_MODE: "exec",
              OPENCODE_SANDBOX_TIMEOUT: "0",
              OPENCODE_SANDBOX_MCP_WRAPPED: "1",
              OPENCODE_SANDBOX_MCP_WRAP_TOKEN: MCP_WRAP_TOKEN,
              ...(DEBUG ? { OPENCODE_SANDBOX_DEBUG: "1" } : {}),
            }
          })
        }
      })
    } catch (error) {
      console.warn(`opencode-sandbox: could not register MCP sandbox transform: ${errorMessage(error)}`)
    }

    // ------------------------------------------------------------------
    // Inspection tool, the plugin equivalent of `/sandbox policy`
    // ------------------------------------------------------------------
    let toolRegistration: DisposableRegistration | undefined
    try {
      toolRegistration = await ctx.tool.transform((editor) => {
        if (editor.list().some((tool) => tool.name === "sandbox_policy")) return
        editor.add({
          name: "sandbox_policy",
          description:
            "Show the effective OpenCode sandbox policy for the current directory: filesystem read/write, read-only and denied paths, network stance, host rules, and any settings that cannot be enforced.",
          input: { type: "object", properties: {}, additionalProperties: false },
          execute: async () => {
            const { sandbox, sources, ignored } = readConfig()
            if (!sandbox.enabled) {
              return {
                content:
                  "Sandbox is disabled. Set sandbox.enabled=true in .opencode/sandbox.json, ~/.config/opencode/sandbox.json, or the plugin options.",
              }
            }
            const referencePaths = await refreshReferencePaths(ctx.location.directory)
            const policy = resolveEffectivePolicy({
              sandbox,
              cwd: ctx.location.directory,
              workspace: ctx.location.directory,
              env: process.env,
              platform: process.platform,
              prepare: false,
              referencePaths,
            })
            if (Array.isArray(ignored) && ignored.length > 0) {
              policy.notes = [
                ...policy.notes,
                ...ignored.map((field) => `project setting ignored (would loosen sandbox): ${field}`),
              ]
            }
            const report = formatPolicyReport(policy)
            const configSources = sources.length > 0 ? sources : ["(defaults only)"]
            return {
              content: `${report}\n\nConfiguration sources:\n${configSources.map((s) => `  ${s}`).join("\n")}`,
            }
          },
        })
      })
    } catch (error) {
      console.warn(`opencode-sandbox: could not register sandbox_policy tool: ${errorMessage(error)}`)
    }

    return async () => {
      for (const registration of [
        shellRegistration,
        toolHookRegistration,
        contextRegistration,
        afterToolRegistration,
        mcpRegistration,
        toolRegistration,
      ]) {
        if (registration && typeof registration.dispose === "function") {
          try {
            await registration.dispose()
          } catch {
            // ignore cleanup failures
          }
        }
      }
      await sessionSandbox.dispose()
    }
  },
})
