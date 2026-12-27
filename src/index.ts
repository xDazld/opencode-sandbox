/**
 * OpenCode plugin: GitHub Copilot-style local sandboxing powered by
 * Microsoft eXecution Containers (MXC), the same open-source sandbox engine
 * GitHub Copilot CLI uses (@microsoft/mxc-sdk).
 */

import fs from "node:fs"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { Plugin } from "@opencode/plugin"
import { getPlatformSupport } from "@microsoft/mxc-sdk"
import { loadSandboxConfig } from "./config.ts"
import { formatPolicyReport, resolveEffectivePolicy } from "./policy.ts"
import { enforceToolPaths } from "./path-policy.ts"
import {
  SANDBOX_SYSTEM_MARKER,
  appendToolResultReminder,
  buildFailureReminder,
  buildSystemReminder,
  classifySandboxFailure,
} from "./reminders.ts"
import type { EffectivePolicy, SandboxConfig } from "./types.ts"
import type { ShellToolEventLike } from "./reminders.ts"

const RUNNER_PATH = fileURLToPath(new URL("./runner.ts", import.meta.url))
const DEBUG = process.env.OPENCODE_SANDBOX_DEBUG === "1"
// Shared across duplicate plugin copies in the same process, without relying on
// an environment variable a child process could inherit.
const WRAPPED_EVENT = Symbol.for("opencode-sandbox.wrapped")

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

function findBunExecutable(env: NodeJS.ProcessEnv, configured?: string): string {
  if (configured) return configured
  if (env.OPENCODE_SANDBOX_BUN) return env.OPENCODE_SANDBOX_BUN
  const names = process.platform === "win32" ? ["bun.exe", "bun"] : ["bun"]
  for (const dir of (env.PATH || "").split(path.delimiter)) {
    if (!dir) continue
    for (const name of names) {
      const candidate = path.join(dir, name)
      try {
        fs.accessSync(candidate, fs.constants.X_OK)
        return candidate
      } catch {
        // keep searching
      }
    }
  }
  return process.platform === "win32" ? "bun.exe" : "bun"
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

    const policyFor = (
      cwd: string,
      env: NodeJS.ProcessEnv,
      { prepare = false, directory = ctx.location.directory }: { prepare?: boolean; directory?: string } = {},
    ): { sandbox: SandboxConfig; sources: string[]; policy: EffectivePolicy | undefined } => {
      const { sandbox, sources, ignored } = readConfig(directory)
      if (!sandbox.enabled) return { sandbox, sources, policy: undefined }
      const policy = resolveEffectivePolicy({
        sandbox,
        cwd,
        workspace: directory,
        env,
        platform: process.platform,
        prepare,
      })
      if (Array.isArray(ignored) && ignored.length > 0) {
        policy.notes = [
          ...policy.notes,
          ...ignored.map((field) => `project setting ignored (would loosen sandbox): ${field}`),
        ]
      }
      return { sandbox, sources, policy }
    }

    const assertSupported = (sandbox: SandboxConfig) => {
      const support = getPlatformSupport()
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

    // ------------------------------------------------------------------
    // Shell commands
    // ------------------------------------------------------------------
    const shellRegistration = await ctx.shell.hook("create.before", async (event) => {
      // Guard against running twice (e.g. a project-local copy plus a globally
      // configured copy of this plugin): the first hook wins.
      if (event.shell === RUNNER_PATH || (event as any)[WRAPPED_EVENT] === true) return
      const { policy, sandbox } = policyFor(event.cwd, event.env ?? process.env, { prepare: true })
      if (!sandbox.enabled || !policy) return

      assertSupported(sandbox)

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

      const originalShell = event.shell
      const originalCwd = event.cwd
      const env = { ...(event.env ?? process.env) }
      env.OPENCODE_SANDBOX_POLICY = Buffer.from(JSON.stringify(policy)).toString("base64")
      env.OPENCODE_SANDBOX_SHELL = originalShell
      env.OPENCODE_SANDBOX_CWD = originalCwd
      env.OPENCODE_SANDBOX_TIMEOUT = String(event.timeout ?? 0)
      env.OPENCODE_SANDBOX_MODE = "shell"
      if (DEBUG) env.OPENCODE_SANDBOX_DEBUG = "1"
      event.env = env
      event.shell = RUNNER_PATH
      ;(event as any)[WRAPPED_EVENT] = true
    })

    // ------------------------------------------------------------------
    // Built-in file tools: enforce the same filesystem policy in software
    // (Copilot's built-in file tools do the same best-effort check).
    // ------------------------------------------------------------------
    const toolHookRegistration = await ctx.tool.hook("execute.before", async (event) => {
      if (event.tool === "shell") return
      const { policy, sandbox } = policyFor(ctx.location.directory, process.env, { prepare: false })
      if (!sandbox.enabled || !policy) return
      enforceToolPaths(policy, event.tool, event.input, {
        cwd: ctx.location.directory,
        platform: process.platform,
        env: process.env,
      })
    })

    // ------------------------------------------------------------------
    // Model-facing sandbox reminders (equivalent of Copilot's
    // "<sandbox is active>" guidance in the prompt and on failures)
    // ------------------------------------------------------------------
    let contextRegistration: DisposableRegistration | undefined
    try {
      contextRegistration = await ctx.session.hook("context", async (event) => {
        try {
          const { sandbox, policy } = policyFor(ctx.location.directory, process.env, { prepare: false })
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
        const { sandbox } = readConfig()
        if (!sandbox.enabled || !sandbox.sandboxMcpServers) return
        const bunExecutable = findBunExecutable(
          process.env,
          (ctx.options as { bunPath?: string } | undefined)?.bunPath,
        )
        for (const [name, server] of editor.list()) {
          if (!server || server.type !== "local" || server.disabled) continue
          if (server.environment?.OPENCODE_SANDBOX_MCP_WRAPPED === "1") continue
          if (Array.isArray(server.command) && server.command.includes(RUNNER_PATH)) continue
          if (!Array.isArray(server.command) || server.command.length === 0) continue
          const localServer = server as Extract<typeof server, { type: "local" }>
          const cwd = localServer.cwd || ctx.location.directory
          const policy = resolveEffectivePolicy({
            sandbox,
            cwd,
            workspace: ctx.location.directory,
            env: process.env,
            platform: process.platform,
            prepare: true,
          })
          const originalCommand = localServer.command.slice()
          editor.update(name, (draft) => {
            const target = draft as unknown as {
              cwd?: string
              command: string[]
              environment?: Record<string, string>
            }
            target.cwd = cwd
            target.command = [bunExecutable, RUNNER_PATH, ...originalCommand]
            target.environment = {
              ...(target.environment ?? {}),
              OPENCODE_SANDBOX_POLICY: Buffer.from(JSON.stringify(policy)).toString("base64"),
              OPENCODE_SANDBOX_CWD: cwd,
              OPENCODE_SANDBOX_MODE: "exec",
              OPENCODE_SANDBOX_MCP_WRAPPED: "1",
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
            const policy = resolveEffectivePolicy({
              sandbox,
              cwd: ctx.location.directory,
              workspace: ctx.location.directory,
              env: process.env,
              platform: process.platform,
              prepare: false,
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
    }
  },
})
