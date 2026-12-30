#!/bin/sh
":" //; exec /usr/bin/env BUN_BE_BUN=1 "${OPENCODE_SANDBOX_BUN:-bun}" --no-env-file --config="${OPENCODE_SANDBOX_BUN_CONFIG:-/dev/null}" "$0" "$@"
/**
 * Sandbox launcher used by the OpenCode plugin.
 *
 * OpenCode's `shell.create.before` hook can rewrite the executable and
 * environment of a shell command. The plugin points `event.shell` at this
 * file; OpenCode then invokes it as `<runner> -c <command>` with the hook's
 * environment. The runner builds an MXC request from the resolved policy JSON
 * in OPENCODE_SANDBOX_POLICY, launches the real shell through
 * `@microsoft/mxc-sdk/v1`, and forwards I/O and the exit code.
 *
 * In MCP mode (OPENCODE_SANDBOX_MODE=exec) the arguments after the script are
 * executed directly as a command instead.
 */

import fs from "node:fs"
import net from "node:net"
import os from "node:os"
import path from "node:path"
import { getPlatformSupport, spawnWithExtendedOptions } from "@microsoft/mxc-sdk/v1"
import type { Containment, ContainerRequest, NetworkPolicy } from "@microsoft/mxc-sdk/v1"
import { prepareExtraCaCertificates } from "./ca.ts"
import type { ExtraCaBundle } from "./ca.ts"
import { applyGitConfigEnv, prepareGitConfig } from "./git-config.ts"
import { buildMxcNetworkPolicy } from "./mxc-network.ts"
import { checkPathAccess } from "./path-policy.ts"
import { startSandboxProxy } from "./proxy.ts"
import type { SandboxProxy } from "./proxy.ts"
import type { EffectiveNetworkPolicy, EffectivePolicy } from "./types.ts"

const INTERNAL_PREFIX = "OPENCODE_SANDBOX_"
const DEBUG = process.env.OPENCODE_SANDBOX_DEBUG === "1"

function debugLog(...args: unknown[]): void {
  if (!DEBUG) return
  process.stderr.write(`[opencode-sandbox] ${args.map(String).join(" ")}\n`)
}

function fail(message: string, code = 125): never {
  process.stderr.write(`opencode-sandbox: ${message}\n`)
  process.exit(code)
}

function singleQuote(value: unknown): string {
  return `'${String(value).replace(/'/g, "'\\''")}'`
}

function quoteArg(value: unknown, platform: NodeJS.Platform = process.platform): string {
  if (platform === "win32") {
    return `"${String(value).replace(/"/g, '\\"')}"`
  }
  return singleQuote(value)
}

export function buildCommandLine(argv: string[], platform: NodeJS.Platform = process.platform): string {
  return argv.map((arg) => quoteArg(arg, platform)).join(" ")
}

export function shellArgsFor(shellPath: string, command: string, _platform: NodeJS.Platform = process.platform): string[] {
  const base = path.basename(shellPath).toLowerCase().replace(/\.exe$/, "")
  if (base === "cmd") return ["/c", command]
  if (base === "powershell" || base === "pwsh") return ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command]
  if (base === "zsh") return ["+o", "nomatch", "-c", command]
  return ["-c", command]
}

function restoreChildStringEnv(childEnv: Record<string, string>, key: string, internalName: string): void {
  const encoded = process.env[internalName]
  if (encoded === undefined) return
  try {
    const original = JSON.parse(Buffer.from(encoded, "base64").toString("utf8"))
    if (typeof original === "string") childEnv[key] = original
    else delete childEnv[key]
  } catch {
    delete childEnv[key]
  }
}

function readChildEnv(policy: EffectivePolicy, extraEnv?: Record<string, string>): Record<string, string> {
  const childEnv: Record<string, string> = {}
  for (const [key, value] of Object.entries(process.env)) {
    if (value === undefined) continue
    if (key.startsWith(INTERNAL_PREFIX)) continue
    childEnv[key] = value
  }
  restoreChildStringEnv(childEnv, "PATH", "OPENCODE_SANDBOX_ORIGINAL_PATH")
  restoreChildStringEnv(childEnv, "BUN_OPTIONS", "OPENCODE_SANDBOX_BUN_OPTIONS")
  restoreChildStringEnv(childEnv, "BUN_BE_BUN", "OPENCODE_SANDBOX_ORIGINAL_BUN_BE_BUN")
  if (extraEnv) {
    for (const [key, value] of Object.entries(extraEnv)) {
      if (typeof value === "string") childEnv[key] = value
    }
  }
  for (const name of policy.secretEnvVars ?? []) {
    delete childEnv[name]
  }
  for (const [key, value] of Object.entries(policy.env ?? {})) {
    childEnv[key] = value
  }
  return childEnv
}

function decodeExtraEnv(encoded: string | undefined): Record<string, string> | undefined {
  if (!encoded) return undefined
  let parsed: unknown
  try {
    parsed = JSON.parse(Buffer.from(encoded, "base64").toString("utf8"))
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    fail(`could not decode sandbox environment: ${message}`)
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    fail("could not decode sandbox environment: expected an object")
  }
  const env: Record<string, string> = {}
  for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
    if (typeof value === "string") env[key] = value
  }
  return env
}

function signalExitCode(signal: NodeJS.Signals | null): number {
  if (!signal) return 125
  const number = os.constants.signals[signal]
  return typeof number === "number" ? 128 + number : 125
}

async function connectToUnixSocket(socketPath: string, timeoutMs = 5000): Promise<net.Socket> {
  const deadline = Date.now() + timeoutMs
  let lastError: Error | undefined
  while (Date.now() < deadline) {
    try {
      return await new Promise<net.Socket>((resolve, reject) => {
        const socket = net.createConnection(socketPath)
        const onError = (error: Error) => {
          socket.destroy()
          reject(error)
        }
        socket.once("error", onError)
        socket.once("connect", () => {
          socket.off("error", onError)
          resolve(socket)
        })
      })
    } catch (error) {
      lastError = error instanceof Error ? error : new Error(String(error))
      await new Promise((resolve) => setTimeout(resolve, 25))
    }
  }
  throw lastError ?? new Error(`timed out connecting to session sandbox at ${socketPath}`)
}

async function runSessionClient({
  socketPath,
  argv,
  cwd,
  timeoutMs,
}: {
  socketPath: string
  argv: string[]
  cwd: string
  timeoutMs: number
}): Promise<void> {
  let socket: net.Socket
  try {
    socket = await connectToUnixSocket(socketPath)
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    process.stderr.write(`opencode-sandbox: could not connect to session sandbox: ${message}\n`)
    process.exitCode = 125
    return
  }

  await new Promise<void>((resolve) => {
    let buffer = ""
    let finished = false
    const finish = (code: number) => {
      if (finished) return
      finished = true
      try {
        socket.destroy()
      } catch {
        // ignore
      }
      process.exitCode = code
      resolve()
    }

    socket.setEncoding("utf8")
    socket.on("data", (chunk: string) => {
      buffer += chunk
      while (true) {
        const newline = buffer.indexOf("\n")
        if (newline === -1) break
        const line = buffer.slice(0, newline)
        buffer = buffer.slice(newline + 1)
        if (!line) continue
        let message: any
        try {
          message = JSON.parse(line)
        } catch {
          continue
        }
        if (message?.type === "stdout" && typeof message.data === "string") {
          process.stdout.write(Buffer.from(message.data, "base64"))
        } else if (message?.type === "stderr" && typeof message.data === "string") {
          process.stderr.write(Buffer.from(message.data, "base64"))
        } else if (message?.type === "error" && typeof message.message === "string") {
          process.stderr.write(`opencode-sandbox: session supervisor error: ${message.message}\n`)
        } else if (message?.type === "exit") {
          finish(typeof message.code === "number" ? message.code : 125)
        }
      }
    })
    socket.on("error", (error) => {
      if (finished) return
      process.stderr.write(`opencode-sandbox: session sandbox connection error: ${error.message}\n`)
      finish(125)
    })
    socket.on("close", () => {
      if (!finished) {
        process.stderr.write("opencode-sandbox: session sandbox connection closed before command completed\n")
        finish(125)
      }
    })

    const signals: NodeJS.Signals[] = ["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"]
    for (const signal of signals) {
      process.on(signal, () => {
        try {
          socket.destroy()
        } catch {
          // ignore
        }
        finish(signalExitCode(signal))
      })
    }

    try {
      socket.write(JSON.stringify({ type: "exec", argv, cwd, timeoutMs }) + "\n")
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      process.stderr.write(`opencode-sandbox: could not send command to session sandbox: ${message}\n`)
      finish(125)
    }
  })
}

async function main() {
  const encodedPolicy = process.env.OPENCODE_SANDBOX_POLICY
  if (!encodedPolicy) {
    fail("runner was not invoked by the OpenCode plugin (OPENCODE_SANDBOX_POLICY is missing)")
  }
  let policy: EffectivePolicy
  try {
    policy = JSON.parse(Buffer.from(encodedPolicy, "base64").toString("utf8")) as EffectivePolicy
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error)
    fail(`could not decode sandbox policy: ${message}`)
  }

  const cwd = process.env.OPENCODE_SANDBOX_CWD || process.cwd()
  const timeout = Number(process.env.OPENCODE_SANDBOX_TIMEOUT || 0)
  const mode = process.env.OPENCODE_SANDBOX_MODE || "shell"
  const containment: Containment = {
    type: policy.containment && policy.containment !== "process" ? policy.containment : "process",
  }

  const cwdAccess = checkPathAccess(policy, cwd, "read", {
    cwd,
    platform: process.platform,
    env: process.env,
  })
  if (!cwdAccess.allowed) {
    fail(`working directory "${cwd}" is not accessible in the sandbox: ${cwdAccess.reason ?? "not granted by policy"}`)
  }

  let argv: string[]
  if (mode === "session-host") {
    const supervisorPath = process.env.OPENCODE_SANDBOX_SESSION_SUPERVISOR
    const socketPath = process.env.OPENCODE_SANDBOX_SESSION_SOCKET
    const bunExecutable = process.env.OPENCODE_SANDBOX_BUN || "bun"
    if (!supervisorPath || !socketPath) {
      fail("session-host mode requires OPENCODE_SANDBOX_SESSION_SUPERVISOR and OPENCODE_SANDBOX_SESSION_SOCKET")
    }
    argv = [bunExecutable, supervisorPath, "--socket", socketPath, "--cwd", cwd]
  } else if (mode === "exec") {
    argv = process.argv.slice(2)
    if (argv.length === 0) fail("no command supplied in exec mode")
  } else {
    const args = process.argv.slice(2)
    let command: string | undefined
    if (args[0] === "-c" && args.length >= 2) command = args[1]
    else if (args.length > 0) command = args.join(" ")
    if (!command) fail("no command supplied")
    const originalShell = process.env.OPENCODE_SANDBOX_SHELL || "/bin/sh"
    argv = [originalShell, ...shellArgsFor(originalShell, command)]
  }
  const commandLine = buildCommandLine(argv)

  if (mode === "shell" && process.env.OPENCODE_SANDBOX_SESSION_SOCKET) {
    await runSessionClient({
      socketPath: process.env.OPENCODE_SANDBOX_SESSION_SOCKET,
      argv,
      cwd,
      timeoutMs: timeout,
    })
    return
  }

  const support = getPlatformSupport()
  if (!support.isSupported) {
    fail(`sandboxing is enabled but this host is not supported: ${support.reason || "unknown reason"}`)
  }

  const childEnv = readChildEnv(
    policy,
    mode === "exec" ? decodeExtraEnv(process.env.OPENCODE_SANDBOX_ENV) : undefined,
  )
  if (mode === "session-host") {
    // The supervisor itself runs under Bun; a compiled Bun host needs this to
    // act as the Bun CLI. The supervisor restores the original value before
    // spawning sandboxed commands.
    childEnv.BUN_BE_BUN = "1"
    if (process.env.OPENCODE_SANDBOX_ORIGINAL_BUN_BE_BUN !== undefined) {
      childEnv.OPENCODE_SANDBOX_ORIGINAL_BUN_BE_BUN = process.env.OPENCODE_SANDBOX_ORIGINAL_BUN_BE_BUN
    }
  }
  let ca: ExtraCaBundle | undefined
  let proxy: SandboxProxy | undefined
  const cleanup = () => {
    if (proxy) {
      proxy.close()
      proxy = undefined
    }
    if (ca) {
      ca.cleanup()
      ca = undefined
    }
  }

  try {
    ca = prepareExtraCaCertificates({ extraCaCertificates: policy.network?.extraCaCertificates ?? [] })
    if (ca) Object.assign(childEnv, ca.env)

    const networkPolicy: EffectiveNetworkPolicy = policy.network
    let mxcNetwork: NetworkPolicy
    let runtimeConfig: NetworkPolicy["runtimeConfig"] | undefined
    if (networkPolicy.useLocalProxy) {
      proxy = await startSandboxProxy({
        network: networkPolicy,
        caCertificates: ca?.certificates ?? [],
        log: (message: string) => debugLog(message),
      })
      const proxyEnv = {
        HTTP_PROXY: proxy.url,
        HTTPS_PROXY: proxy.url,
        ALL_PROXY: proxy.url,
        http_proxy: proxy.url,
        https_proxy: proxy.url,
        all_proxy: proxy.url,
        NO_PROXY: "",
        no_proxy: "",
      }
      Object.assign(childEnv, proxyEnv)
      if (childEnv.NODE_USE_ENV_PROXY === undefined) childEnv.NODE_USE_ENV_PROXY = "1"
      mxcNetwork = buildMxcNetworkPolicy(networkPolicy)
      runtimeConfig = { networkProxy: proxy.url }
      debugLog(`local proxy listening on ${proxy.url}`)
    } else {
      mxcNetwork = buildMxcNetworkPolicy(networkPolicy)
    }

    const gitConfig = prepareGitConfig({
      cwd,
      workspace: policy.workspace,
      blockedRoots: policy.filesystem?.readwritePaths ?? [],
      env: process.env,
      authGit: policy.auth?.git === true,
    })
    Object.assign(childEnv, gitConfig.env)
    applyGitConfigEnv(childEnv, gitConfig.entries)
    debugLog(
      `git identity restored: ${gitConfig.identity.name ?? "(none)"} <${gitConfig.identity.email ?? "(none)"}>`,
    )

    const readonlyPaths = [...(policy.filesystem?.readonlyPaths ?? [])]
    const readwritePaths = [...(policy.filesystem?.readwritePaths ?? [])]
    // The child must be able to read the combined CA bundle even when temp
    // storage is not granted (it may live under /tmp).
    if (ca) readonlyPaths.push(ca.path)
    if (mode === "session-host") {
      const sessionRoot = process.env.OPENCODE_SANDBOX_SESSION_ROOT
      const sessionRunDir = process.env.OPENCODE_SANDBOX_SESSION_RUN_DIR
      const bunExecutable = process.env.OPENCODE_SANDBOX_BUN
      if (sessionRoot) readonlyPaths.push(sessionRoot)
      if (sessionRunDir) readwritePaths.push(sessionRunDir)
      if (bunExecutable && path.isAbsolute(bunExecutable)) {
        const bunDir = path.dirname(bunExecutable)
        if (bunDir !== path.parse(bunDir).root) readonlyPaths.push(bunDir)
      }
    }
    const mxcTimeout = mode === "session-host" ? 0 : timeout

    const request: ContainerRequest = {
      command: commandLine,
      filesystem: {
        readwritePaths,
        readonlyPaths,
        deniedPaths: policy.filesystem?.deniedPaths ?? [],
      },
      network: runtimeConfig ? { ...mxcNetwork, runtimeConfig } : mxcNetwork,
      timeoutMs: mxcTimeout > 0 ? mxcTimeout : 0,
      containment,
      workingDirectory: cwd,
      environment: childEnv,
    }

    debugLog(`launching in sandbox: ${commandLine}`)
    // Inherit this runner's stdio so the workload talks to OpenCode's pipes
    // directly. The SDK's pipe mode relies on Node's net.Socket({ fd }), which
    // does not deliver output under Bun.
    const child = await spawnWithExtendedOptions(request, { stdio: "inherit" })

    let finished = false
    const finish = (code: number) => {
      if (finished) return
      finished = true
      cleanup()
      try {
        process.stdin.destroy()
      } catch {
        // ignore
      }
      process.exitCode = code
    }

    if (mode === "session-host") {
      const parentPid = Number(process.env.OPENCODE_SANDBOX_PARENT_PID || 0)
      if (parentPid > 0) {
        const timer = setInterval(() => {
          try {
            process.kill(parentPid, 0)
          } catch {
            try {
              child.kill()
            } catch {
              // ignore
            }
            cleanup()
            process.exit(0)
          }
        }, 5000)
        timer.unref?.()
      }
    }

    let forwardedSignal: NodeJS.Signals | undefined
    const signals: NodeJS.Signals[] = ["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"]
    for (const signal of signals) {
      process.on(signal, () => {
        forwardedSignal = signal
        try {
          child.kill()
        } catch {
          // ignore
        }
      })
    }
    process.on("exit", cleanup)

    try {
      const result = await child.wait()
      if (result.timedOut) {
        process.stderr.write(
          mxcTimeout > 0
            ? `opencode-sandbox: command timed out after ${mxcTimeout}ms\n`
            : "opencode-sandbox: command timed out\n",
        )
      }
      const exitCode = result.timedOut
        ? result.exitCode > 0
          ? result.exitCode
          : 124
        : result.exitCode < 0
          ? signalExitCode(forwardedSignal ?? null)
          : result.exitCode
      finish(exitCode)
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      process.stderr.write(`opencode-sandbox: failed to run sandboxed command: ${message}\n`)
      finish(125)
    }
  } catch (error) {
    cleanup()
    const message = error instanceof Error ? error.message : String(error)
    fail(DEBUG && error instanceof Error && error.stack ? error.stack : message)
  }
}

main().catch((error) => {
  const message = error instanceof Error ? error.message : String(error)
  fail(DEBUG && error instanceof Error && error.stack ? error.stack : message)
})
