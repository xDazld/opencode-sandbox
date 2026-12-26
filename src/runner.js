#!/usr/bin/env node
/**
 * Sandbox launcher used by the OpenCode plugin.
 *
 * OpenCode's `shell.create.before` hook can rewrite the executable and
 * environment of a shell command. The plugin points `event.shell` at this
 * file; OpenCode then invokes it as `<runner> -c <command>` with the hook's
 * environment. The runner builds an MXC policy from the resolved policy JSON
 * in OPENCODE_SANDBOX_POLICY, launches the real shell through
 * `@microsoft/mxc-sdk`, and forwards I/O and the exit code.
 *
 * In MCP mode (OPENCODE_SANDBOX_MODE=exec) the arguments after the script are
 * executed directly as a command instead.
 */

import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { createConfigFromPolicy, getPlatformSupport, spawnSandboxFromConfig } from "@microsoft/mxc-sdk"
import { prepareExtraCaCertificates } from "./ca.js"
import { applyGitConfigEnv, prepareGitConfig } from "./git-config.js"
import { startSandboxProxy } from "./proxy.js"

const INTERNAL_PREFIX = "OPENCODE_SANDBOX_"
const DEBUG = process.env.OPENCODE_SANDBOX_DEBUG === "1"

function debugLog(...args) {
  if (!DEBUG) return
  process.stderr.write(`[opencode-sandbox] ${args.map(String).join(" ")}\n`)
}

function fail(message, code = 125) {
  process.stderr.write(`opencode-sandbox: ${message}\n`)
  process.exit(code)
}

function singleQuote(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`
}

function quoteArg(value, platform = process.platform) {
  if (platform === "win32") {
    return `"${String(value).replace(/"/g, '\\"')}"`
  }
  return singleQuote(value)
}

export function buildCommandLine(argv, platform = process.platform) {
  return argv.map((arg) => quoteArg(arg, platform)).join(" ")
}

export function shellArgsFor(shellPath, command, platform = process.platform) {
  const base = path.basename(shellPath).toLowerCase().replace(/\.exe$/, "")
  if (base === "cmd") return ["/c", command]
  if (base === "powershell" || base === "pwsh") return ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command]
  if (base === "zsh") return ["+o", "nomatch", "-c", command]
  return ["-c", command]
}

function readChildEnv(policy) {
  const childEnv = {}
  for (const [key, value] of Object.entries(process.env)) {
    if (value === undefined) continue
    if (key.startsWith(INTERNAL_PREFIX)) continue
    childEnv[key] = value
  }
  for (const name of policy.secretEnvVars ?? []) {
    delete childEnv[name]
  }
  for (const [key, value] of Object.entries(policy.env ?? {})) {
    childEnv[key] = value
  }
  return childEnv
}

function signalExitCode(signal) {
  const number = os.constants.signals[signal]
  return typeof number === "number" ? 128 + number : 125
}

async function main() {
  const encodedPolicy = process.env.OPENCODE_SANDBOX_POLICY
  if (!encodedPolicy) {
    fail("runner was not invoked by the OpenCode plugin (OPENCODE_SANDBOX_POLICY is missing)")
  }
  let policy
  try {
    policy = JSON.parse(Buffer.from(encodedPolicy, "base64").toString("utf8"))
  } catch (error) {
    fail(`could not decode sandbox policy: ${error.message}`)
  }

  const cwd = process.env.OPENCODE_SANDBOX_CWD || process.cwd()
  const timeout = Number(process.env.OPENCODE_SANDBOX_TIMEOUT || 0)
  const mode = process.env.OPENCODE_SANDBOX_MODE || "shell"
  const containment = policy.containment && policy.containment !== "process" ? policy.containment : "process"

  let argv
  if (mode === "exec") {
    argv = process.argv.slice(2)
    if (argv.length === 0) fail("no command supplied in exec mode")
  } else {
    const args = process.argv.slice(2)
    let command
    if (args[0] === "-c" && args.length >= 2) command = args[1]
    else if (args.length > 0) command = args.join(" ")
    if (!command) fail("no command supplied")
    const originalShell = process.env.OPENCODE_SANDBOX_SHELL || "/bin/sh"
    argv = [originalShell, ...shellArgsFor(originalShell, command)]
  }
  const commandLine = buildCommandLine(argv)

  const support = getPlatformSupport()
  if (!support.isSupported) {
    fail(`sandboxing is enabled but this host is not supported: ${support.reason || "unknown reason"}`)
  }

  const childEnv = readChildEnv(policy)
  let ca
  let proxy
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

    const networkPolicy = policy.network ?? {}
    let mxcNetwork
    let runtimeConfig
    if (networkPolicy.useLocalProxy) {
      proxy = await startSandboxProxy({
        network: networkPolicy,
        caCertificates: ca?.certificates ?? [],
        log: (message) => debugLog(message),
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
      // All direct egress is denied by MXC; the local proxy is the only exit.
      mxcNetwork = {
        egress: { default: "deny" },
        ingress: { default: "deny", hostLoopback: "deny" },
      }
      runtimeConfig = { networkProxy: proxy.url }
      debugLog(`local proxy listening on ${proxy.url}`)
    } else {
      mxcNetwork = {
        egress: { default: networkPolicy.allowOutbound === false ? "deny" : "allow" },
        ingress: { default: "deny", hostLoopback: "deny" },
      }
    }

    const gitConfig = prepareGitConfig({
      cwd,
      env: process.env,
      authGit: policy.auth?.git === true,
    })
    Object.assign(childEnv, gitConfig.env)
    applyGitConfigEnv(childEnv, gitConfig.entries)
    debugLog(
      `git identity restored: ${gitConfig.identity.name ?? "(none)"} <${gitConfig.identity.email ?? "(none)"}>`,
    )

    const readonlyPaths = [...(policy.filesystem?.readonlyPaths ?? [])]
    // The child must be able to read the combined CA bundle even when temp
    // storage is not granted (it may live under /tmp).
    if (ca) readonlyPaths.push(ca.path)

    const mxcPolicy = {
      version: policy.version || "0.8.0-alpha",
      filesystem: {
        readwritePaths: policy.filesystem?.readwritePaths ?? [],
        readonlyPaths,
        deniedPaths: policy.filesystem?.deniedPaths ?? [],
      },
      network: mxcNetwork,
      ...(runtimeConfig ? { runtimeConfig } : {}),
      timeoutMs: timeout > 0 ? timeout : 0,
    }

    const config = createConfigFromPolicy(mxcPolicy, containment)
    config.process.commandLine = commandLine
    config.process.cwd = cwd
    if (timeout > 0) config.process.timeout = timeout

    debugLog(`launching in sandbox: ${commandLine}`)
    const child = spawnSandboxFromConfig(
      config,
      { usePty: false, debug: DEBUG },
      cwd,
      childEnv,
    )

    let finished = false
    const finish = (code) => {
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

    for (const [streamIn, streamOut] of [
      [child.stdout, process.stdout],
      [child.stderr, process.stderr],
    ]) {
      streamIn.on("data", (chunk) => streamOut.write(chunk))
    }
    child.stdin.on("error", () => {})
    process.stdin.on("error", () => {})
    process.stdin.pipe(child.stdin)

    child.on("error", (error) => {
      process.stderr.write(`opencode-sandbox: failed to start sandboxed command: ${error.message}\n`)
      finish(125)
    })
    child.on("close", (code, signal) => {
      finish(typeof code === "number" ? code : signalExitCode(signal))
    })

    for (const signal of ["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"]) {
      process.on(signal, () => {
        try {
          child.kill(signal)
        } catch {
          // ignore
        }
      })
    }
    process.on("exit", cleanup)
  } catch (error) {
    cleanup()
    fail(error?.stack && DEBUG ? error.stack : (error?.message || String(error)))
  }
}

main().catch((error) => {
  fail(error?.stack && DEBUG ? error.stack : (error?.message || String(error)))
})
