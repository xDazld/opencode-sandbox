#!/usr/bin/env node
/**
 * Small inspection CLI for opencode-sandbox.
 *
 *   node src/cli.js status [--cwd DIR] [--config FILE]
 *   node src/cli.js policy [--cwd DIR] [--config FILE] [--json]
 *   node src/cli.js check <path> [read|write] [--cwd DIR] [--config FILE]
 */

import fs from "node:fs"
import path from "node:path"
import { loadSandboxConfig } from "./config.js"
import { formatPolicyReport, resolveEffectivePolicy } from "./policy.js"
import { checkPathAccess } from "./path-policy.js"

function parseArgs(argv) {
  const positional = []
  const flags = {}
  let afterDashDash = false
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (afterDashDash) {
      positional.push(arg)
      continue
    }
    if (arg === "--") {
      afterDashDash = true
      continue
    }
    if (arg === "--json") {
      flags.json = true
      continue
    }
    if (arg === "--cwd" || arg === "--config") {
      flags[arg.slice(2)] = argv[++i]
      continue
    }
    positional.push(arg)
  }
  return { positional, flags }
}

function loadFromFlags(flags) {
  const cwd = path.resolve(flags.cwd || process.cwd())
  let options
  if (flags.config) {
    const file = path.resolve(flags.config)
    const parsed = JSON.parse(fs.readFileSync(file, "utf8"))
    options = parsed.sandbox ?? parsed
  }
  const { sandbox, sources, ignored } = loadSandboxConfig({ options, directory: cwd, env: process.env })
  return { cwd, sandbox, sources, ignored }
}

function withIgnoredNotes(policy, ignored) {
  if (!Array.isArray(ignored) || ignored.length === 0) return policy
  return {
    ...policy,
    notes: [
      ...(policy.notes ?? []),
      ...ignored.map((field) => `project setting ignored (would loosen enforced sandbox): ${field}`),
    ],
  }
}

const { positional, flags } = parseArgs(process.argv.slice(2))
const subcommand = positional[0] || "status"

try {
  if (subcommand === "status") {
    const { cwd, sandbox, sources, ignored } = loadFromFlags(flags)
    if (flags.json) {
      console.log(JSON.stringify({ cwd, enabled: sandbox.enabled, sources, ignored }, null, 2))
    } else {
      console.log(`Sandbox: ${sandbox.enabled ? "enabled" : "disabled"}`)
      console.log(`Working directory: ${cwd}`)
      console.log(`Config sources: ${sources.length ? sources.join(", ") : "(defaults only)"}`)
      if (sandbox.enabled) {
        const policy = withIgnoredNotes(
          resolveEffectivePolicy({ sandbox, cwd, env: process.env, platform: process.platform, prepare: false }),
          ignored,
        )
        console.log("")
        console.log(formatPolicyReport(policy))
      }
    }
  } else if (subcommand === "policy") {
    const { cwd, sandbox, sources, ignored } = loadFromFlags(flags)
    if (!sandbox.enabled) {
      console.error("Sandbox is disabled. Set sandbox.enabled=true to inspect its policy.")
      process.exitCode = 1
    } else {
      const policy = withIgnoredNotes(
        resolveEffectivePolicy({ sandbox, cwd, env: process.env, platform: process.platform, prepare: false }),
        ignored,
      )
      if (flags.json) console.log(JSON.stringify({ ...policy, sources }, null, 2))
      else console.log(formatPolicyReport(policy))
    }
  } else if (subcommand === "check") {
    const target = positional[1]
    const access = positional[2] || "read"
    if (!target) {
      console.error("usage: check <path> [read|write]")
      process.exitCode = 2
    } else if (access !== "read" && access !== "write") {
      console.error("access must be read or write")
      process.exitCode = 2
    } else {
      const { cwd, sandbox } = loadFromFlags(flags)
      const policy = resolveEffectivePolicy({ sandbox, cwd, env: process.env, platform: process.platform, prepare: false })
      const result = checkPathAccess(policy, target, access, { cwd, platform: process.platform, env: process.env })
      if (flags.json) console.log(JSON.stringify(result, null, 2))
      else console.log(`${result.allowed ? "ALLOWED" : "DENIED"} ${access} ${result.path}${result.reason ? `: ${result.reason}` : ""}`)
      if (!result.allowed) process.exitCode = 1
    }
  } else {
    console.error("unknown subcommand; use status, policy or check")
    process.exitCode = 2
  }
} catch (error) {
  console.error(error?.message || String(error))
  process.exitCode = 1
}
