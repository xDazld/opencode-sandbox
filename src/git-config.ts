/**
 * Git configuration isolation and host identity restoration inside the sandbox.
 *
 * Mirrors Copilot's Git environment handling without any extra dependencies:
 *   - global config is isolated with GIT_CONFIG_GLOBAL=/dev/null
 *   - core.excludesFile, core.attributesFile and credential.helper are isolated
 *   - when sandbox.auth.git is enabled, selected host values (most importantly
 *     user.name / user.email) are re-applied via GIT_CONFIG_* env entries
 *   - existing GIT_CONFIG_* entries from the host environment are preserved
 */

import { spawnSync } from "node:child_process"
import fs from "node:fs"
import path from "node:path"
import { canonicalPath, isPathWithin } from "./policy.ts"

export interface GitConfigEntry {
  key: string
  value: string
}

export interface GitConfigIdentity {
  name?: string
  email?: string
}

export interface PrepareGitConfigInput {
  cwd: string
  workspace?: string
  blockedRoots?: string[]
  env?: NodeJS.ProcessEnv
  authGit?: boolean
  readConfig?: (input: {
    cwd: string
    env: NodeJS.ProcessEnv
    key: string
    workspace?: string
    blockedRoots?: string[]
  }) => string | undefined
}

export interface PreparedGitConfig {
  env: Record<string, string>
  entries: GitConfigEntry[]
  identity: GitConfigIdentity
}

export const GIT_DEV_NULL = process.platform === "win32" ? "NUL" : "/dev/null"

export const ISOLATED_GIT_CONFIG = Object.freeze([
  { key: "core.excludesFile", value: GIT_DEV_NULL },
  { key: "core.attributesFile", value: GIT_DEV_NULL },
  { key: "credential.helper", value: "" },
])

/**
 * Host config keys Copilot restores into the sandboxed Git environment when
 * sandbox.auth.git is enabled. Identity is the important part; the remaining
 * keys preserve expected local Git behavior.
 */
export const RESTORED_GIT_CONFIG_KEYS = Object.freeze([
  "user.name",
  "user.email",
  "committer.name",
  "committer.email",
  "pull.rebase",
  "commit.gpgsign",
  "gpg.program",
])

function resolveTrustedGit(
  env: NodeJS.ProcessEnv,
  workspace?: string,
  blockedRoots: string[] = [],
): string | undefined {
  const names = process.platform === "win32" ? ["git.exe", "git"] : ["git"]
  const excludedRoots = [...(workspace ? [workspace] : []), ...blockedRoots]
    .filter((root) => typeof root === "string" && root.length > 0)
    .map((root) => canonicalPath(root))
  for (const dir of (env.PATH || "").split(path.delimiter)) {
    if (!dir) continue
    for (const name of names) {
      const candidate = path.join(dir, name)
      try {
        fs.accessSync(candidate, fs.constants.X_OK)
      } catch {
        continue
      }
      const realCandidate = canonicalPath(candidate)
      if (excludedRoots.some((root) => isPathWithin(realCandidate, root))) continue
      return candidate
    }
  }
  return undefined
}

/**
 * Default host reader: runs `git config --get <key>` outside the sandbox with
 * the command's environment and working directory.
 */
export function readHostGitConfigValue({
  cwd,
  env = process.env,
  key,
  workspace,
  blockedRoots,
}: {
  cwd: string
  env?: NodeJS.ProcessEnv
  key: string
  workspace?: string
  blockedRoots?: string[]
}): string | undefined {
  try {
    const gitExecutable = resolveTrustedGit(env, workspace, [...(blockedRoots ?? []), cwd])
    if (!gitExecutable) return undefined
    const result = spawnSync(gitExecutable, ["config", "--get", key], {
      cwd,
      env: { ...env, GIT_TERMINAL_PROMPT: "0" },
      encoding: "utf8",
      timeout: 3000,
    })
    if (result.error || result.status !== 0 || typeof result.stdout !== "string") return undefined
    const value = result.stdout.replace(/\r?\n$/, "")
    return value.length > 0 ? value : undefined
  } catch {
    return undefined
  }
}

/**
 * Build the Git config entries for a sandboxed child.
 */
export function prepareGitConfig({
  cwd,
  workspace,
  blockedRoots,
  env = process.env,
  authGit = false,
  readConfig = readHostGitConfigValue,
}: PrepareGitConfigInput): PreparedGitConfig {
  const entries: GitConfigEntry[] = ISOLATED_GIT_CONFIG.map((entry) => ({ ...entry }))
  const identity: GitConfigIdentity = {}

  if (authGit) {
    for (const key of RESTORED_GIT_CONFIG_KEYS) {
      const value = readConfig({ cwd, env, key, workspace, blockedRoots })
      if (value === undefined || value === null || value === "") continue
      entries.push({ key, value: String(value) })
      if (key === "user.name") identity.name = String(value)
      if (key === "user.email") identity.email = String(value)
    }
  }

  return {
    // Global config is isolated even when auth.git is enabled; restored values
    // are layered through GIT_CONFIG_KEY_* / GIT_CONFIG_VALUE_* instead.
    env: { GIT_CONFIG_GLOBAL: GIT_DEV_NULL },
    entries,
    identity,
  }
}

/**
 * Append git config entries to a child environment using Git's
 * GIT_CONFIG_COUNT / GIT_CONFIG_KEY_n / GIT_CONFIG_VALUE_n mechanism,
 * preserving any entries the host environment already provided.
 */
export function applyGitConfigEnv(env: Record<string, string | undefined>, entries: GitConfigEntry[]): Record<string, string | undefined> {
  if (!entries || entries.length === 0) return env
  let count = Number.parseInt(env.GIT_CONFIG_COUNT || "0", 10)
  if (!Number.isInteger(count) || count < 0) count = 0
  for (const entry of entries) {
    env[`GIT_CONFIG_KEY_${count}`] = entry.key
    env[`GIT_CONFIG_VALUE_${count}`] = entry.value ?? ""
    count += 1
  }
  env.GIT_CONFIG_COUNT = String(count)
  return env
}
