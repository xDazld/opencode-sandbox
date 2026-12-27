/**
 * Best-effort enforcement of the sandbox filesystem policy for OpenCode's
 * in-process file tools (read/write/edit/patch/glob/grep), mirroring
 * Copilot's behavior where built-in file tools check the same policy as the
 * OS sandbox.
 */

import fs from "node:fs"
import path from "node:path"
import os from "node:os"
import { fileURLToPath } from "node:url"
import { LINUX_SYSTEM_READONLY_PATHS, platformKey } from "./policy.ts"
import { blockedCommandReminder } from "./reminders.ts"
import type { EffectivePolicy } from "./types.ts"

export type PathAccess = "read" | "write"

export interface PathGrant {
  path: string
  access: "readwrite" | "readonly"
}

export interface PathAccessResult {
  allowed: boolean
  reason?: string
  grant?: PathGrant
  path?: string
  checkedPath?: string
}

export interface PathAccessOptions {
  cwd?: string
  platform?: NodeJS.Platform
  env?: NodeJS.ProcessEnv
}

export interface ExtractedToolPath {
  path: string
  access: PathAccess
}

type PolicyLike = Pick<EffectivePolicy, "filesystem"> & { cwd?: string }

function normalizeForCompare(p: string, platform: NodeJS.Platform): string {
  const normalized = path.normalize(path.resolve(p))
  const noTrailing = normalized.length > 1 && (normalized.endsWith(path.sep) || (platform === "win32" && normalized.endsWith("/")))
    ? normalized.replace(/[\\/]+$/, "")
    : normalized
  return platform === "win32" ? noTrailing.toLowerCase() : noTrailing
}

function isUnder(target: string, base: string, platform: NodeJS.Platform): boolean {
  const t = normalizeForCompare(target, platform)
  const b = normalizeForCompare(base, platform)
  if (t === b) return true
  if (b === "/" || /^[a-z]:\\$/i.test(b)) return t.startsWith(b)
  return t.startsWith(b + (platform === "win32" ? "\\" : "/")) || t.startsWith(b + "/") || (platform === "win32" && t.startsWith(b + "\\"))
}

function resolveRealTarget(target: string): string | undefined {
  try {
    return fs.realpathSync(target)
  } catch {
    // Resolve the nearest existing ancestor so a new file inside a symlinked
    // directory is checked against the directory's real location.
    let current = path.dirname(target)
    const tail = [path.basename(target)]
    while (true) {
      try {
        const real = fs.realpathSync(current)
        return path.join(real, ...tail.reverse())
      } catch {
        const parent = path.dirname(current)
        if (parent === current) return undefined
        tail.push(path.basename(current))
        current = parent
      }
    }
  }
}

function systemReadonlyRoots(platform: NodeJS.Platform): readonly string[] {
  if (platform === "win32") return []
  if (platform === "darwin") {
    return ["/System", "/Library", "/usr", "/bin", "/sbin", "/etc", "/private/etc", "/dev", "/proc"]
  }
  return LINUX_SYSTEM_READONLY_PATHS
}

/**
 * Evaluate one resolved path against one resolved policy.
 */
function evaluateOne(
  filesystem: EffectivePolicy["filesystem"],
  target: string,
  access: PathAccess,
  platform: NodeJS.Platform,
): PathAccessResult {
  for (const denied of filesystem.deniedPaths ?? []) {
    if (isUnder(target, denied, platform)) {
      return { allowed: false, reason: `path is denied by sandbox policy (${denied})` }
    }
  }

  let bestGrant: PathGrant | undefined
  for (const grant of filesystem.readwritePaths ?? []) {
    if (!isUnder(target, grant, platform)) continue
    if (!bestGrant || grant.length > bestGrant.path.length) bestGrant = { path: grant, access: "readwrite" }
  }
  for (const grant of filesystem.readonlyPaths ?? []) {
    if (!isUnder(target, grant, platform)) continue
    if (!bestGrant || grant.length > bestGrant.path.length) bestGrant = { path: grant, access: "readonly" }
  }

  if (bestGrant) {
    if (access === "write" && bestGrant.access === "readonly") {
      return { allowed: false, reason: `path is read-only in sandbox policy (${bestGrant.path})`, grant: bestGrant }
    }
    return { allowed: true, grant: bestGrant }
  }

  if (access === "read") {
    for (const root of systemReadonlyRoots(platform)) {
      if (isUnder(target, root, platform)) return { allowed: true, grant: { path: root, access: "readonly" } }
    }
  }
  return { allowed: false, reason: "path is outside the sandbox read/write paths" }
}

/**
 * Check a single path against the resolved policy.
 */
export function checkPathAccess(
  policy: PolicyLike,
  target: string,
  access: PathAccess,
  { cwd, platform = process.platform, env = process.env }: PathAccessOptions = {},
): PathAccessResult {
  if (typeof target !== "string" || target.length === 0) {
    return { allowed: true }
  }
  let expanded = target
  if (expanded.startsWith("file://")) {
    try {
      expanded = fileURLToPath(expanded)
    } catch {
      // leave as-is; it will be denied below
    }
  }
  if (expanded === "~" || expanded.startsWith("~/")) {
    expanded = path.join(env.HOME || os.homedir(), expanded.slice(1))
  }
  const resolved = path.resolve(cwd || policy.cwd || process.cwd(), expanded)
  const filesystem = policy.filesystem ?? policy

  const candidates = [resolved]
  const real = resolveRealTarget(resolved)
  if (real && real !== resolved) candidates.push(real)

  for (const candidate of candidates) {
    const result = evaluateOne(filesystem, candidate, access, platform)
    if (!result.allowed) {
      return { ...result, path: resolved, checkedPath: candidate }
    }
  }
  return { allowed: true, path: resolved }
}

function normalizeToolName(tool: unknown): string {
  if (typeof tool !== "string") return ""
  const parts = tool.split(/[./:]/)
  return (parts[parts.length - 1] ?? "").toLowerCase()
}

function parsePatchPaths(text: unknown): ExtractedToolPath[] {
  const plans: ExtractedToolPath[] = []
  if (typeof text !== "string") return plans
  for (const line of text.split(/\r?\n/)) {
    let match = /^\*\*\* (?:Add|Update|Delete) File:\s*(.+?)\s*$/.exec(line)
    if (match) {
      plans.push({ path: match[1], access: "write" })
      continue
    }
    match = /^\*\*\* Move to:\s*(.+?)\s*$/.exec(line)
    if (match) {
      plans.push({ path: match[1], access: "write" })
      continue
    }
    match = /^(?:\+\+\+|---)\s+(?:[ab]\/)?(.+?)\s*$/.exec(line)
    if (match && match[1] !== "/dev/null") {
      plans.push({ path: match[1], access: "write" })
    }
  }
  return plans
}

/**
 * Extract the paths a tool call will read or write.
 */
export function extractToolPaths(
  tool: unknown,
  input: unknown,
  { cwd }: { cwd?: string } = {},
): ExtractedToolPath[] {
  const name = normalizeToolName(tool)
  if (!input || typeof input !== "object") return []
  const obj = input as Record<string, unknown>
  const out: ExtractedToolPath[] = []

  if (name === "read") {
    const p = obj.filePath ?? obj.path ?? obj.file
    if (typeof p === "string") out.push({ path: p, access: "read" })
    return out
  }
  if (name === "write" || name === "edit") {
    const p = obj.filePath ?? obj.path ?? obj.file
    if (typeof p === "string") out.push({ path: p, access: "write" })
    return out
  }
  if (name === "patch") {
    const text = obj.patchText ?? obj.patch ?? obj.text ?? obj.input
    return parsePatchPaths(text)
  }
  if (name === "glob" || name === "grep") {
    const p = obj.path ?? obj.directory ?? obj.filePath
    if (typeof p === "string") out.push({ path: p, access: "read" })
    else if (cwd) out.push({ path: cwd, access: "read" })
    // With no path, these tools default to the current working directory.
    return out
  }
  return out
}

/**
 * Throws when any path a tool call touches violates the policy.
 */
export function enforceToolPaths(
  policy: PolicyLike,
  tool: string,
  input: unknown,
  { cwd, platform = process.platform, env = process.env }: PathAccessOptions = {},
): ExtractedToolPath[] {
  const paths = extractToolPaths(tool, input, { cwd })
  for (const entry of paths) {
    const result = checkPathAccess(policy, entry.path, entry.access, { cwd, platform, env })
    if (!result.allowed) {
      throw new Error(
        `opencode-sandbox: ${tool} ${entry.access} of "${entry.path}" is blocked by the sandbox policy: ${result.reason}. ` +
          "Grant access with sandbox.userPolicy.filesystem.readwritePaths or readonlyPaths. " +
          blockedCommandReminder(),
      )
    }
  }
  return paths
}
