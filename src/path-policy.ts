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

/**
 * Resolve symlinks in every path component, including a dangling final
 * symlink (whose target does not exist yet), so a write through a dangling
 * symlink cannot escape the sandbox.
 */
function resolveRealTarget(target: string, depth = 0): string | undefined {
  if (depth > 40) return undefined
  const absolute = path.resolve(target)
  const root = path.parse(absolute).root
  const parts = absolute.slice(root.length).split(path.sep).filter(Boolean)
  let current = root
  for (let i = 0; i < parts.length; i++) {
    const candidate = path.join(current, parts[i]!)
    let stat: fs.Stats
    try {
      stat = fs.lstatSync(candidate)
    } catch {
      // The rest of the path does not exist; the prefix is already resolved.
      return path.join(current, ...parts.slice(i))
    }
    if (stat.isSymbolicLink()) {
      let link: string
      try {
        link = fs.readlinkSync(candidate)
      } catch {
        return path.join(current, ...parts.slice(i))
      }
      const linkTarget = path.resolve(current, link, ...parts.slice(i + 1))
      return resolveRealTarget(linkTarget, depth + 1)
    }
    current = candidate
  }
  return current
}

function systemReadonlyRoots(platform: NodeJS.Platform): readonly string[] {
  if (platform === "win32") return []
  if (platform === "darwin") {
    return ["/System", "/Library", "/usr", "/bin", "/sbin", "/etc", "/private/etc", "/dev"]
  }
  // `/proc` belongs to the host process namespace for the in-process file
  // tools (which are not inside the sandbox); exposing it would leak host
  // process environments, file descriptors and memory.
  return LINUX_SYSTEM_READONLY_PATHS.filter((root) => root !== "/proc")
}

function isHostProcessNamespacePath(target: string, platform: NodeJS.Platform): boolean {
  if (platform === "win32") return false
  const normalized = path.posix.normalize(target.replace(/\\/g, "/"))
  if (normalized === "/proc" || normalized.startsWith("/proc/")) return true
  for (const special of ["/dev/fd", "/dev/stdin", "/dev/stdout", "/dev/stderr"]) {
    if (normalized === special || normalized.startsWith(special + "/")) return true
  }
  return false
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

  if (isHostProcessNamespacePath(target, platform)) {
    return { allowed: false, reason: "path is not accessible through built-in file tools" }
  }

  let bestGrant: PathGrant | undefined
  for (const grant of filesystem.readwritePaths ?? []) {
    if (!isUnder(target, grant, platform)) continue
    if (!bestGrant || grant.length > bestGrant.path.length) bestGrant = { path: grant, access: "readwrite" }
  }
  for (const grant of filesystem.readonlyPaths ?? []) {
    if (!isUnder(target, grant, platform)) continue
    // Read-only wins when a path is granted with equal specificity.
    if (!bestGrant || grant.length >= bestGrant.path.length) bestGrant = { path: grant, access: "readonly" }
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
  if (expanded.startsWith("skill://")) {
    // Virtual in-process skill paths are resolved by OpenCode's skill service,
    // not from the host filesystem.
    return { allowed: true, path: expanded }
  }
  if (expanded.startsWith("file://")) {
    try {
      expanded = fileURLToPath(expanded)
    } catch {
      // leave as-is; it will be denied below
    }
  }
  // OpenCode file paths may carry a machine prefix (`local:/path`,
  // `gpu:/work/app`, ...). Resolve the local prefix and refuse paths that
  // target another machine, since this sandbox only governs the local host.
  const machineMatch = /^([A-Za-z][A-Za-z0-9_.-]*):([\s\S]*)$/.exec(expanded)
  if (machineMatch && !/^[A-Za-z]:[\\/]/.test(expanded)) {
    const machine = machineMatch[1]!
    const rest = machineMatch[2]!
    if (machine.toLowerCase() === "local") {
      expanded = rest
    } else {
      return {
        allowed: false,
        reason: `path targets another machine (${machine}), which is outside this sandbox`,
        path: target,
      }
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
  const name = (parts[parts.length - 1] ?? "").toLowerCase()
  if (name === "apply_patch") return "patch"
  if (name === "bash") return "shell"
  return name
}

function parsePatchPaths(text: unknown): ExtractedToolPath[] {
  const plans: ExtractedToolPath[] = []
  if (typeof text !== "string") return plans
  for (const line of text.split(/\r?\n/)) {
    // OpenCode's patch parser trims operation headers before matching, so a
    // leading space must not cause the plugin to skip a path.
    const trimmed = line.trim()
    let match = /^\*\*\* (?:Add|Update|Delete) File:\s*(.+?)\s*$/.exec(trimmed)
    if (match) {
      plans.push({ path: match[1]!.trim(), access: "write" })
      continue
    }
    match = /^\*\*\* Move to:\s*(.+?)\s*$/.exec(trimmed)
    if (match) {
      plans.push({ path: match[1]!.trim(), access: "write" })
      continue
    }
    match = /^(?:\+\+\+|---)\s+(?:[ab]\/)?(.+?)\s*$/.exec(line)
    if (match && match[1] !== "/dev/null") {
      plans.push({ path: match[1], access: "write" })
    }
  }
  return plans
}

function extractPathStrings(value: unknown): string[] {
  if (typeof value === "string") return value.length > 0 ? [value] : []
  if (Array.isArray(value)) return value.filter((item): item is string => typeof item === "string" && item.length > 0)
  return []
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

  if (
    name === "read" ||
    name === "list" ||
    name === "lsp" ||
    name === "cd" ||
    name === "write" ||
    name === "edit" ||
    name === "generate_image" ||
    name === "image_generate" ||
    name === "generate_video" ||
    name === "video_generate"
  ) {
    const access: PathAccess =
      name === "read" || name === "list" || name === "lsp" || name === "cd" ? "read" : "write"
    const primary = obj.filePath ?? obj.path ?? obj.file
    for (const p of extractPathStrings(primary)) out.push({ path: p, access })
    for (const key of ["filePaths", "paths"]) {
      for (const p of extractPathStrings(obj[key])) out.push({ path: p, access })
    }
    return out
  }
  if (name === "patch") {
    const text = obj.patchText ?? obj.patch ?? obj.text ?? obj.input
    return parsePatchPaths(text)
  }
  if (name === "glob" || name === "grep") {
    const p = obj.path ?? obj.directory ?? obj.filePath
    const paths = extractPathStrings(p)
    if (paths.length > 0) {
      for (const entry of paths) out.push({ path: entry, access: "read" })
    } else if (cwd) out.push({ path: cwd, access: "read" })
    // With no path, these tools default to the current working directory.
    return out
  }
  return out
}

function globPatternEscapesRoot(pattern: string): boolean {
  if (!pattern) return false
  if (pattern.startsWith("~")) return true
  if (path.isAbsolute(pattern)) return true
  if (/^[A-Za-z]:[\\/]/.test(pattern)) return true
  if (pattern.includes("\0")) return true
  // A literal `..` in the static prefix is checked against the filesystem
  // policy below. Once a wildcard/brace has appeared, a `..` segment could
  // escape the granted path for some matches and cannot be checked statically.
  const segments = pattern.split(/[\\/]/)
  let seenMagic = false
  for (const segment of segments) {
    const magic = /[*?[\]{}()!]/.test(segment)
    if (segment.includes("..") && (seenMagic || magic)) return true
    if (magic) seenMagic = true
  }
  return false
}

function globStaticPrefix(pattern: string): string {
  const segments = pattern.split(/[\\/]/)
  const prefix: string[] = []
  for (const segment of segments) {
    if (/[*?[\]{}()!]/.test(segment)) break
    prefix.push(segment)
  }
  return prefix.join("/")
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
  const name = normalizeToolName(tool)
  let globPrefix: string | undefined
  if (name === "glob" && input && typeof input === "object") {
    const pattern = (input as Record<string, unknown>).pattern
    if (typeof pattern === "string") {
      if (globPatternEscapesRoot(pattern)) {
        throw new Error(
          `opencode-sandbox: ${tool} pattern "${pattern}" is blocked by the sandbox policy: the pattern escapes the granted paths. ` +
            blockedCommandReminder(),
        )
      }
      globPrefix = globStaticPrefix(pattern)
    }
  }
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
  if (globPrefix) {
    const base = paths[0]?.path ?? cwd
    if (base) {
      const prefixPath = path.resolve(base, globPrefix)
      const result = checkPathAccess(policy, prefixPath, "read", { cwd, platform, env })
      if (!result.allowed) {
        throw new Error(
          `opencode-sandbox: ${tool} pattern "${String((input as Record<string, unknown>).pattern)}" is blocked by the sandbox policy: ${result.reason}. ` +
            "The pattern escapes the granted paths. " +
            blockedCommandReminder(),
        )
      }
    }
  }
  return paths
}
