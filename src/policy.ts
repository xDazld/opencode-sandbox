/**
 * Effective sandbox policy resolution.
 *
 * Mirrors GitHub Copilot's local sandbox policy assembly:
 *   - current working directory (read/write) + git repo grants
 *   - temporary storage (read/write)
 *   - developer-tool locations (read-only) and shared build caches (read/write)
 *   - user-policy read/write, read-only and denied paths (including per-OS branches)
 *   - network stance and host rules
 */

import fs from "node:fs"
import net from "node:net"
import os from "node:os"
import path from "node:path"
import { policy as mxcPolicy, SDK_CONTRACT_VERSION } from "@microsoft/mxc-sdk/v1"
import { expandConfigValue, resolveUserPath } from "./config.ts"
import type {
  EffectiveNetworkPolicy,
  EffectivePolicy,
  PlatformName,
  ProxyConfig,
  SandboxConfig,
} from "./types.ts"

export const MXC_POLICY_VERSION = SDK_CONTRACT_VERSION

export const LINUX_SYSTEM_READONLY_PATHS = Object.freeze([
  "/bin",
  "/sbin",
  "/usr",
  "/lib",
  "/lib64",
  "/lib32",
  "/etc",
  "/proc",
  "/sys",
  "/dev",
])

export function platformKey(platform: NodeJS.Platform = process.platform): PlatformName {
  if (platform === "win32") return "windows"
  if (platform === "darwin") return "macos"
  return "linux"
}

function dedupePaths(paths: Iterable<unknown>, platform: NodeJS.Platform = process.platform): string[] {
  const seen = new Set<string>()
  const out: string[] = []
  for (const entry of paths) {
    if (typeof entry !== "string" || entry.length === 0) continue
    const key = platform === "win32" ? entry.toLowerCase() : entry
    if (seen.has(key)) continue
    seen.add(key)
    out.push(entry)
  }
  return out
}

function addPath(list: string[], candidate: unknown): void {
  if (typeof candidate === "string" && candidate.length > 0) list.push(candidate)
}

function isFilesystemRoot(p: string, platform: NodeJS.Platform = process.platform): boolean {
  const resolved = path.resolve(p)
  return resolved === path.parse(resolved).root
}

function isSystemCritical(p: string, platform: NodeJS.Platform = process.platform): boolean {
  const resolved = path.resolve(p)
  if (platform === "win32") {
    const windir = (process.env.WINDIR || process.env.windir || "C:\\Windows").toLowerCase()
    return resolved.toLowerCase() === windir || resolved.toLowerCase().startsWith(windir + "\\")
  }
  const critical = ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/boot", "/proc", "/sys", "/dev"]
  return critical.some((cp) => resolved === cp || resolved.startsWith(cp + "/"))
}

function existingPath(p: string): boolean {
  try {
    return fs.existsSync(p)
  } catch {
    return false
  }
}

function realpathIfPossible(p: string): string | undefined {
  try {
    return fs.realpathSync(p)
  } catch {
    return undefined
  }
}

function statIsDirectory(p: string): boolean {
  try {
    return fs.statSync(p).isDirectory()
  } catch {
    return false
  }
}

function statIsFile(p: string): boolean {
  try {
    return fs.statSync(p).isFile()
  } catch {
    return false
  }
}

function statIsRealDirectory(p: string): boolean {
  try {
    const stat = fs.lstatSync(p)
    return stat.isDirectory() && !stat.isSymbolicLink()
  } catch {
    return false
  }
}

function readRegularFileText(file: string): string | undefined {
  try {
    if (!fs.lstatSync(file).isFile()) return undefined
    return fs.readFileSync(file, "utf8")
  } catch {
    return undefined
  }
}

export function canonicalPath(input: string): string {
  const resolved = path.resolve(input)
  return realpathIfPossible(resolved) ?? resolved
}

export function isPathWithin(target: string, root: string, platform: NodeJS.Platform = process.platform): boolean {
  const normalize = (value: string) => {
    const resolved = path.resolve(value)
    const trimmed =
      resolved.length > 1 && (resolved.endsWith(path.sep) || (platform === "win32" && resolved.endsWith("/")))
        ? resolved.replace(/[\\/]+$/, "")
        : resolved
    return platform === "win32" ? trimmed.toLowerCase() : trimmed
  }
  const t = normalize(target)
  const r = normalize(root)
  if (t === r) return true
  if (r === path.parse(r).root) return t.startsWith(r)
  if (platform === "win32") {
    return t.startsWith(r + "\\") || t.startsWith(r + "/")
  }
  return t.startsWith(r + "/")
}

/**
 * Walk up from `cwd` to find a git repository.
 * @returns {{ repoRoot: string, gitDir: string } | undefined}
 */
export function findGitRepo(cwd: string): { repoRoot: string; gitDir: string } | undefined {
  let current = path.resolve(cwd)
  while (true) {
    const dotGit = path.join(current, ".git")
    let stat: fs.Stats | undefined
    try {
      stat = fs.statSync(dotGit)
    } catch {
      stat = undefined
    }
    if (stat) {
      if (stat.isDirectory()) return { repoRoot: current, gitDir: dotGit }
      if (stat.isFile()) {
        try {
          const content = fs.readFileSync(dotGit, "utf8")
          const match = /^gitdir:\s*(.+?)\s*$/m.exec(content)
          if (match) {
            const gitDir = path.resolve(current, match[1])
            return { repoRoot: current, gitDir }
          }
        } catch {
          // fall through
        }
      }
    }
    const parent = path.dirname(current)
    if (parent === current) return undefined
    current = parent
  }
}

function readGitCoreConfigValue(gitDir: string, key: string): string | undefined {
  const text = readRegularFileText(path.join(gitDir, "config"))
  if (text === undefined) return undefined
  let inCore = false
  const matcher = new RegExp(`^\\s*${key}\\s*=\\s*(.+?)\\s*$`, "i")
  for (const line of text.split(/\r?\n/)) {
    const section = /^\s*\[([^\]]+)\]\s*$/.exec(line)
    if (section) {
      inCore = section[1].trim().toLowerCase() === "core"
      continue
    }
    if (!inCore) continue
    const kv = matcher.exec(line)
    if (kv) return kv[1]
  }
  return undefined
}

function readGitCoreHooksPath(gitDir: string): string | undefined {
  return readGitCoreConfigValue(gitDir, "hooksPath")
}

/**
 * Validate that a discovered Git directory is either inside the repository
 * root or is the private metadata directory of a real linked worktree whose
 * back-pointer names this worktree's `.git`. A repository-controlled `.git`
 * file must never be able to grant access to an arbitrary host directory.
 */
function validateGitRepo(repo: { repoRoot: string; gitDir: string }): { repoRoot: string; gitDir: string } | undefined {
  const repoRoot = canonicalPath(repo.repoRoot)
  const gitDir = canonicalPath(repo.gitDir)
  if (!statIsDirectory(repoRoot) || !statIsDirectory(gitDir)) return undefined
  if (gitDir === repoRoot) return undefined
  if (isPathWithin(gitDir, repoRoot)) return { repoRoot, gitDir }

  const dotGit = path.join(repoRoot, ".git")
  if (!statIsFile(dotGit)) return undefined
  const dotGitReal = canonicalPath(dotGit)

  // Linked worktree: `<gitDir>/gitdir` points back to this worktree's `.git`.
  const backPointer = readRegularFileText(path.join(gitDir, "gitdir"))
  if (backPointer) {
    const pointer = backPointer.trim()
    if (pointer) {
      const pointedAt = canonicalPath(path.resolve(gitDir, pointer))
      if (pointedAt === dotGitReal && statIsFile(path.join(gitDir, "commondir"))) {
        return { repoRoot, gitDir }
      }
    }
  }

  // Submodule: the module gitdir has `core.worktree` pointing at this checkout.
  const worktree = readGitCoreConfigValue(gitDir, "worktree")
  if (worktree) {
    const configuredRoot = canonicalPath(path.resolve(gitDir, worktree))
    if (configuredRoot === repoRoot) return { repoRoot, gitDir }
  }
  return undefined
}

const DEV_TOOL_ENV_VARS: ReadonlyArray<{ name: string; kind: "list" | "dir" | "file" }> = Object.freeze([
  { name: "PATH", kind: "list" },
  { name: "Path", kind: "list" },
  { name: "BAZEL_VC", kind: "dir" },
  { name: "BAZEL_VS", kind: "dir" },
  { name: "BAZELISK_HOME", kind: "dir" },
  { name: "BAZELISK_HOME_DARWIN", kind: "dir" },
  { name: "BAZELISK_HOME_LINUX", kind: "dir" },
  { name: "BAZELISK_HOME_WINDOWS", kind: "dir" },
  { name: "CONDA_PREFIX", kind: "dir" },
  { name: "DOTNET_ROOT", kind: "dir" },
  { name: "GIT_CONFIG_SYSTEM", kind: "file" },
  { name: "GIT_EXEC_PATH", kind: "dir" },
  { name: "GIT_SSL_CAINFO", kind: "file" },
  { name: "GIT_SSL_CAPATH", kind: "dir" },
  { name: "GIT_TEMPLATE_DIR", kind: "dir" },
  { name: "GOPATH", kind: "list" },
  { name: "GOROOT", kind: "dir" },
  { name: "JAVA_HOME", kind: "dir" },
  { name: "LD_LIBRARY_PATH", kind: "list" },
  { name: "NODE_PATH", kind: "list" },
  { name: "NVM_HOME", kind: "dir" },
  { name: "NVM_SYMLINK", kind: "dir" },
  { name: "PSModulePath", kind: "list" },
  { name: "PYENV_ROOT", kind: "dir" },
  { name: "PYTHONHOME", kind: "dir" },
  { name: "PYTHONPATH", kind: "list" },
  { name: "RUSTUP_HOME", kind: "dir" },
  { name: "VCINSTALLDIR", kind: "dir" },
  { name: "VCPKG_ROOT", kind: "dir" },
  { name: "VSINSTALLDIR", kind: "dir" },
  { name: "VIRTUAL_ENV", kind: "dir" },
])

function discoverToolPathsFromEnv(env: NodeJS.ProcessEnv, platform: NodeJS.Platform): string[] {
  const readonly: string[] = []
  for (const { name, kind } of DEV_TOOL_ENV_VARS) {
    const value = env[name] ?? (platform === "win32" ? env[name.toLowerCase()] : undefined)
    if (!value) continue
    const parts = kind === "list" ? value.split(path.delimiter) : [value]
    for (const raw of parts) {
      if (!raw) continue
      if (!path.isAbsolute(raw)) continue
      if (isFilesystemRoot(raw, platform) || isSystemCritical(raw, platform)) continue
      if (!existingPath(raw)) continue
      if (kind === "dir" && !statIsDirectory(raw)) continue
      if (kind === "file" && !statIsFile(raw)) continue
      readonly.push(path.resolve(raw))
    }
  }
  return readonly
}

/**
 * Standard per-user application directories (the same locations MXC's
 * getAvailableToolsPolicy/getUserProfilePolicy exposes, but read from the
 * command's environment so an overridden HOME is respected).
 */
export function discoverUserProfilePaths(env: NodeJS.ProcessEnv, platform: NodeJS.Platform = process.platform): string[] {
  const found: string[] = []
  if (platform === "win32") {
    const localAppData = env.LOCALAPPDATA
    if (localAppData) {
      const programs = path.join(localAppData, "Programs")
      try {
        for (const entry of fs.readdirSync(programs, { withFileTypes: true })) {
          if (entry.isDirectory()) found.push(path.join(programs, entry.name))
        }
      } catch {
        // no Programs directory
      }
    }
  } else {
    const home = env.HOME || os.homedir()
    for (const name of ["bin", "lib"]) {
      const dir = path.join(home, ".local", name)
      if (statIsDirectory(dir)) found.push(dir)
    }
  }
  return found
}

/**
 * OpenCode-specific runtime paths, the equivalents of Copilot's own automatic
 * grants (session logs/images, process logs, personal skill directories and
 * the session files directory):
 *   - read-only: OpenCode log, tool-output and shell output directories, and
 *     personal skill directories discovered by OpenCode
 *   - read/write: OpenCode's temp/session files directory (`<tmp>/opencode`)
 *
 * Secrets such as `auth.json`, `opencode.db`, `service.json` and the plugin
 * cache are deliberately NOT granted.
 */
export function discoverOpenCodePaths(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): { readonlyPaths: string[]; readwritePaths: string[] } {
  const home = env.HOME || os.homedir()
  const configHome = env.XDG_CONFIG_HOME || path.join(home, ".config")
  const dataHome = env.XDG_DATA_HOME || path.join(home, ".local", "share")
  const tempRoot = env.TMPDIR || env.TMP || env.TEMP || os.tmpdir()

  const readonlyCandidates = [
    path.join(dataHome, "opencode", "log"),
    path.join(dataHome, "opencode", "tool-output"),
    path.join(dataHome, "opencode", "shell"),
    path.join(configHome, "opencode", "skill"),
    path.join(configHome, "opencode", "skills"),
    path.join(home, ".claude", "skills"),
    path.join(home, ".agents", "skills"),
  ]
  const readonlyPaths: string[] = []
  for (const candidate of readonlyCandidates) {
    if (statIsDirectory(candidate) || statIsFile(candidate)) readonlyPaths.push(path.resolve(candidate))
  }

  const readwriteCandidates = [path.join(tempRoot, "opencode")]
  const readwritePaths: string[] = []
  const realTempRoot = canonicalPath(tempRoot)
  for (const candidate of readwriteCandidates) {
    // The temp root is itself writable, so a sandboxed process could replace
    // this directory with a symlink to a host directory. Never follow a
    // symlink (or escape the temp root) when discovering it.
    if (!statIsRealDirectory(candidate)) continue
    const real = canonicalPath(candidate)
    if (!isPathWithin(real, realTempRoot) || real === realTempRoot) continue
    readwritePaths.push(real)
  }

  return {
    readonlyPaths: dedupePaths(readonlyPaths, platform),
    readwritePaths: dedupePaths(readwritePaths, platform),
  }
}

/**
 * Shared build/tool caches that Copilot grants read/write when
 * `allowDevToolAccess` is on. Only existing directories (or directories we
 * create when `prepare` is true) are included, because MXC bind mounts require
 * the source path to exist.
 */
export function discoverWritableCacheDirs(
  env: NodeJS.ProcessEnv,
  { prepare = false, platform = process.platform }: { prepare?: boolean; platform?: NodeJS.Platform } = {},
): string[] {
  if (platform === "win32") return []
  const home = env.HOME || os.homedir()
  const xdgCache = env.XDG_CACHE_HOME || path.join(home, ".cache")
  const xdgData = env.XDG_DATA_HOME || path.join(home, ".local", "share")
  const cargoHome = env.CARGO_HOME || path.join(home, ".cargo")
  const pnpmHome = env.PNPM_HOME || path.join(xdgData, "pnpm")
  const goPath = env.GOPATH ? env.GOPATH.split(path.delimiter)[0] : path.join(home, "go")

  const candidates = [
    cargoHome,
    pnpmHome,
    path.join(xdgCache, "go-build"),
    path.join(xdgCache, "ccache"),
    path.join(xdgCache, "sccache"),
    path.join(xdgCache, "gh"),
    env.GRADLE_USER_HOME || path.join(home, ".gradle"),
    env.npm_config_cache || path.join(home, ".npm"),
    path.join(xdgCache, "pip"),
    path.join(xdgCache, "uv"),
    path.join(xdgCache, "yarn"),
    path.join(home, ".bun", "install", "cache"),
    path.join(xdgCache, "bun"),
    path.join(xdgCache, "ms-playwright"),
    path.join(xdgCache, "puppeteer"),
    env.NUGET_PACKAGES || path.join(home, ".nuget", "packages"),
    env.GOMODCACHE || path.join(goPath, "pkg", "mod"),
  ]

  const found: string[] = []
  for (const dir of candidates) {
    if (!dir || !path.isAbsolute(dir) || isFilesystemRoot(dir, platform)) continue
    if (!existingPath(dir) && prepare) {
      try {
        fs.mkdirSync(dir, { recursive: true })
      } catch {
        continue
      }
    }
    if (statIsDirectory(dir)) found.push(path.resolve(dir))
  }
  return dedupePaths(found, platform)
}

function collectUserPathLists(
  sandbox: SandboxConfig,
  key: "readwritePaths" | "readonlyPaths" | "deniedPaths" | "enumeratePaths",
  platform: PlatformName,
): string[] {
  const fsPolicy = sandbox.userPolicy.filesystem
  const common = fsPolicy[key] ?? []
  const branch = fsPolicy.platforms?.[platform]?.[key] ?? []
  return [...common, ...branch]
}

function resolveAllowList(
  entries: string[],
  {
    cwd,
    env,
    platform,
    notes,
    label,
  }: { cwd: string; env: NodeJS.ProcessEnv; platform: NodeJS.Platform; notes: string[]; label: string },
): string[] {
  const out: string[] = []
  for (const raw of entries) {
    const expanded = expandConfigValue(raw, env, { failOnMissing: false })
    if (expanded.missing.length > 0) {
      notes.push(`${label}: skipped "${raw}" (unset environment variable ${expanded.missing.join(", ")})`)
      continue
    }
    if (!expanded.value) continue
    const resolved = resolveUserPath(expanded.value, { cwd, env })
    if (!existingPath(resolved)) {
      notes.push(`${label}: skipped "${resolved}" (path does not exist)`)
      continue
    }
    out.push(resolved)
    if (platform !== "win32") {
      try {
        if (fs.lstatSync(resolved).isSymbolicLink()) {
          const target = realpathIfPossible(resolved)
          if (target && target !== resolved) out.push(target)
        }
      } catch {
        // ignore
      }
    }
  }
  return out
}

function hasGlobMagic(pattern: string): boolean {
  return /[*?[\]{}()!]/.test(pattern)
}

function resolveDeniedList(
  entries: string[],
  { cwd, env, platform }: { cwd: string; env: NodeJS.ProcessEnv; platform: NodeJS.Platform },
): string[] {
  const out: string[] = []
  for (const raw of entries) {
    const expanded = expandConfigValue(raw, env, { failOnMissing: true })
    if (expanded.missing.length > 0) {
      throw new Error(
        `opencode-sandbox: denied path "${raw}" references unset environment variable ${expanded.missing.join(", ")}; ` +
          "denied paths fail closed. Escape a literal $ as $$.",
      )
    }
    if (!expanded.value) continue
    const resolved = resolveUserPath(expanded.value, { cwd, env })
    if (hasGlobMagic(resolved) && typeof fs.globSync === "function") {
      let matches: string[] = []
      try {
        matches = fs.globSync(resolved, { cwd })
      } catch {
        matches = []
      }
      for (const match of matches) {
        const absolute = path.isAbsolute(match) ? match : path.resolve(cwd, match)
        addPath(out, path.normalize(absolute))
      }
      continue
    }
    addPath(out, resolved)
    const real = realpathIfPossible(resolved)
    if (real && real !== resolved) addPath(out, real)
  }
  return out
}

export function validateHostRule(rule: unknown, { allowStar = true }: { allowStar?: boolean } = {}): string {
  if (typeof rule !== "string" || rule.trim() === "") {
    throw new Error("opencode-sandbox: host rules must be non-empty strings")
  }
  const value = rule.trim()
  if (/\s/.test(value)) throw new Error(`opencode-sandbox: invalid host rule "${rule}"`)
  if (value.includes("://")) throw new Error(`opencode-sandbox: host rule "${rule}" must not include a URL scheme`)
  if (value === "*") {
    if (!allowStar) throw new Error(`opencode-sandbox: bare "*" is not allowed in allowedHosts`)
    return value
  }
  if (value.startsWith("*.")) {
    const rest = value.slice(2)
    if (!rest || rest.includes("*") || rest.includes("/") || rest.includes(":")) {
      throw new Error(`opencode-sandbox: invalid wildcard host rule "${rule}"`)
    }
    return value.toLowerCase()
  }
  // IPv4/CIDR, IPv6/CIDR or hostname. Reject obvious scheme/port/path abuse.
  if (value.includes("/")) {
    const idx = value.lastIndexOf("/")
    const address = value.slice(0, idx)
    const prefixText = value.slice(idx + 1)
    const family = net.isIP(stripBrackets(address))
    if (!family || !/^\d{1,3}$/.test(prefixText)) {
      throw new Error(`opencode-sandbox: host rule "${rule}" must not include a path`)
    }
    const prefix = Number(prefixText)
    if ((family === 4 && prefix > 32) || (family === 6 && prefix > 128)) {
      throw new Error(`opencode-sandbox: invalid CIDR prefix in host rule "${rule}"`)
    }
  } else if (value.includes(":") && !isLikelyIpv6(value)) {
    throw new Error(`opencode-sandbox: host rule "${rule}" must not include a port`)
  }
  if (value.includes("*")) throw new Error(`opencode-sandbox: invalid wildcard host rule "${rule}"`)
  return value.toLowerCase()
}

function stripBrackets(value: string): string {
  return value.startsWith("[") && value.endsWith("]") ? value.slice(1, -1) : value
}

function isLikelyIpv6(value: string): boolean {
  const stripped = stripBrackets(value)
  return stripped.includes(":") && /^[0-9a-fA-F:.]+$/.test(stripped) && net.isIP(stripped) === 6
}

/**
 * Resolve the effective sandbox policy for a working directory.
 *
 * @param {object} params
 * @param {object} params.sandbox normalized sandbox config
 * @param {string} params.cwd working directory
 * @param {object} [params.env] environment available to the sandboxed command
 * @param {string} [params.platform] process.platform value
 * @param {string} [params.workspace] workspace root used to resolve relative user paths and denied globs
 * @param {boolean} [params.prepare] create missing shared cache directories
 */
export function resolveEffectivePolicy({
  sandbox,
  cwd,
  env = process.env,
  platform = process.platform,
  workspace,
  prepare = false,
  referencePaths = [],
}: {
  sandbox: SandboxConfig
  cwd: string
  env?: NodeJS.ProcessEnv
  platform?: NodeJS.Platform
  workspace?: string
  prepare?: boolean
  referencePaths?: string[]
}): EffectivePolicy {
  const pkey = platformKey(platform)
  const resolvedCwd = canonicalPath(cwd || process.cwd())
  const resolvedWorkspace = canonicalPath(workspace || resolvedCwd)
  const cwdWithinWorkspace = isPathWithin(resolvedCwd, resolvedWorkspace, platform)
  const notes: string[] = []
  const sections: Record<string, unknown> = {}

  const userRw = collectUserPathLists(sandbox, "readwritePaths", pkey)
  const userRo = collectUserPathLists(sandbox, "readonlyPaths", pkey)
  const userDenied = collectUserPathLists(sandbox, "deniedPaths", pkey)
  const userEnumerate = collectUserPathLists(sandbox, "enumeratePaths", pkey)

  const readwritePaths: string[] = []
  const readonlyPaths: string[] = []
  const deniedPaths: string[] = []

  // Working directory and git repository grants. A command's working
  // directory is agent-controlled (OpenCode's shell tool has a `workdir`
  // input), so only grant it when it is the workspace or inside it. Never let
  // a workdir outside the workspace, or a repository `.git` pointer, widen
  // the sandbox.
  let repository: { repoRoot: string; gitDir: string } | undefined
  if (sandbox.addCurrentWorkingDirectory) {
    if (!existingPath(resolvedCwd)) {
      notes.push(`working directory does not exist: ${resolvedCwd}`)
    } else if (!cwdWithinWorkspace) {
      notes.push(`working directory "${resolvedCwd}" is outside the workspace "${resolvedWorkspace}"; not granted`)
    } else {
      addPath(readwritePaths, resolvedCwd)
      sections.workingDirectory = { readwritePaths: [resolvedCwd] }
    }
    const repo = existingPath(resolvedCwd) && cwdWithinWorkspace ? findGitRepo(resolvedCwd) : undefined
    if (repo) {
      const safeRepo = validateGitRepo(repo)
      if (!safeRepo) {
        notes.push(`git metadata for "${repo.repoRoot}" was not granted because it points outside the workspace`)
      } else {
        repository = safeRepo
        const { repoRoot, gitDir } = safeRepo
        const gitGrants: { readonlyPaths: string[]; readwritePaths: string[] } = { readonlyPaths: [], readwritePaths: [] }
        // Only the repository above the working directory is read-only. When
        // cwd is the repository root, adding it to both lists could make MXC
        // apply the read-only mount to the working directory itself.
        if (repoRoot !== resolvedCwd) {
          addPath(readonlyPaths, repoRoot)
          addPath(gitGrants.readonlyPaths, repoRoot)
        }
        addPath(readwritePaths, gitDir)
        addPath(gitGrants.readwritePaths, gitDir)

        // Git config, hooks and repository-controlled settings are read-only:
        // git outside the sandbox executes programs those files name. Lock
        // only paths inside the validated repository/git metadata so a
        // repository-controlled `core.hooksPath` cannot turn into an
        // arbitrary host read grant.
        const locked: string[] = [path.join(gitDir, "config"), path.join(gitDir, "hooks")]
        const hooksPath = readGitCoreHooksPath(gitDir)
        if (hooksPath) {
          for (const candidate of [path.resolve(repoRoot, hooksPath), path.resolve(gitDir, hooksPath)]) {
            if (isPathWithin(candidate, repoRoot) || isPathWithin(candidate, gitDir)) locked.push(candidate)
          }
        }
        const worktreesDir = path.join(gitDir, "worktrees")
        if (existingPath(worktreesDir)) locked.push(worktreesDir)
        for (const rel of [
          ".github/copilot/settings.json",
          ".github/copilot/settings.local.json",
          ".claude/settings.json",
          ".claude/settings.local.json",
        ]) {
          const candidate = path.join(repoRoot, rel)
          if (existingPath(candidate)) locked.push(candidate)
        }
        for (const candidate of locked) {
          const real = canonicalPath(candidate)
          if (!isPathWithin(real, repoRoot) && !isPathWithin(real, gitDir)) continue
          if (existingPath(candidate)) {
            addPath(readonlyPaths, real)
            addPath(gitGrants.readonlyPaths, real)
          }
        }
        sections.git = {
          repoRoot,
          gitDir,
          readonlyPaths: dedupePaths(gitGrants.readonlyPaths),
          readwritePaths: dedupePaths(gitGrants.readwritePaths),
        }
      }
    }
  }

  // OpenCode configuration is read-only in the sandbox: the OpenCode
  // equivalents of Copilot's protected repository settings files.
  const configRoots = dedupePaths(
    [resolvedWorkspace, resolvedCwd, ...(repository ? [repository.repoRoot] : [])],
    platform,
  )
  const protectedConfigPaths: string[] = []
  for (const root of configRoots) {
    for (const rel of [
      ".opencode",
      ".opencode/opencode.json",
      ".opencode/opencode.jsonc",
      ".opencode/sandbox.json",
      ".opencode/plugins",
      "opencode.json",
      "opencode.jsonc",
      "sandbox.json",
    ]) {
      const candidate = path.join(root, rel)
      if (!existingPath(candidate)) continue
      const real = canonicalPath(candidate)
      if (!isPathWithin(real, root, platform)) continue
      addPath(readonlyPaths, real)
      addPath(protectedConfigPaths, real)
    }
  }
  sections.openCodeConfig = { readonlyPaths: dedupePaths(protectedConfigPaths, platform) }

  // Temporary storage.
  if (sandbox.allowTempStorage) {
    const temp = mxcPolicy.filesystem.getTemporaryFilesPolicy(env)
    for (const p of temp.readwritePaths) addPath(readwritePaths, p)
    sections.temp = temp
  }

  // Developer-tool access.
  if (sandbox.allowDevToolAccess) {
    const tools = mxcPolicy.filesystem.getAvailableToolsPolicy(env)
    const profilePaths = discoverUserProfilePaths(env, platform)
    const envTools = discoverToolPathsFromEnv(env, platform)
    const caches = discoverWritableCacheDirs(env, { prepare, platform })
    for (const p of [...tools.readonlyPaths, ...profilePaths, ...envTools]) addPath(readonlyPaths, p)
    for (const p of caches) addPath(readwritePaths, p)
    sections.devTools = {
      readonlyPaths: dedupePaths([...tools.readonlyPaths, ...profilePaths, ...envTools], platform),
      readwritePaths: dedupePaths(caches, platform),
    }
  } else {
    notes.push("allowDevToolAccess is off: tool directories and caches must be granted explicitly")
  }

  // OpenCode runtime paths (logs, personal skills, temp/session files).
  const openCodePaths = discoverOpenCodePaths(env, platform)
  for (const p of openCodePaths.readonlyPaths) addPath(readonlyPaths, p)
  for (const p of openCodePaths.readwritePaths) addPath(readwritePaths, p)
  sections.openCode = openCodePaths

  // Trusted device/global OpenCode references are read-only reference material.
  // Project-only references are filtered out before reaching this function.
  const referenceGrants: string[] = []
  for (const referencePath of referencePaths ?? []) {
    if (typeof referencePath !== "string" || referencePath.length === 0) continue
    const resolved = canonicalPath(referencePath)
    if (!statIsDirectory(resolved) && !statIsFile(resolved)) continue
    addPath(readonlyPaths, resolved)
    addPath(referenceGrants, resolved)
  }
  sections.references = { readonlyPaths: dedupePaths(referenceGrants, platform) }

  // User policy paths (relative paths and denied globs resolve from the workspace root).
  const userGrantsRw = resolveAllowList(userRw, { cwd: resolvedWorkspace, env, platform, notes, label: "readwritePaths" })
  const userGrantsRo = resolveAllowList(userRo, { cwd: resolvedWorkspace, env, platform, notes, label: "readonlyPaths" })
  const userDeniedResolved = resolveDeniedList(userDenied, { cwd: resolvedWorkspace, env, platform })
  for (const p of userGrantsRw) addPath(readwritePaths, p)
  for (const p of userGrantsRo) addPath(readonlyPaths, p)
  for (const p of userDeniedResolved) addPath(deniedPaths, p)
  sections.user = {
    readwritePaths: dedupePaths(userGrantsRw, platform),
    readonlyPaths: dedupePaths(userGrantsRo, platform),
    deniedPaths: dedupePaths(userDeniedResolved, platform),
    enumeratePaths: userEnumerate,
  }

  if (userEnumerate.length > 0 && platform !== "win32") {
    notes.push("userPolicy.filesystem.enumeratePaths is honored only on Windows hosts")
  }

  const filesystem = {
    readwritePaths: dedupePaths(readwritePaths, platform),
    readonlyPaths: dedupePaths(readonlyPaths, platform),
    deniedPaths: dedupePaths(deniedPaths, platform),
  }

  // Network.
  const net = sandbox.userPolicy.network
  const allowedHosts: string[] = []
  const blockedHosts: string[] = []
  for (const rule of net.allowedHosts ?? []) allowedHosts.push(validateHostRule(rule, { allowStar: false }))
  for (const rule of net.blockedHosts ?? []) blockedHosts.push(validateHostRule(rule, { allowStar: true }))

  let proxy: ProxyConfig | undefined
  if (net.proxy && typeof net.proxy.url === "string" && net.proxy.url.trim() !== "") {
    let url
    try {
      url = new URL(net.proxy.url)
    } catch {
      throw new Error(`opencode-sandbox: invalid proxy URL "${net.proxy.url}"`)
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw new Error(`opencode-sandbox: proxy URL must use http:// or https://`)
    }
    if (url.username || url.password) {
      throw new Error("opencode-sandbox: put proxy credentials in proxy.username/proxy.password, not the URL")
    }
    const rawProxyPassword = net.proxy.password || ""
    if (rawProxyPassword.startsWith("${secret:")) {
      throw new Error(
        "opencode-sandbox: OS keychain references (${secret:...}) in proxy.password are not supported; " +
          "use a literal password or an environment reference like ${VAR}",
      )
    }
    const expandedProxyPassword = rawProxyPassword
      ? expandConfigValue(rawProxyPassword, env, { failOnMissing: false }).value
      : undefined
    proxy = {
      url: net.proxy.url,
      username: net.proxy.username || undefined,
      password: expandedProxyPassword || undefined,
    }
  }

  const extraCaCertificates: string[] = []
  for (const raw of net.extraCaCertificates ?? []) {
    const expanded = expandConfigValue(raw, env, { failOnMissing: false })
    const resolved = resolveUserPath(expanded.value || raw, { cwd: resolvedWorkspace, env })
    extraCaCertificates.push(resolved)
  }

  // MXC's direct L3/L4 policy cannot provide host-loopback access on Linux
  // Bubblewrap (ingress.hostLoopback='allow' is rejected), and MXC requires
  // egress to be denied whenever a networkProxy is supplied. The local
  // filtering proxy is therefore the bridge for allowLocalNetwork, and is
  // started whenever loopback access is enabled or host rules need enforcing.
  const needProxy =
    allowedHosts.length > 0 || blockedHosts.length > 0 || Boolean(proxy) || net.allowLocalNetwork
  const network: EffectiveNetworkPolicy = {
    allowOutbound: net.allowOutbound,
    allowLocalNetwork: net.allowLocalNetwork,
    allowedHosts,
    blockedHosts,
    proxy,
    extraCaCertificates,
    useLocalProxy: needProxy,
  }

  const unsupported: Record<string, string> = {}
  if (sandbox.sandboxLspServers) unsupported.sandboxLspServers = "OpenCode has no plugin hook for LSP server delivery"
  if (sandbox.sandboxExtensions) unsupported.sandboxExtensions = "OpenCode has no plugin hook for extension processes"
  if (sandbox.auth.git || sandbox.auth.gh) {
    unsupported.auth = "credential masking is not implemented; sandboxed commands inherit the host environment unchanged"
  }
  if (Object.keys(sandbox.credentials?.envVars ?? {}).length > 0) {
    unsupported.credentials = "credential masking is not implemented; configured environment variables are not masked"
  }

  return {
    version: MXC_POLICY_VERSION,
    platform: pkey,
    cwd: resolvedCwd,
    workspace: resolvedWorkspace,
    containment: sandbox.containment,
    filesystem,
    network,
    sections,
    notes,
    unsupported,
    env: sandbox.env ?? {},
    secretEnvVars: sandbox.secretEnvVars ?? [],
    auth: sandbox.auth,
    credentials: sandbox.credentials ?? { envVars: {} },
    effective: {
      readwritePaths: filesystem.readwritePaths,
      readonlyPaths: filesystem.readonlyPaths,
      deniedPaths: filesystem.deniedPaths,
      network,
    },
  }
}

export function formatPolicyReport(policy: EffectivePolicy): string {
  const lines: string[] = []
  lines.push(`Sandbox policy (${policy.platform})`)
  lines.push(`Working directory: ${policy.cwd}`)
  lines.push("Project-level config: restrictive only (cannot disable or loosen device settings)")
  lines.push("")
  lines.push("Filesystem:")
  lines.push("  Read/write:")
  for (const p of policy.filesystem.readwritePaths) lines.push(`    ${p}`)
  if (policy.filesystem.readwritePaths.length === 0) lines.push("    (none)")
  lines.push("  Read-only:")
  for (const p of policy.filesystem.readonlyPaths) lines.push(`    ${p}`)
  if (policy.filesystem.readonlyPaths.length === 0) lines.push("    (none)")
  lines.push("  Denied:")
  for (const p of policy.filesystem.deniedPaths) lines.push(`    ${p}`)
  if (policy.filesystem.deniedPaths.length === 0) lines.push("    (none)")
  lines.push("")
  lines.push("Network:")
  lines.push(`  allowOutbound: ${policy.network.allowOutbound}`)
  lines.push(`  allowLocalNetwork: ${policy.network.allowLocalNetwork}`)
  lines.push(`  allowedHosts: ${policy.network.allowedHosts.join(", ") || "(any)"}`)
  lines.push(`  blockedHosts: ${policy.network.blockedHosts.join(", ") || "(none)"}`)
  lines.push(`  proxy: ${policy.network.proxy?.url ?? "(none)"}`)
  lines.push(`  local filtering proxy: ${policy.network.useLocalProxy ? "yes" : "no"}`)
  if (policy.network.extraCaCertificates.length > 0) {
    lines.push("  extra CA certificates:")
    for (const p of policy.network.extraCaCertificates) lines.push(`    ${p}`)
  }

  lines.push("")
  lines.push("Credentials:")
  lines.push(`  auth.git: ${policy.auth?.git === true ? "configured (not enforced)" : "off"}`)
  lines.push(`  auth.gh: ${policy.auth?.gh === true ? "configured (not enforced)" : "off"}`)
  const envVars = policy.credentials?.envVars ?? {}
  lines.push(
    `  masked environment variables: ${
      Object.keys(envVars).length > 0 ? `${Object.keys(envVars).join(", ")} (not enforced)` : "(none)"
    }`,
  )

  if (Object.keys(policy.unsupported).length > 0) {
    lines.push("")
    lines.push("Not enforced in this plugin:")
    for (const [key, reason] of Object.entries(policy.unsupported)) lines.push(`  ${key}: ${reason}`)
  }
  if (policy.notes.length > 0) {
    lines.push("")
    lines.push("Notes:")
    for (const note of policy.notes) lines.push(`  - ${note}`)
  }
  return lines.join("\n")
}
