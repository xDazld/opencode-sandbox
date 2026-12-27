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
import { getAvailableToolsPolicy, getTemporaryFilesPolicy } from "@microsoft/mxc-sdk"
import { expandConfigValue, resolveUserPath } from "./config.js"

export const MXC_POLICY_VERSION = "0.8.0-alpha"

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

export function platformKey(platform = process.platform) {
  if (platform === "win32") return "windows"
  if (platform === "darwin") return "macos"
  return "linux"
}

function dedupePaths(paths, platform = process.platform) {
  const seen = new Set()
  const out = []
  for (const entry of paths) {
    if (typeof entry !== "string" || entry.length === 0) continue
    const key = platform === "win32" ? entry.toLowerCase() : entry
    if (seen.has(key)) continue
    seen.add(key)
    out.push(entry)
  }
  return out
}

function addPath(list, candidate) {
  if (typeof candidate === "string" && candidate.length > 0) list.push(candidate)
}

function isFilesystemRoot(p, platform = process.platform) {
  const resolved = path.resolve(p)
  return resolved === path.parse(resolved).root
}

function isSystemCritical(p, platform = process.platform) {
  const resolved = path.resolve(p)
  if (platform === "win32") {
    const windir = (process.env.WINDIR || process.env.windir || "C:\\Windows").toLowerCase()
    return resolved.toLowerCase() === windir || resolved.toLowerCase().startsWith(windir + "\\")
  }
  const critical = ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/boot", "/proc", "/sys", "/dev"]
  return critical.some((cp) => resolved === cp || resolved.startsWith(cp + "/"))
}

function existingPath(p) {
  try {
    return fs.existsSync(p)
  } catch {
    return false
  }
}

function realpathIfPossible(p) {
  try {
    return fs.realpathSync(p)
  } catch {
    return undefined
  }
}

function statIsDirectory(p) {
  try {
    return fs.statSync(p).isDirectory()
  } catch {
    return false
  }
}

function statIsFile(p) {
  try {
    return fs.statSync(p).isFile()
  } catch {
    return false
  }
}

/**
 * Walk up from `cwd` to find a git repository.
 * @returns {{ repoRoot: string, gitDir: string } | undefined}
 */
export function findGitRepo(cwd) {
  let current = path.resolve(cwd)
  while (true) {
    const dotGit = path.join(current, ".git")
    let stat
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

function readGitCoreHooksPath(gitDir) {
  try {
    const text = fs.readFileSync(path.join(gitDir, "config"), "utf8")
    let inCore = false
    for (const line of text.split(/\r?\n/)) {
      const section = /^\s*\[([^\]]+)\]\s*$/.exec(line)
      if (section) {
        inCore = section[1].trim().toLowerCase() === "core"
        continue
      }
      if (!inCore) continue
      const kv = /^\s*hooksPath\s*=\s*(.+?)\s*$/i.exec(line)
      if (kv) return kv[1]
    }
  } catch {
    // no config
  }
  return undefined
}

const DEV_TOOL_ENV_VARS = Object.freeze([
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

function discoverToolPathsFromEnv(env, platform) {
  const readonly = []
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
export function discoverUserProfilePaths(env, platform = process.platform) {
  const found = []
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
export function discoverOpenCodePaths(env = process.env, platform = process.platform) {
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
  const readonlyPaths = []
  for (const candidate of readonlyCandidates) {
    if (statIsDirectory(candidate) || statIsFile(candidate)) readonlyPaths.push(path.resolve(candidate))
  }

  const readwriteCandidates = [path.join(tempRoot, "opencode")]
  const readwritePaths = []
  for (const candidate of readwriteCandidates) {
    if (statIsDirectory(candidate)) readwritePaths.push(path.resolve(candidate))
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
export function discoverWritableCacheDirs(env, { prepare = false, platform = process.platform } = {}) {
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

  const found = []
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

function collectUserPathLists(sandbox, key, platform) {
  const fsPolicy = sandbox.userPolicy.filesystem
  const common = fsPolicy[key] ?? []
  const branch = fsPolicy.platforms?.[platform]?.[key] ?? []
  return [...common, ...branch]
}

function resolveAllowList(entries, { cwd, env, platform, notes, label }) {
  const out = []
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

function hasGlobMagic(pattern) {
  return /[*?[\]{}()!]/.test(pattern)
}

function resolveDeniedList(entries, { cwd, env, platform }) {
  const out = []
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
      let matches = []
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

export function validateHostRule(rule, { allowStar = true } = {}) {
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

function stripBrackets(value) {
  return value.startsWith("[") && value.endsWith("]") ? value.slice(1, -1) : value
}

function isLikelyIpv6(value) {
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
export function resolveEffectivePolicy({ sandbox, cwd, env = process.env, platform = process.platform, workspace, prepare = false }) {
  const pkey = platformKey(platform)
  const resolvedCwd = path.resolve(cwd || process.cwd())
  const resolvedWorkspace = path.resolve(workspace || resolvedCwd)
  const notes = []
  const sections = {}

  const userRw = collectUserPathLists(sandbox, "readwritePaths", pkey)
  const userRo = collectUserPathLists(sandbox, "readonlyPaths", pkey)
  const userDenied = collectUserPathLists(sandbox, "deniedPaths", pkey)
  const userEnumerate = collectUserPathLists(sandbox, "enumeratePaths", pkey)

  const readwritePaths = []
  const readonlyPaths = []
  const deniedPaths = []

  // Working directory and git repository grants.
  if (sandbox.addCurrentWorkingDirectory) {
    if (existingPath(resolvedCwd)) {
      addPath(readwritePaths, resolvedCwd)
      sections.workingDirectory = { readwritePaths: [resolvedCwd] }
    } else {
      notes.push(`working directory does not exist: ${resolvedCwd}`)
    }
    const repo = findGitRepo(resolvedCwd)
    if (repo) {
      const gitGrants = { readonlyPaths: [], readwritePaths: [] }
      // Only the repository above the working directory is read-only. When
      // cwd is the repository root, adding it to both lists could make MXC
      // apply the read-only mount to the working directory itself.
      if (repo.repoRoot !== resolvedCwd) {
        addPath(readonlyPaths, repo.repoRoot)
        addPath(gitGrants.readonlyPaths, repo.repoRoot)
      }
      addPath(readwritePaths, repo.gitDir)
      addPath(gitGrants.readwritePaths, repo.gitDir)

      // Git config, hooks and repository-controlled settings are read-only:
      // git outside the sandbox executes programs those files name.
      const locked = [path.join(repo.gitDir, "config"), path.join(repo.gitDir, "hooks")]
      const hooksPath = readGitCoreHooksPath(repo.gitDir)
      if (hooksPath) {
        locked.push(path.resolve(repo.repoRoot, hooksPath))
        locked.push(path.resolve(repo.gitDir, hooksPath))
      }
      const worktreesDir = path.join(repo.gitDir, "worktrees")
      if (existingPath(worktreesDir)) addPath(gitGrants.readonlyPaths, worktreesDir)
      for (const rel of [
        ".github/copilot/settings.json",
        ".github/copilot/settings.local.json",
        ".claude/settings.json",
        ".claude/settings.local.json",
      ]) {
        const candidate = path.join(repo.repoRoot, rel)
        if (existingPath(candidate)) locked.push(candidate)
      }
      for (const candidate of locked) {
        if (existingPath(candidate)) {
          addPath(readonlyPaths, candidate)
          addPath(gitGrants.readonlyPaths, candidate)
        }
      }
      sections.git = {
        repoRoot: repo.repoRoot,
        gitDir: repo.gitDir,
        readonlyPaths: dedupePaths(gitGrants.readonlyPaths),
        readwritePaths: dedupePaths(gitGrants.readwritePaths),
      }
    }
  }

  // Temporary storage.
  if (sandbox.allowTempStorage) {
    const temp = getTemporaryFilesPolicy(env)
    for (const p of temp.readwritePaths) addPath(readwritePaths, p)
    sections.temp = temp
  }

  // Developer-tool access.
  if (sandbox.allowDevToolAccess) {
    const tools = getAvailableToolsPolicy(env)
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
  const allowedHosts = []
  const blockedHosts = []
  for (const rule of net.allowedHosts ?? []) allowedHosts.push(validateHostRule(rule, { allowStar: false }))
  for (const rule of net.blockedHosts ?? []) blockedHosts.push(validateHostRule(rule, { allowStar: true }))

  let proxy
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

  const extraCaCertificates = []
  for (const raw of net.extraCaCertificates ?? []) {
    const expanded = expandConfigValue(raw, env, { failOnMissing: false })
    const resolved = resolveUserPath(expanded.value || raw, { cwd: resolvedWorkspace, env })
    extraCaCertificates.push(resolved)
  }

  const needProxy = allowedHosts.length > 0 || blockedHosts.length > 0 || Boolean(proxy)
  const network = {
    allowOutbound: net.allowOutbound,
    allowLocalNetwork: net.allowLocalNetwork,
    allowedHosts,
    blockedHosts,
    proxy,
    extraCaCertificates,
    useLocalProxy: needProxy,
  }

  const unsupported = {}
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

export function formatPolicyReport(policy) {
  const lines = []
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
