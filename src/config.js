/**
 * Copilot-compatible sandbox configuration for OpenCode.
 *
 * The shape mirrors GitHub Copilot CLI's `settings.json` `sandbox` object:
 *
 *   {
 *     "sandbox": {
 *       "enabled": true,
 *       "addCurrentWorkingDirectory": true,
 *       "allowDevToolAccess": true,
 *       "allowTempStorage": true,
 *       "sandboxMcpServers": true,
 *       "sandboxLspServers": true,
 *       "sandboxExtensions": true,
 *       "allowBypass": false,
 *       "userPolicy": {
 *         "filesystem": { "readwritePaths": [], "readonlyPaths": [], "deniedPaths": [],
 *                         "enumeratePaths": [], "platforms": { "linux": {}, "macos": {}, "windows": {} } },
 *         "network": { "allowOutbound": true, "allowLocalNetwork": true,
 *                     "allowedHosts": [], "blockedHosts": [],
 *                     "proxy": { "url": "" }, "extraCaCertificates": [] },
 *         "seatbelt": { "keychainAccess": false, "extraMachLookups": [], "extraMachRegisters": [] },
 *         "capabilities": ["packageQuery"]
 *       }
 *     }
 *   }
 *
 * Files read (later sources override earlier ones, objects are deep-merged,
 * arrays are replaced):
 *   1. ~/.config/opencode/sandbox.json
 *   2. <project>/.opencode/sandbox.json
 *   3. the file named by OPENCODE_SANDBOX_CONFIG
 *   4. plugin options from opencode.json (`options.sandbox` or `options` itself)
 *   5. OPENCODE_SANDBOX / OPENCODE_SANDBOX_ENABLED environment overrides
 */

import fs from "node:fs"
import os from "node:os"
import path from "node:path"

export const SANDBOX_CONFIG_FILENAME = "sandbox.json"

export function createDefaultSandboxConfig() {
  return {
    enabled: true,
    enforce: false,
    addCurrentWorkingDirectory: true,
    sandboxMcpServers: true,
    computerUseBypass: false,
    sandboxLspServers: true,
    sandboxExtensions: true,
    allowBypass: false,
    allowDevToolAccess: true,
    allowTempStorage: true,
    auth: {
      // Copilot enables Git/gh authentication by default. Credential masking is
      // not implemented in this plugin; the flags are kept for settings
      // compatibility and reported as not enforced in the policy output.
      git: true,
      gh: true,
    },
    credentials: {
      envVars: {},
    },
    env: {},
    secretEnvVars: [],
    containment: "process",
    userPolicy: {
      filesystem: {
        readwritePaths: [],
        readonlyPaths: [],
        deniedPaths: [],
        enumeratePaths: [],
        platforms: {
          windows: { readwritePaths: [], readonlyPaths: [], deniedPaths: [], enumeratePaths: [] },
          linux: { readwritePaths: [], readonlyPaths: [], deniedPaths: [], enumeratePaths: [] },
          macos: { readwritePaths: [], readonlyPaths: [], deniedPaths: [], enumeratePaths: [] },
        },
      },
      network: {
        allowOutbound: true,
        allowLocalNetwork: true,
        allowedHosts: [],
        blockedHosts: [],
        extraCaCertificates: [],
      },
      seatbelt: {
        keychainAccess: false,
        extraMachLookups: [],
        extraMachRegisters: [],
      },
      capabilities: ["packageQuery"],
    },
  }
}

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

export function deepMerge(base, override) {
  if (!isPlainObject(base) || !isPlainObject(override)) {
    return override === undefined ? base : override
  }
  const result = { ...base }
  for (const [key, value] of Object.entries(override)) {
    if (value === undefined) continue
    if (isPlainObject(value) && isPlainObject(result[key])) {
      result[key] = deepMerge(result[key], value)
    } else if (Array.isArray(value)) {
      result[key] = value.slice()
    } else if (isPlainObject(value)) {
      result[key] = deepMerge({}, value)
    } else {
      result[key] = value
    }
  }
  return result
}

function expectBoolean(value, field) {
  if (typeof value !== "boolean") {
    throw new Error(`opencode-sandbox: ${field} must be a boolean`)
  }
}

function expectStringArray(value, field) {
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) {
    throw new Error(`opencode-sandbox: ${field} must be an array of strings`)
  }
}

/**
 * Normalize and validate a sandbox configuration object. Accepts either a
 * bare sandbox object or an object with a top-level `sandbox` key (the
 * Copilot settings.json wrapper).
 */
export function normalizeSandboxConfig(input) {
  let raw = input === undefined || input === null ? {} : input
  if (isPlainObject(raw) && isPlainObject(raw.sandbox)) raw = raw.sandbox
  if (!isPlainObject(raw)) {
    throw new Error("opencode-sandbox: sandbox configuration must be an object")
  }
  const config = deepMerge(createDefaultSandboxConfig(), raw)

  // Copilot's legacy/deprecated macOS location.
  const legacySeatbelt = config.userPolicy?.experimental?.seatbelt
  if (isPlainObject(legacySeatbelt)) {
    config.userPolicy.seatbelt = deepMerge(config.userPolicy.seatbelt, legacySeatbelt)
  }

  const booleans = [
    "enabled",
    "enforce",
    "addCurrentWorkingDirectory",
    "sandboxMcpServers",
    "computerUseBypass",
    "sandboxLspServers",
    "sandboxExtensions",
    "allowBypass",
    "allowDevToolAccess",
    "allowTempStorage",
  ]
  for (const key of booleans) expectBoolean(config[key], `sandbox.${key}`)

  if (config.containment !== "process" && config.containment !== "bubblewrap" && config.containment !== "seatbelt" && config.containment !== "processcontainer") {
    throw new Error("opencode-sandbox: sandbox.containment must be one of process, bubblewrap, seatbelt, processcontainer")
  }

  if (!isPlainObject(config.auth)) throw new Error("opencode-sandbox: sandbox.auth must be an object")
  expectBoolean(config.auth.git ?? false, "sandbox.auth.git")
  expectBoolean(config.auth.gh ?? false, "sandbox.auth.gh")

  if (!isPlainObject(config.env)) throw new Error("opencode-sandbox: sandbox.env must be an object")
  for (const [key, value] of Object.entries(config.env)) {
    if (typeof value !== "string") throw new Error(`opencode-sandbox: sandbox.env.${key} must be a string`)
  }
  expectStringArray(config.secretEnvVars, "sandbox.secretEnvVars")

  if (!isPlainObject(config.credentials) || !isPlainObject(config.credentials.envVars)) {
    throw new Error("opencode-sandbox: sandbox.credentials.envVars must be an object")
  }
  for (const [name, entry] of Object.entries(config.credentials.envVars)) {
    if (!isPlainObject(entry)) throw new Error(`opencode-sandbox: sandbox.credentials.envVars.${name} must be an object`)
    expectStringArray(entry.injectHosts ?? [], `sandbox.credentials.envVars.${name}.injectHosts`)
  }

  const fsPolicy = config.userPolicy?.filesystem
  if (!isPlainObject(fsPolicy)) throw new Error("opencode-sandbox: sandbox.userPolicy.filesystem must be an object")
  for (const key of ["readwritePaths", "readonlyPaths", "deniedPaths", "enumeratePaths"]) {
    expectStringArray(fsPolicy[key], `sandbox.userPolicy.filesystem.${key}`)
  }
  if (!isPlainObject(fsPolicy.platforms)) {
    throw new Error("opencode-sandbox: sandbox.userPolicy.filesystem.platforms must be an object")
  }
  for (const platform of ["windows", "linux", "macos"]) {
    const branch = fsPolicy.platforms[platform] ?? {}
    if (!isPlainObject(branch)) {
      throw new Error(`opencode-sandbox: sandbox.userPolicy.filesystem.platforms.${platform} must be an object`)
    }
    for (const key of ["readwritePaths", "readonlyPaths", "deniedPaths", "enumeratePaths"]) {
      const value = branch[key] ?? []
      expectStringArray(value, `sandbox.userPolicy.filesystem.platforms.${platform}.${key}`)
      branch[key] = value
    }
    fsPolicy.platforms[platform] = branch
  }

  const net = config.userPolicy?.network
  if (!isPlainObject(net)) throw new Error("opencode-sandbox: sandbox.userPolicy.network must be an object")
  expectBoolean(net.allowOutbound, "sandbox.userPolicy.network.allowOutbound")
  expectBoolean(net.allowLocalNetwork, "sandbox.userPolicy.network.allowLocalNetwork")
  expectStringArray(net.allowedHosts, "sandbox.userPolicy.network.allowedHosts")
  expectStringArray(net.blockedHosts, "sandbox.userPolicy.network.blockedHosts")
  expectStringArray(net.extraCaCertificates, "sandbox.userPolicy.network.extraCaCertificates")
  if (net.proxy !== undefined && net.proxy !== null) {
    if (!isPlainObject(net.proxy)) throw new Error("opencode-sandbox: sandbox.userPolicy.network.proxy must be an object")
    if (net.proxy.url !== undefined && typeof net.proxy.url !== "string") {
      throw new Error("opencode-sandbox: sandbox.userPolicy.network.proxy.url must be a string")
    }
    if (net.proxy.username !== undefined && typeof net.proxy.username !== "string") {
      throw new Error("opencode-sandbox: sandbox.userPolicy.network.proxy.username must be a string")
    }
    if (net.proxy.password !== undefined && typeof net.proxy.password !== "string") {
      throw new Error("opencode-sandbox: sandbox.userPolicy.network.proxy.password must be a string")
    }
  }

  const seatbelt = config.userPolicy?.seatbelt
  if (!isPlainObject(seatbelt)) throw new Error("opencode-sandbox: sandbox.userPolicy.seatbelt must be an object")
  expectBoolean(seatbelt.keychainAccess, "sandbox.userPolicy.seatbelt.keychainAccess")
  expectStringArray(seatbelt.extraMachLookups, "sandbox.userPolicy.seatbelt.extraMachLookups")
  expectStringArray(seatbelt.extraMachRegisters, "sandbox.userPolicy.seatbelt.extraMachRegisters")
  expectStringArray(config.userPolicy.capabilities, "sandbox.userPolicy.capabilities")

  return config
}

function readJsonFile(filePath) {
  let text
  try {
    text = fs.readFileSync(filePath, "utf8")
  } catch (error) {
    if (error && error.code === "ENOENT") return undefined
    throw new Error(`opencode-sandbox: could not read ${filePath}: ${error.message}`)
  }
  try {
    return JSON.parse(text)
  } catch (error) {
    throw new Error(`opencode-sandbox: invalid JSON in ${filePath}: ${error.message}`)
  }
}

function pickSandboxOptions(options) {
  if (!isPlainObject(options)) return undefined
  if (isPlainObject(options.sandbox)) return options.sandbox
  const copy = { ...options }
  delete copy.configFile
  delete copy.nodePath
  return copy
}

function hasPath(obj, keys) {
  let current = obj
  for (const key of keys) {
    if (!isPlainObject(current) || !Object.prototype.hasOwnProperty.call(current, key)) return false
    current = current[key]
  }
  return true
}

function getPath(obj, keys) {
  let current = obj
  for (const key of keys) {
    if (current === null || current === undefined) return undefined
    current = current[key]
  }
  return current
}

function setPath(obj, keys, value) {
  let current = obj
  for (let i = 0; i < keys.length - 1; i++) {
    if (!isPlainObject(current[keys[i]])) current[keys[i]] = {}
    current = current[keys[i]]
  }
  current[keys[keys.length - 1]] = value
}

function unionArrays(base, extra) {
  const out = [...(Array.isArray(base) ? base : [])]
  for (const item of Array.isArray(extra) ? extra : []) {
    if (!out.includes(item)) out.push(item)
  }
  return out
}

function intersectArrays(base, allowed) {
  const allowedSet = new Set(Array.isArray(allowed) ? allowed : [])
  return (Array.isArray(base) ? base : []).filter((item) => allowedSet.has(item))
}

/**
 * Compose an untrusted (project-level) sandbox config on top of a trusted
 * device-level config so that the project can only add restrictions.
 *
 * Rules:
 *   - enabled/enforce stay true
 *   - "true is less restrictive" booleans (allowBypass, addCurrentWorkingDirectory,
 *     allowDevToolAccess, allowTempStorage, auth.*, network.allowOutbound,
 *     network.allowLocalNetwork, seatbelt.keychainAccess) are AND-ed
 *   - "true is more restrictive" booleans (sandboxMcpServers, sandboxLspServers,
 *     sandboxExtensions) are OR-ed
 *   - deniedPaths and blockedHosts are unioned
 *   - allowedHosts may narrow an empty/existing allowlist but never widen it
 *   - project path grants (readwrite/readonly/enumeratePaths), extra CA certs,
 *     upstream proxy, env, credentials, capabilities, and non-restrictive
 *     containment changes are ignored
 *   - secretEnvVars are unioned (removing more variables is more restrictive)
 *
 * @returns {{ sandbox: object, ignored: string[] }}
 */
export function composeRestrictiveConfig(baseRaw = {}, overlayRaw = {}) {
  const base = normalizeSandboxConfig(baseRaw)
  const overlay = isPlainObject(overlayRaw) ? overlayRaw : {}
  const result = structuredClone(base)
  const ignored = []

  result.enabled = true
  result.enforce = true
  if (hasPath(overlay, ["enabled"]) && getPath(overlay, ["enabled"]) === false) ignored.push("enabled")

  // Booleans where true is less restrictive: false from either source wins.
  const lessRestrictiveTrue = [
    ["allowBypass"],
    ["addCurrentWorkingDirectory"],
    ["allowDevToolAccess"],
    ["allowTempStorage"],
    ["computerUseBypass"],
    ["auth", "git"],
    ["auth", "gh"],
    ["userPolicy", "network", "allowOutbound"],
    ["userPolicy", "network", "allowLocalNetwork"],
    ["userPolicy", "seatbelt", "keychainAccess"],
  ]
  for (const keys of lessRestrictiveTrue) {
    if (!hasPath(overlay, keys)) continue
    const overlayValue = getPath(overlay, keys)
    if (typeof overlayValue !== "boolean") continue
    const baseValue = getPath(result, keys) === true
    const value = baseValue && overlayValue
    if (baseValue === false && overlayValue === true) ignored.push(keys.join("."))
    setPath(result, keys, value)
  }

  // Booleans where true is more restrictive: true from either source wins.
  const moreRestrictiveTrue = [
    ["sandboxMcpServers"],
    ["sandboxLspServers"],
    ["sandboxExtensions"],
  ]
  for (const keys of moreRestrictiveTrue) {
    if (!hasPath(overlay, keys)) continue
    const overlayValue = getPath(overlay, keys)
    if (typeof overlayValue !== "boolean") continue
    const baseValue = getPath(result, keys) === true
    const value = baseValue || overlayValue
    if (baseValue === true && overlayValue === false) ignored.push(keys.join("."))
    setPath(result, keys, value)
  }

  // Arrays removed from the child environment: more names is more restrictive.
  if (hasPath(overlay, ["secretEnvVars"]) && Array.isArray(getPath(overlay, ["secretEnvVars"]))) {
    setPath(result, ["secretEnvVars"], unionArrays(getPath(result, ["secretEnvVars"]), getPath(overlay, ["secretEnvVars"])))
  }

  // Filesystem lists.
  const filesystemKeys = ["userPolicy", "filesystem"]
  for (const key of ["readwritePaths", "readonlyPaths", "enumeratePaths"]) {
    const keys = [...filesystemKeys, key]
    const overlayValue = getPath(overlay, keys)
    if (hasPath(overlay, keys) && Array.isArray(overlayValue) && overlayValue.length > 0) ignored.push(keys.join("."))
  }
  if (hasPath(overlay, [...filesystemKeys, "deniedPaths"])) {
    const overlayValue = getPath(overlay, [...filesystemKeys, "deniedPaths"])
    if (Array.isArray(overlayValue)) {
      setPath(
        result,
        [...filesystemKeys, "deniedPaths"],
        unionArrays(getPath(result, [...filesystemKeys, "deniedPaths"]), overlayValue),
      )
    }
  }
  const platforms = getPath(overlay, [...filesystemKeys, "platforms"])
  if (isPlainObject(platforms)) {
    for (const platform of ["windows", "linux", "macos"]) {
      const branch = platforms[platform]
      if (!isPlainObject(branch)) continue
      for (const key of ["readwritePaths", "readonlyPaths", "enumeratePaths"]) {
        if (Array.isArray(branch[key]) && branch[key].length > 0) {
          ignored.push(["userPolicy", "filesystem", "platforms", platform, key].join("."))
        }
      }
      if (Array.isArray(branch.deniedPaths)) {
        const keys = [...filesystemKeys, "platforms", platform, "deniedPaths"]
        setPath(result, keys, unionArrays(getPath(result, keys), branch.deniedPaths))
      }
    }
  }

  // Network lists and proxy.
  const allowedHostsKeys = ["userPolicy", "network", "allowedHosts"]
  if (hasPath(overlay, allowedHostsKeys)) {
    const overlayValue = getPath(overlay, allowedHostsKeys)
    const baseValue = getPath(result, allowedHostsKeys)
    if (Array.isArray(overlayValue)) {
      if (baseValue.length === 0) {
        if (overlayValue.length > 0) setPath(result, allowedHostsKeys, overlayValue.slice())
      } else if (overlayValue.length === 0) {
        ignored.push(allowedHostsKeys.join("."))
      } else {
        const baseSet = new Set(baseValue)
        if (overlayValue.every((host) => baseSet.has(host))) {
          setPath(result, allowedHostsKeys, overlayValue.slice())
        } else {
          ignored.push(allowedHostsKeys.join("."))
        }
      }
    }
  }
  const blockedHostsKeys = ["userPolicy", "network", "blockedHosts"]
  if (hasPath(overlay, blockedHostsKeys)) {
    const overlayValue = getPath(overlay, blockedHostsKeys)
    if (Array.isArray(overlayValue)) {
      setPath(result, blockedHostsKeys, unionArrays(getPath(result, blockedHostsKeys), overlayValue))
    }
  }
  const extraCaKeys = ["userPolicy", "network", "extraCaCertificates"]
  if (hasPath(overlay, extraCaKeys)) {
    const overlayValue = getPath(overlay, extraCaKeys)
    if (Array.isArray(overlayValue) && overlayValue.length > 0) ignored.push(extraCaKeys.join("."))
  }
  const proxyKeys = ["userPolicy", "network", "proxy"]
  if (hasPath(overlay, proxyKeys)) {
    const overlayValue = getPath(overlay, proxyKeys)
    if (isPlainObject(overlayValue) && (overlayValue.url !== undefined || overlayValue.username !== undefined || overlayValue.password !== undefined)) {
      ignored.push(proxyKeys.join("."))
    }
  }

  // Capability-like lists: project can only narrow the device grant.
  for (const keys of [
    ["userPolicy", "capabilities"],
    ["userPolicy", "seatbelt", "extraMachLookups"],
    ["userPolicy", "seatbelt", "extraMachRegisters"],
  ]) {
    if (!hasPath(overlay, keys)) continue
    const overlayValue = getPath(overlay, keys)
    if (!Array.isArray(overlayValue)) continue
    const baseValue = getPath(result, keys)
    const narrowed = intersectArrays(baseValue, overlayValue)
    if (overlayValue.some((item) => !baseValue.includes(item))) ignored.push(keys.join("."))
    setPath(result, keys, narrowed)
  }

  // env additions, credentials, and containment changes are not restrictions.
  if (isPlainObject(getPath(overlay, ["env"])) && Object.keys(getPath(overlay, ["env"])).length > 0) {
    ignored.push("env")
  }
  if (
    isPlainObject(getPath(overlay, ["credentials", "envVars"])) &&
    Object.keys(getPath(overlay, ["credentials", "envVars"])).length > 0
  ) {
    ignored.push("credentials.envVars")
  }
  if (hasPath(overlay, ["containment"]) && getPath(overlay, ["containment"]) !== result.containment) {
    ignored.push("containment")
  }

  return { sandbox: result, ignored }
}

export function configFileCandidates({ directory, env = process.env }) {
  const home = env.HOME || os.homedir()
  const xdg = env.XDG_CONFIG_HOME || path.join(home, ".config")
  const candidates = [path.join(xdg, "opencode", SANDBOX_CONFIG_FILENAME)]
  if (directory) {
    candidates.push(path.join(directory, ".opencode", SANDBOX_CONFIG_FILENAME))
    candidates.push(path.join(directory, SANDBOX_CONFIG_FILENAME))
  }
  if (env.OPENCODE_SANDBOX_CONFIG) {
    candidates.push(path.resolve(env.OPENCODE_SANDBOX_CONFIG))
  }
  return candidates
}

function parseEnvToggle(value) {
  if (value === undefined || value === "") return undefined
  const normalized = String(value).trim().toLowerCase()
  if (["1", "true", "yes", "on", "enable", "enabled"].includes(normalized)) return true
  if (["0", "false", "no", "off", "disable", "disabled"].includes(normalized)) return false
  throw new Error(`opencode-sandbox: invalid boolean environment value: ${value}`)
}

/**
 * Load the effective sandbox configuration.
 *
 * Device/global enforcement: `enforce: true` in the global config
 * (`~/.config/opencode/sandbox.json`), in an explicit
 * `$OPENCODE_SANDBOX_CONFIG` file, or via `OPENCODE_SANDBOX_ENFORCE=1` forces
 * `enabled: true` and pins `allowBypass` to the device-level value after all
 * project files, plugin options and disable environment toggles are merged.
 * Project-level `enforce` values are ignored.
 *
 * @returns {{ sandbox: object, sources: string[], enforced: boolean }}
 */
export function loadSandboxConfig({ options, directory, env = process.env } = {}) {
  const sources = []
  let orderedMerged = {}
  let deviceConfig = {}
  let projectConfig = {}

  const unwrap = (parsed) =>
    isPlainObject(parsed) && isPlainObject(parsed.sandbox) ? parsed.sandbox : parsed

  const candidates = configFileCandidates({ directory, env })
  const globalFile = candidates[0]
  const explicitFile = env.OPENCODE_SANDBOX_CONFIG ? path.resolve(env.OPENCODE_SANDBOX_CONFIG) : undefined
  const isDeviceFile = (file) => file === globalFile || Boolean(explicitFile && path.resolve(file) === explicitFile)

  for (const file of candidates) {
    const parsed = readJsonFile(file)
    if (parsed === undefined) continue
    const value = unwrap(parsed)
    orderedMerged = deepMerge(orderedMerged, value)
    if (isDeviceFile(file)) deviceConfig = deepMerge(deviceConfig, value)
    else projectConfig = deepMerge(projectConfig, value)
    sources.push(file)
  }

  const optionConfig = pickSandboxOptions(options)
  if (optionConfig && Object.keys(optionConfig).length > 0) {
    const value = unwrap(optionConfig)
    orderedMerged = deepMerge(orderedMerged, value)
    projectConfig = deepMerge(projectConfig, value)
    sources.push("plugin options")
  }

  const envEnforce = parseEnvToggle(env.OPENCODE_SANDBOX_ENFORCE)
  const enforced = envEnforce !== undefined ? envEnforce : deviceConfig.enforce === true
  if (envEnforce !== undefined) sources.push("environment (enforce)")

  let merged
  let ignored = []
  if (enforced) {
    // Device/global policy is the baseline. Project files and plugin options
    // may only narrow it, never loosen it.
    const composed = composeRestrictiveConfig(deviceConfig, projectConfig)
    merged = composed.sandbox
    ignored = composed.ignored
  } else {
    merged = orderedMerged
    const envToggle = parseEnvToggle(env.OPENCODE_SANDBOX_ENABLED ?? env.OPENCODE_SANDBOX)
    if (envToggle !== undefined) {
      merged = deepMerge(merged, { enabled: envToggle })
      sources.push("environment")
    }
    if (parseEnvToggle(env.OPENCODE_SANDBOX_DISABLE) === true) {
      merged = deepMerge(merged, { enabled: false })
      sources.push("environment")
    }
  }

  merged.enforce = enforced
  if (enforced) {
    // A device/global lock wins over project settings and environment toggles.
    merged.enabled = true
  }

  const sandbox = normalizeSandboxConfig(merged)
  return { sandbox, sources, enforced, ignored }
}

/**
 * Resolve a config path or shell-like value using a restricted expansion:
 * `~`, `$VAR`, `${VAR}`, `${VAR:-default}` and `$$` (literal `$`).
 *
 * @returns {{ value: string | undefined, missing: string[] }}
 */
export function expandConfigValue(input, env = process.env, { failOnMissing = false } = {}) {
  if (typeof input !== "string") return { value: input, missing: [] }
  const missing = []
  let out = ""
  let i = 0
  while (i < input.length) {
    const ch = input[i]
    if (ch !== "$") {
      out += ch
      i += 1
      continue
    }
    if (input[i + 1] === "$") {
      out += "$"
      i += 2
      continue
    }
    if (input[i + 1] === "{") {
      const end = input.indexOf("}", i + 2)
      if (end === -1) {
        out += input.slice(i)
        break
      }
      const body = input.slice(i + 2, end)
      const sep = body.indexOf(":-")
      const name = sep === -1 ? body : body.slice(0, sep)
      const fallback = sep === -1 ? undefined : body.slice(sep + 2)
      const value = env[name]
      if (value === undefined || value === "") {
        if (fallback !== undefined) {
          out += fallback
        } else {
          missing.push(name)
          if (failOnMissing) return { value: undefined, missing }
        }
      } else {
        out += value
      }
      i = end + 1
      continue
    }
    const match = /^[A-Za-z_][A-Za-z0-9_]*/.exec(input.slice(i + 1))
    if (!match) {
      out += "$"
      i += 1
      continue
    }
    const name = match[0]
    const value = env[name]
    if (value === undefined || value === "") {
      missing.push(name)
      if (failOnMissing) return { value: undefined, missing }
    } else {
      out += value
    }
    i += 1 + name.length
  }
  return { value: out, missing }
}

/**
 * Expand ~ and resolve a path against a base directory.
 */
export function resolveUserPath(input, { cwd, env = process.env } = {}) {
  let value = input
  if (value === "~" || value.startsWith("~/") || value.startsWith("~\\")) {
    value = path.join(env.HOME || os.homedir(), value.slice(1))
  }
  if (!path.isAbsolute(value)) value = path.resolve(cwd || process.cwd(), value)
  return path.normalize(value)
}
