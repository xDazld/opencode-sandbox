/**
 * Device/global OpenCode reference discovery.
 *
 * References are read-only external context directories. Project-level
 * `opencode.json(c)` files are untrusted and must not be able to widen the
 * sandbox, so only references that match a trusted system/global definition
 * (or an explicit OPENCODE_CONFIG / OPENCODE_CONFIG_CONTENT file) are granted.
 */

import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { canonicalPath } from "./policy.ts"

export interface TrustedReferenceDefinition {
  name: string
  kind: "local" | "git"
  path?: string
  repository?: string
  branch?: string
  source: string
}

export interface EffectiveReferenceLike {
  name: string
  path: string
  source?: {
    type?: string
    path?: string
    repository?: string
    branch?: string
  } | null
}

function parseJsonc(text: string): unknown {
  const bunGlobal = globalThis as typeof globalThis & {
    Bun?: { JSONC?: { parse?: (input: string) => unknown } }
  }
  const parser = bunGlobal.Bun?.JSONC?.parse
  if (typeof parser === "function") return parser(text)
  return JSON.parse(text)
}

function isLocalShorthand(value: string): boolean {
  return (
    value.startsWith(".") ||
    value.startsWith("/") ||
    value.startsWith("~") ||
    value.startsWith("\\\\") ||
    /^[A-Za-z]:[\\/]/.test(value)
  )
}

function resolveLocalReferencePath(raw: string, baseDir: string, env: NodeJS.ProcessEnv): string {
  let value = raw
  const home = env.HOME || os.homedir()
  if (value === "~") value = home
  else if (value.startsWith("~/") || value.startsWith("~\\")) value = path.join(home, value.slice(1))
  if (!path.isAbsolute(value)) value = path.resolve(baseDir, value)
  return path.resolve(value)
}

function collectConfigReferences(
  config: unknown,
  baseDir: string,
  origin: string,
  env: NodeJS.ProcessEnv,
  out: TrustedReferenceDefinition[],
): void {
  if (!config || typeof config !== "object" || Array.isArray(config)) return
  const references = (config as Record<string, unknown>).references
  if (!references || typeof references !== "object" || Array.isArray(references)) return

  for (const [name, raw] of Object.entries(references as Record<string, unknown>)) {
    if (typeof raw === "string") {
      if (isLocalShorthand(raw)) {
        out.push({
          name,
          kind: "local",
          path: resolveLocalReferencePath(raw, baseDir, env),
          source: origin,
        })
      } else {
        out.push({ name, kind: "git", repository: raw, source: origin })
      }
      continue
    }
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) continue
    const entry = raw as Record<string, unknown>
    if (typeof entry.path === "string") {
      out.push({
        name,
        kind: "local",
        path: resolveLocalReferencePath(entry.path, baseDir, env),
        source: origin,
      })
    } else if (typeof entry.repository === "string") {
      out.push({
        name,
        kind: "git",
        repository: entry.repository,
        branch: typeof entry.branch === "string" ? entry.branch : undefined,
        source: origin,
      })
    }
  }
}

function readConfigFile(file: string, env: NodeJS.ProcessEnv, out: TrustedReferenceDefinition[]): void {
  let text: string
  try {
    text = fs.readFileSync(file, "utf8")
  } catch {
    return
  }
  let parsed: unknown
  try {
    parsed = parseJsonc(text)
  } catch {
    return
  }
  collectConfigReferences(parsed, path.dirname(file), file, env, out)
}

export function systemOpenCodeConfigDirectory(
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): string {
  if (platform === "darwin") return "/Library/Application Support/opencode"
  if (platform === "win32") return path.join(env.ProgramData || "C:\\ProgramData", "opencode")
  return "/etc/opencode"
}

export function globalOpenCodeConfigDirectory(
  env: NodeJS.ProcessEnv = process.env,
  _platform: NodeJS.Platform = process.platform,
): string {
  const home = env.HOME || os.homedir()
  const xdg = env.XDG_CONFIG_HOME || path.join(home, ".config")
  return path.join(xdg, "opencode")
}

/**
 * Read reference definitions from trusted OpenCode configuration sources:
 *   - system config: /etc/opencode/opencode.json(c) (platform-dependent)
 *   - global user config: ~/.config/opencode/opencode.json(c)
 *   - `$OPENCODE_CONFIG_DIR/opencode.json(c)`
 *   - `$OPENCODE_CONFIG` file
 *   - `$OPENCODE_CONFIG_CONTENT` inline JSON/JSONC
 *
 * Project-level `opencode.json(c)` files are intentionally not read here.
 */
export function readTrustedGlobalReferences({
  env = process.env,
  platform = process.platform,
}: {
  env?: NodeJS.ProcessEnv
  platform?: NodeJS.Platform
} = {}): TrustedReferenceDefinition[] {
  const out: TrustedReferenceDefinition[] = []

  const systemDir = systemOpenCodeConfigDirectory(env, platform)
  for (const filename of ["opencode.json", "opencode.jsonc"]) {
    readConfigFile(path.join(systemDir, filename), env, out)
  }

  const globalDir = globalOpenCodeConfigDirectory(env, platform)
  for (const filename of ["opencode.json", "opencode.jsonc"]) {
    readConfigFile(path.join(globalDir, filename), env, out)
  }

  if (env.OPENCODE_CONFIG_DIR) {
    const dir = path.resolve(env.OPENCODE_CONFIG_DIR)
    for (const filename of ["opencode.json", "opencode.jsonc"]) {
      readConfigFile(path.join(dir, filename), env, out)
    }
  }

  if (env.OPENCODE_CONFIG) {
    readConfigFile(path.resolve(env.OPENCODE_CONFIG), env, out)
  }

  if (env.OPENCODE_CONFIG_CONTENT) {
    try {
      const parsed = parseJsonc(env.OPENCODE_CONFIG_CONTENT)
      collectConfigReferences(
        parsed,
        env.PWD ? path.resolve(env.PWD) : process.cwd(),
        "OPENCODE_CONFIG_CONTENT",
        env,
        out,
      )
    } catch {
      // Ignore malformed trusted env content; OpenCode itself reports config errors.
    }
  }

  return out
}

function normalizeRepository(repository: string): string {
  return repository
    .trim()
    .toLowerCase()
    .replace(/^git\+/, "")
    .replace(/^git@([^:]+):/, "$1/")
    .replace(/^(?:https?|ssh|git):\/\//, "")
    .replace(/^[^@/]+@/, "")
    .replace(/\.git$/, "")
    .replace(/\/+$/, "")
}

function sameRepository(a?: string, b?: string): boolean {
  if (!a || !b) return false
  const normalizedA = normalizeRepository(a)
  const normalizedB = normalizeRepository(b)
  if (normalizedA === normalizedB) return true
  // Allow GitHub-style shorthand ("owner/repo") to match a URL/host form.
  return normalizedA.endsWith("/" + normalizedB) || normalizedB.endsWith("/" + normalizedA)
}

function definitionMatchesReference(definition: TrustedReferenceDefinition, reference: EffectiveReferenceLike): boolean {
  if (definition.kind === "local") {
    if (!definition.path) return false
    const expected = canonicalPath(definition.path)
    const candidates: string[] = []
    if (typeof reference.path === "string") candidates.push(reference.path)
    if (reference.source?.type === "local" && typeof reference.source.path === "string") {
      candidates.push(reference.source.path)
    }
    return candidates.some((candidate) => canonicalPath(candidate) === expected)
  }
  if (reference.source?.type !== "git") return false
  if (!sameRepository(definition.repository, reference.source.repository)) return false
  return (definition.branch ?? undefined) === (reference.source.branch ?? undefined)
}

/**
 * Return the effective reference paths that are backed by a trusted
 * device/global definition. References that exist only at the project level
 * (or that override a global reference with a different path/repository) are
 * excluded.
 */
export function collectTrustedReferencePaths({
  references = [],
  definitions = [],
}: {
  references?: EffectiveReferenceLike[]
  definitions?: TrustedReferenceDefinition[]
}): string[] {
  const allowed: string[] = []
  for (const reference of references) {
    if (!reference || typeof reference.path !== "string" || reference.path.length === 0) continue
    if (!definitions.some((definition) => definitionMatchesReference(definition, reference))) continue
    if (!allowed.includes(reference.path)) allowed.push(reference.path)
  }
  return allowed
}
