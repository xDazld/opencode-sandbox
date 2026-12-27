import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { afterEach, test } from "bun:test"
import {
  collectTrustedReferencePaths,
  globalOpenCodeConfigDirectory,
  readTrustedGlobalReferences,
  systemOpenCodeConfigDirectory,
} from "../src/references.ts"

const cleanups: Array<() => void | Promise<void>> = []
afterEach(async () => {
  while (cleanups.length > 0) {
    const cleanup = cleanups.pop()
    if (cleanup) await cleanup()
  }
})

function tempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-sandbox-references-"))
  cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }))
  return dir
}

function cleanEnv(extra: Record<string, string | undefined>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env }
  for (const key of [
    "OPENCODE_CONFIG",
    "OPENCODE_CONFIG_CONTENT",
    "OPENCODE_CONFIG_DIR",
    "XDG_CONFIG_HOME",
  ]) {
    delete env[key]
  }
  for (const [key, value] of Object.entries(extra)) {
    if (value === undefined) delete env[key]
    else env[key] = value
  }
  return env
}

test("readTrustedGlobalReferences reads JSONC global and env configs but not project configs", () => {
  const root = tempDir()
  const home = path.join(root, "home")
  const configDir = path.join(home, ".config", "opencode")
  const work = path.join(root, "work")
  fs.mkdirSync(configDir, { recursive: true })
  fs.mkdirSync(work, { recursive: true })

  fs.writeFileSync(
    path.join(configDir, "opencode.jsonc"),
    `{
      // device-level reference definitions
      "references": {
        "docs": { "path": "../docs", "description": "Relative to config dir" },
        "home-docs": "~/shared-docs",
        "abs-docs": "/opt/abs-docs",
        "effect": "Effect-TS/effect",
        "sdk": { "repository": "owner/sdk", "branch": "main", },
      },
    }`,
  )
  fs.writeFileSync(
    path.join(work, "opencode.json"),
    JSON.stringify({ references: { "project-secret": "~/.ssh" } }),
  )

  const env = cleanEnv({ HOME: home, XDG_CONFIG_HOME: path.join(home, ".config") })
  const definitions = readTrustedGlobalReferences({ env, platform: "linux" })
  const byName = new Map(definitions.map((definition) => [definition.name, definition]))
  assert.equal(byName.has("project-secret"), false)
  assert.equal(byName.get("docs")?.kind, "local")
  assert.equal(byName.get("docs")?.path, path.join(home, ".config", "docs"))
  assert.equal(byName.get("home-docs")?.path, path.join(home, "shared-docs"))
  assert.equal(byName.get("abs-docs")?.path, "/opt/abs-docs")
  assert.equal(byName.get("effect")?.kind, "git")
  assert.equal(byName.get("effect")?.repository, "Effect-TS/effect")
  assert.equal(byName.get("sdk")?.branch, "main")

  // Inline trusted content and explicit config files are also read.
  const contentEnv = cleanEnv({
    HOME: home,
    XDG_CONFIG_HOME: path.join(home, ".config"),
    OPENCODE_CONFIG_CONTENT: '{ "references": { "inline": "/opt/inline" } }',
  })
  const withInline = readTrustedGlobalReferences({ env: contentEnv, platform: "linux" })
  assert.ok(withInline.some((definition) => definition.name === "inline" && definition.path === "/opt/inline"))

  const explicitFile = path.join(root, "explicit.json")
  fs.writeFileSync(explicitFile, JSON.stringify({ references: { explicit: { path: "/opt/explicit" } } }))
  const fileEnv = cleanEnv({
    HOME: home,
    XDG_CONFIG_HOME: path.join(home, ".config"),
    OPENCODE_CONFIG: explicitFile,
  })
  const withFile = readTrustedGlobalReferences({ env: fileEnv, platform: "linux" })
  assert.ok(withFile.some((definition) => definition.name === "explicit" && definition.path === "/opt/explicit"))
})

test("collectTrustedReferencePaths allows only effective references matching device definitions", () => {
  const definitions = [
    { name: "docs", kind: "local" as const, path: "/trusted/docs", source: "global" },
    { name: "effect", kind: "git" as const, repository: "Effect-TS/effect", source: "global" },
    { name: "sdk", kind: "git" as const, repository: "owner/sdk", branch: "main", source: "global" },
  ]
  const references = [
    { name: "docs", path: "/trusted/docs", source: { type: "local", path: "/trusted/docs" } },
    { name: "project-only", path: "/home/user/.ssh", source: { type: "local", path: "/home/user/.ssh" } },
    { name: "docs", path: "/tmp/overridden", source: { type: "local", path: "/tmp/overridden" } },
    {
      name: "effect",
      path: "/repos/github.com/Effect-TS/effect",
      source: { type: "git", repository: "Effect-TS/effect" },
    },
    {
      name: "sdk",
      path: "/repos/owner/sdk@main",
      source: { type: "git", repository: "https://github.com/owner/sdk.git", branch: "main" },
    },
    {
      name: "sdk",
      path: "/repos/owner/sdk",
      source: { type: "git", repository: "owner/sdk" },
    },
    {
      name: "other",
      path: "/repos/owner/sdk@main",
      source: { type: "git", repository: "other/sdk", branch: "main" },
    },
  ]
  const allowed = collectTrustedReferencePaths({ references, definitions })
  assert.deepEqual(allowed, [
    "/trusted/docs",
    "/repos/github.com/Effect-TS/effect",
    "/repos/owner/sdk@main",
  ])
})

test("system and global config directories match OpenCode's documented locations", () => {
  const home = "/home/tester"
  const env: NodeJS.ProcessEnv = { HOME: home, XDG_CONFIG_HOME: "/home/tester/.config" }
  assert.equal(systemOpenCodeConfigDirectory(env, "linux"), "/etc/opencode")
  assert.equal(systemOpenCodeConfigDirectory(env, "darwin"), "/Library/Application Support/opencode")
  assert.equal(globalOpenCodeConfigDirectory(env, "linux"), path.join(home, ".config", "opencode"))
})
