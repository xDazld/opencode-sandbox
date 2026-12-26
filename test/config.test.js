import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import test from "node:test"
import {
  createDefaultSandboxConfig,
  deepMerge,
  expandConfigValue,
  loadSandboxConfig,
  normalizeSandboxConfig,
  resolveUserPath,
} from "../src/config.js"

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-sandbox-config-"))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  return dir
}

test("default sandbox config matches Copilot defaults, with sandboxing enabled by default", () => {
  const config = createDefaultSandboxConfig()
  assert.equal(config.enabled, true)
  assert.equal(config.addCurrentWorkingDirectory, true)
  assert.equal(config.allowDevToolAccess, true)
  assert.equal(config.allowTempStorage, true)
  assert.equal(config.sandboxMcpServers, true)
  assert.equal(config.sandboxLspServers, true)
  assert.equal(config.sandboxExtensions, true)
  assert.equal(config.allowBypass, false)
  assert.equal(config.userPolicy.network.allowOutbound, true)
  assert.equal(config.userPolicy.network.allowLocalNetwork, true)
  assert.deepEqual(config.userPolicy.network.allowedHosts, [])
  assert.deepEqual(config.userPolicy.network.blockedHosts, [])
  assert.deepEqual(config.userPolicy.filesystem.readwritePaths, [])
  assert.deepEqual(config.userPolicy.filesystem.readonlyPaths, [])
  assert.deepEqual(config.userPolicy.filesystem.deniedPaths, [])
  assert.equal(config.userPolicy.seatbelt.keychainAccess, false)
})

test("normalizeSandboxConfig accepts the Copilot settings wrapper and validates types", () => {
  const config = normalizeSandboxConfig({
    sandbox: {
      enabled: true,
      addCurrentWorkingDirectory: false,
      userPolicy: {
        filesystem: {
          readonlyPaths: ["/granted"],
          platforms: { linux: { deniedPaths: ["/tmp/secret"] } },
        },
        network: { allowOutbound: false, blockedHosts: ["evil.example"] },
      },
    },
  })
  assert.equal(config.enabled, true)
  assert.equal(config.addCurrentWorkingDirectory, false)
  assert.deepEqual(config.userPolicy.filesystem.readonlyPaths, ["/granted"])
  assert.deepEqual(config.userPolicy.filesystem.platforms.linux.deniedPaths, ["/tmp/secret"])
  assert.equal(config.userPolicy.network.allowOutbound, false)
  assert.deepEqual(config.userPolicy.network.blockedHosts, ["evil.example"])

  assert.throws(() => normalizeSandboxConfig({ enabled: "yes" }), /enabled must be a boolean/)
  assert.throws(
    () => normalizeSandboxConfig({ userPolicy: { filesystem: { readonlyPaths: "/not-an-array" } } }),
    /readonlyPaths must be an array of strings/,
  )
  assert.throws(
    () => normalizeSandboxConfig({ userPolicy: { network: { allowedHosts: [1] } } }),
    /allowedHosts must be an array of strings/,
  )
})

test("normalizeSandboxConfig folds the deprecated experimental seatbelt block", () => {
  const config = normalizeSandboxConfig({
    userPolicy: { experimental: { seatbelt: { keychainAccess: true } } },
  })
  assert.equal(config.userPolicy.seatbelt.keychainAccess, true)
})

test("deepMerge deep-merges objects and replaces arrays", () => {
  const merged = deepMerge(
    { a: { b: 1, c: [1, 2] }, d: 1 },
    { a: { c: [3], e: 2 }, f: true },
  )
  assert.deepEqual(merged, { a: { b: 1, c: [3], e: 2 }, d: 1, f: true })
})

test("expandConfigValue supports $VAR, ${VAR}, ${VAR:-default} and $$", () => {
  const env = { FOO: "foo", EMPTY: "" }
  assert.equal(expandConfigValue("$FOO/bar", env).value, "foo/bar")
  assert.equal(expandConfigValue("${FOO}/bar", env).value, "foo/bar")
  assert.equal(expandConfigValue("${MISSING:-fallback}", env).value, "fallback")
  assert.equal(expandConfigValue("$$FOO", env).value, "$FOO")
  assert.deepEqual(expandConfigValue("${MISSING}", env).missing, ["MISSING"])
  assert.equal(expandConfigValue("${MISSING}", env, { failOnMissing: true }).value, undefined)
  assert.equal(expandConfigValue("${EMPTY:-x}", env).value, "x")
})

test("resolveUserPath expands ~ and resolves relative paths", () => {
  const env = { HOME: "/home/tester" }
  assert.equal(resolveUserPath("~/project", { cwd: "/tmp", env }), "/home/tester/project")
  assert.equal(resolveUserPath("sub/dir", { cwd: "/work/app", env }), "/work/app/sub/dir")
  assert.equal(resolveUserPath("/abs/path", { cwd: "/work/app", env }), "/abs/path")
})

test("loadSandboxConfig merges global, project, plugin options and env toggles", (t) => {
  const root = tempDir(t)
  const home = path.join(root, "home")
  const project = path.join(root, "project")
  fs.mkdirSync(path.join(home, ".config", "opencode"), { recursive: true })
  fs.mkdirSync(path.join(project, ".opencode"), { recursive: true })
  fs.writeFileSync(
    path.join(home, ".config", "opencode", "sandbox.json"),
    JSON.stringify({ sandbox: { enabled: true, userPolicy: { filesystem: { readonlyPaths: ["/global"] } } } }),
  )
  fs.writeFileSync(
    path.join(project, ".opencode", "sandbox.json"),
    JSON.stringify({ sandbox: { userPolicy: { filesystem: { readonlyPaths: ["/project"] } } } }),
  )

  const result = loadSandboxConfig({
    options: { sandbox: { allowTempStorage: false } },
    directory: project,
    env: { ...process.env, HOME: home },
  })
  assert.equal(result.sandbox.enabled, true)
  assert.equal(result.sandbox.allowTempStorage, false)
  assert.deepEqual(result.sandbox.userPolicy.filesystem.readonlyPaths, ["/project"])
  assert.equal(result.sources.length, 3)

  const disabled = loadSandboxConfig({
    options: { sandbox: { enabled: true } },
    directory: project,
    env: { ...process.env, HOME: home, OPENCODE_SANDBOX_ENABLED: "false" },
  })
  assert.equal(disabled.sandbox.enabled, false)

  assert.throws(
    () => loadSandboxConfig({ directory: project, env: { ...process.env, HOME: home, OPENCODE_SANDBOX_ENABLED: "maybe" } }),
    /invalid boolean environment value/,
  )
})
