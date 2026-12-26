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
  assert.equal(config.enforce, false)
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

test("global enforce lock cannot be turned off by project files, plugin options or env toggles", (t) => {
  const root = tempDir(t)
  const home = path.join(root, "home")
  const project = path.join(root, "project")
  fs.mkdirSync(path.join(home, ".config", "opencode"), { recursive: true })
  fs.mkdirSync(path.join(project, ".opencode"), { recursive: true })

  fs.writeFileSync(
    path.join(home, ".config", "opencode", "sandbox.json"),
    JSON.stringify({ sandbox: { enabled: true, enforce: true, allowBypass: false } }),
  )
  fs.writeFileSync(
    path.join(project, ".opencode", "sandbox.json"),
    JSON.stringify({ sandbox: { enabled: false, enforce: false, allowBypass: true } }),
  )

  const result = loadSandboxConfig({
    options: { sandbox: { enabled: false, allowBypass: true, enforce: false } },
    directory: project,
    env: {
      ...process.env,
      HOME: home,
      OPENCODE_SANDBOX_ENABLED: "false",
      OPENCODE_SANDBOX_DISABLE: "1",
    },
  })
  assert.equal(result.enforced, true)
  assert.equal(result.sandbox.enforce, true)
  assert.equal(result.sandbox.enabled, true)
  assert.equal(result.sandbox.allowBypass, false)

  // Device-level allowBypass is preserved, but project cannot widen it.
  const deviceBypass = loadSandboxConfig({
    options: { sandbox: { allowBypass: false } },
    directory: project,
    env: { ...process.env, HOME: home },
  })
  assert.equal(deviceBypass.sandbox.enabled, true)
  assert.equal(deviceBypass.sandbox.allowBypass, false)
})

test("device-level allowBypass controls bypass while enforced; project-only enforce is ignored", (t) => {
  const root = tempDir(t)
  const home = path.join(root, "home")
  const project = path.join(root, "project")
  fs.mkdirSync(path.join(home, ".config", "opencode"), { recursive: true })
  fs.mkdirSync(path.join(project, ".opencode"), { recursive: true })
  fs.writeFileSync(
    path.join(home, ".config", "opencode", "sandbox.json"),
    JSON.stringify({ sandbox: { enabled: true, enforce: true, allowBypass: true } }),
  )
  fs.writeFileSync(
    path.join(project, ".opencode", "sandbox.json"),
    JSON.stringify({ sandbox: { enabled: false, allowBypass: false } }),
  )
  const locked = loadSandboxConfig({
    directory: project,
    env: { ...process.env, HOME: home },
  })
  assert.equal(locked.sandbox.enabled, true)
  assert.equal(locked.sandbox.allowBypass, true)

  // A project-level enforce flag does not create a device lock.
  fs.rmSync(path.join(home, ".config", "opencode", "sandbox.json"))
  fs.writeFileSync(
    path.join(project, ".opencode", "sandbox.json"),
    JSON.stringify({ sandbox: { enabled: false, enforce: true } }),
  )
  const projectOnly = loadSandboxConfig({
    directory: project,
    env: { ...process.env, HOME: home },
  })
  assert.equal(projectOnly.enforced, false)
  assert.equal(projectOnly.sandbox.enforce, false)
  assert.equal(projectOnly.sandbox.enabled, false)
})

test("OPENCODE_SANDBOX_ENFORCE can lock or unlock the device policy", (t) => {
  const root = tempDir(t)
  const home = path.join(root, "home")
  const project = path.join(root, "project")
  fs.mkdirSync(path.join(home, ".config", "opencode"), { recursive: true })
  fs.mkdirSync(path.join(project, ".opencode"), { recursive: true })
  fs.writeFileSync(
    path.join(project, ".opencode", "sandbox.json"),
    JSON.stringify({ sandbox: { enabled: false } }),
  )

  const locked = loadSandboxConfig({
    directory: project,
    env: { ...process.env, HOME: home, OPENCODE_SANDBOX_ENFORCE: "1" },
  })
  assert.equal(locked.enforced, true)
  assert.equal(locked.sandbox.enabled, true)
  assert.equal(locked.sandbox.allowBypass, false)

  fs.writeFileSync(
    path.join(home, ".config", "opencode", "sandbox.json"),
    JSON.stringify({ sandbox: { enabled: true, enforce: true } }),
  )
  const unlocked = loadSandboxConfig({
    directory: project,
    env: { ...process.env, HOME: home, OPENCODE_SANDBOX_ENFORCE: "0" },
  })
  assert.equal(unlocked.enforced, false)
  assert.equal(unlocked.sandbox.enabled, false)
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
