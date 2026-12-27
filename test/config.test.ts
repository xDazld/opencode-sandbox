import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { afterEach, test } from "bun:test"
import {
  composeRestrictiveConfig,
  createDefaultSandboxConfig,
  deepMerge,
  expandConfigValue,
  loadSandboxConfig,
  normalizeSandboxConfig,
  resolveUserPath,
} from "../src/config.ts"

const cleanups: Array<() => void | Promise<void>> = []
afterEach(async () => {
  while (cleanups.length > 0) {
    const cleanup = cleanups.pop()
    if (cleanup) await cleanup()
  }
})

function tempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-sandbox-config-"))
  cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }))
  return dir
}

test("default sandbox config matches Copilot defaults, with sandboxing enabled by default", () => {
  const config = createDefaultSandboxConfig()
  assert.equal(config.enabled, true)
  assert.equal("enforce" in config, false)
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

test("deepMerge ignores prototype-polluting keys", () => {
  const override = JSON.parse('{"__proto__":{"polluted":true},"constructor":{"prototype":{"polluted":true}},"safe":1}')
  const merged = deepMerge({ base: true }, override) as Record<string, any>
  assert.equal(({} as any).polluted, undefined)
  assert.equal(merged.polluted, undefined)
  assert.equal(merged.safe, 1)
  assert.equal(Object.getPrototypeOf(merged), Object.prototype)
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

test("project files, plugin options and project enforce cannot turn off the sandbox", () => {
  const root = tempDir()
  const home = path.join(root, "home")
  const project = path.join(root, "project")
  fs.mkdirSync(path.join(home, ".config", "opencode"), { recursive: true })
  fs.mkdirSync(path.join(project, ".opencode"), { recursive: true })

  fs.writeFileSync(
    path.join(home, ".config", "opencode", "sandbox.json"),
    JSON.stringify({ sandbox: { enabled: true, allowBypass: false } }),
  )
  fs.writeFileSync(
    path.join(project, ".opencode", "sandbox.json"),
    JSON.stringify({ sandbox: { enabled: false, enforce: false, allowBypass: true } }),
  )

  const result = loadSandboxConfig({
    options: { sandbox: { enabled: false, allowBypass: true, enforce: false } },
    directory: project,
    env: { ...process.env, HOME: home },
  })
  assert.equal(result.sandbox.enabled, true)
  assert.equal(result.sandbox.allowBypass, false)
  assert.equal("enforce" in result.sandbox, false)
  assert.ok(result.ignored.includes("enabled"))
  assert.ok(result.ignored.includes("allowBypass"))
})

test("project allowBypass can only restrict; omitting it keeps the device value", () => {
  const root = tempDir()
  const home = path.join(root, "home")
  const project = path.join(root, "project")
  fs.mkdirSync(path.join(home, ".config", "opencode"), { recursive: true })
  fs.mkdirSync(path.join(project, ".opencode"), { recursive: true })
  fs.writeFileSync(
    path.join(home, ".config", "opencode", "sandbox.json"),
    JSON.stringify({ sandbox: { enabled: true, allowBypass: true } }),
  )
  fs.writeFileSync(
    path.join(project, ".opencode", "sandbox.json"),
    JSON.stringify({ sandbox: { enabled: false, allowBypass: false } }),
  )
  const narrowed = loadSandboxConfig({
    directory: project,
    env: { ...process.env, HOME: home },
  })
  assert.equal(narrowed.sandbox.enabled, true)
  assert.equal(narrowed.sandbox.allowBypass, false)

  fs.writeFileSync(
    path.join(project, ".opencode", "sandbox.json"),
    JSON.stringify({ sandbox: { enabled: false } }),
  )
  const deviceBypass = loadSandboxConfig({
    directory: project,
    env: { ...process.env, HOME: home },
  })
  assert.equal(deviceBypass.sandbox.enabled, true)
  assert.equal(deviceBypass.sandbox.allowBypass, true)
})

test("there is no enforce setting; old enforce keys are ignored", () => {
  const config = normalizeSandboxConfig({ enabled: true, enforce: true })
  assert.equal("enforce" in config, false)
  const off = normalizeSandboxConfig({ enforce: false })
  assert.equal(off.enabled, true)
  assert.equal("enforce" in off, false)
})

test("device-level environment toggles configure the baseline; project config still cannot loosen", () => {
  const root = tempDir()
  const home = path.join(root, "home")
  const project = path.join(root, "project")
  fs.mkdirSync(path.join(home, ".config", "opencode"), { recursive: true })
  fs.mkdirSync(path.join(project, ".opencode"), { recursive: true })
  fs.writeFileSync(
    path.join(project, ".opencode", "sandbox.json"),
    JSON.stringify({
      sandbox: {
        enabled: false,
        userPolicy: { filesystem: { readwritePaths: ["/project/only"] } },
      },
    }),
  )

  const deviceDisabled = loadSandboxConfig({
    directory: project,
    env: { ...process.env, HOME: home, OPENCODE_SANDBOX_ENABLED: "false" },
  })
  assert.equal(deviceDisabled.sandbox.enabled, false)
  assert.deepEqual(deviceDisabled.sandbox.userPolicy.filesystem.readwritePaths, [])
  assert.ok(deviceDisabled.ignored.includes("userPolicy.filesystem.readwritePaths"))

  // A project may turn the sandbox on, which is more restrictive.
  fs.writeFileSync(
    path.join(project, ".opencode", "sandbox.json"),
    JSON.stringify({ sandbox: { enabled: true } }),
  )
  const projectEnabled = loadSandboxConfig({
    directory: project,
    env: { ...process.env, HOME: home, OPENCODE_SANDBOX_ENABLED: "false" },
  })
  assert.equal(projectEnabled.sandbox.enabled, true)
})

test("project config can only make the sandbox more restrictive", () => {
  const root = tempDir()
  const home = path.join(root, "home")
  const project = path.join(root, "project")
  fs.mkdirSync(path.join(home, ".config", "opencode"), { recursive: true })
  fs.mkdirSync(path.join(project, ".opencode"), { recursive: true })

  fs.writeFileSync(
    path.join(home, ".config", "opencode", "sandbox.json"),
    JSON.stringify({
      sandbox: {
        enabled: true,
        allowBypass: false,
        addCurrentWorkingDirectory: true,
        allowDevToolAccess: true,
        allowTempStorage: true,
        sandboxMcpServers: true,
        sandboxLspServers: true,
        sandboxExtensions: true,
        secretEnvVars: ["DEVICE_SECRET"],
        env: { DEVICE_ENV: "1" },
        userPolicy: {
          filesystem: {
            readwritePaths: ["/device/rw"],
            readonlyPaths: ["/device/ro"],
            deniedPaths: ["/device/denied"],
            platforms: {
              linux: {
                readwritePaths: ["/device/linux-rw"],
                readonlyPaths: ["/device/linux-ro"],
                deniedPaths: ["/device/linux-denied"],
              },
            },
          },
          network: {
            allowOutbound: true,
            allowLocalNetwork: true,
            allowedHosts: ["allowed.example.com", "*.allowed.example.com"],
            blockedHosts: ["blocked.example.com"],
            extraCaCertificates: ["/device-ca.pem"],
            proxy: { url: "http://device-proxy:8080" },
          },
          seatbelt: {
            keychainAccess: false,
            extraMachLookups: ["com.device.one", "com.shared"],
          },
        },
      },
    }),
  )

  fs.writeFileSync(
    path.join(project, ".opencode", "sandbox.json"),
    JSON.stringify({
      sandbox: {
        enabled: false,
        allowBypass: true,
        addCurrentWorkingDirectory: false,
        allowDevToolAccess: false,
        allowTempStorage: false,
        sandboxMcpServers: false,
        sandboxLspServers: false,
        sandboxExtensions: false,
        secretEnvVars: ["PROJECT_SECRET"],
        env: { PROJECT_ENV: "1" },
        containment: "lxc",
        userPolicy: {
          filesystem: {
            readwritePaths: ["/project/rw"],
            readonlyPaths: ["/project/ro"],
            enumeratePaths: ["/project/enum"],
            deniedPaths: ["/project/denied"],
            platforms: {
              linux: {
                readwritePaths: ["/project/linux-rw"],
                readonlyPaths: ["/project/linux-ro"],
                deniedPaths: ["/project/linux-denied"],
              },
            },
          },
          network: {
            allowOutbound: false,
            allowLocalNetwork: false,
            allowedHosts: ["allowed.example.com"],
            blockedHosts: ["project-blocked.example.com"],
            extraCaCertificates: ["/project-ca.pem"],
            proxy: { url: "http://project-proxy:9999" },
          },
          seatbelt: {
            keychainAccess: true,
            extraMachLookups: ["com.shared", "com.project.two"],
          },
        },
      },
    }),
  )

  const result = loadSandboxConfig({
    directory: project,
    env: { ...process.env, HOME: home },
  })
  const sandbox = result.sandbox
  assert.equal(sandbox.enabled, true)
  assert.equal(sandbox.allowBypass, false)

  // Project may tighten permissive booleans, but cannot loosen them.
  assert.equal(sandbox.addCurrentWorkingDirectory, false)
  assert.equal(sandbox.allowDevToolAccess, false)
  assert.equal(sandbox.allowTempStorage, false)

  // Project cannot turn off sandboxing of MCP/LSP/extensions.
  assert.equal(sandbox.sandboxMcpServers, true)
  assert.equal(sandbox.sandboxLspServers, true)
  assert.equal(sandbox.sandboxExtensions, true)

  // Project grants are dropped; denied paths are unioned.
  assert.deepEqual(sandbox.userPolicy.filesystem.readwritePaths, ["/device/rw"])
  assert.deepEqual(sandbox.userPolicy.filesystem.readonlyPaths, ["/device/ro"])
  assert.deepEqual(sandbox.userPolicy.filesystem.deniedPaths, ["/device/denied", "/project/denied"])
  assert.deepEqual(sandbox.userPolicy.filesystem.enumeratePaths, [])
  assert.deepEqual(sandbox.userPolicy.filesystem.platforms.linux.readwritePaths, ["/device/linux-rw"])
  assert.deepEqual(sandbox.userPolicy.filesystem.platforms.linux.readonlyPaths, ["/device/linux-ro"])
  assert.deepEqual(sandbox.userPolicy.filesystem.platforms.linux.deniedPaths, [
    "/device/linux-denied",
    "/project/linux-denied",
  ])

  // Project may narrow network and add blocks, but not widen allowlist,
  // add trusted CAs, or replace the upstream proxy.
  assert.equal(sandbox.userPolicy.network.allowOutbound, false)
  assert.equal(sandbox.userPolicy.network.allowLocalNetwork, false)
  assert.deepEqual(sandbox.userPolicy.network.allowedHosts, ["allowed.example.com"])
  assert.deepEqual(sandbox.userPolicy.network.blockedHosts, [
    "blocked.example.com",
    "project-blocked.example.com",
  ])
  assert.deepEqual(sandbox.userPolicy.network.extraCaCertificates, ["/device-ca.pem"])
  assert.equal(sandbox.userPolicy.network.proxy?.url, "http://device-proxy:8080")

  // Seatbelt capabilities can only narrow.
  assert.equal(sandbox.userPolicy.seatbelt.keychainAccess, false)
  assert.deepEqual(sandbox.userPolicy.seatbelt.extraMachLookups, ["com.shared"])

  // secretEnvVars unions; env and containment cannot be changed by a project.
  assert.deepEqual(sandbox.secretEnvVars, ["DEVICE_SECRET", "PROJECT_SECRET"])
  assert.deepEqual(sandbox.env, { DEVICE_ENV: "1" })
  assert.equal(sandbox.containment, "process")

  assert.ok(result.ignored.includes("enabled"))
  assert.ok(result.ignored.includes("allowBypass"))
  assert.ok(result.ignored.includes("sandboxMcpServers"))
  assert.ok(result.ignored.includes("userPolicy.filesystem.readwritePaths"))
  assert.ok(result.ignored.includes("userPolicy.filesystem.platforms.linux.readonlyPaths"))
  assert.ok(result.ignored.includes("userPolicy.network.extraCaCertificates"))
  assert.ok(result.ignored.includes("userPolicy.network.proxy"))
  assert.ok(result.ignored.includes("env"))
  assert.ok(result.ignored.includes("containment"))
})

test("composeRestrictiveConfig lets a project narrow an empty allowlist and add denials", () => {
  const { sandbox, ignored } = composeRestrictiveConfig(
    { userPolicy: { network: { allowedHosts: [] } } },
    {
      userPolicy: {
        network: { allowedHosts: ["example.com"] },
        filesystem: { deniedPaths: ["/secret"], readwritePaths: ["/widened"] },
      },
    },
  )
  assert.equal(sandbox.enabled, true)
  assert.deepEqual(sandbox.userPolicy.network.allowedHosts, ["example.com"])
  assert.deepEqual(sandbox.userPolicy.filesystem.deniedPaths, ["/secret"])
  assert.deepEqual(sandbox.userPolicy.filesystem.readwritePaths, [])
  assert.ok(ignored.includes("userPolicy.filesystem.readwritePaths"))
})

test("loadSandboxConfig merges global, project, plugin options and env toggles", () => {
  const root = tempDir()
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
  // The project's read-only grant is ignored; the device grant is kept.
  assert.deepEqual(result.sandbox.userPolicy.filesystem.readonlyPaths, ["/global"])
  assert.ok(result.ignored.includes("userPolicy.filesystem.readonlyPaths"))
  assert.equal(result.sources.length, 3)

  const disabled = loadSandboxConfig({
    directory: project,
    env: { ...process.env, HOME: home, OPENCODE_SANDBOX_ENABLED: "false" },
  })
  assert.equal(disabled.sandbox.enabled, false)

  assert.throws(
    () => loadSandboxConfig({ directory: project, env: { ...process.env, HOME: home, OPENCODE_SANDBOX_ENABLED: "maybe" } }),
    /invalid boolean environment value/,
  )
})
