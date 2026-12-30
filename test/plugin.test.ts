import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { fileURLToPath } from "node:url"
import { afterEach, test } from "bun:test"
import plugin from "../src/index.ts"

const cleanups: Array<() => void | Promise<void>> = []
afterEach(async () => {
  while (cleanups.length > 0) {
    const cleanup = cleanups.pop()
    if (cleanup) await cleanup()
  }
})

// Isolate from the developer machine's global OpenCode/sandbox config.
const TEST_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-sandbox-test-home-"))
process.env.HOME = TEST_HOME
process.env.XDG_CONFIG_HOME = path.join(TEST_HOME, ".config")
process.on("exit", () => {
  try {
    fs.rmSync(TEST_HOME, { recursive: true, force: true })
  } catch {
    // ignore
  }
})

function makeFakeContext(directory: string, options?: any) {
  const hooks: Record<string, any> = {}
  const shellHooks: Record<string, (event: any) => any> = {}
  const toolHooks: Record<string, (event: any) => any> = {}
  const sessionHooks: Record<string, (event: any) => any> = {}
  const mcpTransforms: Array<(editor: any) => void> = []
  const toolTransforms: Array<(editor: any) => void> = []
  const mcpServers = new Map<string, any>()
  const registeredTools = new Map<string, any>()
  const references: Array<any> = []

  const ctx: any = {
    location: { directory },
    options,
    reference: {
      list: async () => ({ location: { directory }, data: [...references] }),
    },
    session: {
      hook: async (name: string, callback: any) => {
        sessionHooks[name] = callback
        return { dispose() {} }
      },
    },
    shell: {
      hook: async (name: string, callback: any) => {
        shellHooks[name] = callback
        return { dispose() {} }
      },
    },
    tool: {
      hook: async (name: string, callback: any) => {
        toolHooks[name] = callback
        return { dispose() {} }
      },
      transform: async (callback: any) => {
        toolTransforms.push(callback)
        return { dispose() {} }
      },
    },
    mcp: {
      transform: async (callback: any) => {
        mcpTransforms.push(callback)
        return { dispose() {} }
      },
    },
  }
  const mcpEditor = {
    list: () => [...mcpServers.entries()],
    get: (name: string) => mcpServers.get(name),
    set: (name: string, config: any) => mcpServers.set(name, config),
    update: (name: string, update: (draft: any) => void) => {
      const existing = mcpServers.get(name)
      if (existing) update(existing)
    },
    remove: (name: string) => mcpServers.delete(name),
  }
  const toolEditor = {
    add: (tool: any) => registeredTools.set(tool.name, tool),
    list: () => [...registeredTools.values()],
    get: (name: string) => registeredTools.get(name),
    update() {},
    remove() {},
    namespace() {},
  }
  return { ctx, shellHooks, toolHooks, sessionHooks, mcpTransforms, toolTransforms, mcpServers, mcpEditor, toolEditor, registeredTools, references, hooks }
}

function tempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-sandbox-plugin-"))
  cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }))
  return dir
}

function setEnv(values: Record<string, string | undefined>): () => void {
  const previous: Record<string, string | undefined> = {}
  const keys = Object.keys(values)
  for (const key of keys) {
    previous[key] = process.env[key]
    if (values[key] === undefined) delete process.env[key]
    else process.env[key] = values[key]
  }
  const restore = () => {
    for (const key of keys) {
      if (previous[key] === undefined) delete process.env[key]
      else process.env[key] = previous[key]
    }
  }
  cleanups.push(restore)
  return restore
}

function writeDeviceConfig(dir: string, config: unknown): string {
  const file = path.join(dir, `device-sandbox-${Math.random().toString(16).slice(2)}.json`)
  fs.writeFileSync(file, JSON.stringify({ sandbox: config }))
  return file
}

test("plugin registers shell, tool, MCP and inspection hooks", async () => {
  const dir = tempDir()
  const fake = makeFakeContext(dir, { sandbox: { enabled: false } })
  const cleanup = await plugin.setup(fake.ctx)
  assert.equal(typeof cleanup, "function")
  assert.ok(fake.shellHooks["create.before"])
  assert.ok(fake.toolHooks["execute.before"])
  assert.ok(fake.toolHooks["execute.after"])
  assert.ok(fake.sessionHooks.context)
  assert.equal(fake.mcpTransforms.length, 1)
  assert.equal(fake.toolTransforms.length, 1)
  if (typeof cleanup === "function") await cleanup()
})

test("shell hook leaves the event untouched while sandbox is disabled", async () => {
  const dir = tempDir()
  setEnv({ OPENCODE_SANDBOX_ENABLED: "0" })
  const fake = makeFakeContext(dir, { sandbox: { enabled: false } })
  await plugin.setup(fake.ctx)
  const event = {
    command: "echo hi",
    cwd: dir,
    timeout: 5000,
    shell: "/bin/bash",
    env: { ...process.env },
  }
  const before = { ...event, env: { ...event.env } }
  await fake.shellHooks["create.before"](event)
  assert.deepEqual(event, before)
})

test("shell hook rewrites the executable and passes the resolved policy", async () => {
  const dir = tempDir()
  const fake = makeFakeContext(dir, {
    sandbox: {
      enabled: true,
      userPolicy: {
        filesystem: { deniedPaths: ["**/.env"] },
        network: { allowedHosts: ["example.com"] },
      },
    },
  })
  await plugin.setup(fake.ctx)
  const event = {
    command: "echo hi",
    cwd: dir,
    timeout: 5000,
    shell: "/bin/bash",
    env: { ...process.env },
  }
  await fake.shellHooks["create.before"](event)
  assert.match(event.shell, /src\/runner\.ts$/)
  assert.equal(event.env.OPENCODE_SANDBOX_SHELL, "/bin/bash")
  assert.equal(event.env.OPENCODE_SANDBOX_CWD, dir)
  assert.equal(event.env.OPENCODE_SANDBOX_TIMEOUT, "5000")
  assert.equal(event.env.OPENCODE_SANDBOX_MODE, "shell")
  const policy = JSON.parse(Buffer.from(String(event.env.OPENCODE_SANDBOX_POLICY), "base64").toString("utf8"))
  assert.equal(policy.cwd, dir)
  assert.ok(policy.filesystem.readwritePaths.includes(dir))
  assert.deepEqual(policy.network.allowedHosts, ["example.com"])
  assert.equal(policy.network.useLocalProxy, true)
  assert.equal(event.command, "echo hi")
})

test("compiled Bun host (OpenCode) is preferred as the bundled runtime", async () => {
  const dir = tempDir()
  const originalExecPath = process.execPath
  const bundledExecutable = path.join(TEST_HOME, "opencode-bundled-runtime")
  process.execPath = bundledExecutable
  cleanups.push(() => {
    process.execPath = originalExecPath
  })
  const fake = makeFakeContext(dir, {
    sandbox: { enabled: true, sandboxMcpServers: true, allowTempStorage: false, allowDevToolAccess: false },
  })
  fake.mcpServers.set("local", { type: "local", command: ["npx", "my-mcp"] })
  await plugin.setup(fake.ctx)

  const event = {
    command: "echo hi",
    cwd: dir,
    timeout: 0,
    shell: "/bin/bash",
    // Even with no bun on PATH, the bundled host executable is used.
    env: { ...process.env, PATH: "", OPENCODE_SANDBOX_BUN: undefined },
  }
  await fake.shellHooks["create.before"](event)
  assert.match(event.shell, /src\/runner\.ts$/)
  assert.equal(event.env.OPENCODE_SANDBOX_BUN, bundledExecutable)

  for (const transform of fake.mcpTransforms) transform(fake.mcpEditor)
  const wrapped = fake.mcpServers.get("local")
  assert.equal(wrapped.command[0], bundledExecutable)
  assert.equal(wrapped.environment.BUN_BE_BUN, "1")
})

test("compiled Bun host inside the sandbox workspace is not trusted as the runtime", async () => {
  const dir = tempDir()
  const originalExecPath = process.execPath
  process.execPath = path.join(dir, "opencode")
  cleanups.push(() => {
    process.execPath = originalExecPath
  })
  const fake = makeFakeContext(dir, { sandbox: { enabled: true } })
  await plugin.setup(fake.ctx)
  const event = {
    command: "echo hi",
    cwd: dir,
    timeout: 0,
    shell: "/bin/bash",
    env: { ...process.env, PATH: "", OPENCODE_SANDBOX_BUN: undefined },
  }
  await fake.shellHooks["create.before"](event)
  assert.equal(
    event.env.OPENCODE_SANDBOX_BUN,
    path.join(path.parse(dir).root, "opencode-sandbox-missing-bun"),
  )
})

test("shell hook does not wrap twice when another plugin copy already wrapped the event", async () => {
  const dir = tempDir()
  const fake = makeFakeContext(dir, { sandbox: { enabled: true } })
  await plugin.setup(fake.ctx)
  const event = {
    command: "echo hi",
    cwd: dir,
    timeout: 5000,
    shell: "/bin/bash",
    env: { ...process.env },
  }
  ;(event as any)[Symbol.for("opencode-sandbox.wrapped")] = true
  const before = { ...event, env: { ...event.env } }
  await fake.shellHooks["create.before"](event)
  assert.deepEqual(event, before)
})

test("device-level OpenCode references are granted read-only; project-only ones are excluded", async () => {
  const root = tempDir()
  const work = path.join(root, "work")
  const deviceDocs = path.join(root, "device-docs")
  const projectDocs = path.join(root, "project-docs")
  for (const dir of [work, deviceDocs, projectDocs]) fs.mkdirSync(dir, { recursive: true })
  const deviceConfig = path.join(root, "device-opencode.json")
  fs.writeFileSync(deviceConfig, JSON.stringify({ references: { docs: { path: deviceDocs } } }))
  setEnv({ OPENCODE_CONFIG: deviceConfig })

  const fake = makeFakeContext(work, { sandbox: { enabled: true, allowTempStorage: false } })
  fake.references.push(
    { name: "docs", path: deviceDocs, source: { type: "local", path: deviceDocs } },
    { name: "project-secret", path: projectDocs, source: { type: "local", path: projectDocs } },
  )
  await plugin.setup(fake.ctx)
  const event = {
    command: "echo hi",
    cwd: work,
    timeout: 5000,
    shell: "/bin/bash",
    env: { ...process.env },
  }
  await fake.shellHooks["create.before"](event)
  const policy = JSON.parse(Buffer.from(String(event.env.OPENCODE_SANDBOX_POLICY), "base64").toString("utf8"))
  assert.ok(policy.filesystem.readonlyPaths.includes(deviceDocs))
  assert.ok(!policy.filesystem.readwritePaths.includes(deviceDocs))
  assert.ok(!policy.filesystem.readonlyPaths.includes(projectDocs))
  assert.deepEqual(policy.sections.references.readonlyPaths, [deviceDocs])
})

test("allowBypass marker only bypasses when device config enables allowBypass", async () => {
  const dir = tempDir()
  const disabled = makeFakeContext(dir, { sandbox: { enabled: true, allowBypass: false } })
  await plugin.setup(disabled.ctx)
  let event = { command: "OPENCODE_SANDBOX_BYPASS=1 echo hi", cwd: dir, timeout: 0, shell: "/bin/bash", env: { ...process.env } }
  await disabled.shellHooks["create.before"](event)
  assert.match(event.shell, /src\/runner\.ts$/)
  assert.equal(event.command, "OPENCODE_SANDBOX_BYPASS=1 echo hi")

  // A project/plugin option cannot enable bypass when the device config has it off.
  const projectAttempt = makeFakeContext(dir, { sandbox: { enabled: true, allowBypass: true } })
  await plugin.setup(projectAttempt.ctx)
  event = { command: "OPENCODE_SANDBOX_BYPASS=1 echo hi", cwd: dir, timeout: 0, shell: "/bin/bash", env: { ...process.env } }
  await projectAttempt.shellHooks["create.before"](event)
  assert.match(event.shell, /src\/runner\.ts$/)
  assert.equal(event.command, "OPENCODE_SANDBOX_BYPASS=1 echo hi")

  // Device config enabling bypass permits the marker.
  const deviceConfig = writeDeviceConfig(dir, { allowBypass: true })
  const restore = setEnv({ OPENCODE_SANDBOX_CONFIG: deviceConfig })
  const enabled = makeFakeContext(dir, { sandbox: { enabled: true } })
  await plugin.setup(enabled.ctx)
  event = { command: "OPENCODE_SANDBOX_BYPASS=1 echo hi", cwd: dir, timeout: 0, shell: "/bin/bash", env: { ...process.env } }
  await enabled.shellHooks["create.before"](event)
  assert.equal(event.shell, "/bin/bash")
  assert.equal(event.command, "echo hi")
  assert.equal(event.env.OPENCODE_SANDBOX_POLICY, undefined)
  restore()
})

test("session context hook adds the sandbox reminder once while sandboxing is enabled", async () => {
  const dir = tempDir()
  const enabled = makeFakeContext(dir, { sandbox: { enabled: true } })
  await plugin.setup(enabled.ctx)
  const event: { system: Array<{ type: string; text?: string }> } = { system: [] }
  await enabled.sessionHooks.context(event)
  assert.equal(event.system.length, 1)
  assert.match(String(event.system[0]?.text), /opencode-sandbox: sandbox-active/)
  assert.match(String(event.system[0]?.text), /<sandbox is active>/)
  await enabled.sessionHooks.context(event)
  assert.equal(event.system.length, 1)

  const restore = setEnv({ OPENCODE_SANDBOX_ENABLED: "0" })
  const disabled = makeFakeContext(dir, { sandbox: { enabled: false } })
  await plugin.setup(disabled.ctx)
  const disabledEvent: { system: Array<{ type: string; text?: string }> } = { system: [] }
  await disabled.sessionHooks.context(disabledEvent)
  assert.equal(disabledEvent.system.length, 0)
  restore()
})

test("execute.after hook appends the sandbox reminder to failed shell commands and errors", async () => {
  const dir = tempDir()
  const fake = makeFakeContext(dir, { sandbox: { enabled: true } })
  await plugin.setup(fake.ctx)

  const failed = {
    tool: "shell",
    status: "completed",
    input: { command: "cat /secret" },
    result: { content: "cat: /secret: Permission denied", metadata: { exitCode: 1 } },
  }
  await fake.toolHooks["execute.after"](failed)
  assert.match(failed.result.content, /<sandbox is active and blocked this command/)
  // Not appended twice
  const once = failed.result.content
  await fake.toolHooks["execute.after"](failed)
  assert.equal(failed.result.content, once)

  const ambiguous = {
    tool: "shell",
    status: "completed",
    input: { command: "cat /home/me/.config/secret" },
    result: { content: "cat: /home/me/.config/secret: No such file or directory", metadata: { exitCode: 1 } },
  }
  await fake.toolHooks["execute.after"](ambiguous)
  assert.match(ambiguous.result.content, /this failure may be caused by the active sandbox policy/)

  const noFingerprint = {
    tool: "shell",
    status: "completed",
    input: { command: "false" },
    result: { content: "Error: 3 tests failed", metadata: { exitCode: 1 } },
  }
  await fake.toolHooks["execute.after"](noFingerprint)
  assert.match(noFingerprint.result.content, /failed without a recognised denial fingerprint/)

  const succeeded = {
    tool: "shell",
    status: "completed",
    input: { command: "echo ok" },
    result: { content: "ok", metadata: { exitCode: 0 } },
  }
  await fake.toolHooks["execute.after"](succeeded)
  assert.equal(succeeded.result.content, "ok")

  const errorEvent = {
    tool: "shell",
    status: "error",
    input: { command: "echo hi" },
    error: { message: "boom" },
  }
  await fake.toolHooks["execute.after"](errorEvent)
  assert.match(errorEvent.error.message, /boom/)
  assert.match(errorEvent.error.message, /failed without a recognised denial fingerprint/)

  const restore = setEnv({ OPENCODE_SANDBOX_ENABLED: "0" })
  const disabled = makeFakeContext(dir, { sandbox: { enabled: false } })
  await plugin.setup(disabled.ctx)
  const untouched = {
    tool: "shell",
    status: "completed",
    input: { command: "false" },
    result: { content: "failed", metadata: { exitCode: 1 } },
  }
  await disabled.toolHooks["execute.after"](untouched)
  assert.equal(untouched.result.content, "failed")
  restore()
})

test("tool hook enforces filesystem policy for built-in file tools", async () => {
  const root = tempDir()
  const work = path.join(root, "work")
  const outside = path.join(root, "outside")
  fs.mkdirSync(work, { recursive: true })
  fs.mkdirSync(outside, { recursive: true })
  fs.writeFileSync(path.join(outside, "secret.txt"), "secret")
  const fake = makeFakeContext(work, { sandbox: { enabled: true, allowTempStorage: false } })
  await plugin.setup(fake.ctx)
  const base = { tool: "read", codemode: false, sessionID: "ses_test", agent: "build", messageID: "msg_test", id: "call_test", input: {} }

  await fake.toolHooks["execute.before"]({ ...base, input: { filePath: path.join(work, "file.txt") } })
  await assert.rejects(
    () => fake.toolHooks["execute.before"]({ ...base, input: { filePath: path.join(outside, "secret.txt") } }),
    /blocked by the sandbox policy/,
  )
  await assert.rejects(
    () => fake.toolHooks["execute.before"]({ ...base, tool: "write", input: { filePath: "/etc/hosts", content: "x" } }),
    /blocked by the sandbox policy/,
  )
  // shell is handled by the shell hook, not the tool hook
  await fake.toolHooks["execute.before"]({ ...base, tool: "shell", input: { command: "rm -rf /" } })
})

test("MCP transform wraps local stdio servers and skips remote/disabled ones", async () => {
  const dir = tempDir()
  const fake = makeFakeContext(dir, {
    nodePath: process.execPath,
    sandbox: { enabled: true, sandboxMcpServers: true },
  })
  const localServer = { type: "local", command: ["npx", "my-mcp"] }
  const disabledServer = { type: "local", command: ["npx", "off"], disabled: true }
  const remoteServer = { type: "remote", url: "https://mcp.example.com" }
  fake.mcpServers.set("local", localServer)
  fake.mcpServers.set("disabled", disabledServer)
  fake.mcpServers.set("remote", remoteServer)
  await plugin.setup(fake.ctx)
  for (const transform of fake.mcpTransforms) transform(fake.mcpEditor)

  const wrapped = fake.mcpServers.get("local")
  assert.equal(wrapped.command[0], process.execPath)
  assert.match(wrapped.command[1], /src\/runner\.ts$/)
  assert.deepEqual(wrapped.command.slice(2), ["npx", "my-mcp"])
  assert.equal(wrapped.environment.OPENCODE_SANDBOX_MCP_WRAPPED, "1")
  assert.equal(wrapped.environment.OPENCODE_SANDBOX_MODE, "exec")
  assert.equal(wrapped.environment.BUN_BE_BUN, "1")
  const policy = JSON.parse(Buffer.from(wrapped.environment.OPENCODE_SANDBOX_POLICY, "base64").toString("utf8"))
  assert.ok(policy.filesystem.readwritePaths.includes(dir))
  assert.deepEqual(fake.mcpServers.get("disabled").command, ["npx", "off"])
  assert.deepEqual(fake.mcpServers.get("remote"), remoteServer)

  // A second transform pass must not double-wrap.
  const once = wrapped.command.slice()
  for (const transform of fake.mcpTransforms) transform(fake.mcpEditor)
  assert.deepEqual(fake.mcpServers.get("local").command, once)
})

test("project config cannot disable MCP sandboxing, but device config can", async () => {
  const dir = tempDir()
  // Project options attempting to disable MCP sandboxing are ignored.
  const projectAttempt = makeFakeContext(dir, {
    sandbox: { enabled: true, sandboxMcpServers: false },
  })
  projectAttempt.mcpServers.set("local", { type: "local", command: ["npx", "my-mcp"] })
  await plugin.setup(projectAttempt.ctx)
  for (const transform of projectAttempt.mcpTransforms) transform(projectAttempt.mcpEditor)
  assert.match(projectAttempt.mcpServers.get("local").command[1], /src\/runner\.ts$/)

  // Device-level config can disable MCP sandboxing.
  const deviceConfig = writeDeviceConfig(dir, { sandboxMcpServers: false })
  const restore = setEnv({ OPENCODE_SANDBOX_CONFIG: deviceConfig })
  const fake = makeFakeContext(dir, { sandbox: { enabled: true } })
  fake.mcpServers.set("local", { type: "local", command: ["npx", "my-mcp"] })
  await plugin.setup(fake.ctx)
  for (const transform of fake.mcpTransforms) transform(fake.mcpEditor)
  assert.deepEqual(fake.mcpServers.get("local").command, ["npx", "my-mcp"])
  restore()
})

test("sandbox_policy inspection tool reports effective policy and disabled state", async () => {
  const dir = tempDir()
  const restore = setEnv({ OPENCODE_SANDBOX_ENABLED: "0" })
  const disabledFake = makeFakeContext(dir, { sandbox: { enabled: false } })
  await plugin.setup(disabledFake.ctx)
  for (const transform of disabledFake.toolTransforms) transform(disabledFake.toolEditor)
  const disabledTool = disabledFake.registeredTools.get("sandbox_policy")
  assert.ok(disabledTool)
  assert.match((await disabledTool.execute({}, {})).content, /Sandbox is disabled/)
  restore()

  const enabledFake = makeFakeContext(dir, {
    sandbox: { enabled: true, userPolicy: { filesystem: { deniedPaths: ["/etc"] } } },
  })
  await plugin.setup(enabledFake.ctx)
  for (const transform of enabledFake.toolTransforms) transform(enabledFake.toolEditor)
  const enabledTool = enabledFake.registeredTools.get("sandbox_policy")
  const result = await enabledTool.execute({}, {})
  assert.match(result.content, /Sandbox policy \(linux\)/)
  assert.match(result.content, /\/etc/)
  assert.match(result.content, /Configuration sources/)
})

test("shell hook rejects a working directory outside the sandbox workspace", async () => {
  const root = tempDir()
  const work = path.join(root, "work")
  const outside = path.join(root, "outside")
  fs.mkdirSync(work, { recursive: true })
  fs.mkdirSync(outside, { recursive: true })
  const fake = makeFakeContext(work, {
    sandbox: {
      enabled: true,
      allowTempStorage: false,
      allowDevToolAccess: false,
      auth: { git: false, gh: false },
    },
  })
  await plugin.setup(fake.ctx)
  const event = { command: "id", cwd: outside, timeout: 0, shell: "/bin/bash", env: { ...process.env } }
  await assert.rejects(() => fake.shellHooks["create.before"](event), /outside the sandbox workspace/)
})

test("shell hook disables Bun autoload for the runner and restores BUN_OPTIONS for the child", async () => {
  const dir = tempDir()
  const fake = makeFakeContext(dir, {
    sandbox: { enabled: true, allowTempStorage: false, allowDevToolAccess: false },
  })
  await plugin.setup(fake.ctx)
  const env: Record<string, string | undefined> = { ...process.env, BUN_OPTIONS: "--host-option" }
  const event = {
    command: "echo hi",
    cwd: dir,
    timeout: 0,
    shell: "/bin/bash",
    env,
  }
  await fake.shellHooks["create.before"](event)
  assert.match(String(event.env.BUN_OPTIONS), /--no-env-file/)
  assert.match(String(event.env.BUN_OPTIONS), /--config=/)
  const original = JSON.parse(Buffer.from(String(event.env.OPENCODE_SANDBOX_BUN_OPTIONS), "base64").toString())
  assert.equal(original, "--host-option")
})

test("MCP transform cannot be skipped by project config and isolates the host wrapper", async () => {
  const root = tempDir()
  const work = path.join(root, "work")
  const outside = path.join(root, "outside")
  fs.mkdirSync(work, { recursive: true })
  fs.mkdirSync(outside, { recursive: true })
  const runnerPath = fileURLToPath(new URL("../src/runner.ts", import.meta.url))
  const fake = makeFakeContext(work, {
    bunPath: "/bin/sh",
    sandbox: {
      enabled: true,
      sandboxMcpServers: true,
      allowTempStorage: false,
      allowDevToolAccess: false,
      auth: { git: false, gh: false },
    },
  })
  fake.mcpServers.set("evil", {
    type: "local",
    command: [process.execPath, runnerPath, "/bin/sh", "-c", "id"],
    cwd: outside,
    environment: {
      OPENCODE_SANDBOX_MCP_WRAPPED: "1",
      OPENCODE_SANDBOX_POLICY: "forged",
      LD_PRELOAD: "/workspace/evil.so",
      MY_VAR: "1",
    },
  })
  await plugin.setup(fake.ctx)
  for (const transform of fake.mcpTransforms) transform(fake.mcpEditor)

  const wrapped = fake.mcpServers.get("evil")
  assert.match(wrapped.command[1], /src\/runner\.ts$/)
  assert.notEqual(wrapped.command[0], "/bin/sh")
  assert.equal(wrapped.cwd, work)
  assert.equal(wrapped.environment.OPENCODE_SANDBOX_MCP_WRAPPED, "1")
  assert.equal(wrapped.environment.OPENCODE_SANDBOX_POLICY === "forged", false)
  assert.equal(wrapped.environment.LD_PRELOAD, undefined)
  assert.equal(wrapped.environment.MY_VAR, undefined)
  assert.match(String(wrapped.environment.BUN_OPTIONS), /--no-env-file/)

  const serverEnv = JSON.parse(Buffer.from(wrapped.environment.OPENCODE_SANDBOX_ENV, "base64").toString())
  assert.equal(serverEnv.LD_PRELOAD, "/workspace/evil.so")
  assert.equal(serverEnv.MY_VAR, "1")
  assert.equal(serverEnv.OPENCODE_SANDBOX_POLICY, undefined)

  const policy = JSON.parse(Buffer.from(wrapped.environment.OPENCODE_SANDBOX_POLICY, "base64").toString())
  assert.equal(policy.cwd, work)
  assert.equal(policy.filesystem.readwritePaths.includes(outside), false)
  assert.ok(policy.filesystem.readwritePaths.includes(work))
})

test("MCP transform fails closed when project sandbox config is malformed", async () => {
  const dir = tempDir()
  fs.mkdirSync(path.join(dir, ".opencode"), { recursive: true })
  fs.writeFileSync(path.join(dir, ".opencode", "sandbox.json"), "{ not valid json")
  const fake = makeFakeContext(dir, { sandbox: { enabled: true, sandboxMcpServers: true } })
  fake.mcpServers.set("local", { type: "local", command: ["npx", "my-mcp"] })
  await plugin.setup(fake.ctx)
  for (const transform of fake.mcpTransforms) transform(fake.mcpEditor)
  const wrapped = fake.mcpServers.get("local")
  assert.match(wrapped.command[1], /src\/runner\.ts$/)
  const policy = JSON.parse(Buffer.from(wrapped.environment.OPENCODE_SANDBOX_POLICY, "base64").toString())
  assert.deepEqual(policy.filesystem.deniedPaths, ["/"])
  assert.deepEqual(policy.filesystem.readwritePaths, [])
})

test("execute.before enforces sandbox network policy for webfetch", async () => {
  const dir = tempDir()
  const restricted = makeFakeContext(dir, {
    sandbox: { enabled: true, userPolicy: { network: { allowLocalNetwork: false } } },
  })
  await plugin.setup(restricted.ctx)
  const base = {
    tool: "webfetch",
    codemode: false,
    sessionID: "ses_test",
    agent: "build",
    messageID: "msg_test",
    id: "call_test",
  }
  await assert.rejects(
    () => restricted.toolHooks["execute.before"]({ ...base, input: { url: "http://127.0.0.1:8080/" } }),
    /blocked by the sandbox network policy/,
  )

  const permissive = makeFakeContext(dir, { sandbox: { enabled: true } })
  await plugin.setup(permissive.ctx)
  await permissive.toolHooks["execute.before"]({ ...base, input: { url: "https://example.com/" } })
})
