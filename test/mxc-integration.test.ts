import assert from "node:assert/strict"
import { execFileSync, spawn } from "node:child_process"
import fs from "node:fs"
import http from "node:http"
import os from "node:os"
import path from "node:path"
import { afterEach, test } from "bun:test"
import { fileURLToPath } from "node:url"
import { getPlatformSupport } from "@microsoft/mxc-sdk/v1"
import plugin from "../src/index.ts"
import { loadSandboxConfig } from "../src/config.ts"
import { resolveEffectivePolicy } from "../src/policy.ts"

const cleanups: Array<() => void | Promise<void>> = []
afterEach(async () => {
  while (cleanups.length > 0) {
    const cleanup = cleanups.pop()
    if (cleanup) await cleanup()
  }
})

const RUNNER_PATH = fileURLToPath(new URL("../src/runner.ts", import.meta.url))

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

function testProcessEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env }
  // Ignore GIT_CONFIG_* values injected by a sandboxed test runner.
  for (const key of Object.keys(env)) {
    if (key.startsWith("GIT_CONFIG_")) delete env[key]
  }
  return env
}

const support = (() => {
  try {
    return getPlatformSupport()
  } catch (error) {
    return { isSupported: false, reason: error instanceof Error ? error.message : String(error) }
  }
})()
const skip = support.isSupported ? false : `MXC not supported on this host: ${support.reason}`
const tunAvailable = process.platform !== "linux" || fs.existsSync("/dev/net/tun")
const skipNetworkHosts =
  process.platform !== "linux"
    ? "proxy/host-rule tests currently target Linux"
    : skip || (tunAvailable ? false : "MXC networking requires /dev/net/tun, which is not available in this environment")
const testMxc = skip ? test.skip : test
const testNetwork = skipNetworkHosts ? test.skip : test

function makeFakeContext(
  directory: string,
  options?: any,
  references: any[] = [],
): {
  ctx: any
  shellHooks: Record<string, (event: any) => any>
  toolHooks: Record<string, (event: any) => any>
} {
  const shellHooks: Record<string, (event: any) => any> = {}
  const toolHooks: Record<string, (event: any) => any> = {}
  const ctx: any = {
    location: { directory },
    options,
    reference: {
      list: async () => ({ location: { directory }, data: [...references] }),
    },
    session: {
      hook: async () => ({ dispose() {} }),
    },
    shell: {
      hook: async (name: string, callback: (event: any) => any) => {
        shellHooks[name] = callback
        return { dispose() {} }
      },
    },
    tool: {
      hook: async (name: string, callback: (event: any) => any) => {
        toolHooks[name] = callback
        return { dispose() {} }
      },
      transform: async () => ({ dispose() {} }),
    },
    mcp: {
      transform: async () => ({ dispose() {} }),
    },
  }
  return { ctx, shellHooks, toolHooks }
}

interface ProcessResult {
  code: number | null
  signal: NodeJS.Signals | null
  stdout: string
  stderr: string
  error?: Error
}

function runProcess(
  command: string,
  args: string[],
  { cwd, env, timeout = 30000 }: { cwd?: string; env?: NodeJS.ProcessEnv; timeout?: number } = {},
): Promise<ProcessResult> {
  return new Promise<ProcessResult>((resolve) => {
    const child = spawn(command, args, { cwd, env, stdio: ["ignore", "pipe", "pipe"] })
    let stdout = ""
    let stderr = ""
    const timer = setTimeout(() => {
      child.kill("SIGKILL")
    }, timeout)
    child.stdout.on("data", (chunk) => (stdout += chunk.toString()))
    child.stderr.on("data", (chunk) => (stderr += chunk.toString()))
    child.on("error", (error) => {
      clearTimeout(timer)
      resolve({ code: 125, signal: null, stdout, stderr: stderr + error.message, error })
    })
    child.on("close", (code, signal) => {
      clearTimeout(timer)
      resolve({ code, signal, stdout, stderr })
    })
  })
}

/**
 * Run a command exactly the way OpenCode's Shell service does after the
 * plugin's shell.create.before hook has run.
 */
async function runSandboxed({
  directory,
  sandbox,
  command,
  extraEnv = {},
  timeout = 0,
  references = [],
}: {
  directory: string
  sandbox: any
  command: string
  extraEnv?: Record<string, string>
  timeout?: number
  references?: any[]
}) {
  const fake = makeFakeContext(directory, { sandbox }, references)
  await plugin.setup(fake.ctx)
  const event = {
    command,
    cwd: directory,
    timeout,
    shell: "/bin/bash",
    env: { ...testProcessEnv(), ...extraEnv },
  }
  await fake.shellHooks["create.before"](event)
  const started = Date.now()
  const result = await runProcess(event.shell, ["-c", event.command], {
    cwd: event.cwd,
    env: event.env,
    timeout: timeout > 0 ? Math.max(timeout + 5000, 10000) : 30000,
  })
  return { ...result, elapsedMs: Date.now() - started, event }
}

function setupWorkspace() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-sandbox-mxc-"))
  cleanups.push(() => fs.rmSync(root, { recursive: true, force: true }))
  const work = path.join(root, "work")
  const outside = path.join(root, "outside")
  const home = path.join(root, "home")
  const tmp = path.join(root, "tmp")
  for (const dir of [work, outside, home, tmp]) fs.mkdirSync(dir, { recursive: true })
  fs.writeFileSync(path.join(work, "ok.txt"), "OK-CONTENT\n")
  fs.writeFileSync(path.join(work, ".env"), "SECRET_IN_ENV=1\n")
  fs.writeFileSync(path.join(outside, "secret.txt"), "OUTSIDE-SECRET\n")
  fs.writeFileSync(path.join(home, "secret.txt"), "HOME-SECRET\n")
  return { root, work, outside, home, tmp }
}

const baseSandbox = {
  enabled: true,
  allowDevToolAccess: false,
  allowTempStorage: false,
  auth: { git: false, gh: false },
  credentials: { envVars: {} },
  // Filesystem/process tests do not need networking; keep them runnable in
  // nested sandboxes where MXC's slirp4netns cannot open /dev/net/tun.
  userPolicy: { network: { allowOutbound: false, allowLocalNetwork: false } },
}

testMxc("end-to-end: shell hook + MXC runner enforces filesystem policy", async () => {
  const ws = setupWorkspace()
  const sandbox = {
    ...baseSandbox,
    userPolicy: {
      filesystem: { deniedPaths: ["**/.env"] },
      network: { allowOutbound: false, allowLocalNetwork: false },
    },
  }
  const command = [
    "cat ok.txt",
    "printf 'written' > new.txt && cat new.txt && echo",
    "cat .env 2>&1; echo env:$?",
    `cat ${ws.outside}/secret.txt 2>&1; echo outside:$?`,
    `cat ${ws.home}/secret.txt 2>&1; echo home:$?`,
    `touch ${ws.outside}/created 2>&1; echo woutside:$?`,
    "pwd",
  ].join("; ")

  const result = await runSandboxed({
    directory: ws.work,
    sandbox,
    command,
    extraEnv: { HOME: ws.home, TMPDIR: ws.tmp },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.match(result.stdout, /OK-CONTENT/)
  assert.match(result.stdout, /written/)
  assert.doesNotMatch(result.stdout, /SECRET_IN_ENV/)
  assert.doesNotMatch(result.stdout, /OUTSIDE-SECRET/)
  assert.doesNotMatch(result.stdout, /HOME-SECRET/)
  assert.match(result.stdout, /env:1/)
  assert.match(result.stdout, /outside:1/)
  assert.match(result.stdout, /home:1/)
  assert.match(result.stdout, /woutside:1/)
  assert.ok(result.stdout.trimEnd().endsWith(ws.work))
  assert.equal(fs.readFileSync(path.join(ws.work, "new.txt"), "utf8"), "written")
  assert.equal(fs.existsSync(path.join(ws.outside, "created")), false)
})

testMxc("end-to-end: bundled Bun host executable runs the shell sandbox without leaking BUN_BE_BUN", async () => {
  if (process.platform === "win32") return
  const ws = setupWorkspace()
  const originalExecPath = process.execPath
  const bundledExecutable = path.join(ws.root, "opencode")
  fs.symlinkSync(process.execPath, bundledExecutable)
  process.execPath = bundledExecutable
  cleanups.push(() => {
    process.execPath = originalExecPath
  })
  const sandbox = {
    ...baseSandbox,
    userPolicy: { network: { allowOutbound: false, allowLocalNetwork: false } },
  }
  const result = await runSandboxed({
    directory: ws.work,
    sandbox,
    command: 'echo bundled-ok; echo "be_bun=${BUN_BE_BUN:-unset}"',
    extraEnv: { HOME: ws.home, TMPDIR: ws.tmp },
  })
  assert.equal(result.code, 0, result.stderr + result.stdout)
  assert.equal(result.event.env.OPENCODE_SANDBOX_BUN, bundledExecutable)
  assert.match(result.stdout, /bundled-ok/)
  assert.ok(result.stdout.includes(`be_bun=${process.env.BUN_BE_BUN ?? "unset"}`))
})

testMxc("end-to-end: missing denied path is created and blocked", async () => {
  const ws = setupWorkspace()
  const locked = path.join(ws.work, "locked.txt")
  const sandbox = {
    ...baseSandbox,
    userPolicy: {
      filesystem: { deniedPaths: [locked] },
      network: { allowOutbound: false, allowLocalNetwork: false },
    },
  }
  const result = await runSandboxed({
    directory: ws.work,
    sandbox,
    command: "cat locked.txt 2>&1; echo r:$?; echo x > locked.txt 2>&1; echo w:$?",
    extraEnv: { HOME: ws.home, TMPDIR: ws.tmp },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.match(result.stdout, /r:1/)
  assert.match(result.stdout, /w:1/)
  assert.equal(fs.statSync(locked).isDirectory(), true)
})

testMxc("end-to-end: allowOutbound=false blocks network access", async () => {
  const ws = setupWorkspace()
  const sandbox = {
    ...baseSandbox,
    userPolicy: { network: { allowOutbound: false, allowLocalNetwork: false } },
  }
  const result = await runSandboxed({
    directory: ws.work,
    sandbox,
    command: "curl -sS -m 5 -o /dev/null https://example.com 2>&1; echo curl:$?",
    extraEnv: { HOME: ws.home, TMPDIR: ws.tmp },
  })
  assert.equal(result.code, 0, result.stderr)
  assert.match(result.stdout, /curl:[1-9]/)
})

testNetwork("end-to-end: allowLocalNetwork reaches host loopback through the local proxy independently of allowOutbound", async () => {
  const ws = setupWorkspace()
  let requests = 0
  const server = http.createServer((req, res) => {
    requests += 1
    res.writeHead(200, { "content-type": "text/plain" })
    res.end("LOCAL-TARGET")
  })
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()))
  cleanups.push(() => {
    server.close()
  })
  const serverAddress = server.address()
  const port = typeof serverAddress === "object" && serverAddress ? serverAddress.port : 0
  const proxiedCommand = `curl -fsS -m 8 -w ' http:%{http_code}' http://127.0.0.1:${port}/ok; echo`
  const directCommand = `curl --noproxy '*' -fsS -m 8 http://127.0.0.1:${port}/ok 2>&1; echo curl:$?`
  const defaultNetworkSandbox = {
    ...baseSandbox,
    userPolicy: { network: { allowOutbound: true, allowLocalNetwork: true } },
  }

  const allowedDefault = await runSandboxed({
    directory: ws.work,
    sandbox: defaultNetworkSandbox,
    command: proxiedCommand,
    extraEnv: { HOME: ws.home, TMPDIR: ws.tmp },
  })
  assert.equal(allowedDefault.code, 0, allowedDefault.stderr)
  assert.match(allowedDefault.stdout, /LOCAL-TARGET/)
  assert.match(allowedDefault.stdout, /http:200/)
  assert.equal(requests, 1)

  const allowedWithoutOutbound = await runSandboxed({
    directory: ws.work,
    sandbox: { ...baseSandbox, userPolicy: { network: { allowOutbound: false, allowLocalNetwork: true } } },
    command: proxiedCommand,
    extraEnv: { HOME: ws.home, TMPDIR: ws.tmp },
  })
  assert.equal(allowedWithoutOutbound.code, 0, allowedWithoutOutbound.stderr)
  assert.match(allowedWithoutOutbound.stdout, /LOCAL-TARGET/)
  assert.match(allowedWithoutOutbound.stdout, /http:200/)
  assert.equal(requests, 2)

  // With the proxy active, bypassing it must not reach the server directly.
  const bypass = await runSandboxed({
    directory: ws.work,
    sandbox: defaultNetworkSandbox,
    command: directCommand,
    extraEnv: { HOME: ws.home, TMPDIR: ws.tmp },
  })
  assert.equal(bypass.code, 0, bypass.stderr)
  assert.doesNotMatch(bypass.stdout, /LOCAL-TARGET/)
  assert.match(bypass.stdout, /curl:[1-9]/)
  assert.equal(requests, 2)

  const blocked = await runSandboxed({
    directory: ws.work,
    sandbox: { ...baseSandbox, userPolicy: { network: { allowOutbound: true, allowLocalNetwork: false } } },
    command: directCommand,
    extraEnv: { HOME: ws.home, TMPDIR: ws.tmp },
  })
  assert.equal(blocked.code, 0, blocked.stderr)
  assert.doesNotMatch(blocked.stdout, /LOCAL-TARGET/)
  assert.match(blocked.stdout, /curl:[1-9]/)
  assert.equal(requests, 2)
})

testNetwork("end-to-end: local filtering proxy enforces host allow/block rules", async () => {
  const ws = setupWorkspace()
  const server = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "text/plain" })
    res.end("LOCAL-TARGET")
  })
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()))
  cleanups.push(() => {
    server.close()
  })
  const serverAddress = server.address()
  const port = typeof serverAddress === "object" && serverAddress ? serverAddress.port : 0

  const allowed = {
    ...baseSandbox,
    userPolicy: {
      network: {
        allowOutbound: true,
        allowLocalNetwork: true,
        allowedHosts: ["127.0.0.1"],
      },
    },
  }
  const allowedResult = await runSandboxed({
    directory: ws.work,
    sandbox: allowed,
    command: `curl -fsS -m 8 -w ' http:%{http_code}' http://127.0.0.1:${port}/ok; echo`,
    extraEnv: { HOME: ws.home, TMPDIR: ws.tmp },
  })
  assert.equal(allowedResult.code, 0, allowedResult.stderr)
  assert.match(allowedResult.stdout, /LOCAL-TARGET/)
  assert.match(allowedResult.stdout, /http:200/)

  const blockedByAllowlist = {
    ...baseSandbox,
    userPolicy: {
      network: {
        allowOutbound: true,
        allowLocalNetwork: true,
        allowedHosts: ["example.com"],
      },
    },
  }
  const blockedResult = await runSandboxed({
    directory: ws.work,
    sandbox: blockedByAllowlist,
    command: `curl -fsS -m 8 http://127.0.0.2:${port}/ok 2>&1; echo curl:$?`,
    extraEnv: { HOME: ws.home, TMPDIR: ws.tmp },
  })
  assert.equal(blockedResult.code, 0, blockedResult.stderr)
  assert.match(blockedResult.stdout, /curl:[1-9]/)
  assert.doesNotMatch(blockedResult.stdout, /LOCAL-TARGET/)

  const blockedByDeny = {
    ...baseSandbox,
    userPolicy: {
      network: {
        allowOutbound: true,
        allowLocalNetwork: true,
        blockedHosts: ["127.0.0.1"],
      },
    },
  }
  const deniedResult = await runSandboxed({
    directory: ws.work,
    sandbox: blockedByDeny,
    command: `curl -fsS -m 8 http://127.0.0.1:${port}/ok 2>&1; echo curl:$?`,
    extraEnv: { HOME: ws.home, TMPDIR: ws.tmp },
  })
  assert.equal(deniedResult.code, 0, deniedResult.stderr)
  assert.match(deniedResult.stdout, /curl:[1-9]/)
  assert.doesNotMatch(deniedResult.stdout, /LOCAL-TARGET/)
})

testMxc("end-to-end: OpenCode runtime paths are granted read-only/rw without exposing secrets", async () => {
  const ws = setupWorkspace()
  const dataHome = path.join(ws.home, ".local", "share")
  const configHome = path.join(ws.home, ".config")
  for (const dir of [
    path.join(dataHome, "opencode", "log"),
    path.join(dataHome, "opencode", "tool-output"),
    path.join(dataHome, "opencode", "shell"),
    path.join(configHome, "opencode", "skills", "demo"),
    path.join(ws.tmp, "opencode"),
  ]) {
    fs.mkdirSync(dir, { recursive: true })
  }
  fs.writeFileSync(path.join(dataHome, "opencode", "log", "opencode.log"), "LOG-MARKER\n")
  fs.writeFileSync(path.join(dataHome, "opencode", "tool-output", "out.txt"), "TOOL-MARKER\n")
  fs.writeFileSync(path.join(dataHome, "opencode", "shell", "sh.out"), "SHELL-MARKER\n")
  fs.writeFileSync(path.join(configHome, "opencode", "skills", "demo", "SKILL.md"), "SKILL-MARKER\n")
  fs.writeFileSync(path.join(dataHome, "opencode", "auth.json"), "AUTH-SECRET\n")
  fs.writeFileSync(path.join(dataHome, "opencode", "opencode.db"), "DB-SECRET\n")

  const command = [
    'cat "$XDG_DATA_HOME/opencode/log/opencode.log"; echo "log=$?"',
    'cat "$XDG_DATA_HOME/opencode/tool-output/out.txt"; echo "tool=$?"',
    'cat "$XDG_DATA_HOME/opencode/shell/sh.out"; echo "shell=$?"',
    'cat "$XDG_CONFIG_HOME/opencode/skills/demo/SKILL.md"; echo "skill=$?"',
    'echo changed >> "$XDG_DATA_HOME/opencode/log/opencode.log" 2>&1; echo "logwrite=$?"',
    'cat "$XDG_DATA_HOME/opencode/auth.json" 2>&1; echo "auth=$?"',
    'cat "$XDG_DATA_HOME/opencode/opencode.db" 2>&1; echo "db=$?"',
    'echo session-ok > "$TMPDIR/opencode/session.txt"; echo "sessionwrite=$?"',
    'cat "$TMPDIR/opencode/session.txt"',
  ].join("; ")

  const result = await runSandboxed({
    directory: ws.work,
    sandbox: baseSandbox,
    command,
    extraEnv: {
      HOME: ws.home,
      XDG_DATA_HOME: dataHome,
      XDG_CONFIG_HOME: configHome,
      TMPDIR: ws.tmp,
    },
  })
  assert.equal(result.code, 0, result.stderr + result.stdout)
  assert.match(result.stdout, /LOG-MARKER/)
  assert.match(result.stdout, /log=0/)
  assert.match(result.stdout, /TOOL-MARKER/)
  assert.match(result.stdout, /tool=0/)
  assert.match(result.stdout, /SHELL-MARKER/)
  assert.match(result.stdout, /shell=0/)
  assert.match(result.stdout, /SKILL-MARKER/)
  assert.match(result.stdout, /skill=0/)
  assert.doesNotMatch(result.stdout, /logwrite=0/)
  assert.doesNotMatch(result.stdout, /AUTH-SECRET/)
  assert.doesNotMatch(result.stdout, /DB-SECRET/)
  assert.match(result.stdout, /auth=1/)
  assert.match(result.stdout, /db=1/)
  assert.match(result.stdout, /sessionwrite=0/)
  assert.match(result.stdout, /session-ok/)
})

testMxc("end-to-end: device-level OpenCode references are readable and read-only", async () => {
  const ws = setupWorkspace()
  const deviceRef = path.join(ws.root, "device-ref")
  const projectRef = path.join(ws.root, "project-ref")
  fs.mkdirSync(deviceRef, { recursive: true })
  fs.mkdirSync(projectRef, { recursive: true })
  fs.writeFileSync(path.join(deviceRef, "readme.txt"), "DEVICE-REF-OK\n")
  fs.writeFileSync(path.join(projectRef, "secret.txt"), "PROJECT-REF-SECRET\n")

  const deviceOpenCodeConfig = path.join(ws.root, "device-opencode.json")
  fs.writeFileSync(deviceOpenCodeConfig, JSON.stringify({ references: { docs: { path: deviceRef } } }))
  const previousOpenCodeConfig = process.env.OPENCODE_CONFIG
  process.env.OPENCODE_CONFIG = deviceOpenCodeConfig
  cleanups.push(() => {
    if (previousOpenCodeConfig === undefined) delete process.env.OPENCODE_CONFIG
    else process.env.OPENCODE_CONFIG = previousOpenCodeConfig
  })

  const references = [
    { name: "docs", path: deviceRef, source: { type: "local", path: deviceRef } },
    { name: "project-only", path: projectRef, source: { type: "local", path: projectRef } },
  ]
  const sandbox = {
    ...baseSandbox,
    userPolicy: { network: { allowOutbound: false, allowLocalNetwork: false } },
  }
  const command = [
    `cat ${JSON.stringify(path.join(deviceRef, "readme.txt"))}; echo "device_read=$?"`,
    `cat ${JSON.stringify(path.join(projectRef, "secret.txt"))} 2>&1; echo "project_read=$?"`,
    `touch ${JSON.stringify(path.join(deviceRef, "new.txt"))} 2>&1; echo "device_write=$?"`,
  ].join("; ")

  const result = await runSandboxed({
    directory: ws.work,
    sandbox,
    command,
    extraEnv: { HOME: ws.home, TMPDIR: ws.tmp },
    references,
  })
  assert.equal(result.code, 0, result.stderr + result.stdout)
  assert.match(result.stdout, /DEVICE-REF-OK/)
  assert.match(result.stdout, /device_read=0/)
  assert.doesNotMatch(result.stdout, /PROJECT-REF-SECRET/)
  assert.match(result.stdout, /project_read=1/)
  assert.match(result.stdout, /device_write=1/)
})

testMxc("end-to-end: shell tool calls in the same session share one sandbox", async () => {
  const ws = setupWorkspace()
  const sandbox = {
    ...baseSandbox,
    userPolicy: { network: { allowOutbound: false, allowLocalNetwork: false } },
  }
  const fake = makeFakeContext(ws.work, { sandbox })
  const cleanup = await plugin.setup(fake.ctx)

  const runInSession = async (sessionID: string, command: string) => {
    await fake.toolHooks["execute.before"]!({
      tool: "shell",
      codemode: false,
      sessionID,
      agent: "build",
      messageID: "msg_test",
      id: "call_test",
      input: { command },
    })
    const eventEnv: Record<string, string | undefined> = {
      ...testProcessEnv(),
      HOME: ws.home,
      TMPDIR: ws.tmp,
    }
    const event = {
      command,
      cwd: ws.work,
      timeout: 0,
      shell: "/bin/bash",
      env: eventEnv,
    }
    await fake.shellHooks["create.before"]!(event)
    assert.equal(typeof event.env.OPENCODE_SANDBOX_SESSION_SOCKET, "string")
    return runProcess(event.shell, ["-c", event.command], {
      cwd: event.cwd,
      env: event.env,
      timeout: 30000,
    })
  }

  try {
    const first = await runInSession(
      "ses_shared_1",
      "sleep 300 >/dev/null 2>&1 & echo $! > shared.pid; echo first-ok",
    )
    assert.equal(first.code, 0, first.stderr + first.stdout)
    assert.match(first.stdout, /first-ok/)
    const pidText = fs.readFileSync(path.join(ws.work, "shared.pid"), "utf8").trim()
    assert.match(pidText, /^\d+$/)

    const second = await runInSession("ses_shared_1", `ps -p ${pidText} -o args= 2>&1; echo ps=$?`)
    assert.equal(second.code, 0, second.stderr + second.stdout)
    assert.match(second.stdout, /sleep 300/)
    assert.match(second.stdout, /ps=0/)

    // A different session gets a separate sandbox/namespace.
    const otherSession = await runInSession("ses_other_2", `ps -p ${pidText} -o args= 2>&1; echo ps=$?`)
    assert.equal(otherSession.code, 0, otherSession.stderr + otherSession.stdout)
    assert.doesNotMatch(otherSession.stdout, /sleep 300/)
  } finally {
    if (cleanup) await cleanup()
  }
})

testMxc("end-to-end: session sandbox uses the bundled Bun host executable", async () => {
  if (process.platform === "win32") return
  const ws = setupWorkspace()
  const originalExecPath = process.execPath
  const bundledExecutable = path.join(ws.root, "opencode")
  fs.symlinkSync(process.execPath, bundledExecutable)
  process.execPath = bundledExecutable
  cleanups.push(() => {
    process.execPath = originalExecPath
  })
  const sandbox = {
    ...baseSandbox,
    userPolicy: { network: { allowOutbound: false, allowLocalNetwork: false } },
  }
  const fake = makeFakeContext(ws.work, { sandbox })
  const cleanup = await plugin.setup(fake.ctx)
  try {
    const command = 'echo session-bundled; echo "be_bun=${BUN_BE_BUN:-unset}"'
    await fake.toolHooks["execute.before"]!({
      tool: "shell",
      codemode: false,
      sessionID: "ses_bundled",
      agent: "build",
      messageID: "msg_test",
      id: "call_test",
      input: { command },
    })
    const eventEnv: Record<string, string | undefined> = {
      ...testProcessEnv(),
      HOME: ws.home,
      TMPDIR: ws.tmp,
    }
    const event = {
      command,
      cwd: ws.work,
      timeout: 0,
      shell: "/bin/bash",
      env: eventEnv,
    }
    await fake.shellHooks["create.before"]!(event)
    assert.equal(event.env.OPENCODE_SANDBOX_BUN, bundledExecutable)
    assert.equal(typeof event.env.OPENCODE_SANDBOX_SESSION_SOCKET, "string")
    const result = await runProcess(event.shell, ["-c", event.command], {
      cwd: event.cwd,
      env: event.env,
      timeout: 30000,
    })
    assert.equal(result.code, 0, result.stderr + result.stdout)
    assert.match(result.stdout, /session-bundled/)
    assert.ok(result.stdout.includes(`be_bun=${process.env.BUN_BE_BUN ?? "unset"}`))
  } finally {
    if (cleanup) await cleanup()
  }
})

testMxc("end-to-end: OpenCode configuration files are read-only inside the sandbox", async () => {
  const ws = setupWorkspace()
  const openCodeDir = path.join(ws.work, ".opencode")
  fs.mkdirSync(openCodeDir, { recursive: true })
  const opencodeJson = path.join(openCodeDir, "opencode.json")
  const rootConfig = path.join(ws.work, "opencode.json")
  const rootSandbox = path.join(ws.work, "sandbox.json")
  fs.writeFileSync(opencodeJson, '{"plugin":[]}\n')
  fs.writeFileSync(rootConfig, '{"model":"test"}\n')
  fs.writeFileSync(rootSandbox, '{"sandbox":{"enabled":true}}\n')

  const sandbox = {
    ...baseSandbox,
    userPolicy: { network: { allowOutbound: false, allowLocalNetwork: false } },
  }
  const command = [
    'cat .opencode/opencode.json; echo "read=$?"',
    'echo changed >> .opencode/opencode.json 2>&1; echo "write_opencode=$?"',
    'echo changed >> opencode.json 2>&1; echo "write_root=$?"',
    'echo changed >> sandbox.json 2>&1; echo "write_sandbox=$?"',
    'mkdir -p .opencode/plugins 2>&1; echo "mkdir_plugins=$?"',
  ].join("; ")

  const result = await runSandboxed({
    directory: ws.work,
    sandbox,
    command,
    extraEnv: { HOME: ws.home, TMPDIR: ws.tmp },
  })
  assert.equal(result.code, 0, result.stderr + result.stdout)
  assert.match(result.stdout, /\{"plugin":\[\]\}/)
  assert.match(result.stdout, /read=0/)
  assert.doesNotMatch(result.stdout, /write_opencode=0/)
  assert.doesNotMatch(result.stdout, /write_root=0/)
  assert.doesNotMatch(result.stdout, /write_sandbox=0/)
  assert.doesNotMatch(result.stdout, /mkdir_plugins=0/)
  assert.equal(fs.readFileSync(opencodeJson, "utf8"), '{"plugin":[]}\n')
  assert.equal(fs.readFileSync(rootConfig, "utf8"), '{"model":"test"}\n')
  assert.equal(fs.readFileSync(rootSandbox, "utf8"), '{"sandbox":{"enabled":true}}\n')
  assert.equal(fs.existsSync(path.join(openCodeDir, "plugins")), false)
})

testMxc("end-to-end: exec mode (MCP) streams stdin/stdout inside the sandbox", async () => {
  const ws = setupWorkspace()
  const { sandbox } = loadSandboxConfig({
    options: { sandbox: baseSandbox },
    directory: ws.work,
    env: process.env,
  })
  const policy = resolveEffectivePolicy({
    sandbox,
    cwd: ws.work,
    workspace: ws.work,
    env: process.env,
    platform: process.platform,
    prepare: true,
  })
  const code = [
    'let data = ""',
    'process.stdin.on("data", (chunk) => (data += chunk))',
    'process.stdin.on("end", () => {',
    '  const fs = require("node:fs")',
    '  let secret = "unreadable"',
    '  try { secret = fs.readFileSync(process.env.OUTSIDE_SECRET, "utf8") } catch (error) { secret = error.code }',
    '  console.log("EXEC-OK:" + data.trim() + ":" + secret + ":" + (process.env.BUN_BE_BUN ?? "unset"))',
    '})',
  ].join("\n")
  const originalBunBeBun = process.env.BUN_BE_BUN ?? null
  const child = spawn(RUNNER_PATH, [process.execPath, "-e", code], {
    cwd: ws.work,
    env: {
      ...testProcessEnv(),
      HOME: ws.home,
      TMPDIR: ws.tmp,
      OUTSIDE_SECRET: path.join(ws.outside, "secret.txt"),
      BUN_BE_BUN: "1",
      OPENCODE_SANDBOX_ORIGINAL_BUN_BE_BUN: Buffer.from(JSON.stringify(originalBunBeBun)).toString("base64"),
      OPENCODE_SANDBOX_POLICY: Buffer.from(JSON.stringify(policy)).toString("base64"),
      OPENCODE_SANDBOX_CWD: ws.work,
      OPENCODE_SANDBOX_MODE: "exec",
      OPENCODE_SANDBOX_TIMEOUT: "0",
    },
    stdio: ["pipe", "pipe", "pipe"],
  })
  let stdout = ""
  let stderr = ""
  child.stdout.on("data", (chunk) => (stdout += chunk.toString()))
  child.stderr.on("data", (chunk) => (stderr += chunk.toString()))
  child.stdin.write("hello-stdin\n")
  child.stdin.end()
  const exitCode = await new Promise((resolve) => child.on("close", resolve))
  assert.equal(exitCode, 0, stderr)
  assert.equal(stdout.trim(), `EXEC-OK:hello-stdin:ENOENT:${originalBunBeBun ?? "unset"}`)
})

testMxc("end-to-end: auth.git restores host identity and isolates global Git config", async () => {
  const ws = setupWorkspace()
  execFileSync("git", ["init", "-q"], { cwd: ws.work, env: testProcessEnv() })
  fs.writeFileSync(
    path.join(ws.home, ".gitconfig"),
    "[user]\n\tname = Host User\n\temail = host@example.com\n[pull]\n\trebase = true\n",
  )
  const sandbox = {
    ...baseSandbox,
    auth: { git: true, gh: false },
    userPolicy: { network: { allowOutbound: false, allowLocalNetwork: false } },
  }
  const command = [
    'echo "name=$(git config user.name)"',
    'echo "email=$(git config user.email)"',
    'echo "rebase=$(git config pull.rebase)"',
    'echo "excludes=$(git config core.excludesFile)"',
    'git config --global user.name 2>&1; echo "global_exit=$?"',
    "printf 'commit-content\\n' > file.txt",
    "git add file.txt",
    'git commit -q -m "sandbox commit"',
    "git log -1 --format='author=%an <%ae>|committer=%cn <%ce>'",
  ].join("; ")
  const result = await runSandboxed({
    directory: ws.work,
    sandbox,
    command,
    extraEnv: { HOME: ws.home, TMPDIR: ws.tmp },
  })
  assert.equal(result.code, 0, result.stderr + result.stdout)
  assert.match(result.stdout, /name=Host User/)
  assert.match(result.stdout, /email=host@example\.com/)
  assert.match(result.stdout, /rebase=true/)
  assert.match(result.stdout, /excludes=\/dev\/null/)
  assert.match(result.stdout, /global_exit=1/)
  assert.match(result.stdout, /author=Host User <host@example\.com>\|committer=Host User <host@example\.com>/)
})

testMxc("end-to-end: auth.git off does not restore host identity", async () => {
  const ws = setupWorkspace()
  execFileSync("git", ["init", "-q"], { cwd: ws.work, env: testProcessEnv() })
  fs.writeFileSync(path.join(ws.home, ".gitconfig"), "[user]\n\tname = Host User\n\temail = host@example.com\n")
  const sandbox = {
    ...baseSandbox,
    auth: { git: false, gh: false },
    userPolicy: { network: { allowOutbound: false, allowLocalNetwork: false } },
  }
  const command = [
    "printf 'name=<%s>\\n' \"$(git config user.name)\"",
    "printf 'email=<%s>\\n' \"$(git config user.email)\"",
    "git var GIT_AUTHOR_IDENT >/dev/null 2>&1; echo \"author_exit=$?\"",
  ].join("; ")
  const result = await runSandboxed({
    directory: ws.work,
    sandbox,
    command,
    extraEnv: { HOME: ws.home, TMPDIR: ws.tmp },
  })
  assert.equal(result.code, 0, result.stderr + result.stdout)
  assert.match(result.stdout, /name=<>/)
  assert.match(result.stdout, /email=<>/)
  assert.match(result.stdout, /author_exit=128/)
})

testMxc("end-to-end: shell timeout is reported by MXC", async () => {
  const ws = setupWorkspace()
  const sandbox = { ...baseSandbox }
  const result = await runSandboxed({
    directory: ws.work,
    sandbox,
    command: "sleep 1",
    timeout: 250,
    extraEnv: { HOME: ws.home, TMPDIR: ws.tmp },
  })
  assert.notEqual(result.code, 0)
  assert.match(result.stderr, /timed out/i)
})
