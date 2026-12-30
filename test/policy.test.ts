import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { afterEach, test } from "bun:test"
import { createDefaultSandboxConfig, loadSandboxConfig } from "../src/config.ts"
import {
  MXC_POLICY_VERSION,
  discoverOpenCodePaths,
  findGitRepo,
  formatPolicyReport,
  resolveEffectivePolicy,
  validateHostRule,
} from "../src/policy.ts"

const cleanups: Array<() => void | Promise<void>> = []
afterEach(async () => {
  while (cleanups.length > 0) {
    const cleanup = cleanups.pop()
    if (cleanup) await cleanup()
  }
})

function setupWorkspace() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-sandbox-policy-"))
  cleanups.push(() => fs.rmSync(root, { recursive: true, force: true }))
  const home = path.join(root, "home")
  const repo = path.join(root, "repo")
  const cwd = path.join(repo, "packages", "app")
  const bin = path.join(root, "tools", "bin")
  const jdk = path.join(root, "tools", "jdk")
  const outside = path.join(root, "outside")
  for (const dir of [home, path.join(repo, ".git", "hooks"), cwd, bin, jdk, outside]) {
    fs.mkdirSync(dir, { recursive: true })
  }
  fs.writeFileSync(path.join(repo, ".git", "config"), "[core]\n\thooksPath = custom-hooks\n")
  fs.mkdirSync(path.join(repo, "custom-hooks"), { recursive: true })
  fs.mkdirSync(path.join(repo, ".github", "copilot"), { recursive: true })
  fs.writeFileSync(path.join(repo, ".github", "copilot", "settings.json"), "{}")
  fs.writeFileSync(path.join(repo, ".gitignore"), "node_modules\n")
  fs.writeFileSync(path.join(repo, ".env"), "ROOT_SECRET=1\n")
  fs.writeFileSync(path.join(cwd, ".env"), "APP_SECRET=1\n")
  fs.writeFileSync(path.join(repo, "README.md"), "hello\n")
  fs.writeFileSync(path.join(bin, "mytool"), "#!/bin/sh\necho hi\n")
  fs.writeFileSync(path.join(outside, "secret.txt"), "secret\n")
  return { root, home, repo, cwd, bin, jdk, outside }
}

function writeDeviceSandbox(ws: { home: string }, sandboxConfig: unknown): void {
  const dir = path.join(ws.home, ".config", "opencode")
  fs.mkdirSync(dir, { recursive: true })
  fs.writeFileSync(path.join(dir, "sandbox.json"), JSON.stringify({ sandbox: sandboxConfig }))
}

const linux = process.platform === "linux"
const testLinux = linux ? test : test.skip

test("findGitRepo finds .git directories and gitdir files", () => {
  const ws = setupWorkspace()
  assert.deepEqual(findGitRepo(ws.cwd), { repoRoot: ws.repo, gitDir: path.join(ws.repo, ".git") })

  const worktree = path.join(ws.root, "worktree")
  fs.mkdirSync(worktree, { recursive: true })
  fs.writeFileSync(path.join(worktree, ".git"), `gitdir: ${path.join(ws.repo, ".git")}\n`)
  assert.deepEqual(findGitRepo(worktree), { repoRoot: worktree, gitDir: path.join(ws.repo, ".git") })
})

testLinux("resolveEffectivePolicy mirrors Copilot's default filesystem grants", () => {
  const ws = setupWorkspace()
  const env = {
    ...process.env,
    HOME: ws.home, XDG_CONFIG_HOME: path.join(ws.home, ".config"),
    PATH: `${ws.bin}${path.delimiter}${process.env.PATH}`,
    JAVA_HOME: ws.jdk,
    TMPDIR: path.join(ws.root, "tmp"),
  }
  fs.mkdirSync(env.TMPDIR, { recursive: true })
  writeDeviceSandbox(ws, {
    enabled: true,
    userPolicy: {
      filesystem: {
        readwritePaths: [path.join(ws.root, "extra-rw"), path.join(ws.root, "missing-rw")],
        readonlyPaths: [path.join(ws.root, "extra-ro")],
        deniedPaths: ["**/.env", path.join(ws.root, "missing-denied")],
        platforms: {
          linux: { readonlyPaths: [path.join(ws.root, "linux-only")] },
          macos: { readonlyPaths: [path.join(ws.root, "macos-only")] },
        },
      },
    },
  })
  const { sandbox } = loadSandboxConfig({ directory: ws.cwd, env })
  fs.mkdirSync(path.join(ws.root, "extra-rw"), { recursive: true })
  fs.mkdirSync(path.join(ws.root, "extra-ro"), { recursive: true })
  fs.mkdirSync(path.join(ws.root, "linux-only"), { recursive: true })
  fs.mkdirSync(path.join(ws.root, "macos-only"), { recursive: true })

  const policy = resolveEffectivePolicy({ sandbox, cwd: ws.cwd, workspace: ws.repo, env, platform: "linux", prepare: false })

  assert.equal(policy.version, MXC_POLICY_VERSION)
  assert.equal(policy.platform, "linux")
  assert.equal(policy.workspace, ws.repo)

  // Working directory is read/write; repository root and .git config/hooks are read-only; .git elsewhere is writable.
  assert.ok(policy.filesystem.readwritePaths.includes(ws.cwd))
  assert.ok(policy.filesystem.readwritePaths.includes(path.join(ws.repo, ".git")))
  assert.ok(policy.filesystem.readonlyPaths.includes(ws.repo))
  assert.ok(policy.filesystem.readonlyPaths.includes(path.join(ws.repo, ".git", "config")))
  assert.ok(policy.filesystem.readonlyPaths.includes(path.join(ws.repo, ".git", "hooks")))
  assert.ok(policy.filesystem.readonlyPaths.includes(path.join(ws.repo, "custom-hooks")))
  assert.ok(policy.filesystem.readonlyPaths.includes(path.join(ws.repo, ".github", "copilot", "settings.json")))

  // Temp storage grant.
  assert.ok(policy.filesystem.readwritePaths.includes(env.TMPDIR))

  // Dev tool grants: tool directory, toolchain env var, user policy path.
  assert.ok(policy.filesystem.readonlyPaths.includes(ws.bin))
  assert.ok(policy.filesystem.readonlyPaths.includes(ws.jdk))
  assert.ok(policy.filesystem.readonlyPaths.includes(path.join(ws.root, "extra-ro")))
  assert.ok(policy.filesystem.readonlyPaths.includes(path.join(ws.root, "linux-only")))
  assert.ok(!policy.filesystem.readonlyPaths.includes(path.join(ws.root, "macos-only")))

  // User read/write path included, missing allow paths skipped with a note.
  assert.ok(policy.filesystem.readwritePaths.includes(path.join(ws.root, "extra-rw")))
  assert.ok(!policy.filesystem.readwritePaths.includes(path.join(ws.root, "missing-rw")))
  assert.ok(policy.notes.some((note) => note.includes("missing-rw")))

  // Denied paths: glob expanded against existing files, literal missing path kept (MXC creates it).
  assert.ok(policy.filesystem.deniedPaths.includes(path.join(ws.repo, ".env")))
  assert.ok(policy.filesystem.deniedPaths.includes(path.join(ws.cwd, ".env")))
  assert.ok(policy.filesystem.deniedPaths.includes(path.join(ws.root, "missing-denied")))
  assert.ok(!policy.filesystem.deniedPaths.includes(path.join(ws.root, "macos-only")))

  // Network defaults: host-loopback access is bridged by the local filtering proxy.
  assert.equal(policy.network.allowOutbound, true)
  assert.equal(policy.network.allowLocalNetwork, true)
  assert.equal(policy.network.useLocalProxy, true)

  const report = formatPolicyReport(policy)
  assert.match(report, /Filesystem:/)
  assert.match(report, /Read\/write:/)
  assert.match(report, /Network:/)
  assert.match(report, /allowOutbound: true/)
  assert.match(report, /Project-level config: restrictive only \(cannot disable or loosen device settings\)/)
  assert.equal("enforce" in policy, false)
})

test("discoverOpenCodePaths grants logs, personal skills and session temp dir but not secrets", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-sandbox-ocpaths-"))
  cleanups.push(() => fs.rmSync(root, { recursive: true, force: true }))
  const home = path.join(root, "home")
  const data = path.join(home, ".local", "share")
  const config = path.join(home, ".config")
  const temp = path.join(root, "tmp")
  const dirs = [
    path.join(data, "opencode", "log"),
    path.join(data, "opencode", "tool-output"),
    path.join(data, "opencode", "shell"),
    path.join(config, "opencode", "skill"),
    path.join(config, "opencode", "skills"),
    path.join(home, ".claude", "skills"),
    path.join(home, ".agents", "skills"),
    path.join(temp, "opencode"),
  ]
  for (const dir of dirs) fs.mkdirSync(dir, { recursive: true })
  fs.writeFileSync(path.join(data, "opencode", "auth.json"), "{}")
  fs.writeFileSync(path.join(data, "opencode", "opencode.db"), "")
  fs.writeFileSync(path.join(config, "opencode", "opencode.json"), "{}")

  const env = { ...process.env, HOME: home, XDG_DATA_HOME: data, XDG_CONFIG_HOME: config, TMPDIR: temp }
  const result = discoverOpenCodePaths(env, "linux")
  assert.deepEqual(result.readonlyPaths, [
    path.join(data, "opencode", "log"),
    path.join(data, "opencode", "tool-output"),
    path.join(data, "opencode", "shell"),
    path.join(config, "opencode", "skill"),
    path.join(config, "opencode", "skills"),
    path.join(home, ".claude", "skills"),
    path.join(home, ".agents", "skills"),
  ])
  assert.deepEqual(result.readwritePaths, [path.join(temp, "opencode")])
  assert.ok(!result.readonlyPaths.includes(path.join(data, "opencode")))
  assert.ok(!result.readwritePaths.includes(path.join(data, "opencode")))
})

testLinux("OpenCode configuration files and .opencode directories are read-only in the policy", () => {
  const ws = setupWorkspace()
  const openCodeDir = path.join(ws.repo, ".opencode")
  fs.mkdirSync(openCodeDir, { recursive: true })
  const configFile = path.join(openCodeDir, "opencode.json")
  const sandboxFile = path.join(openCodeDir, "sandbox.json")
  const rootConfig = path.join(ws.repo, "opencode.json")
  const rootSandbox = path.join(ws.repo, "sandbox.json")
  for (const file of [configFile, sandboxFile, rootConfig, rootSandbox]) {
    fs.writeFileSync(file, "{}")
  }
  const env = { ...process.env, HOME: ws.home, XDG_CONFIG_HOME: path.join(ws.home, ".config") }
  writeDeviceSandbox(ws, { enabled: true, allowDevToolAccess: false, allowTempStorage: false })
  const { sandbox } = loadSandboxConfig({ directory: ws.cwd, env })
  const policy = resolveEffectivePolicy({
    sandbox,
    cwd: ws.cwd,
    workspace: ws.repo,
    env,
    platform: "linux",
    prepare: false,
  })
  for (const protectedPath of [openCodeDir, configFile, sandboxFile, rootConfig, rootSandbox]) {
    assert.ok(policy.filesystem.readonlyPaths.includes(protectedPath), protectedPath)
    assert.ok(!policy.filesystem.readwritePaths.includes(protectedPath), protectedPath)
  }
  const section = policy.sections.openCodeConfig as { readonlyPaths: string[] }
  for (const protectedPath of [openCodeDir, configFile, sandboxFile, rootConfig, rootSandbox]) {
    assert.ok(section.readonlyPaths.includes(protectedPath), protectedPath)
  }
})

testLinux("repository root is read/write when it is the working directory", () => {
  const ws = setupWorkspace()
  const env = { ...process.env, HOME: ws.home, XDG_CONFIG_HOME: path.join(ws.home, ".config") }
  const { sandbox } = loadSandboxConfig({
    options: { sandbox: { enabled: true, allowDevToolAccess: false, allowTempStorage: false } },
    directory: ws.repo,
    env,
  })
  const policy = resolveEffectivePolicy({ sandbox, cwd: ws.repo, workspace: ws.repo, env, platform: "linux", prepare: false })
  assert.ok(policy.filesystem.readwritePaths.includes(ws.repo))
  assert.ok(!policy.filesystem.readonlyPaths.includes(ws.repo))
  assert.ok(policy.filesystem.readonlyPaths.includes(path.join(ws.repo, ".git", "config")))
  assert.ok(policy.filesystem.readonlyPaths.includes(path.join(ws.repo, ".git", "hooks")))
  assert.ok(policy.filesystem.readwritePaths.includes(path.join(ws.repo, ".git")))
})

testLinux("allowDevToolAccess / addCurrentWorkingDirectory / allowTempStorage toggles remove automatic grants", () => {
  const ws = setupWorkspace()
  const env = {
    ...process.env,
    HOME: ws.home, XDG_CONFIG_HOME: path.join(ws.home, ".config"),
    PATH: `${ws.bin}${path.delimiter}${process.env.PATH}`,
    JAVA_HOME: ws.jdk,
    TMPDIR: path.join(ws.root, "tmp"),
  }
  fs.mkdirSync(env.TMPDIR, { recursive: true })
  const { sandbox } = loadSandboxConfig({
    options: {
      sandbox: {
        enabled: true,
        addCurrentWorkingDirectory: false,
        allowDevToolAccess: false,
        allowTempStorage: false,
      },
    },
    directory: ws.cwd,
    env,
  })
  const policy = resolveEffectivePolicy({ sandbox, cwd: ws.cwd, env, platform: "linux", prepare: false })
  assert.ok(!policy.filesystem.readwritePaths.includes(ws.cwd))
  assert.ok(!policy.filesystem.readonlyPaths.includes(ws.repo))
  assert.ok(!policy.filesystem.readwritePaths.includes(env.TMPDIR))
  assert.ok(!policy.filesystem.readonlyPaths.includes(ws.bin))
  assert.ok(policy.notes.some((note) => note.includes("allowDevToolAccess is off")))
})

testLinux("denied paths with unset environment variables fail closed", () => {
  const ws = setupWorkspace()
  const env = { ...process.env, HOME: ws.home, XDG_CONFIG_HOME: path.join(ws.home, ".config"), UNSET_SECRET_PATH: "" }
  const { sandbox } = loadSandboxConfig({
    options: {
      sandbox: {
        enabled: true,
        userPolicy: { filesystem: { deniedPaths: ["${UNSET_SECRET_PATH}/secret"] } },
      },
    },
    directory: ws.cwd,
    env,
  })
  assert.throws(
    () => resolveEffectivePolicy({ sandbox, cwd: ws.cwd, env, platform: "linux", prepare: false }),
    /denied path .* unset environment variable UNSET_SECRET_PATH/,
  )
})

testLinux("user policy network proxy and host rules are resolved", () => {
  const ws = setupWorkspace()
  const env = { ...process.env, HOME: ws.home, XDG_CONFIG_HOME: path.join(ws.home, ".config"), PROXY_PASSWORD: "s3cret" }
  writeDeviceSandbox(ws, {
    enabled: true,
    userPolicy: {
      network: {
        allowOutbound: false,
        allowLocalNetwork: true,
        allowedHosts: ["Example.COM", "*.github.com", "10.0.0.0/8", "127.0.0.1"],
        blockedHosts: ["evil.example.com", "*"],
        proxy: { url: "http://proxy.internal:8080", username: "u", password: "${PROXY_PASSWORD}" },
        extraCaCertificates: ["/etc/ssl/cert.pem"],
      },
    },
  })
  const { sandbox } = loadSandboxConfig({ directory: ws.cwd, env })
  const policy = resolveEffectivePolicy({ sandbox, cwd: ws.cwd, env, platform: "linux", prepare: false })
  assert.equal(policy.network.allowOutbound, false)
  assert.deepEqual(policy.network.allowedHosts, ["example.com", "*.github.com", "10.0.0.0/8", "127.0.0.1"])
  assert.deepEqual(policy.network.blockedHosts, ["evil.example.com", "*"])
  assert.ok(policy.network.proxy)
  assert.equal(policy.network.proxy.url, "http://proxy.internal:8080")
  assert.equal(policy.network.proxy.username, "u")
  assert.equal(policy.network.proxy.password, "s3cret")
  assert.equal(policy.network.useLocalProxy, true)
  assert.deepEqual(policy.network.extraCaCertificates, ["/etc/ssl/cert.pem"])
})

testLinux("allowLocalNetwork selects the local filtering proxy and disabling it restores direct MXC egress", () => {
  const ws = setupWorkspace()
  const env = { ...process.env, HOME: ws.home, XDG_CONFIG_HOME: path.join(ws.home, ".config") }

  writeDeviceSandbox(ws, { enabled: true })
  let { sandbox } = loadSandboxConfig({ directory: ws.cwd, env })
  let policy = resolveEffectivePolicy({ sandbox, cwd: ws.cwd, env, platform: "linux", prepare: false })
  assert.equal(policy.network.allowLocalNetwork, true)
  assert.equal(policy.network.useLocalProxy, true)

  writeDeviceSandbox(ws, { enabled: true, userPolicy: { network: { allowLocalNetwork: false } } })
  ;({ sandbox } = loadSandboxConfig({ directory: ws.cwd, env }))
  policy = resolveEffectivePolicy({ sandbox, cwd: ws.cwd, env, platform: "linux", prepare: false })
  assert.equal(policy.network.allowLocalNetwork, false)
  assert.equal(policy.network.useLocalProxy, false)
})

test("validateHostRule accepts hostnames, wildcards, IPs and CIDRs and rejects malformed rules", () => {
  assert.equal(validateHostRule("Example.COM"), "example.com")
  assert.equal(validateHostRule("*.example.com"), "*.example.com")
  assert.equal(validateHostRule("10.0.0.0/8"), "10.0.0.0/8")
  assert.equal(validateHostRule("127.0.0.1"), "127.0.0.1")
  assert.equal(validateHostRule("::1"), "::1")
  assert.equal(validateHostRule("*"), "*")
  assert.throws(() => validateHostRule("*", { allowStar: false }), /bare "\*" is not allowed/)
  assert.throws(() => validateHostRule("https://example.com"), /must not include a URL scheme/)
  assert.throws(() => validateHostRule("example.com:8080"), /must not include a port/)
  assert.throws(() => validateHostRule("example.com/path"), /must not include a path/)
  assert.throws(() => validateHostRule("foo.*.com"), /invalid wildcard/)
  assert.throws(() => validateHostRule("two words"), /invalid host rule/)
})

testLinux("proxy password keychain references are rejected with a clear error", () => {
  const ws = setupWorkspace()
  const env = { ...process.env, HOME: ws.home, XDG_CONFIG_HOME: path.join(ws.home, ".config") }
  writeDeviceSandbox(ws, {
    enabled: true,
    userPolicy: { network: { proxy: { url: "http://proxy:8080", password: "${secret:proxy-password}" } } },
  })
  const { sandbox } = loadSandboxConfig({ directory: ws.cwd, env })
  assert.throws(
    () => resolveEffectivePolicy({ sandbox, cwd: ws.cwd, env, platform: "linux", prepare: false }),
    /OS keychain references/,
  )
})

testLinux("proxy URL with embedded credentials is rejected", () => {
  const ws = setupWorkspace()
  const env = { ...process.env, HOME: ws.home, XDG_CONFIG_HOME: path.join(ws.home, ".config") }
  writeDeviceSandbox(ws, {
    enabled: true,
    userPolicy: { network: { proxy: { url: "http://u:p@proxy:8080" } } },
  })
  const { sandbox } = loadSandboxConfig({ directory: ws.cwd, env })
  assert.throws(
    () => resolveEffectivePolicy({ sandbox, cwd: ws.cwd, env, platform: "linux", prepare: false }),
    /put proxy credentials in proxy\.username\/proxy\.password/,
  )
})

testLinux("working directory and git metadata outside the workspace are not granted", () => {
  const ws = setupWorkspace()
  const env = { ...process.env, HOME: ws.home, XDG_CONFIG_HOME: path.join(ws.home, ".config"), TMPDIR: path.join(ws.root, "tmp") }
  fs.mkdirSync(env.TMPDIR, { recursive: true })
  const sandbox = createDefaultSandboxConfig()
  sandbox.allowDevToolAccess = false
  sandbox.allowTempStorage = false

  // A shell workdir outside the workspace must not become a read/write grant.
  const outsideCwd = resolveEffectivePolicy({ sandbox, cwd: ws.outside, workspace: ws.repo, env, platform: "linux" })
  assert.ok(!outsideCwd.filesystem.readwritePaths.includes(ws.outside))
  assert.ok(outsideCwd.notes.some((note) => note.includes("outside the workspace")))

  // A symlinked workdir inside the workspace that points outside must not grant the target either.
  const escapeLink = path.join(ws.repo, "escape")
  fs.symlinkSync(ws.outside, escapeLink)
  const symlinkedCwd = resolveEffectivePolicy({ sandbox, cwd: escapeLink, workspace: ws.repo, env, platform: "linux" })
  assert.ok(!symlinkedCwd.filesystem.readwritePaths.includes(ws.outside))

  // A repository-controlled `.git` file pointing at an arbitrary host directory must not grant it.
  const evilRepo = path.join(ws.root, "evil-repo")
  fs.mkdirSync(evilRepo, { recursive: true })
  fs.writeFileSync(path.join(evilRepo, ".git"), `gitdir: ${ws.outside}\n`)
  const gitDirEscape = resolveEffectivePolicy({ sandbox, cwd: evilRepo, workspace: evilRepo, env, platform: "linux" })
  assert.ok(!gitDirEscape.filesystem.readwritePaths.includes(ws.outside))
  assert.ok(gitDirEscape.notes.some((note) => note.includes("git metadata")))

  // A repository-controlled core.hooksPath must not add an arbitrary host path as read-only.
  const hooksRepo = path.join(ws.root, "hooks-repo")
  fs.mkdirSync(path.join(hooksRepo, ".git"), { recursive: true })
  fs.writeFileSync(path.join(hooksRepo, ".git", "config"), `[core]\n\thooksPath = ${ws.outside}\n`)
  const hooksEscape = resolveEffectivePolicy({ sandbox, cwd: hooksRepo, workspace: hooksRepo, env, platform: "linux" })
  assert.ok(!hooksEscape.filesystem.readonlyPaths.includes(ws.outside))
  assert.ok(!hooksEscape.filesystem.readwritePaths.includes(ws.outside))

  // A real linked worktree (with a matching back-pointer) is still accepted.
  const main = path.join(ws.root, "main")
  const worktree = path.join(ws.root, "worktree")
  const mainGit = path.join(main, ".git")
  const worktreeGitDir = path.join(mainGit, "worktrees", "wt")
  fs.mkdirSync(worktree, { recursive: true })
  fs.mkdirSync(worktreeGitDir, { recursive: true })
  fs.writeFileSync(path.join(worktree, ".git"), `gitdir: ${worktreeGitDir}\n`)
  fs.writeFileSync(path.join(worktreeGitDir, "gitdir"), `${path.join(worktree, ".git")}\n`)
  fs.writeFileSync(path.join(worktreeGitDir, "commondir"), "../..\n")
  const linked = resolveEffectivePolicy({ sandbox, cwd: worktree, workspace: worktree, env, platform: "linux" })
  assert.ok(linked.filesystem.readwritePaths.includes(worktreeGitDir))
})

testLinux("OpenCode temp directory symlinks are not granted", () => {
  const ws = setupWorkspace()
  const tempRoot = path.join(ws.root, "tmp")
  fs.mkdirSync(tempRoot, { recursive: true })
  fs.symlinkSync(ws.outside, path.join(tempRoot, "opencode"))
  const env = { ...process.env, HOME: ws.home, XDG_CONFIG_HOME: path.join(ws.home, ".config"), TMPDIR: tempRoot }
  const sandbox = createDefaultSandboxConfig()
  sandbox.allowDevToolAccess = false
  sandbox.allowTempStorage = false
  const policy = resolveEffectivePolicy({ sandbox, cwd: ws.repo, workspace: ws.repo, env, platform: "linux" })
  assert.ok(!policy.filesystem.readwritePaths.includes(path.join(tempRoot, "opencode")))
  assert.ok(!policy.filesystem.readwritePaths.includes(ws.outside))
})
