import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import test from "node:test"
import { loadSandboxConfig } from "../src/config.js"
import {
  MXC_POLICY_VERSION,
  findGitRepo,
  formatPolicyReport,
  resolveEffectivePolicy,
  validateHostRule,
} from "../src/policy.js"

function setupWorkspace(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-sandbox-policy-"))
  t.after(() => fs.rmSync(root, { recursive: true, force: true }))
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

const linux = process.platform === "linux"

test("findGitRepo finds .git directories and gitdir files", (t) => {
  const ws = setupWorkspace(t)
  assert.deepEqual(findGitRepo(ws.cwd), { repoRoot: ws.repo, gitDir: path.join(ws.repo, ".git") })

  const worktree = path.join(ws.root, "worktree")
  fs.mkdirSync(worktree, { recursive: true })
  fs.writeFileSync(path.join(worktree, ".git"), `gitdir: ${path.join(ws.repo, ".git")}\n`)
  assert.deepEqual(findGitRepo(worktree), { repoRoot: worktree, gitDir: path.join(ws.repo, ".git") })
})

test("resolveEffectivePolicy mirrors Copilot's default filesystem grants", { skip: !linux }, (t) => {
  const ws = setupWorkspace(t)
  const env = {
    ...process.env,
    HOME: ws.home,
    PATH: `${ws.bin}${path.delimiter}${process.env.PATH}`,
    JAVA_HOME: ws.jdk,
    TMPDIR: path.join(ws.root, "tmp"),
  }
  fs.mkdirSync(env.TMPDIR, { recursive: true })
  const { sandbox } = loadSandboxConfig({
    options: {
      sandbox: {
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
      },
    },
    directory: ws.cwd,
    env,
  })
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

  // Network defaults.
  assert.equal(policy.network.allowOutbound, true)
  assert.equal(policy.network.allowLocalNetwork, true)
  assert.equal(policy.network.useLocalProxy, false)

  const report = formatPolicyReport(policy)
  assert.match(report, /Filesystem:/)
  assert.match(report, /Read\/write:/)
  assert.match(report, /Network:/)
  assert.match(report, /allowOutbound: true/)
  assert.match(report, /Enforced by device policy: no/)

  const enforcedPolicy = { ...policy, enforce: true }
  assert.match(formatPolicyReport(enforcedPolicy), /Enforced by device policy: yes \(project settings cannot disable sandboxing\)/)
})

test("repository root is read/write when it is the working directory", { skip: !linux }, (t) => {
  const ws = setupWorkspace(t)
  const env = { ...process.env, HOME: ws.home }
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

test("allowDevToolAccess / addCurrentWorkingDirectory / allowTempStorage toggles remove automatic grants", { skip: !linux }, (t) => {
  const ws = setupWorkspace(t)
  const env = {
    ...process.env,
    HOME: ws.home,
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

test("denied paths with unset environment variables fail closed", { skip: !linux }, (t) => {
  const ws = setupWorkspace(t)
  const env = { ...process.env, HOME: ws.home, UNSET_SECRET_PATH: "" }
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

test("user policy network proxy and host rules are resolved", { skip: !linux }, (t) => {
  const ws = setupWorkspace(t)
  const env = { ...process.env, HOME: ws.home, PROXY_PASSWORD: "s3cret" }
  const { sandbox } = loadSandboxConfig({
    options: {
      sandbox: {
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
      },
    },
    directory: ws.cwd,
    env,
  })
  const policy = resolveEffectivePolicy({ sandbox, cwd: ws.cwd, env, platform: "linux", prepare: false })
  assert.equal(policy.network.allowOutbound, false)
  assert.deepEqual(policy.network.allowedHosts, ["example.com", "*.github.com", "10.0.0.0/8", "127.0.0.1"])
  assert.deepEqual(policy.network.blockedHosts, ["evil.example.com", "*"])
  assert.equal(policy.network.proxy.url, "http://proxy.internal:8080")
  assert.equal(policy.network.proxy.username, "u")
  assert.equal(policy.network.proxy.password, "s3cret")
  assert.equal(policy.network.useLocalProxy, true)
  assert.deepEqual(policy.network.extraCaCertificates, ["/etc/ssl/cert.pem"])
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

test("proxy password keychain references are rejected with a clear error", { skip: !linux }, (t) => {
  const ws = setupWorkspace(t)
  const env = { ...process.env, HOME: ws.home }
  const { sandbox } = loadSandboxConfig({
    options: {
      sandbox: {
        enabled: true,
        userPolicy: { network: { proxy: { url: "http://proxy:8080", password: "${secret:proxy-password}" } } },
      },
    },
    directory: ws.cwd,
    env,
  })
  assert.throws(
    () => resolveEffectivePolicy({ sandbox, cwd: ws.cwd, env, platform: "linux", prepare: false }),
    /OS keychain references/,
  )
})

test("proxy URL with embedded credentials is rejected", { skip: !linux }, (t) => {
  const ws = setupWorkspace(t)
  const env = { ...process.env, HOME: ws.home }
  const { sandbox } = loadSandboxConfig({
    options: { sandbox: { enabled: true, userPolicy: { network: { proxy: { url: "http://u:p@proxy:8080" } } } } },
    directory: ws.cwd,
    env,
  })
  assert.throws(
    () => resolveEffectivePolicy({ sandbox, cwd: ws.cwd, env, platform: "linux", prepare: false }),
    /put proxy credentials in proxy\.username\/proxy\.password/,
  )
})
