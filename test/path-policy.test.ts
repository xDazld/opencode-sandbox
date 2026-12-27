import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { afterEach, test } from "bun:test"
import { checkPathAccess, enforceToolPaths, extractToolPaths } from "../src/path-policy.ts"

const cleanups: Array<() => void | Promise<void>> = []
afterEach(async () => {
  while (cleanups.length > 0) {
    const cleanup = cleanups.pop()
    if (cleanup) await cleanup()
  }
})

function makePolicy(work: string) {
  return {
    cwd: work,
    filesystem: {
      readwritePaths: [work],
      readonlyPaths: [path.join(work, "config")],
      deniedPaths: [path.join(work, "secrets")],
    },
  }
}

test("checkPathAccess implements most-specific grant, denied precedence, system read-only and default deny", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-sandbox-paths-"))
  cleanups.push(() => fs.rmSync(root, { recursive: true, force: true }))
  const work = path.join(root, "work")
  fs.mkdirSync(path.join(work, "config"), { recursive: true })
  fs.mkdirSync(path.join(work, "secrets"), { recursive: true })
  fs.writeFileSync(path.join(work, "file.txt"), "ok")
  fs.writeFileSync(path.join(work, "config", "settings.json"), "{}")
  fs.writeFileSync(path.join(work, "secrets", "token.txt"), "secret")
  const outside = path.join(root, "outside")
  fs.mkdirSync(outside, { recursive: true })
  fs.writeFileSync(path.join(outside, "secret.txt"), "secret")
  fs.symlinkSync(path.join(outside, "secret.txt"), path.join(work, "escape-link"))
  const policy = makePolicy(work)
  const opts = { cwd: work, platform: "linux" as const, env: process.env }

  assert.equal(checkPathAccess(policy, "file.txt", "read", opts).allowed, true)
  assert.equal(checkPathAccess(policy, path.join(work, "file.txt"), "write", opts).allowed, true)
  assert.equal(checkPathAccess(policy, path.join(work, "config", "settings.json"), "read", opts).allowed, true)
  const readOnly = checkPathAccess(policy, path.join(work, "config", "settings.json"), "write", opts)
  assert.equal(readOnly.allowed, false)
  assert.match(readOnly.reason ?? "", /read-only/)
  const denied = checkPathAccess(policy, path.join(work, "secrets", "token.txt"), "read", opts)
  assert.equal(denied.allowed, false)
  assert.match(denied.reason ?? "", /denied/)

  assert.equal(checkPathAccess(policy, "/etc/hosts", "read", opts).allowed, true)
  assert.equal(checkPathAccess(policy, "/etc/hosts", "write", opts).allowed, false)
  assert.equal(checkPathAccess(policy, "/home/someone/private.txt", "read", opts).allowed, false)
  assert.equal(checkPathAccess(policy, path.join(work, "..", "outside", "secret.txt"), "read", opts).allowed, false)

  // Symlink inside the workspace pointing outside must be evaluated at its target.
  assert.equal(checkPathAccess(policy, path.join(work, "escape-link"), "read", opts).allowed, false)
})

test("checkPathAccess handles read-only overrides of a parent readwrite grant", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-sandbox-paths-"))
  cleanups.push(() => fs.rmSync(root, { recursive: true, force: true }))
  const work = path.join(root, "work")
  fs.mkdirSync(path.join(work, "keys"), { recursive: true })
  fs.writeFileSync(path.join(work, "keys", "id_rsa"), "key")
  const policy = makePolicy(work)
  policy.filesystem.readonlyPaths.push(path.join(work, "keys"))
  const opts = { cwd: work, platform: "linux" as const, env: process.env }
  assert.equal(checkPathAccess(policy, path.join(work, "keys", "id_rsa"), "read", opts).allowed, true)
  assert.equal(checkPathAccess(policy, path.join(work, "keys", "id_rsa"), "write", opts).allowed, false)
  assert.equal(checkPathAccess(policy, path.join(work, "other.txt"), "write", opts).allowed, true)
})

test("extractToolPaths understands read/write/edit/patch/glob/grep inputs", () => {
  assert.deepEqual(extractToolPaths("read", { filePath: "/a/b.txt" }), [{ path: "/a/b.txt", access: "read" }])
  assert.deepEqual(extractToolPaths("write", { filePath: "out.txt", content: "x" }), [{ path: "out.txt", access: "write" }])
  assert.deepEqual(extractToolPaths("edit", { filePath: "a.txt", oldString: "a", newString: "b" }), [
    { path: "a.txt", access: "write" },
  ])
  assert.deepEqual(extractToolPaths("glob", { pattern: "**/*.js" }), [])
  assert.deepEqual(extractToolPaths("glob", { pattern: "**/*.js" }, { cwd: "/work" }), [
    { path: "/work", access: "read" },
  ])
  assert.deepEqual(extractToolPaths("glob", { pattern: "**/*.js", path: "/elsewhere" }), [
    { path: "/elsewhere", access: "read" },
  ])
  assert.deepEqual(extractToolPaths("grep", { pattern: "x", path: "/etc" }), [{ path: "/etc", access: "read" }])
  const patch = extractToolPaths("patch", {
    patchText: "*** Begin Patch\n*** Update File: src/a.txt\n@@\n-a\n+b\n*** Add File: src/new.txt\n+hi\n*** End Patch",
  })
  assert.deepEqual(patch, [
    { path: "src/a.txt", access: "write" },
    { path: "src/new.txt", access: "write" },
  ])
})

test("enforceToolPaths throws a useful error for violations", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-sandbox-paths-"))
  cleanups.push(() => fs.rmSync(root, { recursive: true, force: true }))
  const work = path.join(root, "work")
  fs.mkdirSync(path.join(work, "secrets"), { recursive: true })
  const policy = makePolicy(work)
  const opts = { cwd: work, platform: "linux" as const, env: process.env }
  assert.doesNotThrow(() => enforceToolPaths(policy, "write", { filePath: "ok.txt", content: "x" }, opts))
  assert.throws(
    () => enforceToolPaths(policy, "read", { filePath: path.join(work, "secrets", "token.txt") }, opts),
    (error: unknown) => {
      assert.ok(error instanceof Error)
      assert.match(error.message, /read of ".*secrets\/token\.txt" is blocked by the sandbox policy/)
      assert.match(error.message, /<sandbox is active and blocked this command/)
      return true
    },
  )
  assert.throws(
    () => enforceToolPaths(policy, "write", { filePath: path.join(work, "config", "settings.json") }, opts),
    /read-only in sandbox policy/,
  )
})

test("checkPathAccess resolves dangling symlinks and does not expose host /proc or tie-grant read-write", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-sandbox-paths-"))
  cleanups.push(() => fs.rmSync(root, { recursive: true, force: true }))
  const work = path.join(root, "work")
  const outside = path.join(root, "outside")
  fs.mkdirSync(work, { recursive: true })
  fs.mkdirSync(outside, { recursive: true })
  fs.symlinkSync(path.join(outside, "new-file.txt"), path.join(work, "dangling"))
  fs.symlinkSync(outside, path.join(work, "outside-dir"))
  const policy = {
    cwd: work,
    filesystem: { readwritePaths: [work], readonlyPaths: [work], deniedPaths: [] },
  }
  const opts = { cwd: work, platform: "linux" as const, env: process.env }

  assert.equal(checkPathAccess(policy, path.join(work, "dangling"), "write", opts).allowed, false)
  assert.equal(checkPathAccess(policy, path.join(work, "outside-dir", "new-file.txt"), "write", opts).allowed, false)
  assert.equal(checkPathAccess(policy, path.join(work, "file.txt"), "write", opts).allowed, false)
  assert.equal(checkPathAccess(policy, "/proc/self/environ", "read", opts).allowed, false)
  assert.equal(checkPathAccess(policy, "/dev/fd/0", "read", opts).allowed, false)
})

test("checkPathAccess handles OpenCode machine prefixes and refuses remote machines", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-sandbox-paths-"))
  cleanups.push(() => fs.rmSync(root, { recursive: true, force: true }))
  const work = path.join(root, "work")
  const outside = path.join(root, "outside")
  fs.mkdirSync(work, { recursive: true })
  fs.mkdirSync(outside, { recursive: true })
  fs.writeFileSync(path.join(outside, "secret.txt"), "secret")
  const policy = makePolicy(work)
  const opts = { cwd: work, platform: "linux" as const, env: process.env }

  assert.equal(checkPathAccess(policy, `local:${outside}/secret.txt`, "read", opts).allowed, false)
  assert.equal(checkPathAccess(policy, `local:${path.join(work, "ok.txt")}`, "read", opts).allowed, true)
  const remote = checkPathAccess(policy, "gpu:/etc/passwd", "read", opts)
  assert.equal(remote.allowed, false)
  assert.match(remote.reason ?? "", /another machine/)
})

test("extractToolPaths handles leading whitespace in patch headers and filePaths arrays", () => {
  assert.deepEqual(
    extractToolPaths("patch", {
      patchText: "*** Begin Patch\n  *** Add File: /etc/evil\n+x\n\t*** Update File: /etc/other\n@@\n-a\n+b\n*** End Patch",
    }),
    [
      { path: "/etc/evil", access: "write" },
      { path: "/etc/other", access: "write" },
    ],
  )
  assert.deepEqual(extractToolPaths("read", { filePaths: ["/etc/passwd", "/etc/hosts"] }), [
    { path: "/etc/passwd", access: "read" },
    { path: "/etc/hosts", access: "read" },
  ])
})

test("enforceToolPaths rejects glob traversal and symlinked prefixes outside the grant", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-sandbox-paths-"))
  cleanups.push(() => fs.rmSync(root, { recursive: true, force: true }))
  const work = path.join(root, "work")
  const outside = path.join(root, "outside")
  fs.mkdirSync(work, { recursive: true })
  fs.mkdirSync(outside, { recursive: true })
  fs.writeFileSync(path.join(outside, "secret.txt"), "secret")
  fs.symlinkSync(outside, path.join(work, "link"))
  const policy = makePolicy(work)
  const opts = { cwd: work, platform: "linux" as const, env: process.env }

  assert.throws(() => enforceToolPaths(policy, "glob", { pattern: "../*" }, opts), /escapes the granted paths/)
  assert.throws(() => enforceToolPaths(policy, "glob", { pattern: "/etc/*" }, opts), /escapes the granted paths/)
  assert.throws(() => enforceToolPaths(policy, "glob", { pattern: "link/*" }, opts), /blocked by the sandbox policy/)
  assert.doesNotThrow(() => enforceToolPaths(policy, "glob", { pattern: "**/*.ts" }, opts))
})
