import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { afterEach, test } from "bun:test"
import {
  GIT_DEV_NULL,
  applyGitConfigEnv,
  prepareGitConfig,
  readHostGitConfigValue,
} from "../src/git-config.ts"

const cleanups: Array<() => void | Promise<void>> = []
afterEach(async () => {
  while (cleanups.length > 0) {
    const cleanup = cleanups.pop()
    if (cleanup) await cleanup()
  }
})

function tempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "opencode-sandbox-gitconfig-"))
  cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }))
  return dir
}

test("prepareGitConfig isolates global config and Git helper/ignore files when auth.git is off", () => {
  const entries: string[] = []
  const plan = prepareGitConfig({
    cwd: "/tmp",
    authGit: false,
    readConfig: ({ key }) => {
      entries.push(key)
      return "should-not-be-read"
    },
  })
  assert.deepEqual(entries, [])
  assert.deepEqual(plan.identity, {})
  assert.equal(plan.env.GIT_CONFIG_GLOBAL, GIT_DEV_NULL)
  assert.deepEqual(plan.entries, [
    { key: "core.excludesFile", value: GIT_DEV_NULL },
    { key: "core.attributesFile", value: GIT_DEV_NULL },
    { key: "credential.helper", value: "" },
  ])
})

test("prepareGitConfig restores host Git config and identity when auth.git is on", () => {
  const values: Record<string, string> = {
    "user.name": "Patrick",
    "user.email": "pcr@doggo.dance",
    "pull.rebase": "false",
    "commit.gpgsign": "true",
  }
  const plan = prepareGitConfig({
    cwd: "/tmp",
    authGit: true,
    readConfig: ({ key }) => values[key],
  })
  assert.deepEqual(plan.identity, { name: "Patrick", email: "pcr@doggo.dance" })
  assert.deepEqual(plan.entries, [
    { key: "core.excludesFile", value: GIT_DEV_NULL },
    { key: "core.attributesFile", value: GIT_DEV_NULL },
    { key: "credential.helper", value: "" },
    { key: "user.name", value: "Patrick" },
    { key: "user.email", value: "pcr@doggo.dance" },
    { key: "pull.rebase", value: "false" },
    { key: "commit.gpgsign", value: "true" },
  ])
})

test("applyGitConfigEnv preserves existing GIT_CONFIG_* entries", () => {
  const env: Record<string, string> = {
    GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: "user.name",
    GIT_CONFIG_VALUE_0: "Existing",
  }
  applyGitConfigEnv(env, [
    { key: "user.name", value: "Restored" },
    { key: "credential.helper", value: "" },
  ])
  assert.equal(env.GIT_CONFIG_COUNT, "3")
  assert.equal(env.GIT_CONFIG_KEY_0, "user.name")
  assert.equal(env.GIT_CONFIG_VALUE_0, "Existing")
  assert.equal(env.GIT_CONFIG_KEY_1, "user.name")
  assert.equal(env.GIT_CONFIG_VALUE_1, "Restored")
  assert.equal(env.GIT_CONFIG_KEY_2, "credential.helper")
  assert.equal(env.GIT_CONFIG_VALUE_2, "")
})

test("readHostGitConfigValue reads global and repo-local host config", () => {
  const root = tempDir()
  const home = path.join(root, "home")
  const repo = path.join(root, "repo")
  fs.mkdirSync(home, { recursive: true })
  fs.mkdirSync(repo, { recursive: true })
  fs.writeFileSync(path.join(home, ".gitconfig"), "[user]\n\tname = Global User\n\temail = global@example.com\n")
  // Ignore any GIT_CONFIG_* values injected by a sandboxed test runner.
  const env: NodeJS.ProcessEnv = { ...process.env, HOME: home }
  for (const key of Object.keys(env)) {
    if (key.startsWith("GIT_CONFIG_")) delete env[key]
  }
  execFileSync("git", ["init", "-q"], { cwd: repo, env })
  assert.equal(readHostGitConfigValue({ cwd: repo, env, key: "user.name" }), "Global User")
  assert.equal(readHostGitConfigValue({ cwd: repo, env, key: "user.email" }), "global@example.com")
  // Missing keys return undefined rather than throwing.
  assert.equal(readHostGitConfigValue({ cwd: repo, env, key: "gpg.program" }), undefined)

  execFileSync("git", ["config", "user.name", "Local User"], { cwd: repo, env })
  execFileSync("git", ["config", "user.email", "local@example.com"], { cwd: repo, env })
  const plan = prepareGitConfig({ cwd: repo, env, authGit: true })
  assert.deepEqual(plan.identity, { name: "Local User", email: "local@example.com" })
})
