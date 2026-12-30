/**
 * Host-side manager for one long-lived MXC sandbox per OpenCode session.
 *
 * Each session gets a detached host runner (`src/runner.ts --session-host`)
 * that starts one MXC sandbox containing `src/sandbox-supervisor.ts`. Per-call
 * shell runners connect to the supervisor's Unix socket, so all shell tool
 * calls in the same session share the same namespaces, ephemeral filesystem,
 * network namespace and background processes.
 *
 * The sandbox is restarted if the resolved policy changes and is torn down
 * when the plugin is disposed.
 */

import { spawn, type ChildProcess } from "node:child_process"
import crypto from "node:crypto"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { fileURLToPath } from "node:url"
import type { EffectivePolicy } from "./types.ts"

export interface SessionSandboxManagerOptions {
  runnerPath: string
  debug?: boolean
  tempRoot?: string
  spawnProcess?: typeof spawn
}

export interface SessionSandboxHandle {
  sessionID: string
  socketPath: string
  directory: string
}

export interface EnsureSessionSandboxInput {
  sessionID: string
  policy: EffectivePolicy
  env: NodeJS.ProcessEnv
  cwd: string
  bunExecutable: string
}

interface SessionRecord {
  sessionID: string
  key: string
  rootDir: string
  runDir: string
  socketPath: string
  readyPath: string
  policyHash: string
  child: ChildProcess
  exited: boolean
  stderr: string
}

const READY_TIMEOUT_MS = 15_000
const READY_POLL_MS = 25

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function readSupervisorSource(): string {
  const file = fileURLToPath(new URL("./sandbox-supervisor.ts", import.meta.url))
  return fs.readFileSync(file, "utf8")
}

export class SessionSandboxManager {
  private readonly runnerPath: string
  private readonly debug: boolean
  private readonly tempRoot: string
  private readonly spawnProcess: typeof spawn
  private readonly sessions = new Map<string, SessionRecord>()
  private readonly starting = new Map<string, Promise<SessionRecord>>()

  constructor(options: SessionSandboxManagerOptions) {
    this.runnerPath = options.runnerPath
    this.debug = options.debug === true
    const home = process.env.HOME || os.homedir()
    const dataHome = process.env.XDG_DATA_HOME || path.join(home, ".local", "share")
    this.tempRoot = options.tempRoot ?? path.join(dataHome, "opencode", "sandbox-sessions")
    this.spawnProcess = options.spawnProcess ?? spawn
  }

  private sessionKey(sessionID: string): string {
    return crypto.createHash("sha256").update(sessionID).digest("hex").slice(0, 16)
  }

  async ensure(input: EnsureSessionSandboxInput): Promise<SessionSandboxHandle> {
    const { sessionID, policy } = input
    const policyHash = crypto.createHash("sha256").update(JSON.stringify(policy)).digest("hex")
    const existing = this.sessions.get(sessionID)
    if (existing && !existing.exited && existing.policyHash === policyHash) {
      return { sessionID, socketPath: existing.socketPath, directory: existing.rootDir }
    }

    const pending = this.starting.get(sessionID)
    if (pending) {
      const record = await pending
      return { sessionID, socketPath: record.socketPath, directory: record.rootDir }
    }

    const startPromise = this.start({ ...input, policyHash })
    this.starting.set(sessionID, startPromise)
    try {
      const record = await startPromise
      return { sessionID, socketPath: record.socketPath, directory: record.rootDir }
    } finally {
      if (this.starting.get(sessionID) === startPromise) this.starting.delete(sessionID)
    }
  }

  private async start(input: EnsureSessionSandboxInput & { policyHash: string }): Promise<SessionRecord> {
    const { sessionID, policy, env, cwd, bunExecutable, policyHash } = input
    const previous = this.sessions.get(sessionID)
    if (previous) await this.stop(previous)

    const key = this.sessionKey(sessionID)
    const rootDir = path.join(this.tempRoot, key)
    const runDir = path.join(rootDir, "run")
    const socketPath = path.join(runDir, "sandbox.sock")
    const readyPath = path.join(runDir, "ready")
    const supervisorPath = path.join(rootDir, "supervisor.ts")

    fs.mkdirSync(this.tempRoot, { recursive: true, mode: 0o700 })
    try {
      fs.chmodSync(this.tempRoot, 0o700)
    } catch {
      // ignore
    }
    fs.rmSync(rootDir, { recursive: true, force: true })
    fs.mkdirSync(runDir, { recursive: true, mode: 0o700 })
    try {
      fs.chmodSync(rootDir, 0o700)
      fs.chmodSync(runDir, 0o700)
    } catch {
      // ignore
    }
    fs.writeFileSync(supervisorPath, readSupervisorSource(), { mode: 0o600 })

    const childEnv: Record<string, string> = {}
    for (const [key, value] of Object.entries(env)) {
      if (value === undefined) continue
      if (key.startsWith("OPENCODE_SANDBOX_") && key !== "OPENCODE_SANDBOX_ORIGINAL_BUN_BE_BUN") continue
      childEnv[key] = value
    }
    Object.assign(childEnv, {
      // Compiled Bun hosts (OpenCode) need this to act as the Bun CLI.
      BUN_BE_BUN: "1",
      OPENCODE_SANDBOX_ORIGINAL_BUN_BE_BUN:
        env.OPENCODE_SANDBOX_ORIGINAL_BUN_BE_BUN ?? Buffer.from(JSON.stringify(env.BUN_BE_BUN ?? null)).toString("base64"),
      OPENCODE_SANDBOX_POLICY: Buffer.from(JSON.stringify(policy)).toString("base64"),
      OPENCODE_SANDBOX_CWD: cwd,
      OPENCODE_SANDBOX_MODE: "session-host",
      OPENCODE_SANDBOX_SESSION_SOCKET: socketPath,
      OPENCODE_SANDBOX_SESSION_SUPERVISOR: supervisorPath,
      OPENCODE_SANDBOX_SESSION_ROOT: rootDir,
      OPENCODE_SANDBOX_SESSION_RUN_DIR: runDir,
      OPENCODE_SANDBOX_BUN: bunExecutable,
      OPENCODE_SANDBOX_PARENT_PID: String(process.pid),
      ...(this.debug ? { OPENCODE_SANDBOX_DEBUG: "1" } : {}),
    })

    const child = this.spawnProcess(bunExecutable, [this.runnerPath, "--session-host"], {
      cwd,
      env: childEnv,
      stdio: ["ignore", "ignore", "pipe"],
      detached: process.platform !== "win32",
    })

    const record: SessionRecord = {
      sessionID,
      key,
      rootDir,
      runDir,
      socketPath,
      readyPath,
      policyHash,
      child,
      exited: false,
      stderr: "",
    }

    child.stderr?.on("data", (chunk: Buffer | string) => {
      record.stderr = (record.stderr + chunk.toString()).slice(-8192)
    })
    child.on("error", (error) => {
      record.exited = true
      record.stderr = (record.stderr + `\n${error.message}`).slice(-8192)
    })
    child.on("exit", () => {
      record.exited = true
      if (this.sessions.get(sessionID) === record) this.sessions.delete(sessionID)
    })

    const deadline = Date.now() + READY_TIMEOUT_MS
    while (Date.now() < deadline) {
      if (record.exited || child.exitCode !== null || child.signalCode !== null) {
        await this.stop(record)
        throw new Error(
          `session sandbox host exited before becoming ready${record.stderr.trim() ? `: ${record.stderr.trim()}` : ""}`,
        )
      }
      if (fs.existsSync(readyPath) && fs.existsSync(socketPath)) {
        this.sessions.set(sessionID, record)
        try {
          child.unref()
        } catch {
          // ignore
        }
        return record
      }
      await sleep(READY_POLL_MS)
    }

    await this.stop(record)
    throw new Error(
      `session sandbox did not become ready within ${READY_TIMEOUT_MS}ms${record.stderr.trim() ? `: ${record.stderr.trim()}` : ""}`,
    )
  }

  private async stop(record: SessionRecord): Promise<void> {
    record.exited = true
    if (this.sessions.get(record.sessionID) === record) this.sessions.delete(record.sessionID)
    const child = record.child
    const pid = child.pid
    if (pid !== undefined && child.exitCode === null && child.signalCode === null) {
      try {
        if (process.platform !== "win32") process.kill(-pid, "SIGTERM")
        else child.kill("SIGTERM")
      } catch {
        try {
          child.kill("SIGTERM")
        } catch {
          // ignore
        }
      }
      await Promise.race([
        new Promise<void>((resolve) => {
          if (child.exitCode !== null || child.signalCode !== null) resolve()
          else child.once("exit", () => resolve())
        }),
        sleep(1000),
      ])
      if (child.exitCode === null && child.signalCode === null) {
        try {
          if (process.platform !== "win32") process.kill(-pid, "SIGKILL")
          else child.kill("SIGKILL")
        } catch {
          try {
            child.kill("SIGKILL")
          } catch {
            // ignore
          }
        }
      }
    }
    try {
      fs.rmSync(record.rootDir, { recursive: true, force: true })
    } catch {
      // ignore
    }
  }

  async dispose(): Promise<void> {
    const records = [...this.sessions.values(), ...this.starting.values()]
    this.sessions.clear()
    for (const item of records) {
      try {
        const record = await item
        await this.stop(record)
      } catch {
        // ignore failed starts
      }
    }
    try {
      fs.rmdirSync(this.tempRoot)
    } catch {
      // ignore (not empty or already removed)
    }
  }
}
