#!/usr/bin/env bun
/**
 * Command supervisor that runs inside one long-lived MXC sandbox for an
 * OpenCode session. It listens on a Unix socket that is bind-mounted from the
 * host, runs each requested shell command in the same sandbox/namespaces, and
 * streams stdout/stderr/exit status back to the per-call runner process.
 *
 * Protocol: newline-delimited JSON.
 *   request:  { "type": "exec", "argv": string[], "cwd": string, "timeoutMs": number }
 *   response: { "type": "stdout" | "stderr", "data": "<base64>" }
 *             { "type": "error", "message": string }
 *             { "type": "exit", "code": number, "signal": string | null }
 */

import { spawn, type ChildProcess } from "node:child_process"
import fs from "node:fs"
import net from "node:net"
import os from "node:os"
import path from "node:path"

// BUN_BE_BUN may have launched this supervisor through a compiled Bun host
// (e.g. OpenCode's bundled runtime). Restore the host's original value (or
// remove it) before sandboxed commands are spawned.
const originalBunBeBun = process.env.OPENCODE_SANDBOX_ORIGINAL_BUN_BE_BUN
delete process.env.OPENCODE_SANDBOX_ORIGINAL_BUN_BE_BUN
if (originalBunBeBun === undefined) {
  delete process.env.BUN_BE_BUN
} else {
  try {
    const parsed = JSON.parse(Buffer.from(originalBunBeBun, "base64").toString("utf8"))
    if (typeof parsed === "string") process.env.BUN_BE_BUN = parsed
    else delete process.env.BUN_BE_BUN
  } catch {
    delete process.env.BUN_BE_BUN
  }
}

interface ExecRequest {
  type: "exec"
  argv: string[]
  cwd?: string
  timeoutMs?: number
}

function parseArgs(argv: string[]): { socketPath?: string; cwd: string } {
  let socketPath: string | undefined
  let cwd = process.cwd()
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === "--socket") {
      socketPath = argv[++i]
    } else if (arg === "--cwd") {
      cwd = argv[++i] || cwd
    }
  }
  return { socketPath, cwd }
}

function killTree(pid: number, signal: NodeJS.Signals): void {
  if (process.platform === "win32") {
    try {
      process.kill(pid, signal)
    } catch {
      // ignore
    }
    return
  }
  try {
    process.kill(-pid, signal)
  } catch {
    try {
      process.kill(pid, signal)
    } catch {
      // ignore
    }
  }
}

function send(socket: net.Socket, message: unknown): void {
  if (socket.destroyed || !socket.writable) return
  try {
    socket.write(JSON.stringify(message) + "\n")
  } catch {
    // ignore
  }
}

const { socketPath, cwd: defaultCwd } = parseArgs(process.argv.slice(2))
if (!socketPath) {
  process.stderr.write("opencode-sandbox supervisor: --socket is required\n")
  process.exit(2)
}

const runDir = path.dirname(socketPath)
const readyPath = path.join(runDir, "ready")
try {
  fs.mkdirSync(runDir, { recursive: true })
  if (fs.existsSync(socketPath)) fs.unlinkSync(socketPath)
} catch {
  // listen will report the error below
}

const activePids = new Set<number>()

const server = net.createServer((socket) => {
  let buffer = ""
  let request: ExecRequest | undefined
  let child: ChildProcess | undefined
  let finished = false
  let timeoutTimer: NodeJS.Timeout | undefined

  const finish = (message: unknown) => {
    if (finished) return
    finished = true
    if (timeoutTimer) clearTimeout(timeoutTimer)
    if (child?.pid && child.exitCode !== null) activePids.delete(child.pid)
    send(socket, message)
    try {
      socket.end()
    } catch {
      // ignore
    }
  }

  const killChild = (signal: NodeJS.Signals) => {
    if (!child?.pid) return
    killTree(child.pid, signal)
  }

  socket.on("error", () => {})
  socket.on("close", () => {
    if (finished) return
    finished = true
    if (timeoutTimer) clearTimeout(timeoutTimer)
    // Client went away (cancel/timeout/runner killed): stop the direct child
    // tree. Background processes started by the shell itself are not part of it.
    killChild("SIGKILL")
    if (child?.pid && child.exitCode !== null) activePids.delete(child.pid)
  })

  socket.on("data", (chunk) => {
    if (request || finished) return
    buffer += chunk.toString("utf8")
    const newline = buffer.indexOf("\n")
    if (newline === -1) return
    const line = buffer.slice(0, newline)
    buffer = buffer.slice(newline + 1)
    try {
      request = JSON.parse(line) as ExecRequest
    } catch {
      send(socket, { type: "error", message: "invalid request JSON" })
      finish({ type: "exit", code: 125, signal: null })
      return
    }
    if (!request || request.type !== "exec" || !Array.isArray(request.argv) || request.argv.length === 0) {
      send(socket, { type: "error", message: "invalid exec request" })
      finish({ type: "exit", code: 125, signal: null })
      return
    }

    const argv = request.argv.map((part) => String(part))
    const cwd = typeof request.cwd === "string" && request.cwd.length > 0 ? request.cwd : defaultCwd
    const timeoutMs = typeof request.timeoutMs === "number" && Number.isFinite(request.timeoutMs) ? request.timeoutMs : 0

    try {
      child = spawn(argv[0]!, argv.slice(1), {
        cwd,
        env: process.env,
        stdio: ["ignore", "pipe", "pipe"],
        detached: process.platform !== "win32",
      })
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      send(socket, { type: "error", message })
      finish({ type: "exit", code: 125, signal: null })
      return
    }

    if (child.pid) activePids.add(child.pid)
    child.stdout?.on("data", (data: Buffer) => {
      send(socket, { type: "stdout", data: data.toString("base64") })
    })
    child.stderr?.on("data", (data: Buffer) => {
      send(socket, { type: "stderr", data: data.toString("base64") })
    })
    child.on("error", (error) => {
      send(socket, { type: "error", message: error.message })
    })
    child.on("close", (code, signal) => {
      if (child?.pid) activePids.delete(child.pid)
      let normalized = code
      if (normalized === null) {
        const number = signal ? os.constants.signals[signal] : undefined
        normalized = typeof number === "number" ? 128 + number : 125
      }
      finish({ type: "exit", code: normalized, signal: signal ?? null })
    })

    if (timeoutMs > 0) {
      timeoutTimer = setTimeout(() => {
        send(socket, {
          type: "stderr",
          data: Buffer.from(`opencode-sandbox: command timed out after ${timeoutMs}ms\n`).toString("base64"),
        })
        killChild("SIGKILL")
      }, timeoutMs)
    }
  })
})

server.on("error", (error) => {
  process.stderr.write(`opencode-sandbox supervisor error: ${error.message}\n`)
  process.exit(1)
})

server.listen(socketPath, () => {
  try {
    fs.writeFileSync(readyPath, `${process.pid}\n`, { mode: 0o600 })
  } catch {
    // readiness polling also checks the socket
  }
})

function shutdown(): void {
  for (const pid of activePids) killTree(pid, "SIGKILL")
  activePids.clear()
  try {
    server.close()
  } catch {
    // ignore
  }
  process.exit(0)
}

process.on("SIGTERM", shutdown)
process.on("SIGINT", shutdown)
process.on("SIGHUP", shutdown)
