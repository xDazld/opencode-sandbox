/**
 * Model-facing sandbox reminders, mirroring Copilot's approach of telling the
 * model when a failure may have been caused by the active sandbox policy.
 */

export const SANDBOX_ACTIVE_MARKER = "<sandbox is active>"
const SANDBOX_ACTIVE_PREFIX = "<sandbox is active"

export const SANDBOX_SYSTEM_MARKER = "opencode-sandbox: sandbox-active"

const BLOCKED_COMMAND_REMINDER =
  "<sandbox is active and blocked this command. Do not attempt workarounds (alternative paths, retries, fallback tools). " +
  "If this command needs broader access, ask the user to update their sandbox policy, naming the path or host it blocked; " +
  "some blocks (e.g. OS-level object namespaces) cannot be granted by policy at all, and need the sandbox bypassed or turned off. " +
  "If the sandbox caused this and policy allows it, the user could try disabling the sandbox for this session: say so once and stop.>"

const FAILURE_REMINDER =
  "<sandbox is active> this failure may be caused by the active sandbox policy. Do not attempt workarounds. " +
  "If you suspect the sandbox blocked this, ask the user to review their sandbox policy. " +
  "If the sandbox caused it and policy allows it, the user could try disabling the sandbox for this session: say so once and stop. " +
  "Use the sandbox_policy tool to inspect the effective filesystem, network and device-enforcement policy.</sandbox>"

export function blockedCommandReminder() {
  return BLOCKED_COMMAND_REMINDER
}

export function buildFailureReminder() {
  return FAILURE_REMINDER
}

export function buildSystemReminder({ policy } = {}) {
  const enforced = policy?.enforce
    ? "Device policy: sandboxing is enforced and project settings cannot disable it."
    : "Device policy: sandboxing is not locked; project or global settings can change it."
  return [
    SANDBOX_SYSTEM_MARKER,
    "<sandbox is active>",
    "This session's shell commands and local MCP servers run inside the opencode-sandbox OS sandbox powered by Microsoft eXecution Containers (MXC).",
    enforced,
    "Filesystem access is limited to the working directory, temporary storage, developer-tool/cache locations and explicitly granted paths; denied paths, network host rules and device policy restrictions may block operations.",
    "If a command fails with a permission, read-only filesystem, network, TLS, or connection error, do not attempt workarounds (alternative paths, retries, fallback tools). Use the sandbox_policy tool to inspect the effective policy, and ask the user to update the sandbox policy if broader access is needed.",
    "</sandbox>",
  ].join("\n")
}

function resultContentText(result) {
  if (!result) return ""
  if (typeof result.content === "string") return result.content
  if (Array.isArray(result.content)) {
    return result.content
      .map((item) => (item && typeof item === "object" && item.type === "text" ? item.text || "" : ""))
      .join("\n")
  }
  return ""
}

function resultExitCode(result) {
  if (!result) return undefined
  const candidates = [
    result.metadata?.exitCode,
    result.metadata?.exit,
    result.output?.exitCode,
    result.output?.exit,
  ]
  for (const candidate of candidates) {
    if (typeof candidate === "number" && Number.isFinite(candidate)) return candidate
  }
  return undefined
}

/**
 * Decide whether a completed/error tool event deserves a sandbox-failure
 * reminder. Shell commands are checked for a nonzero exit code or common
 * denial fingerprints; thrown tool errors get the reminder too.
 */
export function shouldAppendFailureReminder(event) {
  if (!event) return false
  if (event.status === "error") return true
  if (event.status !== "completed") return false
  if (event.tool !== "shell") return false
  const exitCode = resultExitCode(event.result)
  if (exitCode !== undefined) return exitCode !== 0
  const text = resultContentText(event.result)
  if (/Permission denied|Read-only file system|Operation not permitted|CONNECT tunnel failed|Could not resolve host|Network is unreachable|Connection refused/i.test(text)) {
    return true
  }
  if (/(?:exit code|exited with code)[:\s]+[1-9]\d*|exitCode["']?:\s*[1-9]\d*/i.test(text)) return true
  return false
}

/**
 * Append a reminder to a tool result (or error) exactly once.
 */
export function appendToolResultReminder(event, reminder) {
  if (!event || !reminder) return false
  if (event.status === "completed") {
    const result = event.result
    if (!result || typeof result !== "object") return false
    if (resultContentText(result).includes(SANDBOX_ACTIVE_PREFIX)) return false
    if (typeof result.content === "string") {
      result.content = result.content.length > 0 ? `${result.content.replace(/\s+$/, "")}\n\n${reminder}` : reminder
    } else if (Array.isArray(result.content)) {
      result.content = [...result.content, { type: "text", text: reminder }]
    } else {
      result.content = reminder
    }
    return true
  }
  if (event.status === "error") {
    const error = event.error
    if (!error || typeof error !== "object") return false
    if (typeof error.message === "string" && error.message.includes(SANDBOX_ACTIVE_PREFIX)) return false
    try {
      error.message = error.message ? `${error.message}\n\n${reminder}` : reminder
      return true
    } catch {
      return false
    }
  }
  return false
}
