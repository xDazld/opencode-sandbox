/**
 * Model-facing sandbox reminders, matching Copilot's denial fingerprints and
 * guidance text.
 */

export const SANDBOX_ACTIVE_MARKER = "<sandbox is active>"
const SANDBOX_ACTIVE_PREFIX = "<sandbox is active"

export const SANDBOX_SYSTEM_MARKER = "opencode-sandbox: sandbox-active"

export type FailureKind = "network-host" | "network" | "denied" | "suspected" | "no-fingerprint"

export interface SandboxFailureClassification {
  kind: FailureKind
  host?: string
  exitCode?: number
}

export interface ShellToolEventLike {
  tool?: string
  status?: string
  input?: unknown
  result?: {
    content?: string | Array<{ type?: string; text?: string }>
    metadata?: Record<string, any>
    output?: Record<string, any>
    [key: string]: any
  } | null
  error?: { message?: string; [key: string]: any } | null
  [key: string]: any
}

export const BLOCKED_COMMAND_REMINDER =
  "<sandbox is active and blocked this command. Do not attempt workarounds (alternative paths, retries, fallback tools). " +
  "If this command needs broader access, ask the user to update their sandbox policy, naming the path or host it blocked; " +
  "some blocks (e.g., OS-level object namespaces) cannot be granted by policy at all, and need the sandbox bypassed or turned off. " +
  "If the sandbox caused this and policy allows it, the user could try disabling the sandbox for this session: say so once and stop.>"

export const NETWORK_BLOCKED_REMINDER =
  "<sandbox is active and blocked this command's network access. Do not attempt workarounds. " +
  "If this command needs outbound access, ask the user to allow it in their sandbox policy, naming the host it blocked; " +
  "for a blocked loopback or local address, ask the user to enable local network access or to review the allowed and blocked host rules; " +
  "if policy permits the destination but the Windows host-loopback capability is unsupported, update Windows to a supported version; " +
  "on Windows with host rules or a proxy, direct connections are allowed only to the sandbox proxy even with local network access on, " +
  "so a listener this command started cannot be reached; that needs the sandbox bypassed or turned off; " +
  "a refusal no policy edit can lift needs the sandbox bypassed or turned off.>"

export const SUSPECTED_FAILURE_REMINDER =
  "<sandbox is active> this failure may be caused by the active sandbox policy. Do not attempt workarounds. " +
  "If you suspect the sandbox blocked this, ask the user to review their sandbox policy. " +
  "If the sandbox caused it and policy allows it, the user could try disabling the sandbox for this session: say so once and stop.>"

export const NO_FINGERPRINT_REMINDER =
  "<sandbox is active and this command failed without a recognised denial fingerprint, so the failure may or may not be policy-related. " +
  "Do not retry or attempt workarounds. If the failure is unexpected, ask the user to review their sandbox policy.>"

export function blockedCommandReminder(): string {
  return BLOCKED_COMMAND_REMINDER
}

export function networkBlockedReminder(host?: string): string {
  if (!host) return NETWORK_BLOCKED_REMINDER
  return (
    `<sandbox is active and blocked outbound access to ${host}. Do not attempt workarounds. ` +
    `If this command needs outbound access, ask the user to allow ${host} in their sandbox network policy ` +
    "(or their administrator, if network access is managed); for a blocked loopback or local address, " +
    "ask the user to enable local network access or to review the allowed and blocked host rules; " +
    "if policy permits the destination but the Windows host-loopback capability is unsupported, update Windows to a supported version; " +
    "on Windows with host rules or a proxy, direct connections are allowed only to the sandbox proxy even with local network access on, " +
    "so a listener this command started cannot be reached; that needs the sandbox bypassed or turned off; " +
    "a refusal no policy edit can lift needs the sandbox bypassed or turned off.>"
  )
}

export function buildSystemReminder(): string {
  return [
    SANDBOX_SYSTEM_MARKER,
    "<sandbox is active>",
    "This session's shell commands and local MCP servers run inside the opencode-sandbox OS sandbox powered by Microsoft eXecution Containers (MXC).",
    "Project and workspace settings can only make the sandbox more restrictive; they cannot disable or loosen device settings.",
    "Filesystem access is limited to the working directory, temporary storage, developer-tool/cache locations and explicitly granted paths; denied paths, network host rules and device policy restrictions may block operations.",
    "If a command fails with a permission, read-only filesystem, network, TLS, or connection error, do not attempt workarounds (alternative paths, retries, fallback tools). Use the sandbox_policy tool to inspect the effective policy, and ask the user to update the sandbox policy if broader access is needed.",
    "</sandbox>",
  ].join("\n")
}

function resultContentText(result: ShellToolEventLike["result"]): string {
  if (!result) return ""
  if (typeof result.content === "string") return result.content
  if (Array.isArray(result.content)) {
    return result.content
      .map((item) => (item && typeof item === "object" && item.type === "text" ? item.text || "" : ""))
      .join("\n")
  }
  return ""
}

function resultExitCode(result: ShellToolEventLike["result"]): number | undefined {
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

const NETWORK_HOST_PATTERNS = [
  /Sandbox proxy blocked connection to ([^\s:]+)/i,
  /blocked outbound access to ([^\s,:;]+)/i,
  /blocked (?:network )?access to ([^\s,:;]+)/i,
]

const NETWORK_BLOCK_PATTERNS = [
  /Sandbox proxy blocked connection/i,
  /Sandbox proxy could not connect/i,
  /destination is not covered by allowedHosts/i,
  /blocked by blockedHosts rule/i,
  /blocked outbound access to/i,
  /blocked (?:network )?access to/i,
  /outbound network access is disabled/i,
  /local network \/ loopback access is disabled/i,
  /allowOutbound: false/i,
  /allowLocalNetwork: false/i,
  /CONNECT tunnel failed, response 403/i,
  /sandbox proxy/i,
]

const DENIAL_PATTERNS = [
  /Permission denied/i,
  /Read-only file system/i,
  /Operation not permitted/i,
  /\bEACCES\b/i,
  /\bEPERM\b/i,
  /Access is denied/i,
  /blocked by the sandbox policy/i,
  /covered by a denied path/i,
  /outside the sandbox policy/i,
  /not granted read-write/i,
  /sandbox (?:blocked|denied)/i,
]

const AMBIGUOUS_PATTERNS = [
  /No such file or directory/i,
  /could not resolve host/i,
  /Network is unreachable/i,
  /Connection refused/i,
  /Temporary failure in name resolution/i,
  /\bENOENT\b/,
  /\bENETUNREACH\b/,
  /\bECONNREFUSED\b/,
  /certificate verify failed/i,
  /unable to get local issuer certificate/i,
  /SSL_connect|SSL_ERROR/i,
]

function extractNetworkHost(text: string): string | undefined {
  for (const pattern of NETWORK_HOST_PATTERNS) {
    const match = pattern.exec(text)
    if (match && match[1]) {
      const host = match[1].replace(/\[|\]/g, "").replace(/[.,;:]+$/, "")
      if (host) return host
    }
  }
  return undefined
}

function looksLikeFailure(text: string): boolean {
  return (
    /(?:exit code|exited with code)[:\s]+[1-9]\d*/i.test(text) ||
    /exitCode["']?\s*[:=]\s*["']?[1-9]\d*/i.test(text) ||
    DENIAL_PATTERNS.some((pattern) => pattern.test(text)) ||
    AMBIGUOUS_PATTERNS.some((pattern) => pattern.test(text)) ||
    NETWORK_BLOCK_PATTERNS.some((pattern) => pattern.test(text))
  )
}

/**
 * Classify a failed shell tool event using Copilot-style denial fingerprints.
 *
 * @returns {{ kind: "network-host" | "network" | "denied" | "suspected" | "no-fingerprint",
 *             host?: string, exitCode?: number } | undefined}
 */
export function classifySandboxFailure(
  event: ShellToolEventLike | null | undefined,
): SandboxFailureClassification | undefined {
  if (!event || event.tool !== "shell") return undefined

  let text = ""
  let exitCode
  if (event.status === "error") {
    text = typeof event.error?.message === "string" ? event.error.message : String(event.error ?? "")
  } else if (event.status === "completed") {
    exitCode = resultExitCode(event.result)
    text = resultContentText(event.result)
    if (exitCode !== undefined && exitCode === 0) return undefined
    if (exitCode === undefined && !looksLikeFailure(text)) return undefined
  } else {
    return undefined
  }

  if (text.includes(SANDBOX_ACTIVE_PREFIX)) {
    // Already annotated (for example by the path-policy error).
    return undefined
  }

  if (NETWORK_BLOCK_PATTERNS.some((pattern) => pattern.test(text))) {
    const host = extractNetworkHost(text)
    return { kind: host ? "network-host" : "network", host, exitCode }
  }
  if (DENIAL_PATTERNS.some((pattern) => pattern.test(text))) {
    return { kind: "denied", exitCode }
  }
  if (AMBIGUOUS_PATTERNS.some((pattern) => pattern.test(text))) {
    return { kind: "suspected", exitCode }
  }
  return { kind: "no-fingerprint", exitCode }
}

export function shouldAppendFailureReminder(event: ShellToolEventLike | null | undefined): boolean {
  return classifySandboxFailure(event) !== undefined
}

export function buildFailureReminder(classification?: SandboxFailureClassification): string | undefined {
  if (!classification) return undefined
  switch (classification.kind) {
    case "network-host":
      return networkBlockedReminder(classification.host)
    case "network":
      return NETWORK_BLOCKED_REMINDER
    case "denied":
      return BLOCKED_COMMAND_REMINDER
    case "suspected":
      return SUSPECTED_FAILURE_REMINDER
    case "no-fingerprint":
      return NO_FINGERPRINT_REMINDER
    default:
      return undefined
  }
}

/**
 * Append a reminder to a tool result (or error) exactly once.
 */
export function appendToolResultReminder(event: ShellToolEventLike, reminder: string): boolean {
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
