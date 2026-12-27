import assert from "node:assert/strict"
import { afterEach, test } from "bun:test"
import {
  SANDBOX_ACTIVE_MARKER,
  SANDBOX_SYSTEM_MARKER,
  appendToolResultReminder,
  buildFailureReminder,
  buildSystemReminder,
  classifySandboxFailure,
  shouldAppendFailureReminder,
} from "../src/reminders.ts"

const cleanups: Array<() => void | Promise<void>> = []
afterEach(async () => {
  while (cleanups.length > 0) {
    const cleanup = cleanups.pop()
    if (cleanup) await cleanup()
  }
})

test("buildSystemReminder describes the active sandbox and restrictive project config", () => {
  const reminder = buildSystemReminder()
  assert.match(reminder, new RegExp(SANDBOX_SYSTEM_MARKER))
  assert.match(reminder, /<sandbox is active>/)
  assert.match(
    reminder,
    /Project and workspace settings can only make the sandbox more restrictive; they cannot disable or loosen device settings\./,
  )
  assert.match(reminder, /sandbox_policy/)
})

test("classifySandboxFailure matches Copilot-style denial fingerprints", () => {
  // Successful commands never get a hint.
  assert.equal(
    classifySandboxFailure({
      tool: "shell",
      status: "completed",
      result: { content: "Permission denied but command succeeded", metadata: { exitCode: 0 } },
    }),
    undefined,
  )

  // Filesystem denial fingerprints.
  for (const content of [
    "cat: /secret: Permission denied",
    "touch: cannot touch '/x': Read-only file system",
    "ls: cannot open directory '/y': Operation not permitted",
    "open('/z') failed: EACCES",
  ]) {
    const result = classifySandboxFailure({
      tool: "shell",
      status: "completed",
      result: { content, metadata: { exitCode: 1 } },
    })
    assert.equal(result?.kind, "denied", content)
  }

  // Clear network policy blocks.
  const network = classifySandboxFailure({
    tool: "shell",
    status: "completed",
    result: { content: "curl: (7) CONNECT tunnel failed, response 403", metadata: { exitCode: 7 } },
  })
  assert.equal(network?.kind, "network")

  const networkHost = classifySandboxFailure({
    tool: "shell",
    status: "completed",
    result: {
      content: "Sandbox proxy blocked connection to example.org: destination is not covered by allowedHosts",
      metadata: { exitCode: 1 },
    },
  })
  assert.equal(networkHost?.kind, "network-host")
  assert.equal(networkHost?.host, "example.org")

  const networkHostFromPolicyText = classifySandboxFailure({
    tool: "shell",
    status: "completed",
    result: { content: "blocked outbound access to api.example.com", metadata: { exitCode: 1 } },
  })
  assert.equal(networkHostFromPolicyText?.kind, "network-host")
  assert.equal(networkHostFromPolicyText?.host, "api.example.com")

  // Ambiguous fingerprints (for example hidden host paths look like ENOENT).
  for (const content of [
    "cat: /home/me/.config/secret: No such file or directory",
    "curl: (6) Could not resolve host: example.com",
    "connect ECONNREFUSED 10.0.0.1:443",
  ]) {
    const result = classifySandboxFailure({
      tool: "shell",
      status: "completed",
      result: { content, metadata: { exitCode: 1 } },
    })
    assert.equal(result?.kind, "suspected", content)
  }

  // Ordinary failures with no fingerprint.
  const noFingerprint = classifySandboxFailure({
    tool: "shell",
    status: "completed",
    result: { content: "Error: 3 tests failed", metadata: { exitCode: 1 } },
  })
  assert.equal(noFingerprint?.kind, "no-fingerprint")

  // Content-only results without exit metadata are classified only if they
  // look like a failure.
  assert.equal(
    classifySandboxFailure({
      tool: "shell",
      status: "completed",
      result: { content: "cat: x: Permission denied" },
    })?.kind,
    "denied",
  )
  assert.equal(
    classifySandboxFailure({ tool: "shell", status: "completed", result: { content: "normal output" } }),
    undefined,
  )

  // Thrown shell errors are failures; non-shell errors are not shell hints
  // (file-tool path denials carry their own blocked-command text).
  assert.equal(
    classifySandboxFailure({ tool: "shell", status: "error", error: { message: "spawn failed" } })?.kind,
    "no-fingerprint",
  )
  assert.equal(
    classifySandboxFailure({ tool: "read", status: "error", error: { message: "Permission denied" } }),
    undefined,
  )

  // Already annotated output is not classified again.
  assert.equal(
    classifySandboxFailure({
      tool: "shell",
      status: "completed",
      result: { content: "<sandbox is active and blocked this command. ...>", metadata: { exitCode: 1 } },
    }),
    undefined,
  )
})

test("shouldAppendFailureReminder mirrors classifySandboxFailure", () => {
  assert.equal(
    shouldAppendFailureReminder({
      tool: "shell",
      status: "completed",
      result: { content: "ok", metadata: { exitCode: 0 } },
    }),
    false,
  )
  assert.equal(
    shouldAppendFailureReminder({
      tool: "shell",
      status: "completed",
      result: { content: "bad", metadata: { exitCode: 1 } },
    }),
    true,
  )
  assert.equal(
    shouldAppendFailureReminder({
      tool: "shell",
      status: "completed",
      result: { content: "CONNECT tunnel failed, response 403" },
    }),
    true,
  )
  assert.equal(
    shouldAppendFailureReminder({
      tool: "shell",
      status: "completed",
      result: { content: "exited with code 2" },
    }),
    true,
  )
  assert.equal(
    shouldAppendFailureReminder({ tool: "read", status: "completed", result: { content: "file contents" } }),
    false,
  )
  assert.equal(
    shouldAppendFailureReminder({ tool: "read", status: "error", error: { message: "blocked" } }),
    false,
  )
})

test("buildFailureReminder returns the Copilot-specific guidance for each classification", () => {
  assert.match(buildFailureReminder({ kind: "denied" }) ?? "", /sandbox is active and blocked this command/)
  assert.match(
    buildFailureReminder({ kind: "network" }) ?? "",
    /sandbox is active and blocked this command's network access/,
  )
  const host = buildFailureReminder({ kind: "network-host", host: "api.example.com" }) ?? ""
  assert.match(host, /sandbox is active and blocked outbound access to api\.example\.com/)
  assert.match(host, /ask the user to allow api\.example\.com in their sandbox network policy/)
  assert.match(
    buildFailureReminder({ kind: "suspected" }) ?? "",
    /this failure may be caused by the active sandbox policy/,
  )
  assert.match(
    buildFailureReminder({ kind: "no-fingerprint" }) ?? "",
    /failed without a recognised denial fingerprint, so the failure may or may not be policy-related/,
  )
  assert.equal(buildFailureReminder(undefined), undefined)
})

test("appendToolResultReminder appends once to string and array content and error messages", () => {
  const reminder = buildFailureReminder({ kind: "suspected" }) ?? ""
  assert.match(reminder, /this failure may be caused by the active sandbox policy/)
  assert.match(reminder, new RegExp(SANDBOX_ACTIVE_MARKER.replace(/[<>]/g, "\\$&")))

  const stringEvent: any = { status: "completed", result: { content: "original output\n" } }
  assert.equal(appendToolResultReminder(stringEvent, reminder), true)
  assert.equal(stringEvent.result.content, `original output\n\n${reminder}`)
  assert.equal(appendToolResultReminder(stringEvent, reminder), false)
  assert.equal(stringEvent.result.content.split(SANDBOX_ACTIVE_MARKER).length - 1, 1)

  const arrayEvent: any = { status: "completed", result: { content: [{ type: "text", text: "hello" }] } }
  assert.equal(appendToolResultReminder(arrayEvent, reminder), true)
  assert.equal(arrayEvent.result.content.length, 2)
  assert.deepEqual(arrayEvent.result.content[1], { type: "text", text: reminder })
  assert.equal(appendToolResultReminder(arrayEvent, reminder), false)

  const emptyEvent: any = { status: "completed", result: {} }
  assert.equal(appendToolResultReminder(emptyEvent, reminder), true)
  assert.equal(emptyEvent.result.content, reminder)

  const errorEvent: any = { status: "error", error: { message: "failed to start" } }
  assert.equal(appendToolResultReminder(errorEvent, reminder), true)
  assert.equal(errorEvent.error.message, `failed to start\n\n${reminder}`)
  assert.equal(appendToolResultReminder(errorEvent, reminder), false)
})
