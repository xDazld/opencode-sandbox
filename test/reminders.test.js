import assert from "node:assert/strict"
import test from "node:test"
import {
  SANDBOX_ACTIVE_MARKER,
  SANDBOX_SYSTEM_MARKER,
  appendToolResultReminder,
  buildFailureReminder,
  buildSystemReminder,
  shouldAppendFailureReminder,
} from "../src/reminders.js"

test("buildSystemReminder describes the active sandbox and enforcement state", () => {
  const locked = buildSystemReminder({ policy: { enforce: true } })
  assert.match(locked, new RegExp(SANDBOX_SYSTEM_MARKER))
  assert.match(locked, /<sandbox is active>/)
  assert.match(locked, /project settings cannot disable it/)
  assert.match(locked, /sandbox_policy/)

  const unlocked = buildSystemReminder({ policy: { enforce: false } })
  assert.match(unlocked, /project or global settings can change it/)
})

test("shouldAppendFailureReminder detects shell failures, error statuses and skips successful commands", () => {
  assert.equal(shouldAppendFailureReminder({ tool: "shell", status: "completed", result: { content: "ok", metadata: { exitCode: 0 } } }), false)
  assert.equal(shouldAppendFailureReminder({ tool: "shell", status: "completed", result: { content: "bad", metadata: { exitCode: 1 } } }), true)
  assert.equal(shouldAppendFailureReminder({ tool: "shell", status: "completed", result: { content: "cat: x: Permission denied" } }), true)
  assert.equal(shouldAppendFailureReminder({ tool: "shell", status: "completed", result: { content: "CONNECT tunnel failed, response 403" } }), true)
  assert.equal(shouldAppendFailureReminder({ tool: "shell", status: "completed", result: { content: "exited with code 2" } }), true)
  assert.equal(shouldAppendFailureReminder({ tool: "read", status: "completed", result: { content: "file contents" } }), false)
  assert.equal(shouldAppendFailureReminder({ tool: "read", status: "error", error: { message: "blocked" } }), true)
})

test("appendToolResultReminder appends once to string and array content and error messages", () => {
  const reminder = buildFailureReminder()
  assert.match(reminder, /this failure may be caused by the active sandbox policy/)
  assert.match(reminder, new RegExp(SANDBOX_ACTIVE_MARKER.replace(/[<>]/g, "\\$&")))

  const stringEvent = { status: "completed", result: { content: "original output\n" } }
  assert.equal(appendToolResultReminder(stringEvent, reminder), true)
  assert.equal(stringEvent.result.content, `original output\n\n${reminder}`)
  assert.equal(appendToolResultReminder(stringEvent, reminder), false)
  assert.equal(stringEvent.result.content.split(SANDBOX_ACTIVE_MARKER).length - 1, 1)

  const arrayEvent = { status: "completed", result: { content: [{ type: "text", text: "hello" }] } }
  assert.equal(appendToolResultReminder(arrayEvent, reminder), true)
  assert.equal(arrayEvent.result.content.length, 2)
  assert.deepEqual(arrayEvent.result.content[1], { type: "text", text: reminder })
  assert.equal(appendToolResultReminder(arrayEvent, reminder), false)

  const emptyEvent = { status: "completed", result: {} }
  assert.equal(appendToolResultReminder(emptyEvent, reminder), true)
  assert.equal(emptyEvent.result.content, reminder)

  const errorEvent = { status: "error", error: { message: "failed to start" } }
  assert.equal(appendToolResultReminder(errorEvent, reminder), true)
  assert.equal(errorEvent.error.message, `failed to start\n\n${reminder}`)
  assert.equal(appendToolResultReminder(errorEvent, reminder), false)
})
