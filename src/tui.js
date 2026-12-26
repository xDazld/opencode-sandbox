import { Plugin } from "@opencode/plugin/tui"

/**
 * Minimal TUI part for this package.
 *
 * All functionality lives in the server part (`src/index.js`), but OpenCode
 * treats a configured package without a `./tui` export as a failed plugin in
 * the terminal UI. Exporting a no-op TUI plugin keeps the package usable as a
 * combined server/TUI plugin and prevents the "Plugin failed" toast.
 */
export default Plugin.define({
  id: "opencode-sandbox.tui",
  setup() {},
})
