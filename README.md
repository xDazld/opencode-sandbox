# opencode-sandbox

GitHub Copilot-style **local sandboxing for OpenCode**, built on the same open-source sandbox engine GitHub Copilot CLI uses:

- **Library:** [`@microsoft/mxc-sdk`](https://www.npmjs.com/package/@microsoft/mxc-sdk) — the Node SDK for Microsoft eXecution Containers (MXC), run here under Bun, the policy-driven sandbox behind GitHub Copilot local sandboxing (`https://github.com/microsoft/mxc`).
- **Backends (provided by MXC):**
  - Linux: Bubblewrap (`bwrap` 0.5.0+) with a private network namespace, `slirp4netns`, and a loopback filtering proxy.
  - macOS: Seatbelt (`/usr/bin/sandbox-exec`).
  - Windows: ProcessContainer / BaseContainer.

This plugin ports Copilot CLI's sandbox policy model and configuration shape to OpenCode's plugin hooks. It reads the same `sandbox` object shape Copilot stores in `settings.json` (wrapped in `{"sandbox": ...}` or bare). Unlike Copilot CLI, sandboxing is **enabled by default**, and project-level configuration can only make the sandbox more restrictive, never disable or loosen it (see [Project-level configuration is restrictive-only](#project-level-configuration-is-restrictive-only)).

---

## Installation

```bash
bun install
```

For a project-local plugin, add the package directory to `opencode.json(c)` (`"plugins": ["./opencode-sandbox"]`) or place a small loader under `.opencode/plugins/`:

```js
// .opencode/plugins/opencode-sandbox/index.ts
export { default } from "/absolute/path/to/opencode-sandbox/src/index.ts"
```

OpenCode loads files under `.opencode/plugins/` automatically. Do not load the same copy both locally and through the global `plugins` config at the same time; the shell hook is guarded against double-wrapping, but OpenCode will list the plugin twice.

To load a published or external copy, add it to `opencode.json(c)`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": [
    {
      "package": "./opencode-sandbox",
      "options": {
        "sandbox": {
          "enabled": true
        }
      }
    }
  ]
}
```

Plugin options can carry the sandbox config directly (`options.sandbox`), so the same JSON can live in `opencode.json` instead of a config file.

### Requirements

- Bun 1.5+ runtime. When loaded inside OpenCode, the plugin uses OpenCode's bundled Bun runtime (`BUN_BE_BUN=1`); a separate `bun` executable is only needed for tests/tooling or when the host is not a compiled Bun application. The source is TypeScript and runs directly under Bun.
- Linux: `bwrap` 0.5.0 or newer. For network access: `slirp4netns`, `unshare`/`nsenter` (util-linux 2.35+), `ip`, `iptables`/`ip6tables` (nftables backend recommended), `/dev/net/tun`, and unprivileged user/network namespaces.
- macOS: `/usr/bin/sandbox-exec` (Seatbelt).
- Windows: a Windows 11 build supported by MXC's ProcessContainer/BaseContainer backend.

If sandboxing is enabled on an unsupported host, commands fail closed with a clear error; they do not silently run unsandboxed.

---

## Configuration

Device/global (trusted) configuration:
1. `~/.config/opencode/sandbox.json` (or `$XDG_CONFIG_HOME/opencode/sandbox.json`)
2. the file named by `OPENCODE_SANDBOX_CONFIG`
3. environment overrides:
   - `OPENCODE_SANDBOX_ENABLED=1|0|true|false` (also `OPENCODE_SANDBOX`)
   - `OPENCODE_SANDBOX_DISABLE=1`, `OPENCODE_SANDBOX_DEBUG=1`
   - `OPENCODE_SANDBOX_BUN` to choose the Bun executable used for shell, session-host and MCP wrapping

Project-level (untrusted) configuration:
1. `<project>/.opencode/sandbox.json`
2. `<project>/sandbox.json`
3. plugin options (`options.sandbox` or the options object itself)

A config file can contain the Copilot-style wrapper `{ "sandbox": { ... } }` or the bare sandbox object. See [`.opencode/sandbox.example.json`](.opencode/sandbox.example.json).

### Project-level configuration is restrictive-only

There is no `enforce` setting or switch for this behavior—the plugin always composes project-level config **restrictively** on top of the trusted device/global config:
- `enabled` can only be turned on by a project, never off. The device-level `enabled` value (default `true`) and `OPENCODE_SANDBOX_ENABLED` / `OPENCODE_SANDBOX_DISABLE` configure the baseline.
- Booleans where `false` is safer are AND-ed: `allowBypass`, `addCurrentWorkingDirectory`, `allowDevToolAccess`, `allowTempStorage`, `computerUseBypass`, `auth.git`, `auth.gh`, `userPolicy.network.allowOutbound`, `userPolicy.network.allowLocalNetwork`, `userPolicy.seatbelt.keychainAccess`. A project can turn them off, never on when the device has them off.
- Booleans where `true` is safer are OR-ed: `sandboxMcpServers`, `sandboxLspServers`, `sandboxExtensions`. A project can require sandboxing, never opt out.
- `userPolicy.filesystem.deniedPaths` (including per-platform branches) are unioned.
- `userPolicy.network.blockedHosts` are unioned.
- `userPolicy.network.allowedHosts` may narrow an empty or existing allowlist; it can never widen it or clear a non-empty device allowlist.
- `secretEnvVars` are unioned (removing more variables is more restrictive).
- Project-level `userPolicy.filesystem.readwritePaths`, `readonlyPaths`, `enumeratePaths` (and platform branches) are dropped.
- Project-level `userPolicy.network.extraCaCertificates`, `userPolicy.network.proxy`, `env`, `credentials.envVars`, and `containment` changes are ignored.
- `userPolicy.capabilities`, `seatbelt.extraMachLookups`, and `seatbelt.extraMachRegisters` can only be narrowed by intersection.
- Attempts to loosen the device config are listed in the policy report’s **Notes** as `project setting ignored (would loosen sandbox): <field>`.
- `sandbox_policy` and the CLI report `Project-level config: restrictive only (cannot disable or loosen device settings)`.
- Any legacy `enforce` key in a config file is ignored and removed from the normalized config.

### Defaults

Defaults mirror Copilot CLI:

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | Sandboxing is on by default. Set to `false` in device-level config or with `OPENCODE_SANDBOX_ENABLED=0` to disable; project-level config cannot turn it off. |
| `addCurrentWorkingDirectory` | `true` | Grant the command's working directory read/write, plus git repo grants. |
| `allowDevToolAccess` | `true` | Grant read-only tool/toolchain directories and read/write shared build caches. |
| `allowTempStorage` | `true` | Grant the system temp directory (`$TMPDIR` or `/tmp`) read/write. |
| `sandboxMcpServers` | `true` | Run local stdio MCP servers inside the sandbox. Remote MCP servers are never sandboxed. |
| `sandboxLspServers` | `true` | Accepted for compatibility; OpenCode has no plugin hook for LSP server delivery, so it is reported as not enforced. |
| `sandboxExtensions` | `true` | Accepted for compatibility; OpenCode has no plugin hook for extension processes, so it is reported as not enforced. |
| `allowBypass` | `false` | Permit the per-command bypass marker (see below). Copilot's interactive `/sandbox` seeds this to `true` when enabling; this plugin keeps the schema default `false` because its bypass is not approval-gated. |
| `auth.git` / `auth.gh` | `true` | Accepted for Copilot config compatibility; credential masking is not implemented and is reported as not enforced. |
| `credentials.envVars` | `{}` | Accepted for Copilot config compatibility; credential masking is not implemented and is reported as not enforced. |
| `containment` | `"process"` | MXC containment intent/backend (`process`, `bubblewrap`, `seatbelt`, `processcontainer`). |
| `userPolicy.filesystem.readwritePaths` | `[]` | Extra read/write grants. |
| `userPolicy.filesystem.readonlyPaths` | `[]` | Extra read-only grants. |
| `userPolicy.filesystem.deniedPaths` | `[]` | Denied paths; globs such as `**/.env` are expanded from the workspace root. |
| `userPolicy.filesystem.enumeratePaths` | `[]` | Windows-only enumerate-only paths; ignored elsewhere (noted in the report). |
| `userPolicy.filesystem.platforms.{linux,macos,windows}` | `{}` | Per-OS `readwritePaths` / `readonlyPaths` / `deniedPaths` / `enumeratePaths` appended to the common lists. |
| `userPolicy.network.allowOutbound` | `true` | Allow outbound internet and private-network connections. |
| `userPolicy.network.allowLocalNetwork` | `true` | Allow host-loopback access. |
| `userPolicy.network.allowedHosts` | `[]` | When non-empty, only these hosts may be reached; supports exact names, `*.example.com` (strict subdomains), IPs, and CIDRs. |
| `userPolicy.network.blockedHosts` | `[]` | Denied hosts; supports the same forms plus `*`; deny wins over allow. |
| `userPolicy.network.proxy` | unset | Optional upstream HTTP(S) proxy `{ url, username, password }`. Credentials must not be in `url`. |
| `userPolicy.network.extraCaCertificates` | `[]` | Absolute paths to public PEM CA certificates trusted by sandboxed tools. |
| `userPolicy.seatbelt.*` | `keychainAccess: false`, empty lists | Accepted for compatibility; forwarded where MXC/Seatbelt supports them. |
| `userPolicy.capabilities` | `["packageQuery"]` | Accepted for compatibility (Windows ProcessContainer capabilities). |

Additional plugin-specific options:
- `env`: extra environment variables injected into every sandboxed command/MCP server.
- `secretEnvVars`: environment variable names removed from sandboxed children (Copilot's `--secret-env-vars` behavior).

### Path expansion and rules

- Paths accept `~`, `$VAR`, `${VAR}`, `${VAR:-default}`, and `$$` for a literal `$`.
- Relative paths and denied globs resolve from the workspace root (the directory where OpenCode loaded the plugin).
- Denied paths fail closed when referenced environment variables are unset or empty.
- Missing `readwritePaths`/`readonlyPaths` entries are skipped with a note in the policy report. Missing denied paths are created as directories by MXC and blocked, matching Copilot.
- More specific grants win over broader grants; denied paths win over grants.
- User-policy entries support the `platforms.linux` / `platforms.macos` / `platforms.windows` branches.

---

## What is sandboxed and how

| OpenCode surface | Mechanism | Notes |
| --- | --- | --- |
| Shell tool / `shell` API | `ctx.shell.hook("create.before")` rewrites `event.shell` to `src/runner.ts`; shell tool calls in the same session share one long-lived MXC sandbox, while direct/sessionless shell calls launch a fresh sandbox through `spawnWithExtendedOptions(..., { stdio: "inherit" })` from `@microsoft/mxc-sdk/v1` | Preserves command, cwd, timeout, shell type, and environment. Streams stdout/stderr and propagates exit codes. |
| Built-in file tools (`read`, `write`, `edit`, `patch`, `glob`, `grep`) | `ctx.tool.hook("execute.before")` checks every path the call touches against the same resolved policy | Software-enforced best-effort check, like Copilot's built-in file tools. Symlinks are resolved to their targets. |
| Local stdio MCP servers | `ctx.mcp.transform` wraps `command` with `bun src/runner.ts` in `OPENCODE_SANDBOX_MODE=exec` | Controlled by `sandboxMcpServers`. Remote MCP servers are not wrapped. |
| `sandbox_policy` tool | `ctx.tool.transform` registers a tool that prints the effective policy | Equivalent of `/sandbox policy` / `/sandbox status`. |
| LSP servers, extension processes | Not available | OpenCode's plugin API exposes no hook for their process launch; the policy report lists this as not enforced. |

### Session-shared sandbox

Shell tool calls within one OpenCode session share a single MXC sandbox:

- `ctx.tool.hook("execute.before")` records the `sessionID` for each `shell` tool call.
- `ctx.shell.hook("create.before")` matches that call and asks `SessionSandboxManager` (`src/session-sandbox.ts`) for the session's sandbox.
- On first use, the manager starts one detached host runner (`src/runner.ts --session-host`), which launches **one** MXC sandbox running `src/sandbox-supervisor.ts`.
- The supervisor listens on a Unix socket and executes every subsequent command for that session inside the same sandbox.
- Each per-call runner (`src/runner.ts`) connects to that socket, streams stdout/stderr, and returns the exit code.
- Hooks, commands, background processes, and policy checks still run; the shared sandbox is reused until the plugin is disposed or the resolved policy changes.

Shared across shell tool calls in the same session:
- PID, mount, and network namespaces
- ephemeral root filesystem and `/home/...` sandbox view
- background processes started inside the sandbox
- network namespace and local sandbox proxy
- effective sandbox policy

Not shared:
- Each command still runs in a fresh shell process, so `cd` and `export` do not persist between calls (files and processes do).
- Different sessions get different sandboxes.
- Local MCP servers remain separate long-lived sandboxed processes, not part of the shell session sandbox.

Fallbacks / lifecycle:
- Calls without a matched shell tool session (for example direct `Session.shell` API calls, or calls in tests) still get the per-command sandbox.
- If the resolved policy changes, the existing session sandbox is stopped and a new one is started with the new policy.
- On plugin cleanup, the host runner and sandbox supervisor are terminated and their temporary session directory is removed.
- Session sharing uses a Unix domain socket; Windows currently stays on the per-command sandbox path.

### How shell wrapping works

OpenCode's shell service runs the shell with `["-c", command]` (with shell-specific variants). The plugin changes `event.shell` to the launcher and passes the resolved policy through `OPENCODE_SANDBOX_POLICY`. The runner:

1. Rebuilds the original shell invocation with proper quoting.
2. Builds an MXC `ContainerRequest` from the resolved filesystem and network policy.
3. Starts a local filtering proxy when host rules or an upstream proxy are configured; otherwise MXC enforces a direct egress allow/deny policy.
4. Calls `spawnWithExtendedOptions(request, { stdio: "inherit" })` from `@microsoft/mxc-sdk/v1`.
5. Forwards stdin/stdout/stderr, signals, and the exit code.

### Network model

- `allowOutbound` maps to MXC egress allow/deny when no local filtering proxy is active.
- The runner starts a loopback HTTP(S) proxy (`src/proxy.ts`) inside the runner process whenever `allowedHosts` / `blockedHosts` / `proxy` are configured **or `allowLocalNetwork` is enabled** (the default). It passes the proxy URL to MXC (`network.runtimeConfig.networkProxy`) and sets `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` (and lowercase variants) in the sandboxed environment. MXC then denies direct egress and host-loopback access, and the local proxy is the only exit.
- This proxy is what implements `allowLocalNetwork`: MXC's Linux Bubblewrap backend rejects `network.ingress.hostLoopback: "allow"` (the sandbox loopback belongs to its own network namespace), and MXC requires `network.egress.default: "deny"` whenever `network.runtimeConfig.networkProxy` is used. The plugin therefore always sends `ingress: { default: "deny", hostLoopback: "deny" }` to MXC and evaluates loopback destinations in the local filtering proxy.
- With the proxy active, only clients that honor the HTTP(S) proxy environment variables (and `NODE_USE_ENV_PROXY=1` for Node) can reach the network; direct raw TCP/UDP sockets and clients that ignore proxy variables are denied by MXC. This includes the default configuration because `allowLocalNetwork` defaults to `true`. Host-side connections into sandbox listeners are not provided.
- When `allowLocalNetwork` is disabled and no host rules or upstream proxy are configured, the local filtering proxy is not started; MXC directly enforces `allowOutbound` for egress and keeps host-loopback access denied.
- HTTPS traffic is tunnelled through the proxy with `CONNECT`; request headers inside the tunnel are not inspected or rewritten.
- Domain rules (`example.com`, `*.example.com`) are evaluated by that proxy. IP/CIDR rules are evaluated against DNS results. `blockedHosts` is checked before DNS and takes precedence.
- The local filtering proxy enforces `allowLocalNetwork` for loopback destinations (`localhost`, `127.0.0.1`, `::1`) independently of `allowOutbound`. If both outbound and local network are enabled and `allowedHosts` is non-empty, those loopback names are automatically allowed, matching Copilot.
- The upstream proxy is used only while `allowOutbound` is on, matching Copilot.
- `extraCaCertificates` are validated (absolute, readable, CA certificates, no private key), combined with the system CA bundle into a temporary PEM, and exposed via `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, and `GIT_SSL_CAINFO`.

### Automatic filesystem grants (matching Copilot's policy assembly)

When `addCurrentWorkingDirectory` is on:
- The command's working directory is read/write.
- Inside a git repository: the repository root is read-only, `.git` is read/write, while `.git/config`, `.git/hooks`, `.git/worktrees`, the configured `core.hooksPath` directory, and `.github/copilot/settings*.json` / `.claude/settings*.json` at the repo root are read-only.
- Linked worktrees (`.git` file with `gitdir: ...`) are resolved.
- OpenCode configuration is read-only in the sandbox, the OpenCode equivalent of Copilot protecting its own repository settings files: existing `.opencode` directories, `.opencode/opencode.json(c)`, `.opencode/sandbox.json`, `.opencode/plugins`, `opencode.json(c)` and `sandbox.json` under the workspace/repository root are locked read-only. Sandboxed commands can read them but cannot modify them or create new files such as `.opencode/plugins/<name>.ts`.

When `allowTempStorage` is on:
- `$TMPDIR` or `/tmp` is read/write.

When `allowDevToolAccess` is on:
- `policy.filesystem.getAvailableToolsPolicy(env)` from `@microsoft/mxc-sdk/v1`, plus the user profile application directories (`~/.local/bin`, `~/.local/lib` on macOS/Linux; `%LOCALAPPDATA%\\Programs\\*` on Windows).
- Copilot's toolchain variables: `PATH`, `PYTHONPATH`, `PYTHONHOME`, `JAVA_HOME`, `GOPATH`, `GOROOT`, `LD_LIBRARY_PATH`, `NODE_PATH`, `PSModulePath`, `VIRTUAL_ENV`, `CONDA_PREFIX`, `DOTNET_ROOT`, `RUSTUP_HOME`, `GIT_*`, `BAZEL*`, `VCPKG_ROOT`, `VCINSTALLDIR`, `VSINSTALLDIR`, etc. (read-only; system-critical directories and filesystem roots excluded).
- Existing shared build caches are read/write, including Cargo home, pnpm home, Go build cache, ccache/sccache, GitHub CLI cache, Gradle, npm cache, pip/uv/yarn caches, Bun install cache, Playwright/Puppeteer caches, NuGet packages and Go module cache.

With `addCurrentWorkingDirectory: false`, all automatic working-directory and git grants are suppressed.

OpenCode runtime paths (the OpenCode equivalents of Copilot’s own automatic grants):
- **Read-only:**
  - `$XDG_DATA_HOME/opencode/log` (default `~/.local/share/opencode/log`)
  - `$XDG_DATA_HOME/opencode/tool-output`
  - `$XDG_DATA_HOME/opencode/shell`
  - personal skill directories: `$XDG_CONFIG_HOME/opencode/skill`, `$XDG_CONFIG_HOME/opencode/skills`, `~/.claude/skills`, `~/.agents/skills`
- **Read/write:** `$TMPDIR/opencode` (OpenCode’s temp/session files directory) when it exists.
- **Deliberately not granted:** `auth.json`, `opencode.db`, `service.json`, the OpenCode plugin cache, and the rest of the OpenCode data/config directories. Only the specific non-secret runtime paths above are exposed, so the sandbox cannot read OpenCode credentials or session history directly.
- These grants are applied automatically, independent of `allowTempStorage` (the temp/session files directory is treated like Copilot’s separate session files directory).

OpenCode References (`opencode.json(c)` → `references`):
- References that are backed by a **trusted device/global** definition are granted **read-only** to sandboxed shell commands and built-in file tools.
- Trusted sources are:
  - system config: `/etc/opencode/opencode.json(c)` (macOS: `/Library/Application Support/opencode/opencode.json(c)`, Windows: `%ProgramData%\opencode\opencode.json(c)`),
  - global user config: `$XDG_CONFIG_HOME/opencode/opencode.json(c)` / `~/.config/opencode/opencode.json(c)`,
  - `$OPENCODE_CONFIG_DIR/opencode.json(c)`,
  - `$OPENCODE_CONFIG` file,
  - inline `$OPENCODE_CONFIG_CONTENT`.
- Project-only references (defined only in `<project>/opencode.json(c)` or `<project>/.opencode/opencode.json(c)`), or references that override a trusted alias with a different path, repository, or branch, are **not** granted. This preserves the rule that project-level configuration can only tighten the sandbox.
- Local references must resolve to the same canonical path as the trusted definition; Git references must match the normalized repository and branch.
- References are read-only; OpenCode’s own `external_directory` permission still applies in addition to the sandbox policy.
- The resolved paths appear under `read-only` in the `sandbox_policy` report; `sections.references.readonlyPaths` in the JSON policy contains the reference grants.

### Per-command bypass

Copilot's bypass is an interactive approval prompt. OpenCode's shell hook has no session or permission context, so this plugin's bypass is an explicit opt-in marker:

```sh
OPENCODE_SANDBOX_BYPASS=1 some-command ...
```

This runs `some-command ...` unsandboxed only when `sandbox.allowBypass` is `true`. With the default `false`, the marker is passed through to the sandbox and the command stays sandboxed. There is no approval prompt in this implementation; treat `allowBypass: true` as trusting the agent with an unsandboxed escape hatch.

### Model-facing sandbox reminders

Mirroring Copilot's `<sandbox is active>` guidance:

- While sandboxing is enabled, `ctx.session.hook("context")` adds a system reminder to model requests:
  - sandbox is active and powered by MXC
  - that project and workspace settings can only make the sandbox more restrictive
  - what filesystem/network restrictions apply
  - guidance not to attempt workarounds on permission, read-only filesystem, network, TLS, or connection errors, and to use the `sandbox_policy` tool (the OpenCode equivalent of Copilot's `/sandbox policy`)
  - the reminder is added once per request and never duplicated.
- `ctx.tool.hook("execute.after")` classifies failed `shell` tool results using Copilot-style denial fingerprints and appends the matching Copilot guidance:
  1. **Network policy block** →
     - if a blocked host can be extracted: `<sandbox is active and blocked outbound access to <host>. ... allow <host> in their sandbox network policy ...>`
     - otherwise: `<sandbox is active and blocked this command's network access. ...>`
  2. **Strong filesystem/OS denial fingerprint** (`Permission denied`, `Read-only file system`, `Operation not permitted`, `EACCES`, `EPERM`, `Access is denied`, sandbox-policy denial strings) →
     `<sandbox is active and blocked this command. Do not attempt workarounds (alternative paths, retries, fallback tools). ...>`
  3. **Ambiguous fingerprint** (`No such file or directory` / `ENOENT`, `Could not resolve host`, `Network is unreachable` / `ENETUNREACH`, `Connection refused` / `ECONNREFUSED`, TLS certificate verification errors) →
     `<sandbox is active> this failure may be caused by the active sandbox policy. Do not attempt workarounds. ...>`
  4. **Failure with no recognised fingerprint** →
     `<sandbox is active and this command failed without a recognised denial fingerprint, so the failure may or may not be policy-related. Do not retry or attempt workarounds. ...>`
- Trigger rules:
  - Successful shell commands (metadata exit code `0`) never get a hint, even if their output contains permission-like words.
  - Non-zero exit codes trigger classification. If OpenCode provides no numeric exit code, the output must look like a failure (denial/ambiguous fingerprint or an `exit code: N` line) to trigger a hint.
  - Already annotated output (containing `<sandbox is active...`) is not annotated again.
  - Non-shell tool errors are not given shell failure hints; built-in file-tool path denials include this text directly from `src/path-policy.ts`:
    ```
    <sandbox is active and blocked this command. Do not attempt workarounds (alternative paths, retries, fallback tools). ...>
    ```
  - Remaining differences from Copilot: Copilot has native denial-detection events/denial capture; this plugin infers the category from OpenCode's exit code and output text. The credential-proxy certificate-rejection hint is not applicable because credential masking was removed.

### Git configuration inside the sandbox

Mirroring Copilot's Git handling (without any additional dependencies):

- Host global Git config is isolated: the sandboxed command runs with `GIT_CONFIG_GLOBAL=/dev/null` (`NUL` on Windows), `core.excludesFile` and `core.attributesFile` pointed at the null device, and `credential.helper` reset.
- When `sandbox.auth.git` is `true` (the default), the runner reads selected host Git config values outside the sandbox with `git config --get` and re-applies them inside the sandbox through `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n`:
  - `user.name`, `user.email`
  - `committer.name`, `committer.email`
  - `pull.rebase`
  - `commit.gpgsign`
  - `gpg.program`
- Because host lookup uses normal Git precedence, repo-local `.git/config` values win over your global `~/.gitconfig`, and if neither is set no identity is injected.
- Existing `GIT_CONFIG_*` environment entries from the host are preserved and the restored entries are appended.
- When `sandbox.auth.git` is `false`, host identity is **not** restored; Git inside the sandbox only sees repo-local `.git/config` identity (which remains readable but read-only) or `GIT_AUTHOR_*` / `GIT_COMMITTER_*` environment variables you set yourself.

For example, with `auth.git: true`:

```sh
# Inside the sandbox
git config user.name        # -> your host user.name
git config --global user.name  # exits 1: global config is isolated
git commit -m "msg"         # author/committer use restored identity
```

### Credentials

Credential masking (`auth.git` authentication injection, `auth.gh`, and `credentials.envVars`) is **not implemented**. It was intentionally dropped together with the `node-forge` dependency that the TLS-intercepting credential CA required. The settings are accepted for Copilot config compatibility and reported as **not enforced** by the `sandbox_policy` tool and the CLI policy report.

Consequences:
- Sandboxed commands inherit the host environment unchanged, except for variables listed in `secretEnvVars`, which are removed.
- No placeholder `GH_TOKEN`, no fake `http.<url>.extraheader` for authentication, and no sentinel substitution in HTTPS headers. Git author identity restoration works independently of credential masking.
- Upstream proxy credentials (`userPolicy.network.proxy.username` / `password`) still work; `${VAR}` expansion is supported. OS keychain references like `${secret:...}` are rejected with a clear error.
- Host allow/block rules, upstream HTTP(S) proxy chaining, and `extraCaCertificates` still work through the local filtering proxy.

---

## Inspecting policy

The `sandbox_policy` tool prints the effective policy inside OpenCode. From a terminal:

```bash
bun src/cli.ts status
bun src/cli.ts policy --cwd /path/to/project --config .opencode/sandbox.json
bun src/cli.ts policy --json
bun src/cli.ts check ~/.ssh/id_rsa read
bun src/cli.ts check /etc/hosts write
```

Example output:

```
Sandbox policy (linux)
Working directory: /home/me/project

Filesystem:
  Read/write:
    /home/me/project
    /tmp
    ...
  Read-only:
    /home/me/project/.git/config
    /usr/local/bin
  Denied:
    /home/me/project/.env

Network:
  allowOutbound: true
  allowLocalNetwork: true
  allowedHosts: example.com, *.github.com
  blockedHosts: evil.example.com
  proxy: (none)
  local filtering proxy: yes
```

---

## Copilot feature mapping

| Copilot feature | Status in this plugin |
| --- | --- |
| Enable/disable sandbox, enabled by default | ✅ `sandbox.enabled`, env overrides |
| Project config can only tighten, never loosen | ✅ always on (no `enforce` switch): restrictive composition for paths, hosts, booleans, env, capabilities, and ignored loosening attempts |
| Working directory read/write | ✅ |
| Git repo read-only root + read/write `.git` | ✅ |
| Git config/hooks/settings lock | ✅ (including `core.hooksPath`) |
| OpenCode config read-only in sandbox | ✅ `.opencode` dirs and `opencode.json(c)` / `sandbox.json` locked read-only alongside the Copilot/Claude settings files |
| Host Git config isolation + host author identity restoration when `auth.git` is on | ✅ `GIT_CONFIG_GLOBAL` + `GIT_CONFIG_*` env entries, no extra dependencies |
| Temp directory grant / opt-out | ✅ |
| OpenCode-specific runtime paths (logs, personal skills, session files) | ✅ logs/tool-output/shell and personal skill dirs read-only; `$TMPDIR/opencode` read/write; `auth.json`/`opencode.db`/plugin cache not granted |
| OpenCode References | ✅ device/global references read-only; project-only references and project overrides of trusted references excluded |
| Dev-tool PATH/toolchain discovery | ✅ (MXC helper + Copilot env var list) |
| Shared build cache grants | ✅ common caches |
| User read-write / read-only / denied paths | ✅ |
| Per-OS path branches | ✅ |
| Denied globs, fail-closed env expansion | ✅ |
| Network allow/deny outbound | ✅ MXC egress policy |
| Host allow/block rules (names, wildcards, IP, CIDR) | ✅ local filtering proxy |
| Upstream HTTP(S) proxy with credentials | ✅ |
| Extra CA certificates | ✅ |
| Local-network toggle | ✅ via proxy; bubblewrap ingress remains private namespace |
| Local MCP server sandboxing | ✅ `sandboxMcpServers` |
| Session-shared shell sandbox | ✅ one long-lived MXC sandbox per OpenCode session via `src/session-sandbox.ts` + `src/sandbox-supervisor.ts`; policy changes restart it; different sessions are isolated |
| LSP / extension sandboxing | ❌ no OpenCode plugin hook (reported) |
| Built-in file tools follow policy | ✅ best-effort software check |
| `sandbox_policy` inspection tool | ✅ |
| Model-facing sandbox system reminder | ✅ `context` hook adds `<sandbox is active>` guidance once per model request |
| Sandbox failure guidance appended to tool output | ✅ failed shell results, thrown tool errors, and blocked file-tool calls |
| Per-command bypass | ⚠️ explicit `OPENCODE_SANDBOX_BYPASS=1` marker when `allowBypass: true`; no interactive approval |
| Git/`gh` credential masking | ❌ dropped together with `node-forge`; settings accepted for compatibility and reported as not enforced |
| `credentials.envVars` masking | ❌ dropped together with `node-forge`; settings accepted for compatibility and reported as not enforced |
| Upstream proxy `${secret:...}` keychain references | ❌ rejected with a clear error; use a literal or `${VAR}` |
| macOS Keychain / Mach lookups / Windows capabilities | ⚠️ accepted in config; forwarded only as far as MXC/backend supports |

---

## Publishing

### Install directly from GitHub (no npm account needed)

OpenCode can install plugins from Git package specifications. Once this repository is pushed to GitHub, users can install it directly:

```bash
opencode plugin add github:<owner>/<repo>#main
opencode plugin add github:<owner>/<repo>#v0.1.0
```

Or in `opencode.json(c)`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "plugins": ["github:<owner>/<repo>#v0.1.0"]
}
```

- Use a tag or full commit hash (for example `#v0.1.0`) for a pinned, reproducible install.
- `#main` follows the branch.
- Private repositories work through the user's existing Git credentials.
- This requires no npm signup and no registry.

### GitHub Release automation

`.github/workflows/publish.yml` runs on matching `v*` tag pushes:

1. Runs `bun install --frozen-lockfile`, `bun run typecheck`, and `bun test`.
2. Verifies that the tag name matches `package.json`'s `version` (`v0.1.0` ↔ `0.1.0`).
3. Packs the package with `bun pm pack --destination dist`.
4. Creates (or updates) a GitHub Release for the tag and uploads the packed `.tgz` using the built-in `GITHUB_TOKEN` (`contents: write`).
5. If an `NPM_TOKEN` repository secret is configured, it also runs `bun publish --access public` with provenance enabled (`NPM_CONFIG_PROVENANCE=true`); otherwise it skips npm with a notice and the GitHub Release remains the distribution point.

To cut a GitHub-only release:

```bash
bun pm version patch --no-git-tag-version
git add package.json bun.lock
git commit -m "Release v0.1.1"
git tag v0.1.1
git push origin main --tags
```

You can also run the workflow manually from GitHub Actions (Actions → **Publish** → **Run workflow**): `dry_run` runs `bun publish --dry-run` only when `NPM_TOKEN` is configured, and does not create a GitHub Release.

### Optional: publish to npm

1. Create an npm access token that can publish `opencode-sandbox` (npmjs.com → Access Tokens; a granular token with read/write access to this package is recommended).
2. Add it as a GitHub Actions secret named `NPM_TOKEN`.
3. Push a matching `v*` tag as above; the workflow will publish to npm with provenance in addition to creating the GitHub Release.

---

## Development

```bash
bun test
bun run typecheck
```

The test suite includes:
- Unit tests for config merging/validation, path expansion, policy assembly, OpenCode runtime-path discovery, trusted reference filtering, path enforcement, host-rule evaluation, the local filtering proxy (including host rules, upstream CONNECT chaining, upstream credentials, and CA bundle validation), Git config isolation/identity restoration, and model-facing sandbox reminders.
- Real end-to-end tests that invoke the OpenCode plugin hook and then run commands through the MXC launcher on the host (when MXC is supported), covering filesystem denial, missing denied paths, OpenCode runtime path read/write/secrets exclusion, OpenCode configuration read-only protection, device-level reference read-only access with project-only exclusion, session-shared sandbox behavior across multiple shell calls, network denial, host allow/block rules through the proxy, restored Git identity, exec/MCP mode, and timeout reporting. Non-network MXC tests explicitly disable networking so they can run inside a nested sandbox; network/proxy MXC tests are skipped when `/dev/net/tun` is unavailable.

Manual CLI sanity checks:

```bash
bun src/cli.ts status
bun src/cli.ts policy --config .opencode/sandbox.example.json --cwd "$PWD"
```

## Reference

The Copilot CLI installation used as reference for settings shape and behavior was `/home/dazld/.cache/copilot/pkg/linux-x64/1.0.129` (`@github/copilot@1.0.129`).
