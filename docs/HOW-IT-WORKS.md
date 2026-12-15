# How OverTop works

**English** · [Türkçe](NASIL-CALISIR.md)

## The two programs

- `overtop` is the desktop app. It starts a small web server on `127.0.0.1` and shows the interface in a native window (Edge WebView2 on Windows, WKWebView on macOS). On Linux it opens your default browser.
- `otop` is the command line tool. It uses the same internal packages.

Both are plain Go, built without cgo (the macOS window bridge is the one exception). Nothing is installed and no driver is loaded. All settings, history and evidence live in a `data` folder next to the program, marked by `portable.toml`.

## Layers

```
Interface   web UI (embedded HTML/JS/CSS)   CLI (otop)   MCP server
Application REST + live stream (SSE)  engine loop  governor  procmon  AI  toolkit
Core        sampler, snapshots, storage (SQLite, pure Go)
HAL         one interface: hal.Provider
Platform    windows | darwin | linux
```

Only the platform layer talks to the operating system. Everything above it is shared by all three systems. If a system cannot do something (for example process control on Linux), the provider returns an error and the interface says so.

## Data flow

1. Once per second (slower when the window is hidden) the engine asks the provider for system and process numbers.
2. The sampler builds a snapshot and keeps a ring buffer of recent history. Snapshots are also written to a local SQLite database.
3. The governor evaluates its rules against each snapshot. In the default dry-run mode it only records what it would do. In enforce mode it acts, and every action is written to an audit log.
4. The interface receives a compact live stream over SSE. It only sends the data the current screen needs.
5. Procmon style events come from a polling monitor, and from a native feed when rights allow: ETW on Windows, the process connector or eBPF on Linux. macOS Endpoint Security is not supported.

## Detections and forensics

- **Rules.** Built-in rules look at process behavior (for example a script host started by an Office app) and carry MITRE ATT&CK technique ids and a plain explanation. Extra rules in Sigma format go into `data/rules/*.yml`. Supported Sigma categories are process creation, network connection, DNS query, file event, registry and image load.
- **Snapshots** record processes, services, startup items, tasks and ports so two moments can be compared.
- **Evidence bundles** copy a set of system facts into a folder with a manifest of SHA-256 hashes. Verification detects any changed file.
- **Pattern scan** supports a subset of YARA (text and hex strings, regex, conditions).
- **Memory dump.** OverTop asks the operating system to write a dump. If the OS refuses, OverTop reports the exact Windows error and the likely causes (privilege, protected process, RunAsPPL, attack surface reduction rules). It does not try to get around those protections.
- **Audit log.** Governor actions and dumps are chained with SHA-256 so tampering with the middle of the log can be detected.

## Security model

- The server listens on loopback only. The start URL carries a one-time ticket that is exchanged for an HttpOnly, SameSite=Strict cookie. Requests must carry a loopback Host header, state-changing endpoints accept POST only with a CSRF header.
- The interface has no inline script or style, so the Content Security Policy is `script-src 'self'; style-src 'self'`. Buttons call a short allow-list of functions.
- Destructive actions need a confirmation. `--read-only` blocks all of them at start-up.
- Data sent to AI providers is masked first (paths, user names, keys). The default provider is local (Ollama). Remote providers need your own API key.
- The optional Windows service is copied to a protected folder, and its local pipe accepts only administrators for commands that change anything.

## Cost at rest

The target is below 1% of one CPU core and below 150 MB of memory when idle. The OverTop process itself meets the CPU target. The window on Windows uses WebView2, which adds several processes and a large fixed amount of memory, so the whole tree does not meet the memory target. `tools/idlebench` measures the tree.

## Limits you should know

- Windows and macOS code is cross-compiled from Linux. Some Windows-only features (ETW stacks and symbols, boot log, persistence scan, per-process GPU) have not been verified on many machines.
- Packages are not code-signed or notarized.
- Detection is heuristic. A finding is a lead, not proof.
- Linux has monitoring but no process control.
