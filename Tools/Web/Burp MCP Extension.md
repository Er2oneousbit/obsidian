# Burp MCP Extension (BApp "MCP Server")

**Tags:** `#burp` `#mcp` `#claudecode` `#ai-assisted-testing` `#proxy` `#web` `#tooling`

PortSwigger's **MCP Server** BApp turns Burp into an MCP server on `127.0.0.1:9876`, so Claude Code (or any MCP client) can read Proxy history, send requests through Burp, build Repeater/Intruder tabs and use Collaborator. It's the **Community-compatible** option and the one with readable source. On Pro 2026.12.1+ there's also the built-in server: [[Tools/Web/Burp MCP Native|Burp MCP Native]]. **Which one to use, the shared workflow (guardrails, prompts, data handling) and the Windows-host/Kali-VM setup are in the hub: [[Tools/Web/Burp MCP|Burp MCP]].**

| | |
|---|---|
| Edition | Pro **and Community**. Scanner and Collaborator tools are registered only on Pro |
| Endpoint | `http://127.0.0.1:9876/mcp` (Streamable HTTP); legacy SSE at `/` |
| Auth | **None.** It relies on the loopback bind plus Host/Origin/User-Agent checks |
| Gate | Burp approval dialogs before sends and before history/Organizer reads; an auto-approve host list |

**Source:** https://github.com/PortSwigger/mcp-server (`9ad4384`, 2026-12-17)
**Verification:**
- **Source:** transports, defaults, Host/Origin/User-Agent filtering, approval flags and which tools each one covers (`Tools.kt`), the tool list, Pro-only gating, and the ~5,000-character truncation of history items. The `claude mcp add` syntax was checked against Claude Code 2.1.258 `--help`.
- **Lab, 2026-12-18:** Burp Pro 2026.12.4, extension v1.1.2 (27 tools on Pro), Juice Shop on `127.0.0.1:18002`. The JSON-RPC was driven with curl, exactly as Claude Code sends it.
  - A forged `Host`, a foreign `Origin` and a browser User-Agent each got **403**.
  - Approval behaviour is in the table in §2.
  - Not run: the cross-machine tunnel end to end, and the Community edition.

```bash
# Burp running, MCP tab → Enabled, then:
claude mcp add --transport http -s user burp http://127.0.0.1:9876/mcp
claude mcp list                 # burp: ... ✓ Connected
```

---

## 1. Install

**BApp Store (normal path):** go to **Extensions → BApp Store**, search *MCP Server*, then **Install**. It's listed as Pro + Community, and Burp's own JRE runs it. An **MCP** tab appears.

**Built from source** (only for unreleased commits). The build needs a **full JDK**, because `jar` must be on PATH. Kali's default Java is a JRE (`jar` isn't present; check with `jar --version`), so install `default-jdk` first. On Windows use `gradlew.bat`; on macOS a Homebrew `openjdk` works.

```bash
git clone https://github.com/PortSwigger/mcp-server.git && cd mcp-server
./gradlew embedProxyJar                  # Windows: .\gradlew.bat embedProxyJar
# → build/libs/burp-mcp-all.jar  →  Extensions → Add → Type: Java → select it
```

**Stdio-only clients** (no HTTP transport): the extension's installer extracts `mcp-proxy-all.jar`. Run it with Burp's Java: `<burp-java> -jar mcp-proxy-all.jar --sse-url http://127.0.0.1:9876`.

## 2. Configure (MCP tab)

| Setting | Default | Recommendation |
|---|---|---|
| **Enabled** | on | — |
| **Enable tools that can edit your config** | **off** | Keep it off. It gates `set_project_options`/`set_user_options`, and Burp itself labels it **"WARNING: Can execute code"** |
| **Require approval for HTTP requests** | **on** | Keep it on for client work |
| **Require approval for project data access** | **on** | Covers Proxy HTTP and WebSocket history plus Organizer. The separate *Always allow HTTP history / WebSocket history / Organizer access* boxes bypass it for each source |
| **Auto-Approved HTTP Targets** | empty | Add lab hosts only. `*.example.com` wildcards and `host:port` entries are supported |
| **Filter config credentials** | on | Keep it on. It hides Platform Authentication, SOCKS proxy and similar secrets in exported config |
| Advanced Options → Server host / Server port | `127.0.0.1:9876` | See the hub's Windows/Kali section before changing it. Burp warns you to reinstall into clients after a change |

### What the approval dialogs cover (lab-confirmed)

| Tool | Burp prompts? | Lab result |
|---|---|---|
| `send_http1_request` / `send_http2_request` | **Yes** (HTTP approval) | Blocked 8 s until approved |
| `get_proxy_http_history[_regex]`, `get_proxy_websocket_history[_regex]`, `get_organizer_items[_regex]` | **Yes** (data-access approval) | Blocked 16 s until approved |
| `get_scanner_issues` | **No** | Returned instantly, **with each issue's full evidence requests/responses** (cookies and tokens included) |
| `get_active_editor_contents` | **No** | Reads whatever request/response editor you have focused (source) |
| `create_repeater_tab`, `send_to_intruder`, `set_active_editor_contents` | No | Nothing is sent; the tab simply appears |
| Collaborator, encoders, `set_proxy_intercept_state`, `set_task_execution_engine_state` | No | — |

> [!warning] **The data-access gate doesn't cover scanner issues or the editor.** After a Burp scan, one `get_scanner_issues` call sends the full evidence traffic to the model without a click. On client work, put both tools under Claude Code's `ask` rules (§4).

> [!warning] Approval buttons are sticky
> A send dialog offers **Allow Once / Always Allow Host / Always Allow Host:Port / Deny**. Choosing *Always Allow* **permanently adds that host to the auto-approve list**. The extension doesn't check Burp's **target scope** at all. The approval dialog and that list are the only gates in Burp, so review the list between engagements.

## 3. Tool map (27 on Pro)

| Task | Tools | Notes |
|---|---|---|
| Read traffic | `get_proxy_http_history_regex` (use first), `get_proxy_http_history`, `get_proxy_websocket_history[_regex]`, `get_organizer_items[_regex]` | Paged with `count`/`offset`. Each item is JSON **capped at ~5,000 chars** (`... (truncated)`), so resend the request to see a full body |
| Send | `send_http1_request` (raw `content`), `send_http2_request` (`pseudoHeaders` + `headers` + `requestBody`) | `targetHostname`/`targetPort`/`usesHttps` decide where it goes, independent of the `Host` header. `send_http1_request` returns the raw `HttpRequestResponse{…}` text |
| Hand back to you | `create_repeater_tab`, `create_repeater_tab_http2`, `send_to_intruder`, `get/set_active_editor_contents` | `create_repeater_tab` answers only `Executed tool`, so check Burp for the tab |
| Out-of-band | `generate_collaborator_payload`, `get_collaborator_interactions` | **Pro only** |
| Findings | `get_scanner_issues` (`count`, `offset`) | **Pro only.** JSON with name, severity, confidence, `baseUrl` and `requestResponses` |
| Utilities | `url_encode/decode`, `base64_encode/decode`, `generate_random_string` | — |
| Burp state | `set_proxy_intercept_state`, `set_task_execution_engine_state`, `output_project_options`/`output_user_options`, `set_project_options`/`set_user_options` | `set_*_options` needs the config-edit checkbox. Their descriptions swap the top-level key: `set_project_options` actually takes `{"project_options":…}` |

**Fewer tools than expected on Community** is normal: the scanner and Collaborator tools are registered only when Burp reports the Professional edition.

## 4. Claude Code permissions for this server

Put this `.claude/settings.json` in the engagement folder. Rules use `mcp__<server-name>__<tool>`, so `burp` here must match the name you gave `claude mcp add`.

```json
{
  "permissions": {
    "allow": [
      "mcp__burp__get_proxy_http_history_regex",
      "mcp__burp__get_organizer_items",
      "mcp__burp__create_repeater_tab",
      "mcp__burp__create_repeater_tab_http2",
      "mcp__burp__url_decode",
      "mcp__burp__base64_decode"
    ],
    "ask": [
      "mcp__burp__send_http1_request",
      "mcp__burp__send_http2_request",
      "mcp__burp__send_to_intruder",
      "mcp__burp__generate_collaborator_payload",
      "mcp__burp__get_scanner_issues",
      "mcp__burp__get_active_editor_contents"
    ],
    "deny": [
      "mcp__burp__set_project_options",
      "mcp__burp__set_user_options",
      "mcp__burp__set_proxy_intercept_state",
      "mcp__burp__set_task_execution_engine_state",
      "mcp__burp__set_active_editor_contents"
    ]
  }
}
```

`get_scanner_issues` and `get_active_editor_contents` sit under `ask` because **Burp never prompts for them** (§2). Claude Code's prompt is the only gate.

**Optional skill:** the repo ships a usage skill at `plugins/burp-suite-mcp-server/skills/burp-mcp/SKILL.md`. It explains which tool to use, why calls hang and what Pro-only gaps look like. It uses the same `SKILL.md` format Claude Code reads, so copying the folder to `~/.claude/skills/burp-mcp/` should work. It was written for Codex and this wasn't tested in Claude Code.

## 5. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `claude mcp list` shows **Failed to connect** | Burp isn't running, the extension isn't loaded, or **Enabled** is unticked. Check `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9876/mcp` from the same machine. Any HTTP code means it's listening |
| `HTTP 400: sessionId query parameter is not provided` | The URL lacks `/mcp`, so it hit the legacy SSE endpoint at `/` |
| **403** | The `Host` isn't `localhost`/`127.0.0.1` on Burp's port (wrong tunnel port, LAN IP), or the client sent a browser-like User-Agent or a non-local `Origin`. Lab-confirmed for all three |
| A tool call "hangs" | An approval dialog is waiting in Burp. Look at the Burp window |
| `... denied by Burp Suite` | Someone clicked **Deny**. Claude should ask you before retrying |
| No scanner or Collaborator tools | Community edition. Expected |
| `set_project_options` refuses | The config-edit checkbox is off (by design) |

---

## Quick Reference

| Task | Command / action |
|---|---|
| Install | Extensions → BApp Store → **MCP Server** |
| Add to Claude Code | `claude mcp add --transport http -s user burp http://127.0.0.1:9876/mcp` |
| Is it listening? | `curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9876/mcp` |
| Ungated data tools | `get_scanner_issues`, `get_active_editor_contents` → Claude Code `ask` |
| Hard-block config edits | Leave *Enable tools that can edit your config* off, and `deny` `set_*_options` |
| Stdio-only client | `<burp-java> -jar mcp-proxy-all.jar --sse-url http://127.0.0.1:9876` |
| Remove | `claude mcp remove burp -s user` |

> [!note] **See also:** [[Tools/Web/Burp MCP|Burp MCP]] (hub: which server, tunnel, guardrails, prompts, data handling), [[Tools/Web/Burp MCP Native|Burp MCP Native]] (the Pro built-in server), [[Tools/Web/Burpsuite|Burp Suite]], [[Tools/Web/MCP Server Scanner|MCP Server Scanner]] (a different BApp that *attacks* MCP servers), [[Services/Web Services/MCP - Model Context Protocol|MCP]].

---

*Created: 2026-12-18*
*Updated: 2026-12-18*
*Model: claude-opus-5-5*
