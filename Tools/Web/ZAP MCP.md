# ZAP MCP (Claude Code ↔ ZAP)

**Tags:** `#zap` `#mcp` `#claudecode` `#ai-assisted-testing` `#scanning` `#web` `#tooling`

ZAP's official **MCP Integration** add-on runs an MCP server inside [[Tools/Web/ZAP|ZAP]], so Claude Code can drive it. It is **scan-centric**:
- spider, AJAX spider and active scan, then read the sites tree, alerts and history;
- generate a report.

There is **no "send this request" tool**. That is the opposite emphasis to [[Tools/Web/Burp MCP|Burp MCP]], which is built around Proxy history and Repeater. Use ZAP MCP to hand an agent the *automated* half of a web test, and Burp MCP for the manual half.

**Source:** https://github.com/zaproxy/zap-extensions/tree/main/addOns/mcp · docs https://www.zaproxy.org/docs/desktop/addons/mcp-integration/
**Status:** **alpha** (the add-on file is `mcp-alpha-0.5.0.zap`, 2026-12-02). Expect tool names and behaviour to shift.

**Verified 2026-12-17:**
- **Lab run:** ZAP 2.17.1 daemon (tarball, then Kali's `zaproxy` package) with the 0.5.0 add-on, against a local `http.server` and then **OWASP Juice Shop** on 127.0.0.1:18002. The full workflow ran over MCP: context → spider → AJAX spider → passive → active scan → alert → raw evidence → report (§6).
- **Server behaviour, probed with curl:** auth, TLS and transport, the tool, resource and prompt lists, and a spider run, an alerts read and report generation all driven over MCP.
- **Claude Code 2.1.258:** connected over both HTTPS and HTTP.
- **Not tested:** the `mcp-import`/GitHub Action scanning direction (docs only) and the LLM Support add-on.

```bash
# ZAP running with the add-on: Options → MCP Integration → Enable MCP Server, copy the key
export NODE_EXTRA_CA_CERTS=~/zap_root_ca.pem          # ZAP's root CA, so Claude Code trusts the TLS (see §3)
claude mcp add --transport http -s user zap https://127.0.0.1:8282/mcp --header "Authorization: <mcp-key>"
claude mcp list                                       # zap: ... ✔ Connected
```

```mermaid
flowchart LR
    CC["Claude Code"] -->|"JSON-RPC over HTTPS POST<br/>Authorization: raw key (no Bearer)"| MCP["ZAP MCP add-on<br/>127.0.0.1:8282 (fixed bind)"]
    MCP --> ZAP["ZAP core: spider, AJAX spider,<br/>active/passive scan, alerts, reports"]
    ZAP -->|"scan traffic"| T["Target"]
    CC <-->|"everything ZAP returns"| LLM["Model provider"]
```

---

## 1. Install

- **ZAP itself:** on Kali, `sudo apt install zaproxy` gives **2.17.1**; it isn't preinstalled. There are also cross-platform release builds on GitHub.
- **The add-on, GUI:** Marketplace → *MCP Integration* → Install. It has **alpha** status.
- **The add-on, headless:** `-addoninstall mcp`. Verified: this downloads `mcp-alpha-0.5.0.zap` from GitHub releases.

## 2. Configure

GUI: **Tools → Options → MCP Integration**. The same settings are available as `-config` keys (verified via the daemon) and as an Automation Framework `mcp-config` job.

| Option | `-config` key | Default | Notes |
|---|---|---|---|
| Enable MCP Server | `mcp.enabled` | **false** | Nothing listens until you turn it on |
| Port | `mcp.port` | **8282** | The **bind address is hardcoded `127.0.0.1`** (`Server.DEFAULT_ADDRESS`), so there's no LAN option to get wrong |
| Require security key | `mcp.securityKeyEnabled` | **true** | — |
| Security key | `mcp.securityKey` | 32-char random alphanumeric, generated if blank | Sent **raw** in `Authorization` (below) |
| Secure Only (reject HTTP) | `mcp.secureOnly` | **true** | Plain HTTP gets **403 "HTTPS required"**. TLS is served on the same port using ZAP's root CA |
| Record MCP requests in history | `mcp.recordInHistory` | false | Turn it on for an audit trail of what the agent asked ZAP to do |

```bash
# Headless, everything at once (lab example; ports from the 18xxx lab range)
zaproxy -daemon -host 127.0.0.1 -port 18080 -addoninstall mcp \
  -config mcp.enabled=true -config mcp.port=18282 -config mcp.securityKey=<long-random-key>
```

> [!warning] Auth quirks, verified
> - The key goes in **`Authorization: <key>`** with **no `Bearer ` prefix**. `Bearer <key>` returns **401** `Invalid or missing security key`.
> - The server ignores the URL path: `/`, `/mcp` or anything else all work. Use `/mcp` by convention.
> - It **doesn't check `Host` or `Origin`**: a forged `Host: evil.example` still got 200. It also answers CORS with `Access-Control-Allow-Origin: *` and allows the `Authorization` header.
>
> So **the key is the only thing between a hostile web page and your ZAP.** The browser you proxy through ZAP trusts ZAP's CA, which means a page in that browser *can* complete TLS to `https://127.0.0.1:8282`. Never blank the key.

## 3. Connect Claude Code

The transport is plain JSON-RPC over POST with JSON responses, and no `Mcp-Session-Id`. The server reports protocol version `2024-11-05`. Claude Code's `--transport http` handles it.

Two things broke the first connection attempts. Both are fixed below.

| Problem (verified) | Fix |
|---|---|
| `https://localhost:8282` → **ConnectionRefused** | ZAP listens on IPv4 only, and here `localhost` resolved to `::1`. On this VM that was a **corrupt `/etc/hosts`**: line 1 read `es127.0.0.1 localhost`, so the only valid `localhost` entry was the IPv6 one. On a healthy hosts file both `127.0.0.1` and `::1` are listed (`getent ahosts localhost` shows `::1` first, which is normal glibc ordering) and clients fall back to IPv4. Java even prefers it. So the check is `getent ahostsv4 localhost`: if it prints nothing, `/etc/hosts` is broken. Either way, **`127.0.0.1`** always works (ZAP's certificate covers it) |
| `SELF_SIGNED_CERT_IN_CHAIN` | Claude Code is Node, so it ignores the OS trust store for this. Export ZAP's root CA and set **`NODE_EXTRA_CA_CERTS`** *before* launching `claude` (or VS Code). Node reads it only at startup |

```bash
# Get ZAP's root CA. GUI: Options → Network → Server Certificates → Save. Or via the ZAP API:
# It's already PEM, despite the .cer-style endpoint (verified), so no openssl conversion is needed
curl -s "http://127.0.0.1:8080/OTHER/core/other/rootcert/?apikey=<zap-api-key>" -o ~/zap_root_ca.pem
echo 'export NODE_EXTRA_CA_CERTS=~/zap_root_ca.pem' >> ~/.zshrc     # new shells pick it up; fully restart VS Code if you run Claude Code there

claude mcp add --transport http -s user zap https://127.0.0.1:8282/mcp --header "Authorization: <mcp-key>"
```

**Simpler loopback-only option:** set `mcp.secureOnly=false` and use `http://127.0.0.1:8282/mcp` (verified: ✔ Connected). The key then crosses loopback in cleartext. That's acceptable on a single-user box and skips the CA step entirely.

- **Scope:** `-s user` stores the key in `~/.claude.json`. `-s project` writes it into `.mcp.json`, which is easy to commit by accident, so avoid that for a real key.
- **ZAP on the Windows host, Claude Code in Kali:** the bind is fixed to loopback, so tunnel it. From Windows run `ssh -N -R 127.0.0.1:8282:127.0.0.1:8282 kali@<kali-ip>` (start sshd on Kali first), then add `https://127.0.0.1:8282/mcp` on Kali. There's no Host check, so unlike Burp the port numbers don't have to match. This is the same pattern as [[Tools/Web/Burp MCP#4. Burp on the Windows host, Claude Code in the Kali VM|Burp MCP §4]]. It's derived from the source, not run end to end.

## 4. What the agent gets

**Tools (17, from `tools/list` on 0.5.0):**

| Group | Tools | Notes |
|---|---|---|
| Info | `zap_version`, `zap_info` | — |
| Scope | `zap_create_context` (`name`, `url`, `include_regexes`, `exclude_regexes`) | Create a context first and pass its **name** as `target`, so scans stay bounded |
| Spider | `zap_start_spider`, `zap_get_spider_status`, `zap_stop_spider` | `target` = a URL (a temporary context is created) or a context name. Returns `scan_id: spider-0`, and the status calls need **that exact string** (`"0"` → "not found") |
| AJAX spider | `zap_start_ajax_spider`, `zap_get_ajax_spider_status` (needs `scan_id: ajaxspider-N`), `zap_stop_ajax_spider` | **Always headless Firefox** over MCP, and it **fails silently** (§6) |
| Active scan | `zap_start_active_scan` (optional `policy`), `zap_get_active_scan_status`, `zap_stop_active_scan` | **Sends attack traffic** |
| Passive | `zap_get_passive_scan_status` | — |
| Data | `zap_get_history` (`id`, `fields`, `body_offset`, `max_body_chars`, default 4000) | Field names are camelCase: `requestHeader`, `requestBody`, `responseHeader`, `responseBody`. `id` must be the **bare number**: an alert's `historyRef` is `zap://history/1378`, so pass `1378` (the full URI → "must be a number") |
| Output | `zap_generate_report` (`file_path`, `template`, `title`) | Writes to **any path the ZAP process can write to**; the parent directory must exist (verified) |
| Resource bridge | `zap_list_resources`, `zap_read_resource` | For clients that only use tools |

- **Resources:** `zap://alerts`, `zap://alerts/{alertRef}`, `zap://sites`, `zap://sites-tree`, `zap://history`, `zap://history/{id}`, `zap://contexts`, `zap://scan-policies`, `zap://scan-status`, `zap://report-templates`.
- **Prompts:** `zap_baseline_scan(target)` and `zap_full_scan(target, policy?)`.
- **Custom tools:** ZAP → Scripts → *Extender* has templates named **Add MCP tool** and **Add MCP resource**. Use them to expose anything else from ZAP, such as a "send request" tool, under your own control.

> [!tip] Need more than the 17 tools? Give Claude the ZAP API instead
> ZAP's full REST API (`http://127.0.0.1:8080/JSON/...?apikey=…`, verified for `rootcert`) covers far more than the MCP surface. It includes requests, the fuzzer, auth, users and session management. Claude Code can call it with curl from Bash, and your Bash permission rules gate it. The MCP add-on is the curated, lower-risk subset.

## 5. Guardrails

The add-on has **no approval prompts**: any `tools/call` that arrives with the key runs immediately. Burp's extension, by contrast, asks before it sends anything. That makes Claude Code's own permissions the gate. Put them in the engagement folder's `.claude/settings.json`:

```json
{
  "permissions": {
    "allow": [
      "mcp__zap__zap_version", "mcp__zap__zap_info",
      "mcp__zap__zap_get_spider_status", "mcp__zap__zap_get_ajax_spider_status",
      "mcp__zap__zap_get_active_scan_status", "mcp__zap__zap_get_passive_scan_status",
      "mcp__zap__zap_get_history", "mcp__zap__zap_list_resources", "mcp__zap__zap_read_resource"
    ],
    "ask": [
      "mcp__zap__zap_create_context",
      "mcp__zap__zap_start_spider", "mcp__zap__zap_start_ajax_spider",
      "mcp__zap__zap_start_active_scan",
      "mcp__zap__zap_generate_report"
    ]
  }
}
```

- **Scope:** the add-on doesn't enforce scope. A `target` URL means "scan this", even if it came from a hostile response the model just read ([[Sr Tester Role/Topics/AI Prompt Injection|prompt injection]]). Keep `zap_start_*` on `ask`, and steer the agent to named contexts built from your scope list.
- **Report path:** `zap_generate_report` is a file-write primitive wherever the ZAP process can write. That's another reason to keep it on `ask`.
- **ZAP's *Protected* mode does NOT stop this (verified).** With ZAP set to `protect`, an MCP `zap_start_spider` + `zap_start_active_scan` against a URL I never scoped (a second lab server) still sent **764 requests, 228 with attack payloads**. A URL `target` makes the tool create a context for that URL, and the new context is **`inScope=true`**, so Protected mode sees an in-scope target. (`zap_create_context` contexts are in scope too.) Only the `ask` rules above stop an off-scope scan.
- **Bound the blast radius at launch:** `-config scanner.maxScanDurationInMins=<n> -config scanner.maxRuleDurationInMins=<n>` caps every active scan the agent starts (verified: a 6-minute cap held on Juice Shop).

## 6. Working with it

- `Create a ZAP context "eng" for https://app.target.htb with exclude regex .*logout.*, spider it, then summarise the sites tree.`
- `Read zap://alerts, group by risk, and for each Medium+ pull one instance with zap_get_history (headers only) as evidence.`
- `Is the passive scan queue empty? Then generate a traditional-html report to ~/eng/zap-report.html.`
- `Run the zap_baseline_scan prompt for the eng context.` In a lab only: `zap_full_scan`.

### Lab run: OWASP Juice Shop, end to end over MCP

Target: `docker run -d -p 127.0.0.1:18002:3000 bkimminich/juice-shop`. Every step below was a raw MCP `tools/call` or `resources/read`, which is what Claude Code sends.

| Step | Call | Result |
|---|---|---|
| Scope | `zap_create_context {name:"juice", url:"http://127.0.0.1:18002", exclude_regexes:[".*/socket\\.io/.*"]}` | Context created, `inScope=true` |
| Crawl | `zap_start_spider {target:"juice"}` → poll `spider-0` | 119 sites-tree nodes |
| SPA crawl | `zap_start_ajax_spider {target:"juice"}` → poll `ajaxspider-0` | **318 URLs**, but only after the fix below |
| Passive | `zap_get_passive_scan_status` | `idle`, then `zap://alerts`: CORS misconfiguration (x321), CSP missing |
| Attack | `zap_start_active_scan {target:"juice"}` → poll `ascan-N` | **High: SQL Injection**: `GET /rest/products/search?q='(` → 500 |
| Evidence | `zap://alerts/40018` → `historyRef` → `zap_get_history {id:"1378", fields:[…], max_body_chars:160}` | Response body `SQLITE_ERROR: near "(": syntax error` |
| Report | `zap_generate_report {file_path:"…/juice.html", template:"traditional-html"}` | 75 KB HTML |

> [!warning] AJAX spider via MCP: "stopped, 100%" can mean it never ran
> The MCP tool runs a one-off Automation Framework `spiderAjax` job with no `browserId`, so it **always uses headless Firefox**. Neither `-config ajaxSpider.browserId=chrome-headless` nor the API's `setOptionBrowserId` changes that. On this VM the job died with `SessionNotCreatedException … Connection error (POST http://localhost:<port>/session)`: Selenium couldn't reach geckodriver because of the `localhost` → `::1` problem (§3). Yet **the MCP status still said `stopped, Progress: 100%`**, with 0 URLs found.
> - **Detect it:** compare sites-tree node counts before and after, or grep `zap.log` for `Job spiderAjax found N URLs`.
> - **Fix it:** repair `/etc/hosts`, or launch ZAP with `_JAVA_OPTIONS=-Djava.net.preferIPv4Stack=true` (verified: 0 → 318 URLs).
> - **Chrome, outside MCP (GUI/API AJAX spider):** ZAP's bundled ChromeDriver was **159** while Kali's Chromium is **156**, which also fails with `SessionNotCreated`. Point ZAP at Kali's matching driver with `-config selenium.chromeDriver=/usr/bin/chromedriver` (package `chromium-driver`).

## 7. The other direction: ZAP scanning MCP servers

The same add-on can **import an MCP server as a target**, so the passive scanner, active scanner and fuzzer then work its `tools/call`, `resources/read` and `prompts/get`. In the GUI this is **Import → Import MCP Server**. For automation, use the `mcp-import` job, or the `zaproxy/action-mcp-scan` GitHub Action (v0.1.0). This direction belongs to attacking MCP; see [[Services/Web Services/MCP - Model Context Protocol|MCP]]. It is documented only, not tested here.

```yaml
- type: mcp-import
  parameters:
    serverUrl: https://mcp.target.htb/mcp
    securityKey: "Bearer <token>"     # sent verbatim as Authorization; include "Bearer " yourself
```

> [!warning] Active-scanning an MCP server **calls its tools with fuzzed arguments**, and those calls can mutate data. Point it at a test deployment.

## 8. Data handling

The same rules as [[Tools/Web/Burp MCP#8. Data handling (client engagements)|Burp MCP §8]] apply:
- Alerts, history and bodies go to Claude's model provider.
- Claude Code transcripts under `~/.claude/projects/` keep copies.
- The SOW/RoE and the firm's AI policy decide whether this happens on client work at all.

**ZAP's LLM Support add-on** is a different route. ZAP's own chat uses these MCP tools in-process when the provider is marked *Trusted*, and the HTTP server isn't needed. The data then goes to *that* provider instead.

## Alternatives (third-party, unvetted)

| Project | What it is |
|---|---|
| [dtkmn/mcp-zap-server](https://github.com/dtkmn/mcp-zap-server) | Self-hosted ZAP operator MCP with guardrails (~70★, active) |
| [Karacali/mcp-zap](https://github.com/Karacali/mcp-zap) (`mcp-server-zap` on PyPI) | Wraps the ZAP API as a broader tool set (0.1.0) |

---

## Quick Reference

| Task | Command / action |
|---|---|
| Install add-on headless | `zaproxy -daemon … -addoninstall mcp -config mcp.enabled=true` |
| Connect (TLS) | `export NODE_EXTRA_CA_CERTS=~/zap_root_ca.pem` → `claude mcp add --transport http -s user zap https://127.0.0.1:8282/mcp --header "Authorization: <key>"` |
| Connect (loopback HTTP) | `-config mcp.secureOnly=false` → `claude mcp add --transport http -s user zap http://127.0.0.1:8282/mcp --header "Authorization: <key>"` |
| Smoke test | `curl -s --cacert ~/zap_root_ca.pem -X POST https://127.0.0.1:8282/mcp -H "Authorization: <key>" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'` |
| 401 | The key is wrong, or you added `Bearer ` |
| 403 "HTTPS required" | Secure Only is on and you used `http://` |
| ConnectionRefused | `localhost` resolved to `::1` only: `getent ahostsv4 localhost` prints nothing means `/etc/hosts` lacks/garbles the `127.0.0.1 localhost` line; use `127.0.0.1` |
| AJAX spider "100%" but no new URLs | Selenium/geckodriver failed; see `zap.log`. Fix `/etc/hosts` or `_JAVA_OPTIONS=-Djava.net.preferIPv4Stack=true` |
| Evidence for an alert | `zap://alerts/<alertRef>` → `historyRef` number → `zap_get_history {id:"<n>"}` |
| `SELF_SIGNED_CERT_IN_CHAIN` | `NODE_EXTRA_CA_CERTS` not set when `claude` started |
| Status "not found" | Pass the full `scan_id` (`spider-0`), not `0` |

> [!note] **See also:** [[Tools/Web/ZAP|ZAP]] (the platform), [[Tools/Web/Burp MCP|Burp MCP]] (the manual-testing counterpart, with the full Claude Code guardrail and data-handling write-up), [[Services/Web Services/MCP - Model Context Protocol|MCP]] (protocol, plus attacking MCP servers), [[Techniques/Browser-Driven Testing|Browser-Driven Testing]], [[Sr Tester Role/Topics/AI Prompt Injection|AI Prompt Injection]].

---

*Created: 2026-12-17*
*Updated: 2026-12-18*
*Model: claude-opus-5-5*
