# ZAP MCP Scanning (mcp-import / action-mcp-scan)

**Tags:** `#zap` `#mcp` `#scanner` `#ai` `#jsonrpc` `#automation` `#ci` `#web` `#tooling`

ZAP's free way to **pentest [[Services/Web Services/MCP - Model Context Protocol|MCP]] servers**. The *MCP Integration* add-on's importer connects to a server and lists its tools, resources, templates and prompts. It then sends **one sample request for each** and records them in ZAP's history and sites tree. From there, ZAP's ordinary active scanner, passive scanner and fuzzer work on the JSON-RPC parameters like any other API traffic.

> [!important] This is the **opposite direction** to [[Tools/Web/ZAP MCP|ZAP MCP]], where ZAP *is* an MCP server driven by Claude Code. The same add-on does both. Its Burp counterpart is [[Tools/Web/MCP Server Scanner|MCP Server Scanner]], which goes much deeper (§5).

| Way in | What it is |
|---|---|
| GUI | **Import → Import MCP Server** (URL plus an optional Authorization value) |
| Automation Framework | The `mcp-import` job, then the usual `activeScan` / `report` jobs |
| CI | The **`zaproxy/action-mcp-scan`** GitHub Action (v0.1.0) builds the plan for you: `mcp-import → passive → activeScan (policy API) → JSON/HTML/MD reports` |
| Spider | The traditional spider **auto-imports** any response that looks like MCP (an SSE stream, `protocolVersion` or `tools/list` markers). There's nothing to configure |

**Source:** https://github.com/zaproxy/zap-extensions/tree/main/addOns/mcp (add-on `mcp-alpha-0.5.0`) · https://github.com/zaproxy/action-mcp-scan
**Verification:** The importer behaviour comes from the source at `de74c49` (2026-12-18): `McpImporter.java`, `VariantMcpJsonRpc.java` and the help pages. The lab run used **Kali `zaproxy` 2.17.1** headless (`-cmd -autorun`) against the same vulnerable `test-server` as [[Tools/Web/MCP Server Scanner#6. Lab: the bundled vulnerable server|the Burp note §6]], on `127.0.0.1:18003` with all flaws on:
- **Run 1:** the Action's own plan (API policy). 53 requests imported, then 51.5 min and about 29.6k requests of active scanning.
- **Run 2:** Path Traversal only (rule 6). About 5 min, done twice: once for the alerts, once more for the `traditional-json-plus` report.

Every alert was cross-checked against the server's request log. **Not run:** the GitHub Action itself (its plan was run locally instead), Docker, the GUI import, the OAST add-on, or auth via `securityKey`.

---

## 1. What the importer actually sends

These come from the source and the lab request log:

1. `initialize` with **`protocolVersion: 2024-11-05`** (hardcoded), then `notifications/initialized` and `ping`. It keeps the **single** `Mcp-Session-Id` the server returns and reuses it for everything.
2. `tools/list`, `resources/list`, `resources/templates/list` and `prompts/list`, following `nextCursor` for up to 50 pages. The lab server pages every 3 items, and all 21 tools came through.
3. **One `tools/call` per tool**, one `resources/read` per resource and per template, and one `prompts/get` per prompt: **53 requests** in the lab. It also sent a `logging/setLevel {level: info}`.

**Argument values:** string arguments get a value from ZAP's **Value Generator** (Options → Value Generator) when a field name matches. Otherwise the field name itself is used, which in the lab gave `{"path":"path"}`, `{"license_id":"license_id"}` and `{"expression":"expression"}`.

> [!warning] **The import alone calls every tool once, with no confirmation**, including `delete_note`, and it changes the server's logging level. Burp's scanner asks before calling tools that may write; ZAP doesn't. Against anything but a test deployment, **review `tools/list` by hand first**, and either import manually without the destructive tools or don't scan that server.

**Importer limitations seen in the lab:**
- **RFC 6570 reserved templates aren't expanded.** `file:///{+path}` was sent as the literal `file:///+path`, so template-backed resources start from a broken baseline.
- **Nested objects are dropped.** `fetch_document`'s `options` was sent as `{}`, so its nested fields (`options.referer`, `options.tags[]`) were **never fuzzed**. Burp found SSRF in both.
- **Only the old handshake protocol** (`initialize` plus a session). Servers that speak only the stateless 2026-07-28 protocol aren't covered.
- **Only what anonymous or key-holding users can list** gets imported. Tools hidden from that identity are invisible, and there is no comparison between users.

---

## 2. Run it

### Automation Framework plan (the Action's plan, plus the Path Traversal fix)

```yaml
env:
  contexts:
    - name: mcp
      urls: ["https://mcp.target.htb/mcp"]
  parameters: {failOnError: false, progressToStdout: true}
jobs:
  - type: mcp-import
    parameters:
      serverUrl: "https://mcp.target.htb/mcp"
      securityKey: "Bearer ${MCP_TOKEN}"      # sent verbatim as Authorization; add "Bearer " yourself
  - type: passiveScan-wait
    parameters: {maxDuration: 5}
  - type: activeScan                          # the Action's scan
    parameters: {context: mcp, policy: API, maxScanDurationInMins: 60}
  - type: activeScan                          # ADD THIS: API policy has no Path Traversal rule
    parameters: {context: mcp, maxScanDurationInMins: 20}
    policyDefinition:
      defaultStrength: medium
      defaultThreshold: "off"
      rules:
        - {id: 6, name: "Path Traversal", threshold: medium, strength: medium}
  - type: passiveScan-wait
    parameters: {maxDuration: 5}
  - type: report
    parameters: {template: traditional-json-plus, reportDir: /path/to/out, reportFile: mcp-zap}   # -plus = bodies, so you can see WHICH tool
  - type: report
    parameters: {template: traditional-html, reportDir: /path/to/out, reportFile: mcp-zap}
```

```bash
# Kali / Linux (Kali's package is `zaproxy`; elsewhere zap.sh)
zaproxy -cmd -addoninstall mcp                       # once; the add-on isn't bundled
zaproxy -dir ~/zap-mcp -port 18080 -cmd -autorun "$PWD/mcp-plan.yaml"   # -port: 8080 is usually Burp
# Windows:  "C:\Program Files\ZAP\Zed Attack Proxy\zap.bat" -cmd -autorun C:\work\mcp-plan.yaml
# macOS:    /Applications/ZAP.app/Contents/Java/zap.sh -cmd -autorun ~/work/mcp-plan.yaml
# Docker (untested): docker run --rm --network host -v "$PWD":/zap/wrk:rw ghcr.io/zaproxy/zaproxy:stable \
#   bash -c "zap.sh -cmd -addoninstall mcp && zap.sh -cmd -autorun /zap/wrk/mcp-plan.yaml"
#   (--network host so the container can reach a loopback MCP server; the Action installs the add-on the same way)
```

> [!tip] `-cmd -autorun` needs the **absolute path** to the plan, and `failOnError: false` keeps one rule's error from failing the whole plan. A run ends with `Automation plan succeeded!`.

### GitHub Action (CI on your own MCP server)

```yaml
- uses: zaproxy/action-mcp-scan@v0.1.0
  with:
    target: 'https://staging.example.com/mcp'
    security_key: ${{ secrets.MCP_TOKEN }}      # full Authorization value
    fail_action: true
    # For Path Traversal coverage, use zaproxy/action-af with the plan above instead;
    # this Action's template is fixed to policy: API.
```

---

## 3. Lab result: Action plan vs the vulnerable server

| ZAP alert (rule) | Real flaw | Notes |
|---|---|---|
| **Remote OS Command Injection** (90020), High | `ping_host.host` | `host&cat /etc/passwd&` → `root:x:0:0` |
| **Remote OS Command Injection (Time Based)** (90037), High | `archive_logs.label` (blind) | `label&sleep 15&`. ZAP finds the blind case **by timing**, without Collaborator |
| **SQL Injection** (40018), High | `find_note.title` | `title' OR '1'='1' -- `. **Missed `count_rows.table`** (table-name injection) |
| **Server Side Template Injection (Blind)** (90036), High/High | `calculate.expression`, a Python `eval()` **RCE** | Mislabelled, but correctly rated High. Burp rated the same bug Info/Tentative |
| **Remote File Inclusion** (7), High | `fetch_document.url`, really **SSRF** | The server fetched `http://www.google.com/` (evidence `<title>Google</title>`). The target needs outbound internet for this to show |
| **Path Traversal** (6), High, **run 2 only** | `read_file_*`, `review_file_*`, `file://` resources… | **Not in the API policy.** Added as its own job: one alert (`review_file_plain` → `/etc/passwd`) |
| X-Content-Type-Options Header Missing, Low | — | Noise for a JSON-RPC API |

**Missed outright:** SSRF in every other field. ZAP's payloads **did** make the server fetch from `initialize.clientInfo`, `cursor`, `params.uri` and tool arguments (about 1,000 entries in the server's fetch log across the runs), but with no out-of-band listener it couldn't see them. `_meta` and the request headers were never fuzzed at all, Host/Origin admission (DNS rebinding), session ID predictability, the downstream route escapes, all the OAuth authorization-server checks, unauthenticated execution, and the AWS/GitHub secrets in `get_deployment_config`.

### Reading ZAP's MCP alerts: one alert ≠ one tool

- **Every request goes to the same URL (`/mcp`).** ZAP names the node by the **JSON shape** of the body: `…/mcp ()({jsonrpc,id,method,params:{name,arguments:{path}}})`. So **every tool with the same argument shape collapses into one alert.** In the lab, one Path Traversal alert stood in for about 9 vulnerable surfaces.
- The scanner also **stops on a parameter after its first hit**. `read_file_plain` got exactly one `/etc/passwd` probe.
- **To find which tool is affected,** use the **`traditional-json-plus`** (or `-xml-plus` / `-html-plus`) report, whose `request-body` shows `params.name`. In the GUI, open the alert's message.
- **After a hit, fuzz the other tools by hand.** Take every tool with a `path`/`file`/`uri` argument → Fuzzer (right-click the history entry → Attack → Fuzz). Never assume one alert means one bug.

---

## 4. Getting more out of it

- **Blind SSRF / out-of-band:** install and configure the **OAST** add-on (Interactsh/BOAST callback) so the RFI/SSRF and blind injection rules have a listener. *Untested here*; without it, nothing that only shows up out-of-band gets reported.
- **Authenticated servers:** `securityKey` is one static `Authorization` value for the whole run, with no refresh. For OAuth servers, get a token by hand and use a long-lived one, or use ZAP's `ZAP_AUTH_HEADER` / `ZAP_AUTH_HEADER_VALUE` / `ZAP_AUTH_HEADER_SITE` env vars (which the Action forwards).
- **Better baseline values:** add Value Generator entries for the server's argument names (a real `license_id`, `doc_id`, file name). A baseline that already errors makes the differential rules (SQLi, route escape) much weaker.
- **Manual follow-up:** every imported request is in History. Use **Requester** and **Fuzzer** for anything ZAP's rules don't model, such as IDOR between users, sessions and OAuth (see the [[Services/Web Services/MCP - Model Context Protocol|MCP note]]).
- **Cap it:** an MCP server is a single URL with hundreds of insertion points. Run 1 took 51.5 min and about 29.6k requests even on the API policy, so always set `maxScanDurationInMins`.

---

## 5. ZAP vs Burp MCP Server Scanner (same target, same day)

| | ZAP `mcp-import` + active scan | Burp [[Tools/Web/MCP Server Scanner\|MCP Server Scanner]] |
|---|---|---|
| Cost | Free | Scanning is **Pro**; Community gets browsing and Send-to only |
| Run (lab) | 53 imported → ~29.6k req / 51.5 min (+5 min PT) | ~31k req / ~1 h 50 min |
| Real findings (lab) | Cmd inj ×2, SQLi ×1, eval RCE, SSRF ×1, traversal ×1 (with the extra job) | 54 issues: everything at left **plus** SQLi in `count_rows`, 15 traversal issues (plain/encoded/prefix-sibling), SSRF ×12 (including headers and `_meta`), Host/Origin, OAuth registration/redirect/consent reflection, route escape |
| MCP-specific checks | None. Generic web rules aimed at JSON params | 18 MCP-native checks (sessions, OAuth, JWT, admission, cross-client leak) |
| Multi-user / IDOR | No | **Check access** with private markers |
| Write-tool safety | **None.** The import calls every tool | Read-only detection + "Scan write tools?" prompt |
| Out-of-band | Only with the OAST add-on | Collaborator built in |
| Protocols | 2024-11-05 handshake only | Modern 2026-07-28, Streamable HTTP and legacy SSE |
| CI | **GitHub Action** | None documented (the repo's own tests drive headless Burp Pro) |
| Reporting | One alert per *argument shape*; needs `-plus` reports to see the tool | One issue per field or tool, with attached evidence |

**When to use which:**
- **ZAP** is the free first pass and the CI gate for an MCP server you own. Its time-based blind injection and eval detection work well.
- **Burp's scanner** is the pentest tool: it covers the MCP-native and OAuth checks ZAP doesn't have, plus access control between users.
- **On an engagement, do both if you can.** Neither alone found everything: ZAP rated the eval RCE High where Burp said Info.

---

## Quick Reference

| Task | Command / action |
|---|---|
| Install add-on | `zaproxy -cmd -addoninstall mcp` (GUI: Manage Add-ons → MCP Integration) |
| Import (GUI) | **Import → Import MCP Server** → URL + optional `Authorization` value |
| Headless run | `zaproxy -dir ~/zap-mcp -port 18080 -cmd -autorun /abs/path/mcp-plan.yaml` |
| Auth | `mcp-import.parameters.securityKey: "Bearer <token>"` (sent verbatim) |
| Fix the Path Traversal gap | An extra `activeScan` with `policyDefinition` → rule `id: 6` (§2) |
| See *which* tool an alert is for | Report template **`traditional-json-plus`** → `request-body` → `params.name` |
| CI | `uses: zaproxy/action-mcp-scan@v0.1.0` with `target:` / `security_key:` |
| Practice target | Burp scanner repo `test-server/`: `uv run mcp-test-server --host 127.0.0.1 --port 18003` |

> [!note] **See also:** [[Tools/Web/ZAP|ZAP]] (the platform), [[Tools/Web/ZAP MCP|ZAP MCP]] (the same add-on as an MCP *server* for Claude Code), [[Tools/Web/MCP Server Scanner|MCP Server Scanner]] (Burp's deeper MCP scanner; its §6 documents the shared practice target), [[Services/Web Services/MCP - Model Context Protocol|MCP]] (protocol, manual attacks), [[Tools/Web/Burp MCP|Burp MCP]], [[Sr Tester Role/Topics/AI Prompt Injection|AI Prompt Injection]], [[Methdocs/Claude/AI LLM/AI-LLM-00-Overview|AI LLM methodology]].

---

*Created: 2026-12-18*
*Updated: 2026-12-18*
*Model: claude-opus-5-5*
