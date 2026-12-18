# MCP Server Scanner (Burp BApp)

**Tags:** `#burp` `#mcp` `#scanner` `#ai` `#jsonrpc` `#oauth` `#ssrf` `#web` `#tooling`

A Burp extension that **pentests [[Services/Web Services/MCP - Model Context Protocol|MCP]] servers**. It connects to a server as an MCP client, lists its tools, resources, resource templates and prompts, and turns each one into a JSON-RPC request with fuzzable insertion points. It then runs its own MCP-specific checks: injection, traversal, SSRF, auth, sessions, OAuth and access control between users.

> [!important] It works in the **opposite direction** to [[Tools/Web/Burp MCP|Burp MCP]]. In Burp MCP, Burp *is* the MCP server and an AI client drives Burp. Here the MCP server is the **target**, and Burp attacks it. No AI is involved anywhere.

| Edition | What you get |
|---|---|
| **Community** | Connect (including OAuth sign-in), browse tools/resources/templates/prompts, *Ask server for values*, **Send to** Repeater / Intruder / Organizer / Comparer / Decoder. A good manual-testing harness: it handles the handshake, session headers and the SSE stream for you |
| **Pro** | Everything above, plus **Scan** (18 checks), **Check access** (comparing users), **Collect IDs**, and capability probes at Connect. The out-of-band checks need **Burp Collaborator** |

**Source:** https://github.com/portswigger/mcp-server-scanner (BApp *MCP Server Scanner*, v2.3.1, by Peter Hendy / PortSwigger)
**Verification:** The UI labels, scan modes and write-tool logic come from the source at `f0bea88` (2026-12-18). The lab run used **Burp Pro 2026.12.4** with all of the bundled vulnerable test server's flaws switched on, on `127.0.0.1:18003` (§6). It took one scan in *Scan with extension* mode: 31,172 requests over about 1 h 50 min, 54 issues, exported as XML. Each issue was cross-checked against the server's own request log. **Docs only, not run:** Check access / Collect IDs, the JWT and OAuth-token checks, *Scan with Burp Scanner* mode, and the legacy SSE transport.

```mermaid
flowchart LR
    subgraph Burp["Burp Suite (Win / Linux / macOS)"]
        EXT["MCP Server Scanner tab<br/>Connect · Scan · Check access"]
        PX["local SSE proxy<br/>(ephemeral loopback port)"]
        ISS["Target › Issues<br/>(or Dashboard in Burp Scanner mode)"]
    end
    T["Target MCP server<br/>/mcp · /sse · OAuth AS"]
    C["Burp Collaborator<br/>*.oastify.com"]
    EXT -- "JSON-RPC: initialize / server/discover,<br/>tools/call, resources/read, prompts/get" --> T
    EXT -.->|"text/event-stream replies"| PX
    PX --> T
    T -.->|"OOB DNS/HTTP from SSRF,<br/>blind command injection"| C
    C --> EXT
    EXT --> ISS
```

---

## 1. Install

**BApp Store (easiest):** **Extensions → BApp Store → MCP Server Scanner → Install.** It needs Burp's Java 17+ runtime, which every current Burp ships with. The **MCP Server Scanner** tab appears once it's installed.

**From source** (to pin a commit or read what you're running):

```bash
git clone https://github.com/portswigger/mcp-server-scanner && cd mcp-server-scanner
./gradlew shadowJar      # needs a JDK 17+, not just a JRE
# → build/libs/mcp-server-scanner-extension-2.3.1-all.jar
# Burp: Extensions → Installed → Add → Java → select the -all.jar
```

> [!tip] On **macOS**, Burp scans several times slower while its window is hidden or the screen is locked, because App Nap moves it to the efficiency cores. Turn App Nap off for Burp and restart it:
> `defaults write "$(/usr/libexec/PlistBuddy -c 'Print CFBundleIdentifier' '/Applications/Burp Suite Professional.app/Contents/Info.plist')" NSAppSleepDisabled -bool YES`
> On Windows and Linux, nothing extra is needed.

---

## 2. Connect

1. Open the **MCP Server Scanner** tab, enter the endpoint (e.g. `https://target/mcp`, or an SSE server's `/sse`) and click **Connect**.
2. The primary user sits next to Connect: **as [User 1 · Detect automatically ▾]**. Detect automatically works like this:
   - It tries with no credentials first.
   - It runs the OAuth 2.1 + PKCE sign-in if the server advertises it.
   - If the server refuses, a strip under the endpoint asks for a bearer token and reconnects with it.
3. **Server Info → Connection** shows what it actually negotiated: mode, transport, protocol version, effective endpoint and auth.

**Transport** offers **Auto** (the default), or forcing a specific protocol family. Auto tries them in this order:

| Mode | Protocol | Sessions |
|---|---|---|
| Modern HTTP (`server/discover`) | 2026-07-28, stateless | **No `Mcp-Session-Id`** |
| Streamable HTTP | handshake era (`initialize`), 2024-11-05 → 2025-11-25 | `Mcp-Session-Id` issued and required |
| Legacy SSE | `GET /sse` + `POST /messages?session_id=` | Per-stream session ID |

> [!warning] **Auto picks the newest protocol the server speaks, and it hides session bugs.** In the lab the server spoke both modern HTTP and Streamable HTTP, and Auto chose modern. About 25.5k of the 31k scan requests carried `MCP-Protocol-Version: 2026-07-28` and no session ID. As a result, **the session lifecycle and session binding checks reported nothing**, even though the server issues sequential IDs (`session-000001`, `-000002`, …) and its DELETE is ignored. Those checks run only when the server issues `Mcp-Session-Id`.
> **If Server Info shows the modern protocol but the server also accepts `initialize`, scan twice: once on Auto, once with Transport forced to Streamable HTTP.** A client that still uses the old handshake is exposed to bugs the modern-protocol scan can't see.

**Auth options per user (Users tab):** none, bearer token, custom headers, OAuth 2.1 + PKCE, and for machine-to-machine servers the **OAuth client credentials** grant. The shared OAuth client is set in the **Client** tab:
- **Auto** registration.
- **Pre-registered** client ID.
- **Client ID Metadata Document**.
- Legacy **Dynamic registration**.

The OAuth callback listens on a random loopback port. If the authorization server requires an exact registered redirect URI, **set a fixed callback port**. Credentials stay in memory and are never saved to the project.

**Networking:** **Send requests through Burp** (on by default) applies Burp's upstream proxy, client TLS certificates and TLS settings. Some requests still go straight out, because Burp won't hand streamed `text/event-stream` replies to extensions: the legacy SSE stream, and probes that must read an open stream. Upstream proxy settings don't apply to those.

---

## 3. Scan (Pro)

Click **Scan** and pick a mode:

| Mode (menu label) | Runs | Results in |
|---|---|---|
| **Scan with extension (recommended)** | The extension's MCP checks only, on its own engine | **Target › Issues**; progress in the extension's **Logger** sub-tab |
| **Scan with Burp Scanner** | The MCP checks **plus Burp's built-in active checks**, as a Burp audit task | Burp's **Dashboard** |

Every reply the extension receives also goes through Burp's **passive** checks, including installed passive extensions such as secret scanners. Exchanges over 256 KB are skipped. To turn this off, untick **Passively scan responses the extension receives** in Settings.

### Write tools: what gets called

Scanning calls tools for real. A tool counts as **read-only only if** the server annotates it `readOnlyHint: true` **and** its name doesn't look like a write (`ToolSafety.java`). Every other tool, or any tool with `destructiveHint: true`, counts as one that **may write**. Before calling those, Scan shows **"Scan write tools?"**, and Check access shows **"Replay write tools as other users?"**.

> [!warning] Annotations are **self-declared by the server**, so they don't guarantee anything. On a production server, review the tools list before you agree to scan write tools, and untick anything that sends mail, moves money or deletes data. The extension also never re-sends a request that may write.

### Settings worth knowing

| Setting | Default | Why it matters |
|---|---|---|
| **Requests → Offer MCP headers as insertion points** | off | Fuzzes `Mcp-Method`, `Mcp-Name`, `MCP-Protocol-Version` and `Mcp-Session-Id`. In the lab, the `Mcp-Method` header was itself an SSRF sink |
| **Requests → Completion, logging and subscription** | on when advertised | Builds `completion/complete`, `logging/setLevel` and `resources/subscribe` requests. Expect lots of these: 6.7k of the lab's 31k requests were `completion/complete` |
| **Requests → Fuzz request metadata (_meta) on every request** | off | By default `params._meta` is fuzzed once per server, because it's shared code. Turn this on only if you suspect per-method handling |
| **SSRF probe schemes** | HTTP + HTTPS | The SSRF filter-bypass check sends up to 57 calls per URL argument, for at most four URL arguments per tool |
| **Handle auth and sessions in Burp tools** | off | When on, Repeater and Intruder replays go through the extension's proxy, which adds a **fresh token and a live session** each time. Turn it on before using Intruder on a server with expiring tokens |
| **Test OAuth consent with my sign-in** | off, per project | Lets the consent check act on *your* signed-in account (registers probe clients, may redeem a code). Pro only |
| **Save as my defaults** | — | Settings follow the Burp **project**. This button makes the current ones the starting point for new projects |

---

## 4. The checks

| Check | Scope | Finds | Needs |
|---|---|---|---|
| Unauthenticated request execution | per request | Operations that run with the credential removed | A credential configured, or the finding is only Low/Tentative (lab) |
| Session binding across identities | per host | User B's token running in user A's session | A compared user, and **sessions** (see the Transport warning in §2) |
| Origin/Host admission | per host | DNS-rebinding / CSRF admission. **High** when CORS lets a foreign origin read replies | — |
| Cross-client response leak | per host | Clients sending the same JSON-RPC `id` receive each other's results | — |
| Command injection | per field | Shell metacharacter breakouts, an arithmetic echo, and an argument-injection (`--flag`) variant | Collaborator for the blind cases |
| File path traversal | per field | Plain / encoded / prefix-sibling escapes, plus absolute paths as **"arbitrary host file read"** | — |
| SQL injection | per field + URI segments | Differential: two syntax families compared with a same-characters control over three rounds. A tool built to run SQL is skipped | — |
| Outbound request (SSRF) | per field | A server-side fetch of a Collaborator host, including tricks to get past URL prefix allowlists. **High** if the server sent credentials | Collaborator |
| SSRF address filter bypass | per URL-valued argument | Alternate loopback/IP spellings getting past a block list | Collaborator for the HTTP probes |
| Downstream route escape | per field | An ID argument built into a backend API path that reaches sibling routes | — |
| JWT access token validation | per host | `alg:none`, forged signature, HS/RS confusion, wrong `aud`/`iss`, expired tokens | A **JWT** credential |
| OAuth refresh grant validation | per host | Refresh with a missing or wrong client secret, scope expansion | An OAuth sign-in |
| OAuth token audience validation (on by default) | per host | A token issued for another resource being accepted. It refreshes **your** grant for a made-up resource, and may register a second client | An OAuth sign-in |
| OAuth redirect policy | per host | A code delivered to an unregistered redirect URI, `javascript:` registration, wildcards, open dynamic registration | The authorization server |
| OAuth consent page reflection | per host | `client_name` / `state` rendered as HTML (XSS candidates on the consent page) | The authorization server |
| OAuth authorization without login or consent (+ code redeemed twice) | per host | Codes issued without a login or consent page, code reuse or race | The authorization server |
| Sibling route auth parity | per host | `/mcp` needs auth but `/message`, `/messages`, `/sse`, `/mcp/` or `/mcp_message` doesn't | `/mcp` must refuse without credentials |
| Session lifecycle | per host | Guessable `Mcp-Session-Id` (sequential, UUIDv1/v7, ULID, KSUID…), and sessions still alive after DELETE | Sessions |
| Unadvertised capabilities (Info) | per host | Methods that answer even though `initialize` doesn't declare them | — |

**The access-control findings come from Check access, not Scan (§5).** The extension's own tests use deliberately vulnerable third-party MCP servers at known CVE versions; they live in the repo's `cve-targets/` folder.

---

## 5. Access control between users (Pro, Check access)

This is the MCP equivalent of Autorize: it compares what each user can list, call and read.

1. **Users tab:** the **Primary user** owns the objects. Add **Compared users** with **Add user ▾**, and set each one's access level relative to the primary: **Same (peer)**, **Less access** or **More access**.
2. For each user, set a **Private marker**: text only that user should ever see, such as a unique string inside their private document. If it shows up in another user's result, that's a **High / Firm** leak. **Without a marker, object-level findings stay Tentative.**
3. Give each user **owned values** (`documentId → 42`). A made-up ID fails for everyone and hides the bug. Either type them in, or run **Collect IDs** (Access tab) to harvest them from replies.
4. **Access tab → Check access.** Every item is tried as its owner, as each compared user, as **No credential**, and as a **Fake token** (a freshly made-up bearer token). On the grid, set **Who should reach it** per item, and mark shared items **Anyone — same result for everyone** to silence them.

Findings: a lower-privilege user calling a forbidden operation; a private marker leaking; the owner's object reachable by ID; **a fake token listing more tools than the real user** (an unknown token mapped to a service account, CVE-2026-34953 shape); and an anonymous caller listing more than a signed-in user.

---

## 6. Lab: the bundled vulnerable server

The extension ships **`test-server/`**, an MCP server plus OAuth authorization server with **53 switchable flaws**. Each flaw has a `vulnerable` and a `safe` mode, so one server can show a check firing and then staying quiet.

> [!warning] In vulnerable mode it really runs shell commands, `eval()` and arbitrary file reads **on the machine running it**. Bind it to loopback only.

```bash
pipx install uv                         # Kali: pipx, not pip
cd mcp-server-scanner/test-server && uv sync
uv run mcp-test-server --list-vulns     # name + one-line summary of all 53
uv run mcp-test-server --host 127.0.0.1 --port 18003 --request-log ./req.jsonl          # every flaw on
uv run mcp-test-server --port 18003 --default-mode safe --vuln sql_literal_injection=vulnerable   # one flaw on
# or: docker compose up --build   (port 8000)
# Windows/macOS: same uv commands (uv has native installers); needs Python 3.11+
```

| Lab helper | Use |
|---|---|
| `curl -X PUT 127.0.0.1:18003/_test/vulns -d '{"traversal_plain":"safe"}'` | Switch a flaw on or off **without a restart** |
| `GET /_test/requests` / `--request-log FILE` | Every request the scanner sent, including ones refused. This is how to audit what a check really did |
| `GET /_test/fetches` | Every outbound fetch the server made (SSRF sinks) |
| `POST /_test/mint-token` | A valid RS256 JWT, for the JWT checks (`unauthenticated_execution=safe` too) |
| Fixture users | Bearer `alice-token` (admin, marker `ALICE-PRIVATE-7f3c`), `bob-token` (member, `BOB-PRIVATE-91ad`), `carol-token` (reader). Use them for Check access |
| `--consent auto` | `/authorize` returns a code immediately. **Needed** for the OAuth redirect code-delivery tests; the default `prompt` mode only exercises reflection |

### Lab result: all flaws on, Auto transport, no credentials, Scan with extension

| Caught (54 issues) | Count |
|---|---|
| **High:** SQL injection (`count_rows.table` Firm, `find_note.title`), OS command injection (`ping_host` arithmetic echo, `archive_logs` via Collaborator DNS), file traversal filter bypass (encoded ×3), arbitrary host file read (×9) | 16 |
| **Medium:** SSRF ×10, including `_meta.progressToken`, `params.cursor`, `params.uri`, `params.name` and **the `Mcp-Method` header**; Host + Origin admission | 11 |
| **Low:** prefix-sibling traversal ×3, unauthenticated execution (Tentative, because the baseline itself had no credential), SSRF DNS-only ×2, unencrypted HTTP | 7 |
| **Info:** OAuth dynamic registration accepts any-host and `javascript:` redirect URIs, consent page reflects `client_name`/`state`, error redirect to an unregistered URI, possible downstream route escape ×8, **code execution argument** (`calculate`), email disclosed | 20 |

| Missed, and why | Lesson |
|---|---|
| **Session lifecycle** (sequential IDs, DELETE ignored) | Auto chose the sessionless 2026-07-28 protocol, see §2. Rescan with Transport forced to **Streamable HTTP** |
| **`get_license` route escape.** The scanner *sent* `../token` and got back the admin token (`downstream-protected-marker-4931`), but filed nothing | **A real false negative.** The route-escape check only reports at Info anyway. Grep the Logger or `/_test/requests` for marker-like responses, or rerun suspect ID arguments in Intruder |
| `calculate` Python `eval()` rated **Info / Tentative** | It's **RCE**: `__import__("os").getuid()` returned `1000`. **Don't trust the severity on interpreter findings**; confirm by hand and rate it yourself |
| `render_greeting` JS eval | `node` isn't installed on this VM, so the tool couldn't run. That's the environment, not the scanner |
| `secret_disclosure` AWS/GitHub keys | Only Burp's built-in "Email addresses disclosed" fired. Secret detection needs a passive secret-scanner extension (the test server's docs use Gitleaks Integration) |
| JWT, refresh, consent, code-reuse, cross-identity, `auth_*` bypasses | Not exercised: no credential or users were configured, and the `auth_*` flaws are hidden while `unauthenticated_execution` is vulnerable. Rerun with `--default-mode safe`, the specific flaws on, and alice/bob tokens set up |

---

## 7. Triage and export

- **Each issue attaches only the exchanges that prove it**, and they're the **raw exchanges with credentials included**. Right-click an issue → Send to Repeater to reproduce it.
- **Export:** Target → Site map → right-click the host → **Issues → Report issues for this host**, or select issues → **Report selected issues**. Choose **XML** (with Base64 requests/responses) for parsing, or HTML for reading.

  ```bash
  python3 - <<'EOF'
  import xml.etree.ElementTree as ET, collections
  r = ET.parse('mcp-scanner-issues.xml').getroot()
  c = collections.Counter((i.findtext('severity'), i.findtext('confidence'), i.findtext('name')) for i in r.findall('issue'))
  for (s, cf, n), k in sorted(c.items()): print(f'{k:3} {s:11} {cf:9} {n}')
  EOF
  ```

- **Collapse duplicates:** a field "that means the same in every MCP method" (`params.cursor`, `_meta.*`, `params.uri`) is reported **once per endpoint**. It's one root cause, so write it up as one finding.
- **Expect overlap:** "Possible downstream route escape" also fires on the file-traversal tools, which really are path-joining. Keep whichever finding explains the root cause better.
- **Information isn't always low impact:** it covered the `calculate` RCE and the downstream route escapes in the lab. Read every Info item.

---

## 8. Data handling and scope

- **The Burp project file** keeps tool toggles, users, owned values and **issue evidence with bearer tokens, API keys, OAuth tokens and client secrets**. Treat the `.burp` file like a credential store.
- **Collaborator:** with the default public server, payloads look up `*.oastify.com` hosts. That's visible to the target's DNS logs and egress monitoring. Use a private Collaborator if the rules of engagement require it.
- **Scans are intrusive:** malformed JSON-RPC, real tool calls (including writes, once confirmed) and load that can briefly stall the server. The OAuth audience and consent checks **register clients and refresh *your* grant** with the authorization server.
- **Scope:** PortSwigger aims the tool at operators auditing their own deployments. On an engagement, the target MCP server and its authorization server must both be in the written scope. A third-party identity provider (Entra, Okta, Auth0) behind the server usually is **not**. With **Test OAuth consent with my sign-in** on, the consent test skips any authorization server you haven't approved by name.

---

## 9. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Session checks report nothing | Transport is on Auto and the server speaks the sessionless 2026-07-28 protocol. Force **Streamable HTTP** |
| `tools/list` fails after Connect | Logger sub-tab → check the protocol version. Handshake-era servers need `Mcp-Session-Id` |
| OAuth 401 loop | Clock skew, or a token `aud` that doesn't match what the resource expects. Check the refresh failures in the Logger |
| OAuth redirect_uri mismatch | Set a fixed callback port and register `http://127.0.0.1:<port>/…` |
| SSE handshake hangs | The local SSE proxy (ephemeral loopback port) is blocked by a host firewall or loopback policy |
| No out-of-band findings | Collaborator is disabled or unreachable. Run the health check in Burp's Collaborator settings |
| Repeater replay gets 401 / 404 session | The token expired, or the session was closed. Turn on **Handle auth and sessions in Burp tools** |
| Repeater requests missing from Logger | Burp's Logger never records streamed `text/event-stream` replies |
| JAR loads but no tab | Extensions → Installed → Errors/Output tab. Usually a Java version below 17 or a dependency clash |
| Scan very slow (macOS) | App Nap, see §1 |

---

## Alternatives

| Tool | Notes |
|---|---|
| [[Tools/Web/ZAP MCP Scanning\|ZAP MCP Scanning]] (`mcp-import` / `zaproxy/action-mcp-scan`) | ZAP's free equivalent, lab-compared on the same test server. Its generic rules found command injection, SQL injection, eval RCE and one SSRF, but no MCP-native, OAuth or multi-user checks, and the import calls every tool without asking. Head-to-head table in its §5 |
| **mcp-scan** (Invariant Labs) | Reads MCP *client configs* and tool descriptions for tool poisoning and prompt injection. It audits what the model sees; this BApp attacks the server code |
| **MCP Inspector** (`npx @modelcontextprotocol/inspector`) | Official manual debugging client. ⚠ Versions below 0.14.1 have an RCE (CVE-2025-49596) |
| Raw curl | See the Enumeration section of the [[Services/Web Services/MCP - Model Context Protocol\|MCP service note]] |

---

## Quick Reference

| Task | Command / action |
|---|---|
| Install | Extensions → BApp Store → **MCP Server Scanner** |
| Connect | MCP Server Scanner tab → endpoint `…/mcp` (or `/sse`) → **Connect**; check **Server Info → Connection** |
| Test session handling | Transport → **Streamable HTTP** (not Auto) → Connect → Scan |
| Scan (Pro) | **Scan → Scan with extension (recommended)** → issues in Target › Issues |
| Add Burp's own checks | **Scan → Scan with Burp Scanner** → Dashboard |
| Compare users (Pro) | Users → Add user ▾ (token + **Private marker**) → Access → **Collect IDs** → **Check access** |
| Manual testing (Community OK) | Right-click a tool → **Send to ▾** Repeater/Intruder; or **Send all shown ▾** → Organizer |
| Intruder with expiring tokens | Settings → **Handle auth and sessions in Burp tools** |
| Export issues | Site map → host → Issues → **Report issues for this host** → XML |
| Lab target | `cd test-server && uv run mcp-test-server --host 127.0.0.1 --port 18003` |
| What did the scan send? | `curl -s 127.0.0.1:18003/_test/requests` · `/_test/fetches` |

> [!note] **See also:** [[Services/Web Services/MCP - Model Context Protocol|MCP]] (protocol, transports, manual MCP attacks; this tool automates them), [[Tools/Web/Burpsuite|Burp Suite]], [[Tools/Web/Burp MCP|Burp MCP]] (the opposite direction: Burp *as* an MCP server for Claude Code), [[Tools/Web/ZAP MCP|ZAP MCP]] (ZAP's MCP server), [[Tools/Web/ZAP MCP Scanning|ZAP MCP Scanning]] (ZAP's `mcp-import` scanner, compared head-to-head with this one), [[Sr Tester Role/Topics/AI Prompt Injection|AI Prompt Injection]], [[Methdocs/Claude/AI LLM/AI-LLM-00-Overview|AI LLM methodology]].

---

*Created: 2026-12-18*
*Updated: 2026-12-18*
*Model: claude-opus-5-5*
