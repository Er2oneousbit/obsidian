# Browser-Driven Testing

#BrowserAutomation #HeadlessBrowser #Playwright #mitmproxy #gowitness #BurpSuite #katana #CDP #DevTools #SPA #Evidence #WebAppAttacks

## What is this?

How to use **real browsers as testing tools**: when a browser engine is the only source of truth, which tool does which job, how they chain together, how a session moves between them, and how to attach to a browser that's already running. Use it whenever `curl` and Burp Repeater stop being enough: JavaScript-rendered apps, client-side routing, tokens in `localStorage`, "does this payload actually fire", hundreds of web services to triage visually, or evidence a client can replay. It also covers **exposed DevTools / debugger ports as a finding**, because the same protocol these tools use to drive a browser gives full control of any browser left listening. Pairs with [[Class notes/HTB Academy/CPTS v2 (claude)/Cross-Site Scripting (XSS)|Cross-Site Scripting (XSS)]], [[Class notes/HTB Academy/CWES Claude/API Attacks|API Attacks]], [[Class notes/HTB Academy/CPTS v2 (claude)/Info Gathering|Info Gathering]], [[Techniques/CORS Misconfiguration|CORS Misconfiguration]], and [[Techniques/CSRF Attacks|CSRF Attacks]].

---

## Tools

| Tool | Job in this workflow |
|---|---|
| [[Tools/Web/Playwright\|Playwright]] | **Script a browser**: logins, clicking through SPAs, XSS execution checks, clickjacking PoCs, screenshots/HAR/traces, CDP attach |
| [[Tools/Web/mitmproxy\|mitmproxy]] | **Script the traffic**: add-ons that tag, re-sign or tamper; flow capture → OpenAPI (`mitmproxy2swagger`) |
| [[Tools/Web/Burpsuite\|Burp Suite]] | Manual work on what the scripts surfaced. Its embedded Chromium + **DOM Invader** for DOM sources and sinks |
| [[Tools/Web/Burp MCP\|Burp MCP]] | Hand Burp's history/Repeater/Collaborator to Claude Code (Pro native server adds Burp's browser + scans) |
| [[Tools/Web/gowitness\|gowitness]] | **Visual triage at scale**: Nmap/Nessus/CIDR → screenshots + DB + UI |
| [[Tools/Recon/katana\|katana]] | Headless crawling (`-headless -jc`) to find routes and JS-built endpoints |
| [[Tools/Web/eyewitness\|EyeWitness]] / [[Tools/Web/aquatone\|aquatone]] | Older screenshot sweepers (prefer gowitness) |
| `chromium` + DevTools (F12) | Hand inspection: Network tab "Copy as cURL", Application → Storage, Sources breakpoints on sinks |

---

## Pick the tool

| You need to… | Use | Why not the others |
|---|---|---|
| Triage 50+ web services by eye | **gowitness** (`scan nmap`) → `report server` | Perception-hash grouping collapses identical default pages |
| Find every route and API of a SPA | **katana** `-headless -jc` for breadth, then **Playwright** clicking through as each role for depth | Directory brute-forcing sees one `index.html` |
| Prove a payload *executes* | **Playwright** `xss_confirm.py` (dialog + console hooks) | Reflection ≠ execution. `<script>` via `innerHTML` never runs |
| Hunt DOM sources and sinks manually | **Burp's browser + DOM Invader** | Interactive taint tracking beats scripting here |
| Change traffic by rule (re-sign, swap tokens, flip fields) on every request | **mitmproxy add-on** (alone, or upstream of Burp) | Burp match/replace can't compute (HMACs, nonces) |
| Repeat a multi-step flow as each of 4 roles | **Playwright** + one `storage_state` per role | Re-logging in by hand doesn't scale and isn't repeatable |
| Hand the client a replayable reproduction | **Playwright trace** (`show-trace`) + HAR/flows | Screenshots alone don't show the steps |
| Test a thick or mobile client | **mitmproxy** reverse / WireGuard mode, optionally upstream to Burp | Clients that ignore proxy settings |

---

## How the pieces chain

```mermaid
flowchart LR
  subgraph DRIVE["Drive a browser"]
    PW["Playwright scripts<br/>(roles via storage_state)"]
    GW["gowitness sweep"]
    KT["katana -headless"]
  end
  subgraph PROXY["Proxy layer"]
    MP["mitmproxy :9001<br/>add-ons + -w flows"]
    BP["Burp :8080<br/>manual testing"]
  end
  T["Target"]
  PW --> MP
  GW --> MP
  KT --> MP
  MP -->|"--mode upstream"| BP
  BP --> T
  MP --> F["flows.mitm"]
  F -->|"mitmproxy2swagger -f flow"| OAS["OpenAPI spec"]
  PW --> EV["screenshots / HAR / trace.zip"]
  GW --> DB["gowitness DB + report UI"]
```

Every hop shown was verified individually, with a mitmdump instance standing in for Burp. Run only the layers you need. The common setups are **Playwright → Burp** (scripted reach, manual depth) and **client → Burp → mitmproxy** (Burp first, so a mitmproxy `request()` hook can re-sign whatever you edit in Burp; see [[Tools/Web/mitmproxy#Add-ons (the reason to use it)|mitmproxy add-ons]]).

```python
# Playwright into the chain (a self-signed/mitm CA is fine for the browser context)
browser = p.chromium.launch(proxy={"server": "http://127.0.0.1:9001"})
ctx = browser.new_context(ignore_https_errors=True, storage_state="admin.json")
```

```bash
mitmdump -s pentest_addon.py --mode upstream:http://127.0.0.1:8080 --ssl-insecure -p 9001 -w flows.mitm
gowitness scan nmap -f nmap.xml -o --service-contains http --chrome-proxy http://127.0.0.1:9001 --write-db
```

---

## Workflow: authenticated SPA mapping → API spec

1. **Log in once per role** and save the session: `playwright codegen --target python -o login.py --save-storage admin.json https://target/login`. Repeat for `user.json`, `tenantB.json`, and so on.
2. **Crawl for breadth**: `katana -u https://target -headless -jc -d 3` for routes and bundle-embedded paths.
3. **Exercise each role through the proxy**: a Playwright script loads `storage_state=<role>.json`, visits the routes, and clicks the main actions. mitmproxy writes `flows-<role>.mitm`. Endpoint logging is [[Tools/Web/Playwright#3. Map a SPA's real API calls|Playwright recipe 3]].
4. **Generate the spec**: `mitmproxy2swagger -i flows-admin.mitm -o spec.yml -p https://target/api -f flow`, then delete `ignore:` on the paths you want and run a second pass.
5. **Diff the roles**: endpoints in the admin flows but absent from the user flows become **access-control test cases**. Replay them with `user.json`'s cookies via `ctx.request` or Burp.
6. Feed the spec into API testing ([[Class notes/HTB Academy/CWES Claude/API Attacks|API Attacks]]) and the paths into [[Tools/Scanning/ffuf|ffuf]].

---

## Carrying a session between tools

A browser login lives in cookies and storage. Playwright's `storage_state` JSON holds both, and other tools mostly want a `Cookie:` header:

```python
#!/usr/bin/env python3
"""state2cookie.py: Playwright storage_state -> Cookie header.  usage: state2cookie.py state.json <domain>"""
import json, sys
state, domain = json.load(open(sys.argv[1])), sys.argv[2]
pairs = [f"{c['name']}={c['value']}" for c in state["cookies"]
         if c["domain"].lstrip(".") == domain or domain.endswith(c["domain"].lstrip("."))]
print("Cookie: " + "; ".join(pairs))
```

```bash
H=$(python3 state2cookie.py admin.json target.com)          # -> "Cookie: sid=...; csrftoken=..."
curl -s -H "$H" https://target.com/api/v1/me
ffuf -u https://target.com/api/FUZZ -w api-words.txt -H "$H"
sqlmap -u "https://target.com/item?id=1" -H "$H" --batch
gowitness scan file -f urls.txt --chrome-header "$H" --write-db     # verified: gets the logged-in page
```

| Session lives in… | Extract with | Notes |
|---|---|---|
| Cookies (incl. **HttpOnly**) | `ctx.cookies()` / `storage_state` | HttpOnly blocks page JS, **not** automation |
| `localStorage` / `sessionStorage` | `page.evaluate("JSON.stringify(localStorage)")` | SPAs often keep the bearer JWT here. Send it as `Authorization: Bearer …` |
| Request headers only (in memory) | Playwright `page.on("request")`, or mitmproxy | Grab the `Authorization` header off a live request |

> [!warning] `state.json`, HARs, traces and flow files contain **live session credentials** for the client's system. Store them with the engagement evidence, keep them out of the vault and git, and delete them per the data-handling terms.

---

## Attaching to a running browser (DevTools / CDP)

Chromium-family browsers (Chrome, Edge, Chromium, Electron apps, headless render services) expose the **Chrome DevTools Protocol** when started with `--remote-debugging-port`. Playwright, gowitness and Burp all drive browsers through it. You can also attach to **your own** already-open browser, which is handy when an SSO/MFA login is easiest done by hand.

```bash
# Start a debuggable browser with a separate profile
chromium --remote-debugging-port=9222 --user-data-dir=/tmp/cdp-profile https://target/login
# Windows:  "C:\Program Files\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9222 --user-data-dir=%TEMP%\cdp-profile
# macOS:    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --remote-debugging-port=9222 --user-data-dir=/tmp/cdp-profile
curl -s http://127.0.0.1:9222/json/version     # Browser version + webSocketDebuggerUrl
curl -s http://127.0.0.1:9222/json/list        # open tabs with per-tab ws:// URLs
```

```python
#!/usr/bin/env python3
"""cdp_attach.py: attach to a running DevTools endpoint and inventory it.  usage: cdp_attach.py http://127.0.0.1:9222"""
import sys
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    browser = p.chromium.connect_over_cdp(sys.argv[1])
    print("browser:", browser.version)
    for i, ctx in enumerate(browser.contexts):
        for pg in ctx.pages:
            print(f"ctx{i} tab: {pg.url}  title={pg.title()!r}")
        for c in ctx.cookies():                      # every cookie in the profile, HttpOnly included
            print(f"ctx{i} cookie: {c['domain']} {c['name']}={c['value'][:12]}... httpOnly={c['httpOnly']}")
    cdp = browser.new_browser_cdp_session()          # raw CDP for anything not wrapped
    print("targets:", len(cdp.send("Target.getTargets")["targetInfos"]))
```

Verified on Chromium 156:
- **Separate clients share the browser.** One client logged in, a second unrelated attach listed that tab and read the **HttpOnly** session cookie, and the browser kept running afterwards.
- **`browser.close()` on a CDP attach only disconnects.** The target browser stayed up.
- **The port binds `127.0.0.1`** by default.
- **The HTTP endpoints reject non-IP `Host` headers** (`Host header is specified and is not an IP address or localhost.`). That's Chromium's DNS-rebinding guard.
- **gowitness `--chrome-wss-url` opens a new context**, so it doesn't see the attached browser's logged-in session. Use `--chrome-header` instead (see above).

> [!note] Chrome **136+** refuses `--remote-debugging-port` on the **default** user-data directory (Google's 2025 change, meant to stop malware from attaching to people's real profiles), so always pass `--user-data-dir`. That's from Google's announcement and wasn't tested here (Kali's Chromium was always run with a separate profile).

---

## Exposed debug ports as a finding

The same protocol is a vulnerability when it's reachable by someone it shouldn't be. Look for it during internal scans, in containers and CI, and on hosts you've landed on.

| Port | What | Where it turns up |
|---|---|---|
| **9222** (or any port set via `--remote-debugging-port`) | Chrome DevTools Protocol | Headless render/PDF/screenshot services, Selenium/automation grids, CI runners, kiosk apps, Electron apps started with the flag, developer workstations |
| **9229** | Node.js inspector (`node --inspect`) | Node services and Electron main processes run in debug mode |

```bash
# Discovery
nmap -p 9222,9229 --open -sV <range>
curl -s http://<host>:9222/json/version      # DevTools: returns Browser + webSocketDebuggerUrl
curl -s http://<host>:9229/json/list         # Node inspector: same /json style (documented; not tested, no Node on the VM)
```

| Condition | Impact |
|---|---|
| DevTools port reachable (network, container port mapping, SSH forward) | **Full control of that browser**: every tab, every cookie (HttpOnly too), `localStorage`, arbitrary JavaScript in any open origin, navigation to internal URLs from the browser's network position (SSRF-like). Verified in the lab via `cdp_attach.py` |
| Only on loopback, but you have a shell as **any** local user | The same, against whoever's browser it is. A post-exploitation path to SaaS sessions on a compromised workstation or jump box |
| Node inspector (9229) reachable | A debugger on a Node process can evaluate code in it, i.e. **code execution as that service** (Node's documented debugger behaviour; not tested here) |

> [!warning] Treat this as **proving access, not using it**. List the targets (`/json/version`, `/json/list`) and show one cookie name or a tab title to demonstrate impact, then stop. Don't take over real users' sessions beyond what the rules of engagement explicitly allow.

**Remediation:** don't ship `--remote-debugging-port` / `--inspect` in production; bind to loopback and don't publish the port from containers; put the headless renderer in an isolated network namespace; for Electron, use the `EnableNodeCliInspectArguments` / `RunAsNode` fuses (off) in release builds ([[Methdocs/Claude/THICK-00-Overview|thick-client methodology]]).

---

## Headless ≠ the user's browser

| Difference | Effect on testing | Handle it |
|---|---|---|
| UA contains `HeadlessChrome`, `navigator.webdriver === true` (verified) | Bot walls, CAPTCHAs, or a different login flow | Set `user_agent=` as agreed with the client, run `headless=False`, or do that step by hand and attach over CDP |
| Background traffic (Kali's system Chromium contacted Google update and accounts endpoints; Playwright's headless shell didn't) | Out-of-scope egress and noise in Burp | Use Playwright's bundled shell; in Playwright, `page.route("**/*", ...)` with `route.abort()` for non-scope hosts |
| Chromium's **Local Network Access** rules | A public-origin PoC can't frame or fetch private/loopback targets, which breaks lab PoCs (see [[Tools/Web/Playwright#6. Clickjacking check with evidence\|framecheck]]) | Serve PoCs from a real origin that's in the same address space as the target |
| A 4xx/5xx with an empty body becomes `net::ERR_HTTP_RESPONSE_CODE_FAILURE` (Playwright and gowitness both) | Status codes go missing from sweeps | Expect errors in the output; gowitness needs `--log-scan-errors` to show them |

---

## Evidence

| Artifact | Produce with | Good for |
|---|---|---|
| Full-page screenshot | `page.screenshot(full_page=True)`, `playwright screenshot --full-page`, gowitness `--screenshot-fullpage --screenshot-format png` | Report figures |
| HAR | `new_context(record_har_path=)`, `playwright screenshot --save-har`, `mitmdump --set hardump=` | Every request/response. Feeds `mitmproxy2swagger` |
| Playwright trace | `ctx.tracing.start(screenshots=True, snapshots=True)` → `stop(path=)` → `playwright show-trace` | A step-by-step reproduction for developers and retests |
| mitmproxy flows | `mitmdump -w flows.mitm` → `-nr` with filters, `-C` to replay | Exact bytes, replayable |
| gowitness report | `gowitness report generate --zip-name …` | A visual inventory appendix |

All of these hold client data and session material. Redact before they go into a report ([[_Pentest Artifacts/_Template/Reporting Tricks|Reporting Tricks]]).

---

## Quick Reference

| Goal | Command / snippet |
|---|---|
| Visual triage from Nmap | `gowitness scan nmap -f n.xml -o --service-contains http --chrome-path /usr/bin/chromium --write-db` → `gowitness report server` |
| Headless crawl | `katana -u https://target -headless -jc -d 3` |
| Script through Burp/mitm | `launch(proxy={"server":"http://127.0.0.1:9001"})` + `new_context(ignore_https_errors=True)` |
| mitm add-on layer before Burp | `mitmdump -s addon.py --mode upstream:http://127.0.0.1:8080 --ssl-insecure -p 9001 -w flows.mitm` |
| Save / reuse a login | `ctx.storage_state(path="role.json")` / `new_context(storage_state="role.json")` |
| Session → CLI tools | `H=$(python3 state2cookie.py role.json target.com)` → `curl -H "$H"`, `ffuf -H "$H"`, `gowitness --chrome-header "$H"` |
| Flows → OpenAPI | `mitmproxy2swagger -i flows.mitm -o spec.yml -p https://target/api -f flow` (2 passes) |
| Debuggable browser | `chromium --remote-debugging-port=9222 --user-data-dir=/tmp/cdp-profile` |
| Attach + inventory | `cdp_attach.py http://127.0.0.1:9222` |
| Find exposed debuggers | `nmap -p 9222,9229 --open <range>` → `curl http://host:9222/json/version` |

---

*Created: 2026-12-15*
*Updated: 2026-12-17*
*Model: claude-opus-5-5*
