# Playwright (Python)

**Tags:** `#playwright` `#python` `#browserautomation` `#headless` `#chromium` `#webappsec` `#xss` `#clickjacking` `#spa` `#screenshots` `#web`

Microsoft's browser-automation library: it drives Chromium, Firefox and WebKit from Python (sync or asyncio). On a test it is the tool for anything where **a real browser engine is the ground truth** and `requests`/`curl` can't tell you the answer:

- does a payload *execute*, or does it only reflect?
- what API calls does a SPA make once its JavaScript runs?
- how do I script a JS-heavy login and reuse the session?
- can this page be framed?

It also produces clean screenshot, HAR and trace evidence. Everything goes through Burp if you want it to.

**Source:** https://github.com/microsoft/playwright-python · docs https://playwright.dev/python/
**Install (Kali, verified):** a venv, not apt. See [[#Install]].

```bash
python3 -m venv ~/venvs/pw && ~/venvs/pw/bin/pip install playwright
~/venvs/pw/bin/python -m playwright screenshot --full-page https://target.com/ target.png   # needs a browser, see Install
```

> [!note] **Why not Selenium / requests?** `requests` never runs JavaScript, so it can't see DOM XSS, SPA routes, or tokens a script puts in `localStorage`. Selenium can, but Playwright adds things Selenium lacks:
> - **auto-waiting**
> - **network interception** (`page.route`): read, modify, block or fake any request or response from Python
> - **one-call session save/restore** (`storage_state`)
> - built-in **HAR** recording and **tracing**
> - the same API for all three engines
>
> The [[Tools/Scripting/JavaScript|JavaScript]] version (`npm i playwright`) has the same API. This note uses Python.

---

## Install

| Platform | Command | Notes |
|---|---|---|
| **Kali / Debian** | `python3 -m venv ~/venvs/pw && ~/venvs/pw/bin/pip install playwright` | Verified: **1.66.0**. The pip wheel bundles its own Node driver (~160 MB) |
| Browser, option A | Pass `executable_path="/usr/bin/chromium"` to `launch()` | **No download.** Kali's Chromium 156 works with 1.66. Python API only: the CLI subcommands need option B |
| Browser, option B | `python -m playwright install --only-shell chromium` | Playwright's pinned **headless shell**, ~290 MB in `~/.cache/ms-playwright` (or `$PLAYWRIGHT_BROWSERS_PATH`). Needed for `playwright screenshot`/`pdf`/`codegen`. **Its traffic is cleaner**, see the warning below |
| Windows | `py -m venv pw` → `pw\Scripts\pip install playwright` → `pw\Scripts\python -m playwright install chromium` | Or skip the download and use the installed Edge with `launch(channel="msedge")` (not tested here) |
| macOS | `python3 -m venv pw && pw/bin/pip install playwright && pw/bin/python -m playwright install chromium` | Or use the installed Chrome with `launch(channel="chrome")` (not tested here). WebKit (`p.webkit`) is the closest thing to Safari |

> [!warning] **Kali's apt package is broken.** `python3-playwright` (1.55.0+ds) is installed by default, but its driver is hard-wired to `/usr/bin/node` + `/usr/share/nodejs/playwright/cli.js`. Neither is present (`nodejs` and `node-playwright` aren't dependencies), so `sync_playwright()` dies with `FileNotFoundError: '/usr/bin/node'`. Installing `node-playwright` is no clean fix either: it's **1.38**, a client/driver version skew (not tested). Use the venv. Don't `pip install --user` on Kali (PEP 668, and user-site packages shadow system ones).

> [!warning] **System Chromium talks to Google.** Driven through a proxy, `/usr/bin/chromium` also opened `accounts.google.com` and `update.googleapis.com` connections. That's noise in Burp history and **out-of-scope egress** from the test box. Playwright's own headless shell (option B) sent **only** the target requests (verified with mitmdump). Use option B when traffic must stay in scope.

---

## Launch & context options

```python
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.chromium.launch(executable_path="/usr/bin/chromium")   # drop for the bundled shell
    ctx = browser.new_context(ignore_https_errors=True)
    page = ctx.new_page()
    page.goto("https://target.com/")
    print(page.title())
    browser.close()
```

| Where | Option | Use |
|---|---|---|
| `launch()` | `headless=False` | Watch it (needs a display) |
| `launch()` | `proxy={"server": "http://127.0.0.1:8080"}` | Send everything through Burp. `bypass` for exclusions, `username`/`password` for proxy auth, `socks5://` works |
| `launch()` | `executable_path=` / `channel="chrome"\|"msedge"` | Use an installed browser instead of a downloaded one |
| `launch()` | `args=[...]`, `slow_mo=250` | Raw Chromium switches; slow every action down for demos |
| `new_context()` | `ignore_https_errors=True` | Accept Burp's CA / self-signed lab certs without installing anything |
| `new_context()` | `storage_state="state.json"` | Start already logged in (see [[#2. Log in once, reuse the session]]) |
| `new_context()` | `user_agent=`, `extra_http_headers={...}` | Set the UA. Add an engagement-ID header on every request if the client asked for one |
| `new_context()` | `http_credentials={"username":..., "password":...}` | HTTP auth prompts (Basic/Digest) |
| `new_context()` | `record_har_path="x.har"` | Full HAR of everything, written on `ctx.close()` |
| `new_context()` | `viewport={"width":1280,"height":800}`, `device` presets | Consistent screenshots; mobile views |

**Headless is detectable.** Measured on Kali Chromium 156: the UA contains `HeadlessChrome/156.0.0.0` and `navigator.webdriver` is `true`. If a target serves you something different from a normal browser (bot walls, a different login flow), that's why. Set `user_agent=` to match what the client allow-listed, or run `headless=False`.

---

## CLI

`python -m playwright <cmd>` (or `playwright` inside the venv). All of these need the **bundled** browser (option B):

```bash
# Evidence screenshot of a rendered (JS-executed) page
playwright screenshot --full-page --wait-for-timeout 1000 --ignore-https-errors "https://target.com/search?q=test" shot.png

# Same, plus a HAR of every request the page made (quick SPA endpoint dump)
playwright screenshot --save-har spa.har https://target.com/app spa.png

# Through Burp, with a saved login
playwright screenshot --proxy-server http://127.0.0.1:8080 --ignore-https-errors --load-storage state.json https://target.com/admin admin.png

# Record clicks as a Python script (GUI): log in by hand and save the session for later scripts
playwright codegen --target python -o login.py --save-storage state.json https://target.com/login

# Print to PDF; open a trace (see Tracing)
playwright pdf https://target.com/report report.pdf
playwright show-trace trace.zip
```

| Command | Use |
|---|---|
| `screenshot` / `pdf` | One-shot render. Shared flags: `--proxy-server`, `--ignore-https-errors`, `--load-storage`/`--save-storage`, `--save-har`, `--http-credentials`, `--user-agent`, `--device`, `--wait-for-selector` |
| `codegen` | Records your clicks as code (`--target python` / `python-async`). The fastest way to script a messy login |
| `open` / `cr` / `ff` / `wk` | Open an interactive browser with the same flags |
| `show-trace` | Trace viewer. ⚠ `-h` here means `--host`; use `--help` |
| `install` / `install --list` / `uninstall` | Manage downloaded browsers |
| `mcp` | Runs the Playwright MCP server (new in recent versions). See [[Services/Web Services/MCP - Model Context Protocol|MCP]] for the attack surface of browser-capable MCP servers |

---

## Recipes

All of these ran against a local lab app (reflected and DOM sinks, cookie login, SPA, framing headers) on Kali with Playwright 1.66 + Chromium 156.

### 1. Route everything through Burp

```python
browser = p.chromium.launch(executable_path="/usr/bin/chromium",
                            proxy={"server": "http://127.0.0.1:8080"})
ctx = browser.new_context(ignore_https_errors=True)
```

Every scripted step then lands in Burp's HTTP history, so it can be replayed, scanned, or shown in the report. Loopback targets **are** proxied too (verified; no `<-loopback>` bypass needed).

### 2. Log in once, reuse the session

```python
# login_save.py: script the login (or record it with `playwright codegen`), save the session
ctx = browser.new_context()
page = ctx.new_page()
page.goto("https://target.com/login")
page.fill("input[name=u]", "admin")
page.fill("input[name=p]", "Password1")
page.click("button[type=submit]")
page.wait_for_url("**/app")
ctx.storage_state(path="state.json")          # all cookies (incl. HttpOnly) + localStorage per origin
for c in ctx.cookies():
    print(c["name"], c["value"], "httpOnly=", c["httpOnly"])
print(page.evaluate("JSON.stringify(localStorage)"))   # SPA bearer tokens / JWTs often live here
```

```python
# Any later script starts authenticated
ctx = browser.new_context(storage_state="state.json")
page = ctx.new_page(); page.goto("https://target.com/app")

# Raw HTTP calls that share the browser session's cookies (no page needed)
r = ctx.request.get("https://target.com/api/v1/me")
print(r.status, r.json())
```

> [!tip] Make one `state.json` per role (admin, user, tenant A, tenant B). Pairing them is how you test access control in a JS-heavy app: load role A's state and request role B's object IDs. Treat `state.json` as a credential: it holds live session cookies.

### 3. Map a SPA's real API calls

```python
seen = set()
ctx = browser.new_context(record_har_path="spa.har")       # full HAR on close
page = ctx.new_page()
def log(req):
    if req.resource_type in ("xhr", "fetch") and (req.method, req.url) not in seen:
        seen.add((req.method, req.url))
        custom = {k: v for k, v in req.headers.items() if k.lower().startswith("x-")}
        print(f"{req.method:6} {req.url}  {custom}  body={req.post_data!r}")
page.on("request", log)
page.goto("https://target.com/app", wait_until="networkidle")
# ...click through the app (page.click / page.goto) to trigger more routes...
ctx.close()
```

This catches what static JS scraping misses: endpoints built at runtime, custom auth headers (`x-api-key`), and request bodies. Feed the list into [[Class notes/HTB Academy/CWES Claude/API Attacks|API Attacks]] testing or a [[Tools/Scanning/ffuf|ffuf]] wordlist.

### 4. Tamper with requests and responses in flight

```python
import json
def flip_role(route):
    resp = route.fetch()                              # perform the real request
    data = resp.json(); data["role"] = "admin"        # tamper with the response
    route.fulfill(response=resp, body=json.dumps(data))

page.route("**/api/v1/users/me", flip_role)                                   # client-side authz test
page.route("**/*.{png,jpg,woff2}", lambda route: route.abort())               # drop noise
page.route("**/api/**", lambda route: route.continue_(
    headers={**route.request.headers, "x-api-key": "other-tenant-key"}))      # verified: server receives the new value
```

Use this for **client-side-only access control**: if flipping `role` in a response unlocks admin UI, then replay that UI's requests and see whether the **server** enforces it. The override sticks for the whole page, including later in-page `fetch()` calls.

> [!warning] **Route handler arity.** Playwright passes `(route, request)` to any handler that takes **two** parameters. A loop-closure trick like `lambda r, u=url: ...` gets its `u` silently replaced by the Request object. Bind values with a factory function instead (see [[#6. Clickjacking check with evidence]]).

### 5. Confirm XSS actually executes

```python
#!/usr/bin/env python3
"""xss_confirm.py: which payloads EXECUTE (not just reflect)?  usage: xss_confirm.py 'http://t/search?q=FUZZ' payloads.txt"""
import sys
from urllib.parse import quote
from playwright.sync_api import sync_playwright

TARGET = sys.argv[1]                                  # FUZZ marks the injection point; works for #FUZZ (DOM) too
PAYLOADS = [l.rstrip("\n") for l in open(sys.argv[2]) if l.strip()]

with sync_playwright() as p:
    browser = p.chromium.launch(executable_path="/usr/bin/chromium")
    for payload in PAYLOADS:
        page = browser.new_page()
        fired = []
        page.on("dialog", lambda d: (fired.append(f"{d.type}:{d.message}"), d.dismiss()))
        page.on("console", lambda m: fired.append(f"console:{m.text}") if "XSSFIRED" in m.text else None)
        page.goto(TARGET.replace("FUZZ", quote(payload, safe="")), wait_until="load")
        page.wait_for_timeout(500)                    # let onerror/onload/timers fire
        print(("[+] EXECUTED " if fired else "[-] inert    ") + payload + ("  -> " + ", ".join(fired) if fired else ""))
        page.close()
    browser.close()
```

The `dialog` handler catches `alert`/`confirm`/`prompt` and dismisses them, so a payload never hangs the run. Use a `console.log('XSSFIRED')` marker for payloads that avoid dialogs, which is also kinder than `alert` on a shared environment.

Lab output for the same 6 payloads against a reflected sink vs an `innerHTML = location.hash` DOM sink:

| Payload | Reflected | DOM (`innerHTML`) |
|---|---|---|
| `<script>alert(1)</script>` | ✅ executed | ❌ inert |
| `<img src=x onerror=alert(document.domain)>` | ✅ | ✅ |
| `<svg onload=console.log('XSSFIRED')>` | ✅ | ✅ |
| `<details open ontoggle=confirm(1)>` | ✅ | ✅ |
| `<script>prompt(1)</script>` | ✅ | ❌ inert |
| `"><b>just-html</b>` | ❌ (HTML injection only) | ❌ |

This is the point of running a real browser: **`<script>` inserted via `innerHTML` never runs**, while event-handler payloads do. A reflection-only scanner gets both sinks wrong in opposite directions. Payload families and contexts: [[Class notes/HTB Academy/CPTS v2 (claude)/Cross-Site Scripting (XSS)|Cross-Site Scripting (XSS)]].

### 6. Clickjacking check with evidence

```python
#!/usr/bin/env python3
"""framecheck.py: can a cross-origin page frame each target?  usage: framecheck.py URL [URL...]
Prints FRAMEABLE/blocked and saves framed-<n>.png (a PoC screenshot) for each frameable URL."""
import sys, threading, html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote
from playwright.sync_api import sync_playwright

class PoC(BaseHTTPRequestHandler):            # real local origin: http://127.0.0.1:8001/poc?u=<target>
    def log_message(self, *a): pass
    def do_GET(self):
        target = parse_qs(urlparse(self.path).query).get("u", [None])[0]
        if not target:                        # e.g. the browser's /favicon.ico
            self.send_response(404); self.end_headers(); return
        body = f'<h3>Clickjacking PoC</h3><iframe src="{html.escape(target)}" width=1000 height=600></iframe>'
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
        self.wfile.write(body.encode())

srv = ThreadingHTTPServer(("127.0.0.1", 8001), PoC)
threading.Thread(target=srv.serve_forever, daemon=True).start()

with sync_playwright() as p:
    browser = p.chromium.launch(executable_path="/usr/bin/chromium")
    for n, url in enumerate(sys.argv[1:], 1):
        page = browser.new_page()
        page.goto("http://127.0.0.1:8001/poc?u=" + quote(url, safe=""))
        page.wait_for_timeout(1500)
        child = page.frames[1] if len(page.frames) > 1 else None
        # A refused frame (X-Frame-Options / CSP frame-ancestors) becomes chrome-error://chromewebdata/
        framed = bool(child) and not child.url.startswith("chrome-error")
        print(("[!] FRAMEABLE " if framed else "[ ] blocked   ") + url)
        if framed:
            page.screenshot(path=f"framed-{n}.png")
        page.close()
    browser.close()
srv.shutdown()
```

Verified: `X-Frame-Options: DENY` and `CSP: frame-ancestors 'none'` both show as **blocked**, and a page with neither shows as **FRAMEABLE**, with a screenshot of the target inside the PoC frame.

> [!warning] **Why the PoC is served from a real local server.** Two simpler designs gave wrong answers:
> - **Checking the child frame's `innerText`** says "framed" for everything, because Chromium's error page has text too. Check for a `chrome-error://` URL instead.
> - **Faking the PoC origin with `page.route`** makes Chromium's **Local Network Access** protection block a "public" page from framing a private or loopback target. Every internal target then shows as blocked, whatever its headers say.

Background: [[Sr Tester Role/Topics/Clickjacking|Clickjacking]].

### 7. Screenshot sweep (EyeWitness / aquatone-style)

```python
#!/usr/bin/env python3
"""sweep.py: concurrent full-page screenshots + status + title.  usage: sweep.py urls.txt [outdir]"""
import asyncio, sys, re, pathlib
from playwright.async_api import async_playwright

URLS = [u.strip() for u in open(sys.argv[1]) if u.strip()]
OUT = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else "shots"); OUT.mkdir(exist_ok=True)
SEM = asyncio.Semaphore(5)                     # concurrency: keep it polite

async def grab(ctx, url):
    async with SEM:
        page = await ctx.new_page()
        try:
            resp = await page.goto(url, timeout=15000, wait_until="domcontentloaded")
            fname = OUT / (re.sub(r"[^A-Za-z0-9]+", "_", url)[:120] + ".png")
            await page.screenshot(path=fname, full_page=True)
            print(f"{resp.status if resp else '---'}\t{(await page.title())[:60]!r}\t{url}")
        except Exception as e:
            print(f"ERR\t{str(e).splitlines()[0][:70]}\t{url}")   # e.g. net::ERR_CONNECTION_REFUSED
        finally:
            await page.close()

async def main():
    async with async_playwright() as p:
        browser = await p.chromium.launch(executable_path="/usr/bin/chromium")
        ctx = await browser.new_context(ignore_https_errors=True, viewport={"width": 1280, "height": 800})
        await asyncio.gather(*(grab(ctx, u) for u in URLS))
        await browser.close()

asyncio.run(main())
```

Unlike [[Tools/Web/eyewitness|EyeWitness]] / [[Tools/Web/aquatone|aquatone]], you can add `storage_state=` to screenshot **authenticated** pages, or `proxy=` to log the sweep in Burp.

> [!note] A 4xx/5xx with an **empty body** makes Chromium raise `net::ERR_HTTP_RESPONSE_CODE_FAILURE` instead of returning the status. The sweep reports it as `ERR` (seen with an empty 404 in the lab). A non-empty error page returns normally with its status.

### 8. Tracing: a replayable evidence package

```python
ctx.tracing.start(screenshots=True, snapshots=True)
# ... the steps that reproduce the finding ...
ctx.tracing.stop(path="finding-H3-trace.zip")
```

`playwright show-trace finding-H3-trace.zip` opens a step-by-step timeline: a DOM snapshot and screenshot per action, plus each step's network requests and responses. It's useful for the client's developers and for re-testing a fix. It contains whatever the session saw (cookies, tokens), so handle it like other report evidence.

---

## Gotchas (all hit during verification)

| Symptom | Cause / fix |
|---|---|
| `FileNotFoundError: '/usr/bin/node'` on `sync_playwright()` | Kali's apt `python3-playwright`. Use the pip venv ([[#Install]]) |
| `Executable doesn't exist at ~/.cache/ms-playwright/chromium_headless_shell-…` | No downloaded browser. Run `playwright install --only-shell chromium`, or pass `executable_path="/usr/bin/chromium"` |
| Venv warning `Unexpected value in sys.prefix` | You called the venv's python through a relative `../` path. Use an absolute path |
| `<script>` payload "doesn't work" on a DOM sink | `innerHTML` never runs `<script>`. Use event-handler payloads ([[#5. Confirm XSS actually executes]]) |
| Route-handler variables have the wrong value | Handler arity: two parameters means you receive `(route, request)` |
| Internal target "blocked" from framing whatever its headers say | Local Network Access: the PoC origin must be private too ([[#6. Clickjacking check with evidence]]) |
| Burp history full of Google domains | System Chromium background traffic. Use the bundled headless shell |
| `set_content()` with an `<iframe>` hangs until timeout | The `about:blank` parent never reaches `load`. Serve the HTML from a real origin instead |
| `show-trace -h` errors | `-h` is `--host` there; use `--help` |

---

## Quick Reference

| Goal | Command / snippet |
|---|---|
| Install (Kali) | `python3 -m venv ~/venvs/pw && ~/venvs/pw/bin/pip install playwright` |
| Use system Chromium | `p.chromium.launch(executable_path="/usr/bin/chromium")` |
| Bundled browser (clean traffic, CLI) | `python -m playwright install --only-shell chromium` |
| Through Burp | `launch(proxy={"server":"http://127.0.0.1:8080"})` + `new_context(ignore_https_errors=True)` |
| Save / reuse login | `ctx.storage_state(path="state.json")` / `new_context(storage_state="state.json")` |
| Record a login as code | `playwright codegen --target python -o login.py --save-storage state.json URL` |
| Dump SPA API calls | `page.on("request", ...)` filtered to `xhr`/`fetch`, or `--save-har` |
| Tamper with a response | `page.route(pattern, h)` → `route.fetch()` → `route.fulfill(response=r, body=...)` |
| Confirm XSS executes | `page.on("dialog", ...)` + console marker, see `xss_confirm.py` |
| Clickjacking evidence | `framecheck.py URL...` (local PoC origin, `chrome-error://` check) |
| Rendered screenshot | `playwright screenshot --full-page URL out.png` |
| Evidence trace | `ctx.tracing.start(screenshots=True, snapshots=True)` → `stop(path=...)` → `show-trace` |

> [!note] **See also:** [[Techniques/Browser-Driven Testing|Browser-Driven Testing]] (which browser tool when, chaining, CDP attach), [[Tools/Web/mitmproxy|mitmproxy]] (script the traffic: `proxy=` into an add-on), [[Tools/Web/gowitness|gowitness]] (screenshot sweeps at scale), [[Tools/Scripting/Python|Python]] (scripting basics), [[Tools/Web/Burpsuite|Burp Suite]] (proxy target), [[Class notes/HTB Academy/CPTS v2 (claude)/Cross-Site Scripting (XSS)|Cross-Site Scripting (XSS)]], [[Sr Tester Role/Topics/Clickjacking|Clickjacking]], [[Tools/Web/eyewitness|EyeWitness]] / [[Tools/Web/aquatone|aquatone]] (screenshot sweeps), [[Class notes/HTB Academy/CWES Claude/API Attacks|API Attacks]] (endpoints mapped from SPA traffic), [[Services/Web Services/MCP - Model Context Protocol|MCP]] (`playwright mcp`), [[Tools/Web/Burp MCP|Burp MCP]] (the Burp-side counterpart for agent-driven testing), [[Methdocs/Claude/WEB-00-Overview|Web methodology]].

---

*Created: 2026-12-15*
*Updated: 2026-12-17*
*Model: claude-opus-5-5*
