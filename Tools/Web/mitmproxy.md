# mitmproxy

**Tags:** `#mitmproxy` `#mitmdump` `#mitmweb` `#proxy` `#interception` `#python` `#webappsec` `#api` `#thickclient` `#web`

An intercepting HTTP/HTTPS proxy whose real strength is **Python add-ons**: every request and response passes through hooks you write. Burp is better for manual testing. Reach for mitmproxy when traffic needs to be **changed by code** (re-signing, token refresh, rewriting a field on every response), when the client isn't a browser (thick client, mobile app, CLI tool, IoT) and needs reverse, transparent, SOCKS or WireGuard modes, or when you want a headless, scriptable proxy sitting in front of [[Tools/Web/Burpsuite|Burp]] or behind [[Tools/Web/Playwright|Playwright]].

**Source:** https://github.com/mitmproxy/mitmproxy · docs https://docs.mitmproxy.org/stable/
**Install:** preinstalled on Kali (verified **12.2.3**: `mitmproxy`, `mitmweb`, `mitmdump`). Windows: installer from mitmproxy.org. macOS: `brew install --cask mitmproxy` or the installer. All three platforms are supported upstream; only Kali was tested here.

```bash
mitmdump -p 9001                       # headless proxy, prints each flow
curl -x http://127.0.0.1:9001 http://target/      # point a client at it
```

> [!note] Not to be confused with [[Tools/Lateral Movement/mitm6|mitm6]] (IPv6 DNS takeover in AD) or `mitm6`-style network MitM. mitmproxy is an application-layer proxy you point clients at.

---

## Frontends

| Binary | What it is |
|---|---|
| `mitmproxy` | Interactive console UI (flow list, intercept, edit, replay) |
| `mitmweb` | Web UI on `127.0.0.1:8081`. **Token-protected**: the URL with `?token=…` is printed in the log at startup, and `/` without it returns `403` (verified). Flags: `--web-port`, `--web-host`, `--no-web-open-browser` |
| `mitmdump` | No UI: log, script, save and replay. The one you automate |

---

## CA certificate & config dir

On first run, mitmproxy writes its CA into `confdir` (default `~/.mitmproxy/`): `mitmproxy-ca-cert.pem` (`.cer` / `.p12` for Windows/macOS/Android). A client must trust it to accept intercepted HTTPS. With the proxy running, a client can also browse to **http://mitm.it** to download it.

```bash
# Trust per-tool instead of system-wide
curl --cacert ~/.mitmproxy/mitmproxy-ca-cert.pem -x http://127.0.0.1:9001 https://target/
# Without the CA, the client refuses the intercepted cert (curl exit 60), as it should

# Per-engagement CA/config dir instead of ~/.mitmproxy
mitmdump --set confdir=~/engagements/ACME/mitm -p 9001
```

> [!warning] **Upstream cert checks are ON.** By default mitmproxy **verifies the server's certificate**, so a target with a self-signed or internal-CA cert gives the client a **`502`** (`Certificate verify failed: self-signed certificate` in the log). Add `--ssl-insecure` / `-k` for lab and internal targets. Both behaviours were verified against a self-signed `openssl s_server`.

---

## Proxy modes

`--mode` / `-m`, repeatable. Append `@port` or `@host:port` to give a mode its own listener.

| Mode | Use | Verified |
|---|---|---|
| `regular` (default) | Normal explicit proxy: browsers, `curl -x`, tools with a proxy setting | ✅ |
| `upstream:http://127.0.0.1:8080` | Chain into **Burp**: client → mitmproxy (add-ons) → Burp (manual work) → target | ✅ (mitmdump as the upstream stand-in) |
| `reverse:https://api.target@9003` | Client points *at* the proxy as if it were the server. For **thick or mobile clients with a hard-coded host** (edit `hosts`/config so they hit 127.0.0.1:9003) | ✅ |
| `socks5` | Clients that only speak SOCKS | – |
| `transparent` | OS-level redirect (iptables/pf) of traffic from clients that ignore proxy settings | – |
| `wireguard[:keyfile]` | Phone/VM connects with a WireGuard config and all its traffic is proxied. The easiest mobile setup | – |
| `local` | Capture traffic from local processes without configuring them (platform support and privileges vary, see docs) | – |

```bash
# Add-on layer in front of Burp (Burp on 8080, mitmproxy on 9001)
mitmdump -s pentest_addon.py --mode upstream:http://127.0.0.1:8080 -p 9001 --ssl-insecure

# Fixed-endpoint thick client: make it talk to 127.0.0.1:9003 and forward to the real API
mitmdump --mode reverse:https://api.target.com@9003 -w client.mitm
```

---

## Common flags

| Flag | Use |
|---|---|
| `-p 9001` / `--listen-host` | Listener (your proxy port range starts at 9001) |
| `-s script.py` | Load an add-on (repeatable). Edits are reloaded live |
| `-w flows.mitm` | Save all flows. `--set save_stream_filter='~d target.com'` saves only matching ones |
| `-r flows.mitm` / `-n` | Read flows / don't start a proxy (offline analysis) |
| `--flow-detail 0-4` | mitmdump output verbosity (2 adds headers, 3+ adds bodies) |
| `-H "/~d target/X-Forwarded-For/127.0.0.1"` | Set or replace a header on matching flows (empty value deletes it) |
| `-B '/~s/"role":"user"/"role":"admin"'` | Regex replace in bodies (`~q`/`~s` to pick requests or responses) |
| `-M "!//old.target/!//new.target/"` | Map remote: send matching URLs elsewhere (any separator character; `!` avoids `/` clashes) |
| `--map-local "!/app.js!./patched.js"` | Serve a local file instead (patch client JS) |
| `-C flows.mitm` | Client replay: re-send saved requests |
| `--ignore-hosts REGEX` / `--allow-hosts REGEX` | Pass TLS for matching hosts straight through, or only intercept matching ones (pinned or out-of-scope hosts) |
| `--set block_global=false` | Accept clients from **public** IPs. Off by default, so only private and loopback clients can use the proxy |
| `--set confdir=DIR` | Per-engagement CA and config |
| `--set hardump=out.har` | Write a HAR on exit, e.g. `mitmdump -nr flows.mitm --set hardump=flows.har` |

### Filter expressions

Used for positional filters (`mitmdump -nr flows.mitm "~u /api/"`) and inside `-H`/`-B`/`save_stream_filter`. All were checked against a saved flow file:

| Filter | Matches |
|---|---|
| `~u REGEX` | URL |
| `~d REGEX` | Domain |
| `~m GET` | Method |
| `~c 200` | Response status code |
| `~h REGEX` | Header (request or response) |
| `~b REGEX` | Body (request or response) |
| `~t json` | Content-Type |
| `~s` / `~q` | Has a response / request **with no response** |
| `&`, `\|`, `!`, `( )` | Combine, e.g. `"~u search & ~c 200"`, `"!~u /api/"` |

---

## Add-ons (the reason to use it)

```python
"""pentest_addon.py: tag requests, log API calls, tamper with a JSON field.
run: mitmdump -s pentest_addon.py --set eng_id=ENG-1234 -p 9001"""
import json
from mitmproxy import http, ctx

class Pentest:
    def load(self, loader):
        loader.add_option("eng_id", str, "ENG-0000", "Engagement ID header value")

    def request(self, flow: http.HTTPFlow) -> None:
        flow.request.headers["X-Pentest-ID"] = ctx.options.eng_id     # tag every request
        if "/api/" in flow.request.path:
            ctx.log.info(f"API {flow.request.method} {flow.request.pretty_url}")

    def response(self, flow: http.HTTPFlow) -> None:
        if flow.response and "application/json" in flow.response.headers.get("content-type", ""):
            try:
                data = json.loads(flow.response.get_text())
            except ValueError:
                return
            if isinstance(data, dict) and data.get("role") == "user":
                data["role"] = "admin"                                 # client-side authz test
                flow.response.set_text(json.dumps(data))
                ctx.log.warn(f"tampered role -> admin on {flow.request.path}")

addons = [Pentest()]
```

Verified: the client received `{"role": "admin"}`, and the saved flow shows `X-Pentest-ID: ENG-1234` on the request.

| Hook | Typical pentest use |
|---|---|
| `request(flow)` | Re-sign requests (HMAC/nonce/timestamp) so you can edit them in Burp **upstream**; inject auth; rewrite hosts |
| `response(flow)` | Flip client-side flags/roles, strip CSP/security headers to debug a PoC, inject a script into HTML |
| `load(loader)` + `--set` | Runtime options, so one add-on works across engagements |
| `flow.kill()` | Drop a request (e.g. out-of-scope hosts) |

> [!tip] **The killer combination is mitmproxy re-signing + Burp upstream.** When an API signs every request (HMAC of the body, rolling nonce), anything you edit in Burp fails validation. Put Burp **first** (Burp upstream proxy → mitmproxy) and a mitmproxy `request()` hook recomputes the signature after Burp has changed the body. Burp tools then work again.

---

## API spec from captured traffic: `mitmproxy2swagger`

Turns flows or a HAR into an OpenAPI 3 spec, which is useful after crawling a SPA (Playwright HAR) or exercising a thick client. Install with `pipx install mitmproxy2swagger` (it pulls in its own mitmproxy, so keep it out of system Python).

```bash
# Pass 1: writes spec.yml with every path prefixed "ignore:". Delete the prefix on the paths you want
mitmproxy2swagger -i flows.mitm -o spec.yml -p https://target.com/api -f flow
sed -i 's/- ignore:\/v1/- \/v1/' spec.yml           # or edit by hand
# Pass 2: generate the paths (-e adds example bodies, which may include sensitive data)
mitmproxy2swagger -i flows.mitm -o spec.yml -p https://target.com/api -f flow -e

# From a Playwright/DevTools HAR instead
mitmproxy2swagger -i spa.har -o spec.yml -p https://target.com/api -f har
```

> [!warning] **Always pass `-f flow` for `.mitm` files.** Format auto-detection in 0.15.0 sent a mitmproxy 12 flow file to the HAR reader and crashed (`TypeError: 'int' object is not subscriptable`). `-f flow` works. Alternatively convert first with `mitmdump -nr flows.mitm --set hardump=flows.har`.

Import the spec into Burp, Postman, or your API test plan: [[Class notes/HTB Academy/CWES Claude/API Attacks|API Attacks]], [[Methdocs/Claude/API-00-Overview|API methodology]].

---

## With Playwright

```python
browser = p.chromium.launch(proxy={"server": "http://127.0.0.1:9001"})
ctx = browser.new_context(ignore_https_errors=True)   # no need to trust the mitm CA in the browser
```

Script the browser with [[Tools/Web/Playwright|Playwright]], change traffic in a mitmproxy add-on, and save everything with `-w`. The workflow is in [[Techniques/Browser-Driven Testing|Browser-Driven Testing]].

---

## Quick Reference

| Goal | Command |
|---|---|
| Headless proxy + save | `mitmdump -p 9001 -w flows.mitm` |
| Web UI | `mitmweb -p 9001 --web-port 8081` (open the `?token=` URL from the log) |
| Internal / self-signed target | add `--ssl-insecure` |
| Chain into Burp | `--mode upstream:http://127.0.0.1:8080` |
| Fixed-host thick client | `--mode reverse:https://api.target@9003` |
| Run an add-on | `mitmdump -s addon.py --set opt=value -p 9001` |
| Header / body rewrite | `-H "/~d target/Name/value"` · `-B '/~s/regex/replacement'` |
| Filter saved flows | `mitmdump -nr flows.mitm --flow-detail 2 "~u /api/ & ~c 200"` |
| Replay requests | `mitmdump -n -C flows.mitm` |
| Flows → HAR | `mitmdump -nr flows.mitm --set hardump=flows.har` |
| Flows → OpenAPI | `mitmproxy2swagger -i flows.mitm -o spec.yml -p URL -f flow` (2 passes) |
| CA location | `~/.mitmproxy/mitmproxy-ca-cert.pem` (or `--set confdir=`) · http://mitm.it |

> [!note] **See also:** [[Techniques/Browser-Driven Testing|Browser-Driven Testing]], [[Tools/Web/Playwright|Playwright]], [[Tools/Web/Burpsuite|Burp Suite]], [[Tools/Web/Burp MCP|Burp MCP]] (let Claude Code read and replay what you proxied), [[Tools/Web/ZAP|ZAP]], [[Methdocs/Claude/THICK-00-Overview|Thick-client methodology]] (proxying non-browser clients).

---

*Created: 2026-12-15*
*Updated: 2026-12-17*
*Model: claude-opus-5-5*
