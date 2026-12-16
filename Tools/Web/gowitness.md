# gowitness

**Tags:** `#gowitness` `#screenshots` `#recon` `#webenum` `#nmap` `#nessus` `#chromium` `#visualtriage` `#web`

A Go web-screenshot tool from SensePost. It renders each target in headless Chrome/Chromium and records a screenshot, status, title, headers, cookies, TLS details, console output, network log and technology fingerprints. Results go to SQLite or JSONL, and there's a **web UI for triage**. Reach for it after port scanning, when you have dozens to thousands of HTTP(S) services and need to decide which few deserve a human. It reads **Nmap XML, Nessus, CIDR ranges and URL lists** directly. Compared with [[Tools/Web/eyewitness|EyeWitness]] and [[Tools/Web/aquatone|aquatone]], its edge is the queryable DB/JSONL and the triage UI. For deep work on the few interesting targets, switch to [[Tools/Web/Playwright|Playwright]].

**Source:** https://github.com/sensepost/gowitness
**Install:** `sudo apt install gowitness` (Kali **3.2.2**), or `go install github.com/sensepost/gowitness@latest` (also 3.2.2 on 2026-12-15). It's a single static binary, and release binaries for Windows/macOS/Linux are on GitHub. Everything below was verified on 3.2.2 with Kali's `/usr/bin/chromium`.

```bash
gowitness scan nmap -f nmap.xml --open-only --service-contains http --chrome-path /usr/bin/chromium --write-db
gowitness report server            # http://127.0.0.1:7171
```

> [!warning] **v3 is a different CLI from v2.** Old blog posts show `gowitness single`, `gowitness file`, and `gowitness server`. In v3 those are `gowitness scan single|file|nmap|cidr|nessus` and `gowitness report server|generate|list|...`. v2 databases need `gowitness report migrate`.

---

## Scan inputs

| Subcommand | Input | Key flags |
|---|---|---|
| `scan single -u URL` | One URL | – |
| `scan file -f FILE` (`-` = stdin) | URLs or bare hosts | `--no-http` / `--no-https`, `-p/--port` (default 80,443), `--ports-small\|medium\|large` |
| `scan nmap -f nmap.xml` | Nmap XML (`-oX`) | `-o/--open-only`, `--service-contains http`, `--service`, `--port`, `--exclude-port`, `--hostnames` (vhosts), `--no-https` |
| `scan nessus -f scan.nessus` | Nessus export | `--plugin-name`, `--plugin-output`, `--service-name`, `--port`, `--hostnames` |
| `scan cidr -c 10.0.0.0/24` | CIDR(s) | `-f/--cidr-file`, `-p`, `--ports-*`, `--random` |

Bare hosts (no scheme) are expanded to **both** `http://` and `https://`. In the lab, `127.0.0.1:18999` became two attempts. An HTTPS attempt against a plaintext port can sit until `-T` (30 s observed), so pass `--no-https` / `--no-http` when you know the scheme.

```bash
# Nmap → screenshots (the usual path)
nmap -sV -p- --open -oX nmap.xml 10.10.10.0/24
gowitness scan nmap -f nmap.xml --open-only --service-contains http --chrome-path /usr/bin/chromium --write-db --write-jsonl

# Subdomain list from recon (subfinder/amass) → screenshots
cat subs.txt | gowitness scan file -f - --chrome-path /usr/bin/chromium --write-db

# Internal sweep: common web ports across a range
gowitness scan cidr -c 172.16.5.0/24 --ports-medium --chrome-path /usr/bin/chromium --write-db
```

---

## Scan options (shared by all `scan` subcommands)

| Flag | Default | Use |
|---|---|---|
| `--chrome-path` | auto-downloads Chrome | Use the system browser: `/usr/bin/chromium` on Kali |
| `--chrome-proxy http://127.0.0.1:8080` | – | Send the sweep through Burp/[[Tools/Web/mitmproxy\|mitmproxy]] (HTTP or SOCKS5) |
| `--chrome-header "Cookie: sid=…"` | – | Extra header, repeatable. **The verified way to screenshot authenticated pages** |
| `--chrome-user-agent` | macOS Chrome 128 UA | Change the UA (the default is *not* headless-looking) |
| `--chrome-user-data-dir DIR` | temp profile | Reuse a browser profile (see the warning below) |
| `--chrome-wss-url ws://…` | – | Drive an already-running browser over DevTools ([[Techniques/Browser-Driven Testing#Attaching to a running browser (DevTools / CDP)\|CDP]]) |
| `-t/--threads` | 6 | Concurrency |
| `-T/--timeout` | 60 | Seconds before a page counts as failed |
| `--delay` | 3 | Seconds to wait after load before the screenshot (raise it for slow SPAs) |
| `--screenshot-fullpage`, `--screenshot-format png` | viewport, jpeg | Full-page PNG for report evidence |
| `-s/--screenshot-path` | `./screenshots` | Output directory |
| `--http-code-filter 200,401,403` | all | Only screenshot these codes |
| `--javascript '() => …'` / `--javascript-file` | – | Run JS on each page before the screenshot (dismiss banners, expand menus) |
| `--log-scan-errors` | off | **Show failures.** Without it, failed targets are silently missing from the results |
| `--write-db` / `--write-jsonl` / `--write-csv` / `--write-stdout` / `--write-none` | – | Writers (combinable). `--write-db-uri` takes SQLite/MySQL/Postgres |
| `--save-content`, `--skip-html`, `--skip-network-logs` | – | Control how much page data is stored (`--save-content` can get huge) |

> [!warning] **Authenticated sweeps: use `--chrome-header "Cookie: …"`.** Verified: the header produced the logged-in page. Two alternatives **didn't** work in the lab:
> - `--chrome-wss-url` (attaching to a logged-in browser) opened a **fresh context** and got the logged-out page.
> - `--chrome-user-data-dir` pointed at a Playwright-created profile containing a persistent session cookie also got the logged-out page, probably because of a cookie-encryption key mismatch between browser instances.
>
> The help text says the profile option works with a real browser profile (e.g. `~/.config/google-chrome`); that wasn't tested. To turn a Playwright session into the header: `state2cookie.py` in [[Techniques/Browser-Driven Testing#Carrying a session between tools|Browser-Driven Testing]].

> [!note] Failed targets (`net::ERR_CONNECTION_REFUSED`, an empty-body 404 giving `net::ERR_HTTP_RESPONSE_CODE_FAILURE`, timeouts) appear **only** with `--log-scan-errors` and are not written to the DB or JSONL. If the count looks low, rerun with that flag.

---

## Reviewing results

```bash
gowitness report server                                # web UI on 127.0.0.1:7171 (--host/--port, --db-uri, --screenshot-path)
gowitness report list                                  # table: code, URL, title, size, #headers, #cookies
gowitness report generate --json-file gowitness.jsonl --zip-name acme-web.zip   # static HTML report in a zip (shareable)
gowitness report merge --source-file a.sqlite3 --source-file b.sqlite3 --output-file all.sqlite3   # or --source-path DIR
gowitness report convert --from-file gowitness.sqlite3 --to-file results.jsonl                     # SQLite <-> JSONL
```

What each JSONL record holds (verified field list): `url`, `final_url`, `response_code`, `title`, `headers`, `cookies`, `tls`, `technologies`, `console`, `network`, `html`, `file_name`, `perception_hash`, `perception_hash_group_id`, `failed`, `failed_reason`.

| Field | Triage use |
|---|---|
| `perception_hash_group_id` | Visually similar pages share a group. **Collapse 300 identical default pages into one** and look at the outliers |
| `technologies` | Wappalyzer-style fingerprints (lab: `SimpleHTTP:0.6`, `Python:3.14.10`). Map them to [[Tools/Web/wappalyzer\|wappalyzer]]-style CVE lookups |
| `final_url` vs `url` | Redirects to SSO/login portals: which IdP, which tenant |
| `tls` | Cert subject/SANs reveal more hostnames (see [[Techniques/SNI & Host Routing Attacks\|SNI & Host Routing]]) |

```bash
# Quick JSONL pivots with jq (all three checked against lab output)
jq -r 'select(.response_code==200) | [.url, .title] | @tsv' gowitness.jsonl
jq -r '.technologies[]?.value' gowitness.jsonl | sort | uniq -c | sort -rn      # tech inventory
jq -r 'select(.title|test("login|sign in|admin";"i")) | .url' gowitness.jsonl   # login/admin panels
```

> [!warning] `report server` binds **127.0.0.1** by default. Don't `--host 0.0.0.0` it on a shared network: it serves screenshots, HTML and cookies of client systems.

---

## Quick Reference

| Goal | Command |
|---|---|
| Nmap → screenshots + DB | `gowitness scan nmap -f nmap.xml -o --service-contains http --chrome-path /usr/bin/chromium --write-db` |
| URL list (stdin) | `cat urls.txt \| gowitness scan file -f - --chrome-path /usr/bin/chromium --write-jsonl` |
| CIDR, common ports | `gowitness scan cidr -c 10.0.0.0/24 --ports-medium --write-db` |
| Authenticated pages | `--chrome-header "Cookie: session=…"` |
| Through Burp | `--chrome-proxy http://127.0.0.1:8080` |
| Show failures | `--log-scan-errors` |
| Review in browser | `gowitness report server` → http://127.0.0.1:7171 |
| Shareable HTML report | `gowitness report generate --json-file gowitness.jsonl --zip-name report.zip` |

> [!note] **See also:** [[Techniques/Browser-Driven Testing|Browser-Driven Testing]] (where gowitness fits in the browser-tool workflow), [[Tools/Web/eyewitness|EyeWitness]], [[Tools/Web/aquatone|aquatone]], [[Tools/Web/Playwright|Playwright]] (deep follow-up on the targets you pick), [[Class notes/HTB Academy/CPTS v2 (claude)/Info Gathering|Info Gathering]].

---

*Created: 2026-12-15*
*Updated: 2026-12-15*
*Model: claude-opus-5-5*
