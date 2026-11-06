# smuggler

**Tags:** `#smuggler` `#RequestSmuggling` `#desync` `#CLTE` `#TECL` `#webappsec` `#scanning` `#web`

Python 3 HTTP/1.1 request-smuggling scanner by defparam (Evan Custodio). For each **`Transfer-Encoding` obfuscation** ("mutation") in a config file, it sends a pair of timing probes per desync type and flags **CL.TE** or **TE.CL** when the "attack" length hangs and the "control" length doesn't. It's fast to run across a host list, but it only finds the classic HTTP/1.1 CL/TE classes. For CL.0, H2 downgrade, client-side and 0.CL desyncs, use Burp's *HTTP Request Smuggler* (see [[#Limitations]]). The technique itself (payloads, confirmation, exploitation) lives in [[Techniques/HTTP Request Smuggling|HTTP Request Smuggling]].

**Source:** https://github.com/defparam/smuggler (v1.1, last commit 2021-04-28, effectively unmaintained)
**Install:** `git clone https://github.com/defparam/smuggler.git` and run with `python3 smuggler.py`. There are no pip dependencies (colorama is vendored in `lib/`), so no venv or pipx is needed.

```bash
python3 smuggler.py -u https://target.com/
```

> [!note] **Cross-platform.** Pure Python 3 standard library plus a bundled colorama, so it runs as-is on **Linux**, **macOS** (`python3` from Xcode CLT or Homebrew), and **Windows** (`py smuggler.py`). On Windows, `os.name == 'nt'` forces `--no-color` (source). Verified on Kali, Python 3.14.

---

## Flags

All flags below are verified against `smuggler.py`'s argparse block. This is the complete list:

| Flag | Default | Description |
|---|---|---|
| `-u, --url` | (stdin) | Target URL **with endpoint**. Without a scheme it defaults to `https://` |
| `-m, --method` | `POST` | Verb for the probes (`GET`, `PUT`, `OPTIONS`…). Also applies to stdin lines that don't specify one |
| `-v, --vhost` | URL host | `Host:` header value, if it differs from the connect address |
| `-c, --configfile` | `default.py` | Mutation set: `default.py` / `doubles.py` / `exhaustive.py`, or your own (see the path gotcha below) |
| `-t, --timeout` | `5` | Socket timeout in seconds. This is also the hang threshold, so it drives both accuracy and runtime |
| `-x, --exit_early` | off | Stop scanning this host on the first finding. In piped mode it moves on to the next host |
| `-l, --log` | – | Also write plaintext output to a file |
| `-q, --quiet` | off | Only print findings (status lines are overwritten in place) |
| `--no-color` | off | Strip ANSI colour codes |

---

## Usage

```bash
# Single endpoint (always include a path, at least "/")
python3 smuggler.py -u https://target.com/

# A specific endpoint and verb. Endpoints that accept bodies are the usual hits
python3 smuggler.py -u https://target.com/api/login -m POST

# Connect to an IP but send a specific Host (origin behind a CDN, or an internal vhost)
python3 smuggler.py -u https://10.10.10.50/ -v app.target.com

# Bigger mutation set, longer timeout for a slow back end, findings-only, logged
python3 smuggler.py -u https://target.com/ -c exhaustive.py -t 10 -q -l smuggler-target.log

# Host list: one "URL [METHOD]" per line; a line without a METHOD uses -m (default POST)
cat urls.txt | python3 smuggler.py -x -q -l smuggler-all.log
```

```text
# urls.txt
https://target.com/
https://target.com/search GET
http://legacy.target.com:8080/upload PUT
```

> [!tip] Feed it endpoints, not just hosts. Desyncs are often **per route**, because different paths are proxied to different back ends. Pipe in the paths you found during content discovery ([[Class notes/HTB Academy/CPTS v2 (claude)/Fuzzing|Fuzzing]]) and the [[Tools/Web/httpx|httpx]] (`httpx-toolkit`) live-host list.

---

## How it detects (and why the lengths are 4/11 and 6/5)

Before testing, one `GET` collects `Set-Cookie` values and appends them to every probe. Then, for each mutation, smuggler sends a TE.CL probe pair and a CL.TE probe pair over fresh connections. The `Transfer-Encoding` header is mutated and the `Content-Length` is fixed per probe:

| Probe | Body sent | Attack `CL` | Control `CL` | Why the attack length hangs a vulnerable chain |
|---|---|---|---|---|
| **TE.CL** | `0\r\n\r\nX` | `6` | `5` | The front end honours TE and forwards only `0\r\n\r\n` (5 bytes). The back end honours `CL: 6` and waits for a 6th byte that never comes |
| **CL.TE** | `1\r\nZ\r\n0\r\n\r\n` | `4` | `11` | The front end honours `CL: 4` and forwards `1\r\nZ`. The back end honours TE, reads chunk `Z`, then waits for the next chunk-size line |

An **attack timeout plus a control response** is a candidate. The tool then re-runs the whole mutation and only reports it after **3 consecutive** candidates, which filters out one-off network stalls. Each request line gets a `?cb=<random>` cache-buster.

### Reading the output

| Line | Meaning | Next step |
|---|---|---|
| `OK (TECL: 0.04 - 400) (CLTE: 0.03 - 400)` | Both probes got a response. Shows elapsed seconds and the status code | Nothing for this mutation |
| `Potential CLTE Issue Found - POST @ https://host/path - default.py` + `[CRITICAL]: CLTE Payload: …/payloads/https_host_CLTE_<mutation>.txt` | Candidate desync, confirmed 3 times | **Confirm manually** with a differential-response test ([[Techniques/HTTP Request Smuggling#Confirm with differential responses]]) |
| `CLTE TIMEOUT ON BOTH LENGTH 4 AND 11` / `TECL TIMEOUT ON BOTH LENGTH 6 AND 5` | The control request hung too, so the endpoint just stalls on this body. Not a desync | Ignore, or retry with a larger `-t` |
| `DISCONNECTED` | The server closed the connection before the timeout (it rejected the mutation) | Usually a good sign: the front end normalises or rejects it |
| `SOCKET ERROR` | Connect or TLS failure | Check the URL scheme and port, and `-v` |

Status codes in the `OK` line are worth reading. A mutation that returns `400` while a plain `TE: chunked` returns `200` tells you which obfuscations a component is parsing.

---

## Mutation configs

Counts were measured by executing each shipped config:

| Config | Mutations | Contents |
|---|---|---|
| `default.py` | **134** | `Transfer-Encoding` with a space or tab before the colon, and 13 interesting bytes (`0x01 0x04 0x08 0x09 0x0a 0x0b 0x0c 0x0d 0x1f 0x20 0x7f 0xa0 0xff`) placed before, inside, after, or across a line fold around the header |
| `exhaustive.py` | **668** | Named tricks (`Transfer_Encoding`, `chunked, cow`, `cow, chunked`, quoted `"chunked"`, `chunk`, mixed case, a duplicate TE header, `\n chunked` line folding, `Content-Encoding: chunked`…) plus every control byte `0x01–0x1f` and high byte `0x7f–0xff` in 4 positions |
| `doubles.py` | **966** | The same byte inserted in **two** positions at once (`0x01–0x1f` and `0x7f–0xff`) |

> [!warning] **Runtime.** Each mutation costs at least 2 requests (the TE.CL and CL.TE attack probes). A candidate adds a control probe and is re-run up to 3 times. Every hang costs up to `-t` seconds. `exhaustive`/`doubles` against one slow endpoint can take tens of minutes. Start with `default.py -x`, and escalate only on hosts that show interesting `400`/`DISCONNECTED` differences.

### Custom config

A config is **Python that smuggler `exec()`s** inside `run()`, so only run configs you've read. It must fill the `mutations` dict with `Payload` templates. The placeholders `__METHOD__`, `__ENDPOINT__`, `__HOST__`, `__REPLACE_CL__`, and `__RANDOM__` are substituted at send time (`lib/Payload.py`):

```python
# my-te.py: test two specific obfuscations only
def render_template(gadget):
	RN = "\r\n"
	p = Payload()
	p.header  = "__METHOD__ __ENDPOINT__?cb=__RANDOM__ HTTP/1.1" + RN
	p.header += gadget + RN
	p.header += "Host: __HOST__" + RN
	p.header += "Content-Length: __REPLACE_CL__" + RN
	return p

mutations["chunked-comma-identity"] = render_template("Transfer-Encoding: chunked, identity")
mutations["te-xchunked"]            = render_template("Transfer-Encoding: xchunked")
```

```bash
python3 /opt/smuggler/smuggler.py -u https://target.com/ -c ./my-te.py
```

---

## Gotchas (all reproduced locally against a throwaway `http.server`)

> [!warning] **Probe order can disrupt other users.** smuggler sends the **TE.CL probe first** (source: `_create_exec_test`). On a **CL.TE**-vulnerable chain, the front end forwards all 6 bytes and the back end stops at `0\r\n\r\n`, leaving a stray `X` in the back-end socket buffer. The **next request on that connection, possibly another user's, gets prefixed with `X`** and fails. PortSwigger's guidance is to test CL.TE first for exactly this reason. On production, run it **in scope, at low traffic, with `-x`**, and tell the client it's an active desync probe.

- **Always give a path.** `-u http://host` (no trailing `/`) sends the malformed request line `POST ?cb=… HTTP/1.1`, which was seen in the server log. Use `-u http://host/`.
- **The query string is dropped.** `-u https://host/a?x=1` probes `/a?cb=<random>`. Only `urlparse().path` is used. If the route needs a parameter to reach the back end, write a custom config with the parameter hard-coded in the request line.
- **Absolute `-c` paths fail with `Cannot find config file`.** The code checks whether character **index 1** is `/` (`self._configfile[1] != '/'`), so `/home/me/x.py` gets prefixed with `configs/`. Either drop the file into `smuggler/configs/` and pass the bare name, or use a `./`-relative path (`-c ./x.py`, resolved against the CWD).
- **Payloads are written into the tool's own `payloads/` directory** (next to `smuggler.py`, after following one symlink), as `payloads/<http|https>_<host_with_underscores>_<CLTE|TECL>_<mutation>.txt`. If you cloned into `/opt` as root, findings fail to save unless you run with write access there. The clone is the simplest place to keep it.
- **stdin lines without a verb use `-m` (POST)**, despite a source comment saying GET.
- `-I` (Python isolated mode) breaks it: it can't import its bundled `lib/`. Run it from outside the clone directory with plain `python3 /path/to/smuggler.py`.

---

## Confirming a finding

A smuggler hit is a **timing candidate**, not proof. The README itself warns of false positives behind big CDNs. Open the saved payload file, then:

1. Replay it in Burp Repeater with **Update Content-Length unticked**, sent over **HTTP/1.1** (Inspector → Request attributes). The attack length should hang and the control length shouldn't.
2. Prove the desync with a **differential-response** request pair: an attack request followed by a normal one, where the normal one gets a `404` caused by your smuggled prefix. See [[Techniques/HTTP Request Smuggling#Confirm with differential responses]].
3. Only then report it. Include the mutation name, the timing data from both lengths, and the differential pair.

---

## Limitations

| Not covered by smuggler | Use instead |
|---|---|
| CL.0 / H2.0 / TE.0, 0.CL, Expect-based desyncs | Burp **HTTP Request Smuggler** v3 (BApp), with parser-discrepancy detection ([PortSwigger 2025](https://portswigger.net/research/http1-must-die)) |
| HTTP/2 downgrade (H2.CL / H2.TE, CRLF in H2 headers) | Burp Repeater over HTTP/2 plus HTTP Request Smuggler |
| h2c upgrade smuggling | [[Tools/Web/h2csmuggler|h2csmuggler]] |
| Client-side / browser-powered desync | HTTP Request Smuggler (*CSD* probe) plus manual work in the browser |
| WAF-fingerprinted timeouts | Timeout probes are heavily fingerprinted and blocked by WAFs (Kettle, 2025), so a clean `OK` sweep is **not** a negative. Re-test the interesting hosts in Burp |

> [!note] **See also:** [[Techniques/HTTP Request Smuggling|HTTP Request Smuggling]] (technique, payloads, exploitation), [[Tools/Web/Burpsuite|Burp Suite]] (HTTP Request Smuggler / Turbo Intruder), [[Tools/Web/h2csmuggler|h2csmuggler]].

---

*Created: 2026-11-06*
*Updated: 2026-11-06*
*Model: claude-opus-5-5*
