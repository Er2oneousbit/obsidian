# SSLyze

**Tags:** `#sslyze` `#ssl` `#tls` `#certificates` `#web` `#compliance`

Python SSL/TLS scanner. Reports the protocols, cipher suites, curves and certificates a server offers, tests for known bugs (Heartbleed, ROBOT, CCS injection, insecure renegotiation), and compares the result with Mozilla's recommended TLS settings. Fast, and the best choice when you need JSON or a Python API.

**Source:** https://github.com/nabla-c0d3/sslyze
**Install:** `sudo apt install sslyze` (Kali) or `pipx install sslyze` (Linux, macOS, Windows). There is no `python3-sslyze` package on Kali.

```bash
sslyze target.com
```

> [!note]
> **SSLyze or testssl.sh?** Use SSLyze for many hosts, JSON or scripting. Use [[Tools/Web/TestSSL|testssl.sh]] to read one host by eye, or when you want attacks named for you (SWEET32, LUCKY13, BEAST, LOGJAM). SSLyze lists the weak ciphers and leaves that conclusion to you.

---

## Workflow

1. **Scan with defaults, plus the checks defaults leave out** (next section).
2. **Read the `COMPLIANCE` block at the end first.** It lists what is wrong in a few lines.
3. **Match each item to a finding** with the table in [[#Turning Output into Findings|Turning Output into Findings]].
4. **Confirm by hand** with [[openssl]] before reporting, and keep the JSON as evidence.

```bash
sslyze target.com --json_out target.json | tee target.txt     # default checks + compliance
sslyze target.com --http_headers --resum --early_data         # what the defaults skip
```

---

## What a Scan Runs

> [!warning] **`--regular` is gone**
> Old guides use it for "run everything". Current versions stop with `unrecognized arguments`. Running with no scan flags is the replacement.

| You run | You get |
|---|---|
| No scan flags | Certificate, all protocols and ciphers, curves, Heartbleed, ROBOT, CCS, renegotiation, compression, fallback, EMS, and the Mozilla compliance check |
| One or more scan flags | **Only** those checks, with no compliance result |

**Not in the default run:** `--http_headers` (HSTS), `--resum` (session resumption), `--early_data` (TLS 1.3 0-RTT). A clean default scan says nothing about HSTS.

---

## Targets

```bash
sslyze target.com:8443
sslyze target1.com target2.com:8443
sslyze --targets_in hosts.txt --quiet --json_out all.json     # one host:port per line

# Reach a specific IP but ask for the right site (SNI)
sslyze 'target.com:443{10.10.10.10}'
sslyze 10.10.10.10:443 --sni target.com

# Through an HTTP CONNECT proxy
sslyze target.com --https_tunnel http://127.0.0.1:9001/

# Server needs a client certificate (mTLS)
sslyze target.com --cert client.pem --key client.key

# Internal CA: check the chain against the client's own root
sslyze intranet.local --certinfo --certinfo_ca_file corp-root.pem
```

> [!warning] **Scanning by IP can test the wrong site**
> SSLyze sends whatever you typed as the SNI name. With a bare IP, a shared host may answer with its default certificate, and you get false hostname-mismatch findings. Use one of the two SNI forms above.

### STARTTLS

```bash
sslyze --starttls smtp target.com:587
sslyze --starttls auto target.com:143       # picks the protocol from the port number
```

Values: `auto`, `smtp`, `pop3`, `imap`, `ftp`, `ldap`, `rdp`, `postgres`, `xmpp`, `xmpp_server`. MySQL is not supported; use testssl.sh. `auto` only knows standard ports, so name the protocol when the service is on an odd one.

---

## Individual Checks

| Flag | Checks |
|---|---|
| `--certinfo` | Chain, trust stores, hostname, expiry, signature, OCSP stapling, Certificate Transparency |
| `--sslv2` `--sslv3` `--tlsv1` `--tlsv1_1` `--tlsv1_2` `--tlsv1_3` | Accepted cipher suites for that version |
| `--elliptic_curves` | Supported key-exchange curves |
| `--heartbleed` | CVE-2014-0160 |
| `--robot` | RSA padding oracle (Bleichenbacher) |
| `--openssl_ccs` | CVE-2014-0224 |
| `--reneg` | Insecure renegotiation, and client-initiated renegotiation (DoS) |
| `--compression` | TLS compression (CRIME) |
| `--fallback` | `TLS_FALLBACK_SCSV` downgrade protection |
| `--ems` | Extended Master Secret |
| `--resum` | TLS 1.2 session resumption (the old `--resumption` spelling fails) |
| `--early_data` | TLS 1.3 0-RTT, which allows replayed requests |
| `--http_headers` | HSTS |

---

## Compliance Check

```bash
sslyze target.com                                   # Mozilla "intermediate" (default)
sslyze target.com --mozilla_config modern           # TLS 1.3 only
sslyze target.com --custom_tls_config policy.json   # client's own policy, in Mozilla's format
```

```text
target.com:443: FAILED - Not compliant.
    * tls_versions: TLS versions {'TLSv1', 'TLSv1.1'} are supported, but should be rejected.
    * dh_param_size: DH parameter size is 1024, should be superior or equal to 2048.
```

`FAILED` means "differs from Mozilla's list", not "vulnerable". An extra curve such as X448 fails it too, so judge each line before it goes in a report.

> [!warning] **Exit codes in scripts**
> The exit code is `1` only when the compliance check runs and fails. A scan with specific flags returns `0` even when it finds TLS 1.0, and so does a scan that **could not connect**. In a pipeline, check the JSON, not just the exit code.

---

## Pull Findings from JSON

```bash
# Which hosts still accept SSLv2, SSLv3, TLS 1.0 or TLS 1.1?
jq -r '.server_scan_results[]
  | "\(.server_location.hostname):\(.server_location.port)" as $t
  | .scan_result | to_entries[]
  | select(.key | test("^(ssl_|tls_1_[01]_).*cipher_suites$"))
  | select((.value.result.accepted_cipher_suites // []) | length > 0)
  | "\($t)\t\(.key) enabled"' all.json

# Which hosts have no HSTS? (the scan must include --http_headers)
jq -r '.server_scan_results[]
  | select(.scan_result.http_headers.status == "COMPLETED"
           and .scan_result.http_headers.result.strict_transport_security_header == null)
  | "\(.server_location.hostname):\(.server_location.port)\tno HSTS"' all.json

# Hosts that were never scanned
jq -r '.server_scan_results[] | select(.scan_status != "COMPLETED") | .server_location.hostname' all.json
```

---

## Python API

Each check returns an attempt with a `status` and a `result`. Older examples read `scan_result.heartbleed.is_vulnerable_to_heartbleed` directly, which now raises `AttributeError`.

```python
from sslyze import (Scanner, ScanCommand, ScanCommandAttemptStatusEnum, ServerNetworkLocation,
                    ServerScanRequest, ServerScanStatusEnum)

targets = [("target.com", 443), ("mail.target.com", 443)]
wanted = {ScanCommand.CERTIFICATE_INFO, ScanCommand.HEARTBLEED, ScanCommand.TLS_1_0_CIPHER_SUITES}
done = ScanCommandAttemptStatusEnum.COMPLETED

scanner = Scanner()
scanner.queue_scans(ServerScanRequest(ServerNetworkLocation(h, p), scan_commands=wanted) for h, p in targets)

for res in scanner.get_results():
    name = f"{res.server_location.hostname}:{res.server_location.port}"
    if res.scan_status != ServerScanStatusEnum.COMPLETED:
        print(f"{name}: could not connect")
        continue
    scan = res.scan_result

    if scan.heartbleed.status == done and scan.heartbleed.result.is_vulnerable_to_heartbleed:
        print(f"{name}: HEARTBLEED")
    if scan.tls_1_0_cipher_suites.status == done and scan.tls_1_0_cipher_suites.result.accepted_cipher_suites:
        print(f"{name}: TLS 1.0 enabled")
    if scan.certificate_info.status == done:
        dep = scan.certificate_info.result.certificate_deployments[0]
        leaf = dep.received_certificate_chain[0]
        print(f"{name}: expires {leaf.not_valid_after_utc:%Y-%m-%d}, trusted={dep.verified_certificate_chain is not None}")
```

`verified_certificate_chain` is `None` for an untrusted certificate, so read dates from `received_certificate_chain`.

---

## Turning Output into Findings

| Output shows | Finding |
|---|---|
| SSL 2.0 accepted | DROWN; also exposes other servers that share the key |
| SSL 3.0 accepted | POODLE |
| TLS 1.0 or 1.1 accepted | Deprecated protocol (RFC 8996) |
| `NULL` in a cipher name | No encryption |
| `anon` in a cipher name | No server authentication, so interception is trivial |
| `RSA_EXPORT` | FREAK |
| `DHE_..._EXPORT`, or DH below 2048 bits | LOGJAM / weak key exchange |
| `3DES` | SWEET32 |
| `RC4` | Broken cipher (RFC 7465) |
| Only `TLS_RSA_WITH_...` suites | No forward secrecy |
| Heartbleed, ROBOT or CCS "VULNERABLE" | Report as its own finding; confirm with a second tool |
| Certificate expired, self-signed, wrong name, SHA-1/MD5 signature | Certificate finding |
| No HSTS on an HTTPS site | Missing security header |

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `could not find a TLS version and cipher suite supported` | Often a plaintext or STARTTLS port: add `--starttls`. The probe takes about 10 seconds to give up |
| Timeouts or missing results | Too many connections at once: add `--slow_connection` |
| `CryptographyDeprecationWarning` at startup | Harmless; it goes to stderr, so add `2>/dev/null` |
| Trust results look out of date | `sslyze --update_trust_stores` (run on its own) |

---

> [!note] **Lab-checked 2026-12-22** (SSLyze 6.3.1 on Kali, local OpenSSL, HTTPS and SMTP servers)
> - **Run:** every flag in the checks table, the SNI forms, `--targets_in`, SMTP STARTTLS, `modern`/`intermediate`/`old` compliance, exit codes, all three `jq` queries and the Python script.
> - **Not run:** proxy, client certificate, custom policy, `--update_trust_stores`, `--slow_connection`, the other STARTTLS protocols, and a server that is really vulnerable to Heartbleed, ROBOT or CCS.

> [!note] **See also** — [[Services/Network Management/TLS|TLS]] (the service note: protocol/cipher/vuln matrix, cert checks, Dangerous Settings); [[Standards & Protocols/TLS|TLS (protocol)]] for why these settings matter; sibling scanner [[Tools/Web/TestSSL|testssl.sh]].

---

*Created: 2026-03-13*
*Updated: 2026-12-22*
*Model: claude-opus-5-6*
