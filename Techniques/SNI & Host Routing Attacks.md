# SNI & Host Routing Attacks

#SNI #HostHeader #VirtualHost #TLS #DomainFronting #ECH #WAFBypass #Recon #tlsx #hakoriginfinder #curl #openssl #Enumeration

## What is this?

A TLS connection carries the target hostname **twice**: once in the cleartext `server_name` (SNI) extension of the ClientHello, which selects the **certificate**, and again in the HTTP `Host` header inside the encrypted stream, which selects the **virtual host / application**. Nothing in either protocol forces the two to agree, so any component that decides on one while another component decides on the other is attackable — that's the whole technique. Reach for it against CDNs, SNI-routing load balancers, TLS-inspecting egress filters, and multi-tenant origins. Pairs with [[Standards & Protocols/TLS|TLS]], [[Standards & Protocols/X509-PKI|X.509 / PKI]], [[Services/Network Management/TLS|TLS (testing)]], and the HTTP-layer half in [[Class notes/HTB Academy/CWES Claude/Broken Auth|Broken Auth]].

---

## Tools

| Tool | Use |
|---|---|
| [[Tools/File Transfer/cURL\|curl]] | `--resolve` / `--connect-to` to drive SNI and `Host` independently |
| [[Tools/Web/openssl\|openssl]] | `s_client -servername` / `-noservername` — raw handshake, read the cert per SNI value |
| [[Tools/Web/tlsx\|tlsx]] | Mass SAN/CN harvesting and SNI probing across IPs/CIDRs |
| [[Tools/Recon/hakoriginfinder\|hakoriginfinder]] | Find the origin host behind a CDN/WAF by response comparison |
| [[Tools/Web/httpx\|httpx]] | Probe the candidate hostnames you harvest; status/title/tech diffing |
| [[Tools/Web/Burpsuite\|Burp Suite]] | Project option *TLS → use a specific SNI*; Repeater for `Host` tampering |

---

## The two-layer split

```mermaid
flowchart LR
  C["Attacker"] -->|"ClientHello<br/>SNI = public.test"| E
  subgraph E["Edge / L4 proxy"]
    P["decides on SNI<br/>(cleartext, pre-handshake)"]
  end
  E -->|"TLS stream passed through"| O
  subgraph O["Origin web server"]
    V1["vhost public.test"]
    V2["vhost internal.test"]
  end
  P -.->|"never parses HTTP"| V2
  C ==>|"Host: internal.test<br/>(encrypted — edge is blind to it)"| V2
```

| Component | Decides on | Blind to |
|---|---|---|
| TLS-inspecting firewall / egress filter | SNI | `Host`, URI, everything encrypted |
| L4 proxy (HAProxy TCP mode, nginx `stream` + `$ssl_preread_server_name`, cloud NLB) | SNI | `Host` |
| CDN edge | SNI (cert) **and** `Host` (routing) — which is why mismatch handling is a per-CDN decision | — |
| Origin (nginx / Apache) | `Host` | SNI, except for the cert it already served |

> [!tip] The gap is **architectural, not a bug in one product**. Look for a design where one box authorises on SNI and another serves on `Host`. A single modern origin on its own defends itself (below); a split pipeline usually doesn't.

---

## Lab-verified behaviour

Run locally against nginx 1.30.4 and Apache 2.4.68 (four self-signed vhosts on one socket, `curl --resolve`), so these are measured, not inferred:

| Request | nginx 1.30.4 | Apache 2.4.68 |
|---|---|---|
| SNI `public` + `Host: public` | `PUBLIC` 200 | 200 |
| **SNI `public` + `Host: internal`** | **`INTERNAL` 200 — routes by `Host`** | **421 Misdirected Request** |
| Same, over HTTP/2 | `INTERNAL` 200 | 421 |
| No SNI at all (connect by IP) + `Host: internal` | `INTERNAL` 200 | — |
| Nonexistent SNI + `Host: internal` | `INTERNAL` 200 (default cert served) | — |
| No `Host` header (HTTP/1.0) + SNI `internal` | `DEFAULT` — **SNI does not select the vhost** | — |
| SNI `public` + `Host: admin` (admin vhost requires a client cert) | **421** | — |
| SNI `admin`, no client cert | 400 *No required SSL certificate was sent* | — |

Three findings worth keeping:

1. **nginx routes purely on `Host`.** The SNI value is used for certificate selection and then effectively discarded — a bogus or absent SNI still reaches any vhost you name in `Host`. This is the primitive the whole technique rests on.
2. **nginx returns 421 only when the two vhosts have *different SSL settings*** (`ssl_verify_client`, a different client CA, different protocols/ciphers). Vhosts that differ only by certificate are freely interchangeable. So **mTLS is not bypassable this way** — don't write that finding up without testing it.
3. **Apache is strict by default** and rejects any SNI/`Host` mismatch with 421, logging `AH02032: Hostname X provided via SNI and hostname Y provided via HTTP have no compatible SSL setup for policy 'secure'`. A 421 is therefore a fingerprint, not a dead end: it tells you the box in front of you compares the two names.

> [!note] **421 Misdirected Request** (RFC 7540 §9.1.2) exists because HTTP/2 clients coalesce connections — one connection reused for every hostname a certificate covers. It is the server saying *"this connection is not authoritative for that `Host`"*, and it is the standard tell that mismatch checking is switched on.

---

## Driving SNI and Host independently

```bash
# curl: --resolve pins the DNS answer; SNI and Host both follow the URL hostname,
# so override Host explicitly to split them
curl -sk --resolve public.test:443:10.10.14.5 https://public.test/ -H 'Host: internal.test'

# --connect-to is the cleaner split: <URLhost:port:CONNECThost:port>
# URL hostname (=SNI + Host) stays public.test, TCP goes to the real IP
curl -sk --connect-to public.test:443:10.129.1.50:443 https://public.test/

# No SNI at all — connect straight to the IP (also shows the default vhost's cert)
curl -skv https://10.129.1.50/ -H 'Host: internal.test'

# Which cert does each SNI value return?
openssl s_client -connect 10.129.1.50:443 -servername internal.test </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -ext subjectAltName
openssl s_client -connect 10.129.1.50:443 -noservername </dev/null 2>/dev/null \
  | openssl x509 -noout -subject          # the default_server / fallback cert

# Full manual control: handshake with one name, request another
printf 'GET / HTTP/1.1\r\nHost: internal.test\r\nConnection: close\r\n\r\n' \
  | openssl s_client -connect 10.129.1.50:443 -servername public.test -quiet 2>/dev/null
```

| curl flag | Effect on the two names |
|---|---|
| `--resolve <host:port:addr>` | Keeps SNI **and** `Host` as the URL hostname, changes only the TCP target |
| `--connect-to <h1:p1:h2:p2>` | Same idea, and accepts a different port; chains through proxies better |
| `-H 'Host: x'` | Changes **only** the HTTP header, leaving SNI on the URL hostname |
| `--http1.1` / `--http2` | Worth testing both — mismatch handling differs by protocol on some stacks |
| `-k` | Required throughout; a deliberately mismatched name never validates |

> [!note] In Burp, `Host` tampering alone does **not** change the SNI — Burp derives SNI from the connection target. Set *Project options → TLS → TLS negotiation → Use a specific SNI value* (or add a Hostname Resolution override) to split them, otherwise you will think the target is strict when you never actually sent a mismatch.

---

## SNI filter / proxy bypass

The target architecture: an edge that **authorises on SNI** and passes the TLS stream to an origin that **serves on `Host`**.

Reproduced locally with a ~40-line Python TCP proxy that parses `server_name` out of the ClientHello, allows only `public.test`, and forwards the raw stream to the multi-vhost nginx above:

| Request through the filter | Proxy log | Response |
|---|---|---|
| SNI `public` + `Host: public` | `SNI='public.test' -> ALLOW` | `PUBLIC` 200 |
| **SNI `public` + `Host: internal`** | `SNI='public.test' -> ALLOW` | **`INTERNAL` 200** |
| SNI `internal` (direct) | `SNI='internal.test' -> DENY` | connection closed |

The filter's own logs only ever record `public.test`, because that is the only name it is able to see. That is the reporting point: **SNI-based allowlisting and SNI-based logging are both defeated by one header**, and the evidence trail blames the allowed hostname.

Where this shows up in the wild:

- **TLS-inspecting egress filters / "SNI firewalls"** — permit the SNI of an allowed site, then send any `Host` the destination will serve. The same trick moves C2 traffic past hostname allowlists; see [[Techniques/AV & EDR Evasion|AV & EDR Evasion]].
- **Shared L4 load balancers** fronting internal and external vhosts on one listener.
- **Kubernetes ingress / service meshes** doing SNI-based TLS passthrough to a Host-routing backend.
- **WAFs attached per-hostname**: the WAF policy is bound to the SNI it recognises, while the origin applies no policy to the vhost you actually reached.

> [!warning] An SNI/`Host` mismatch that reaches an internal vhost is a real finding, but **prove what it gave you** — content from a host you were not authorised to reach, not merely a 200. Against a strict origin you get 421 and there is nothing to report.

---

## Virtual host & origin discovery

Certificates are the richest name source on the network, and SNI lets you ask for them one name at a time.

```bash
# Harvest every name an IP range will admit to (SAN + CN + the cert's own hostname)
tlsx -l targets.txt -san -cn -dns -silent
tlsx -u 10.129.1.0/24 -p 443,8443 -san -cn -ro -silent   # -ro: response only, pipe-friendly

# Which names does this one host hold? Feed them straight into probing
tlsx -u 10.129.1.50 -san -cn -ro -silent | httpx-toolkit -silent -title -status-code -tech-detect   # httpx-toolkit on Kali

# Ask the host for specific SNI values (vhost brute force at the TLS layer)
tlsx -u 10.129.1.50 -sni internal.inlanefreight.local,admin.inlanefreight.local -cn -san
tlsx -u 10.129.1.50 -sni vhosts.txt -cn -san -silent     # -sni takes a file too

# Flag the interesting misconfigurations while you are there
tlsx -l targets.txt -mm -ss -ex -un -silent              # mismatched / self-signed / expired / untrusted
tlsx -u 10.129.1.50 -wc                                  # wildcard cert = a whole namespace to guess in

# nmap, when tlsx is not available
nmap -p443 --script ssl-cert 10.129.1.50
```

| tlsx flag | Meaning |
|---|---|
| `-san` / `-cn` / `-so` | Subject alternative names / common name / organisation |
| `-sni <list\|file>` | SNI value(s) to send — the vhost-brute lever |
| `-dns` | Print the unique hostnames found in the cert response |
| `-mm` / `-ss` / `-ex` / `-un` / `-re` | Mismatched / self-signed / expired / untrusted / revoked |
| `-wc` | Flag wildcard certificates |
| `-rs` | Send a random SNI when none is given (probes the fallback vhost) |
| `-ro`, `-j`, `-silent` | Response only / JSONL / quiet — for pipelines |

**Finding the origin behind a CDN or WAF.** If you can talk to the origin IP directly, every edge control (WAF, SNI allowlist, rate limiting) is out of the path:

```bash
# Walk a candidate range, comparing each response against the real site
prips 10.129.1.0/24 | hakoriginfinder -h https://www.inlanefreight.com:443/ -p 80,443,8443
# Output: MATCH/NOMATCH <url> <levenshtein-distance>
```

| hakoriginfinder flag | Default | Meaning |
|---|---|---|
| `-h` | *(required)* | `scheme://host[:port]/path` of the known-good site to compare against |
| `-l` | `5` | Levenshtein threshold — raise it for pages with dynamic content |
| `-t` | `32` | Threads |
| `-p` | `80,443` | Ports to try on each candidate IP |

> [!note] It sets both the `Host` header and the TLS SNI to the hostname from `-h` while connecting to each candidate IP. That's not an SNI/`Host` mismatch (both carry the same name). It's the `curl --resolve` move: the **name** is decoupled from the **connection target**, so the origin answers for the real vhost even though DNS never pointed you at it. Candidate ranges come from certificate transparency (`crt.sh`), historical DNS, SPF records, and [[Tools/Recon/subfinder|subfinder]] output.

> [!tip] A fallback/`default_server` certificate for an internal name is itself a finding — it leaks the internal naming scheme. Both nginx and Apache serve it to any unrecognised SNI, which is what `openssl -noservername` and `tlsx -rs` are for. The modern fix is nginx's `ssl_reject_handshake on;`.

---

## Domain fronting

The same split, abused for **attribution** rather than access: handshake with the SNI of a high-reputation domain on a shared edge, then set `Host:` to the attacker's own property on that edge. The traffic looks like it is going to the allowed domain, and the CDN delivers it elsewhere.

| Status | Detail |
|---|---|
| Largely dead on the major CDNs | Google and AWS CloudFront both shipped SNI/`Host` matching in 2018; most big providers now reject the mismatch (a 421 or a 403 from the edge) |
| Still alive on | Smaller/misconfigured CDNs, shared-tenant edges, and any provider that validates `Host` only against the account rather than against the SNI |
| Adjacent, still common | **Domain borrowing / fronting via the provider's own allowed hostnames**, and `Host`-less fronting using an edge's default routing |

Test it the same way as everything else — `--connect-to` the edge, override `Host`, and see whether the edge or the origin answers. Treat this as C2/egress tradecraft; the payload side lives in [[Techniques/AV & EDR Evasion|AV & EDR Evasion]].

---

## SNI-based filtering and ECH

SNI is sent **in the clear** before any key exchange, which is exactly why middleboxes filter on it — and why it is being encrypted.

```bash
# What a passive observer gets from your handshake
openssl s_client -connect 10.129.1.50:443 -servername internal.inlanefreight.local </dev/null 2>/dev/null | head -5
# -> the hostname is readable on the wire; so is the server's certificate in TLS 1.2
```

| Mechanism | State |
|---|---|
| **SNI in cleartext** | Universal; the basis of every SNI firewall, DPI category filter and censorship block |
| **ESNI** (encrypted SNI, early drafts) | Dead — superseded, do not expect it in the field |
| **ECH** (Encrypted Client Hello) | The live successor: the sensitive ClientHello is encrypted to the provider's public key, published in a DNS `HTTPS`/`SVCB` record (`ech=`). Needs **both** provider and client support — Cloudflare and Firefox/Chrome have shipped it; most enterprise middleboxes have not |
| **TLS 1.3 cert encryption** | The server certificate is encrypted in 1.3, so cert-based identification of the destination also goes away — SNI/ECH is what is left |

> [!note] Kali's `curl 8.22.0` **lists** `--ech <config>` in `--help all`, but the shipped libcurl is built without ECH: `curl --ech true` returns *"the installed libcurl version does not support this"* (verified locally). Check `curl -V` for an `ECH` feature before assuming you can test it from the CLI.

Offensively, ECH matters in two directions: it **blinds SNI-based egress filtering** where it is available (useful for exfil/C2 against a hostname allowlist), and on the defensive read it means **an SNI allowlist is not an access control** — which is the recommendation to attach to any finding from the sections above.

---

## The HTTP half — Host routing attacks

Once you accept that `Host` picks the application, it becomes an input like any other. This note covers the **routing** uses; the link-poisoning and cache uses are already written up elsewhere:

```bash
# Reach an internal-only vhost through an edge that resolves/forwards by IP
curl -sk https://10.129.1.50/ -H 'Host: intranet.inlanefreight.local'

# Proxies often prefer a forwarded header over Host — try each one
curl -sk https://target.com/ -H 'X-Forwarded-Host: internal.inlanefreight.local'
curl -sk https://target.com/ -H 'X-Forwarded-Server: internal.inlanefreight.local'
curl -sk https://target.com/ -H 'Forwarded: host=internal.inlanefreight.local'

# Absolute-URI request line: some proxies route on the URI and pass Host through untouched,
# so the two disagree one layer further in
printf 'GET https://internal.inlanefreight.local/ HTTP/1.1\r\nHost: target.com\r\n\r\n' \
  | openssl s_client -connect 10.129.1.50:443 -servername target.com -quiet 2>/dev/null

# Duplicate / malformed Host — which one does each hop believe?
curl -sk https://target.com/ -H 'Host: target.com' -H 'Host: internal.local'
```

| Variant | Why it sometimes works |
|---|---|
| `Host:` an internal name | Edge forwards by IP; origin routes by `Host` and has the vhost configured |
| `X-Forwarded-Host` / `Forwarded` | App builds URLs or routes from the forwarded value, trusting the proxy |
| Absolute URI in the request line | Proxy and origin disagree on which of URI/`Host` is authoritative |
| Duplicate `Host` headers | Front and back end pick different occurrences — same desync class as [[Techniques/HTTP Request Smuggling|request smuggling]] |
| `Host: localhost` / `127.0.0.1` | Reaches admin interfaces that are "bound to localhost only" from the origin's perspective |

- **Password-reset poisoning** and emailed-link hijacking: [[Class notes/HTB Academy/CWES Claude/Broken Auth|Broken Auth]].
- **`Host` / `X-Forwarded-Host` cache poisoning**: [[Class notes/HTB Academy/CWES Claude/API Attacks|API Attacks]].
- **Header-reflection basics**: [[Class notes/HTB Academy/CWES Claude/Intro to Web Apps|Intro to Web Apps]].

---

## Defence tells (for reading a config)

| Tell | Effect |
|---|---|
| Apache default policy | Compares SNI and `Host`, 421 on mismatch — strict out of the box |
| nginx with identical SSL settings per vhost | **No** comparison; `Host` wins. Mismatch reaches any vhost |
| nginx `ssl_reject_handshake on;` | Unknown SNI gets no certificate and no default vhost — kills fallback-cert leakage |
| Differing `ssl_verify_client` / client CA per vhost | Forces nginx's 421 path; mTLS stays enforced |
| Edge authorises on SNI, origin routes on `Host` | The vulnerable shape. Fix is to compare the two at the edge, or authorise on `Host` after termination |
| SNI allowlist used as egress control | Bypassable by header, and blinded entirely by ECH |

---

## Quick Reference

| Goal | Command |
|---|---|
| Split SNI from `Host` | `curl -sk --resolve a.test:443:<IP> https://a.test/ -H 'Host: b.test'` |
| Keep names, change target | `curl -sk --connect-to a.test:443:<IP>:443 https://a.test/` |
| No SNI at all | `curl -skv https://<IP>/ -H 'Host: b.test'` |
| Cert for one SNI value | `openssl s_client -connect <IP>:443 -servername b.test </dev/null \| openssl x509 -noout -subject -ext subjectAltName` |
| Fallback/default cert | `openssl s_client -connect <IP>:443 -noservername </dev/null \| openssl x509 -noout -subject` |
| Handshake one name, request another | `printf 'GET / HTTP/1.1\r\nHost: b.test\r\nConnection: close\r\n\r\n' \| openssl s_client -connect <IP>:443 -servername a.test -quiet` |
| Harvest names from a range | `tlsx -u 10.129.1.0/24 -p 443,8443 -san -cn -ro -silent` |
| SNI vhost brute force | `tlsx -u <IP> -sni vhosts.txt -cn -san -silent` |
| Probe harvested names | `tlsx -u <IP> -san -cn -ro -silent \| httpx-toolkit -silent -title -status-code` (Kali name) |
| Find origin behind CDN | `prips 10.129.1.0/24 \| hakoriginfinder -h https://www.target.com:443/` |
| Cert misconfigurations | `tlsx -l targets.txt -mm -ss -ex -un -silent` |
| Forwarded-host variants | `curl -sk https://target/ -H 'X-Forwarded-Host: internal.local'` |
| Mismatch is being checked | Response is **421 Misdirected Request** |
| ECH support in curl | `curl -V \| grep -o ECH` (Kali 8.22: option present, feature absent) |

---

*Created: 2026-10-08*
*Updated: 2026-11-06*
*Model: claude-opus-5*
