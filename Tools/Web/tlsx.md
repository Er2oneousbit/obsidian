# tlsx

**Tags:** `#tlsx` `#tls` `#ssl` `#certificates` `#SNI` `#recon` `#projectdiscovery`

Fast TLS data-collection and certificate-grabbing tool from ProjectDiscovery. Connects to hosts, IPs, CIDRs or ASNs and prints what the handshake reveals — subject CN, subject alternative names, negotiated version/cipher, JARM/JA3 fingerprints — which makes it the quickest way to turn an IP range into a list of hostnames. It also sends arbitrary **SNI** values (`-sni`), so it doubles as a TLS-layer virtual-host brute-forcer, and flags certificate misconfigurations (expired, self-signed, mismatched, untrusted, wildcard).

**Source:** https://github.com/projectdiscovery/tlsx
**Install:** `go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest` (or a release binary)

```bash
# Harvest every hostname an IP range will admit to, pipe straight into probing
tlsx -u 10.129.1.0/24 -p 443,8443 -san -cn -ro -silent | httpx-toolkit -silent -title -status-code   # Kali's name for PD httpx

# Ask one host for specific SNI values — TLS-layer vhost discovery
tlsx -u 10.129.1.50 -sni vhosts.txt -cn -san -silent

# Flag certificate misconfigurations across a target list
tlsx -l targets.txt -mm -ss -ex -un -silent
```

| Flag | Meaning |
|---|---|
| `-u`, `-host` / `-l`, `-list` | Target(s) / target file |
| `-p`, `-port` | Ports (default `443`) |
| `-san` / `-cn` / `-so` | Subject alternative names / common name / organisation |
| `-dns` | Print the unique hostnames from the certificate response |
| `-sni <list\|file>` | SNI value(s) to send |
| `-rs`, `-random-sni` | Send a random SNI when none is given (probes the fallback vhost) |
| `-tv`, `-tls-version` / `-cipher` | Show negotiated version / cipher |
| `-ve`, `-version-enum` | Enumerate supported TLS versions |
| `-mm` / `-ss` / `-ex` / `-un` / `-re` | Mismatched / self-signed / expired / untrusted / revoked |
| `-wc`, `-wildcard-cert` | Flag wildcard certificates |
| `-jarm` / `-ja3` | Fingerprint hashes |
| `-tps`, `-probe-status` | Show connection status |
| `-ro`, `-resp-only` / `-j`, `-json` / `-silent` | Response only / JSONL / quiet |

> [!note] Flags above verified against `cmd/tlsx/main.go` upstream. Needs a recent Go toolchain to build; it is not in Kali's default package set.

> [!note] **See also** — [[Techniques/SNI & Host Routing Attacks|SNI & Host Routing Attacks]] (certificate/SAN harvesting and SNI vhost brute force). Also [[Class notes/HTB Academy/CPTS v2 (claude)/Info Gathering|Info Gathering]] (CPTS v2) — live-SAN pivot in the origin-IP hunt. Services: [[Services/Network Management/TLS|TLS]] — mass certificate inspection and misconfiguration triage, the bulk counterpart to `openssl s_client`.

---

*Created: 2026-10-08*
*Updated: 2026-10-11*
*Model: claude-opus-5*
