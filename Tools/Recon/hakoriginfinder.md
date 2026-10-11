# hakoriginfinder

**Tags:** `#hakoriginfinder` `#recon` `#origin` `#CDN` `#WAFBypass` `#HostHeader` `#hakluke`

Finds the **origin host behind a reverse proxy, CDN or WAF**. You give it the known-good site and feed it candidate IPs on stdin; it requests the same path from each IP while setting the `Host` header and TLS SNI to the real hostname, then compares each response to the real one with the Levenshtein algorithm. A close match means that IP is serving the site directly — so you can talk to the origin and leave every edge control (WAF rules, SNI allowlists, rate limiting) out of the path.

**Source:** https://github.com/hakluke/hakoriginfinder
**Install:** `go install github.com/hakluke/hakoriginfinder@latest`

```bash
# Walk a candidate range and compare each host against the real site
prips 10.129.1.0/24 | hakoriginfinder -h https://www.inlanefreight.com:443/

# More ports, looser matching for pages with dynamic content
prips 10.129.1.0/24 | hakoriginfinder -h http://www.inlanefreight.com:80/index.html -p 80,443,8080,8443 -l 15
```

Output is three space-separated columns: `MATCH`/`NOMATCH`, the tested URL, and the Levenshtein distance.

| Flag | Default | Meaning |
|---|---|---|
| `-h` | *(required)* | `scheme://host[:port]/path` of the known-good site to compare against |
| `-l` | `5` | Levenshtein threshold — higher is more lenient |
| `-t` | `32` | Number of threads |
| `-p` | `80,443` | Ports to test on each candidate IP from stdin |

> [!note] Flags verified against `hakoriginfinder.go` upstream. It sets both `req.Host` and `TLSClientConfig.ServerName` to the hostname from `-h`, which is why it works at all: each candidate IP is asked for the real site exactly as a browser would ask the CDN (SNI and `Host` agree, so a strict origin has no mismatch to reject). A `NOMATCH` everywhere usually means the origin firewalls non-CDN sources, or the page is too dynamic for the threshold, so raise `-l`. Candidate ranges come from certificate transparency (`crt.sh`), historical DNS, SPF records and [[Tools/Recon/subfinder|subfinder]]; `prips` (`apt install prips`) expands a CIDR into addresses.

> [!note] **See also** — [[Techniques/SNI & Host Routing Attacks|SNI & Host Routing Attacks]] (finding the origin behind a CDN/WAF, and the SNI/`Host` mismatch it relies on). Also [[Class notes/HTB Academy/CPTS v2 (claude)/Info Gathering|Info Gathering]] (CPTS v2) — step 5 of *Finding the Origin IP Behind a CDN / WAF*, validating many candidates at once.

---

*Created: 2026-10-08*
*Updated: 2026-10-11*
*Model: claude-opus-5*
