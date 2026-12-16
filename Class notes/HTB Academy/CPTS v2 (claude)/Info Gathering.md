# Information Gathering & Reconnaissance

#enumeration #informationgathering #OSINT #recon #DNS #subdomain #SubdomainTakeover #PassiveRecon #shodan #amass #subfinder #bbot #nmap #GoogleDorking #CDNbypass #originIP #ASN

## What is this?

Map the full attack surface before touching the target. Passive: OSINT, WHOIS, certificate transparency, subdomain enumeration via third-party sources, dorking. Active: DNS brute force, port scanning, vhost/dir discovery, tech stack fingerprinting. Goal: complete picture of exposed assets, services, and entry points. Pairs with [[Fuzzing]], [[Attacking Common Services]], [[Network Device Pentesting]].

---

## Tools

| Tool | Purpose |
|---|---|
| [[Tools/Scanning/NMAP\|nmap]] | Port scanning, service fingerprinting, OS detection |
| [[Tools/Recon/The Harvester\|theHarvester]] | Email, subdomain, and host OSINT aggregation |
| [[Tools/Recon/subfinder\|subfinder]] | Fast passive subdomain enumeration |
| [[Tools/Recon/amass\|amass]] | Subdomain enum + OSINT + ASN/IP range mapping |
| [[Tools/Scanning/gobuster\|gobuster]] | DNS/vhost/directory brute force |
| [[Tools/Scanning/ffuf\|ffuf]] | Directory, file, vhost fuzzing |
| [[Tools/Network/dnsenum\|dnsenum]] / [[Tools/Network/dnsrecon\|dnsrecon]] | DNS enumeration + zone transfer attempts |
| [[Tools/Web/whatweb\|whatweb]] | Web technology fingerprinting |
| [[Tools/Web/WafWoof\|wafw00f]] | WAF detection and identification |
| [[Tools/Web/httpx\|httpx]] | HTTP probing — live hosts, status codes, titles |
| [[Tools/Scanning/nuclei\|nuclei]] | Template-based CVE/misconfig/exposure scanning |
| [[Tools/Web/eyewitness\|eyewitness]] / [[Tools/Web/aquatone\|aquatone]] | Screenshots + reports of discovered web assets |
| [[Tools/Recon/katana\|katana]] | Headless crawler — endpoints from JS-heavy apps |
| [[Tools/Recon/exiftool\|exiftool]] | Metadata harvesting from scraped documents |
| [[Tools/Recon/shodan\|shodan]] (CLI) | Search internet-exposed services and devices |
| [[Tools/Recon/recon-ng\|recon-ng]] | Modular OSINT framework |
| [[Tools/Recon/bbot\|bbot]] | Modern automated OSINT framework — replaces Recon-ng; recursive subdomain enum + OSINT |
| [[Tools/Recon/subjack\|subjack]] | Subdomain takeover detection — checks for unclaimed CNAMEs |

---

## Methodology

```bash
Passive Recon (no direct target contact)
  → WHOIS / ASN / IP ranges
  → Certificate transparency
  → DNS passive (DNSDumpster, VirusTotal, Shodan, Censys)
  → Google/GitHub dorking
  → theHarvester / Recon-ng
  → Wayback Machine / cached pages
  → Cloud storage enumeration

Active Recon (direct contact with target)
  → DNS zone transfer attempt
  → Subdomain brute force
  → Port scanning / service fingerprinting
  → Tech stack fingerprinting
  → Virtual host enumeration
  → Directory / content discovery
  → Web crawling
```

> Always passive first — build target picture before making noise.

---

## Passive Recon

### WHOIS

```bash
whois example.com
whois 10.10.10.10

# Look for: registrant org/name/email, registrar, name servers, creation date
# Registrant email → search for other domains owned by same email
```

### ASN / IP Range Lookup

Finding all IP space owned by the target organization:

```bash
# Resolve to IP, then look up ASN
host example.com
whois -h whois.radb.net -- '-i origin AS12345'

# BGP / ASN lookup
# https://bgp.he.net/     ← search org name, find ASN + prefixes
# https://search.arin.net ← ARIN (North America)
# https://apps.db.ripe.net← RIPE (Europe)

# Resolve ASN to CIDR ranges
whois -h whois.radb.net -- '-i origin AS12345' | grep -E "^route"

# Faster, scriptable — projectdiscovery asnmap (org / domain / ASN / IP → CIDRs).
# Needs a free ProjectDiscovery Cloud API key: export PDCP_API_KEY=... (or run `asnmap -auth` once)
asnmap -org "Example Corp" -silent          # all prefixes for an org
asnmap -d example.com -silent               # ASN + prefixes from a domain
asnmap -a AS12345 -silent | tee ranges.txt  # CIDRs for an ASN

# Reverse-DNS sweep the owned ranges — PTR names map the estate fast (single dig -x doesn't scale)
dnsx -ptr -l ranges.txt -resp -silent       # or: mapcidr -cl ranges.txt | dnsx -ptr -resp -silent
```

### Certificate Transparency (crt.sh)

Certificates are publicly logged — reveals subdomains even for sites with no DNS records. The SAN (Subject Alternative Name) field often exposes internal, staging, and dev hostnames that are never in public DNS but appear in a cert issued for the same org.

```bash
# Web
# https://crt.sh/?q=%.example.com

# CLI
curl -s "https://crt.sh/?q=%.example.com&output=json" | jq -r '.[].name_value' | sort -u
curl -s "https://crt.sh/?q=%.example.com&output=json" | jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u

# Find internal/staging hostnames — filter for common dev patterns
curl -s "https://crt.sh/?q=%.example.com&output=json" | jq -r '.[].name_value' | grep -iE "dev|staging|test|internal|uat|qa|corp|vpn|admin" | sort -u
```

> [!tip] SAN fields can contain hostnames like `internal-jira.example.com` or `vpn.corp.example.com` that would never appear in a subdomain brute force wordlist.

### DNS Passive Enumeration

```bash
# DNSDumpster — https://dnsdumpster.com/
# VirusTotal — https://www.virustotal.com/gui/domain/example.com/relations
# Censys — https://search.censys.io/
# Shodan — https://www.shodan.io/

# theHarvester — aggregate passive DNS, emails, IPs from multiple sources
theHarvester -d example.com -b all
theHarvester -d example.com -b crtsh,dnsdumpster,duckduckgo,otx,virustotal,hackertarget
theHarvester -d example.com -b all -l 500 -f output     # -f writes output.xml + output.json (no HTML report)

# Current sources (theHarvester -h): crtsh, dnsdumpster, duckduckgo, otx, hackertarget, rapiddns, urlscan,
# virustotal, shodan, censys, securityTrails, hunter, github-code, waybackarchive …
# google, bing, linkedin and anubis are GONE — old guides that pass them just get errors
```

### Shodan

```bash
# CLI
shodan init <API_KEY>
shodan search "hostname:example.com"
shodan search "org:\"Example Corp\""
shodan host 10.10.10.10

# Web queries
# org:"Example Corp"
# hostname:example.com
# net:10.10.10.0/24
# ssl.cert.subject.cn:example.com
# product:"Apache httpd"
# http.title:"Login"
```

### Favicon Hash Identification

Shodan indexes favicon hashes — find all servers using the same favicon (same framework/product install or same org's infrastructure) even across different IPs and hostnames.

```bash
# Step 1: grab the favicon
curl -sk https://example.com/favicon.ico -o favicon.ico

# Step 2: compute murmur3 hash (Python)
python3 -c "
import mmh3, requests, codecs
response = requests.get('https://example.com/favicon.ico', verify=False)
favicon = codecs.encode(response.content, 'base64')
print(mmh3.hash(favicon))
"

# Step 3: search Shodan for that hash
shodan search "http.favicon.hash:<hash_value>"

# Example hashes — computed locally from each project's shipped favicon with the snippet above
# http.favicon.hash:81586312    → Jenkins (jenkinsci/jenkins war/src/main/webapp/favicon.ico)
# http.favicon.hash:116323821   → Spring Boot ≤2.1 default "leaf" favicon (often a Whitelabel/actuator app)
# For anything else, hash a KNOWN instance yourself rather than trusting a pasted value
```

> [!tip] Useful when you find a custom app on the target and want to find other exposed instances or related infrastructure running the same codebase.

### Google Dorking

```bash
# Subdomain discovery
site:example.com -www

# Login / admin panels
site:example.com inurl:login
site:example.com (inurl:login OR inurl:admin OR inurl:portal)

# Exposed files
site:example.com filetype:pdf
site:example.com (filetype:xls OR filetype:xlsx OR filetype:csv)
site:example.com filetype:sql
site:example.com (ext:conf OR ext:cnf OR ext:env OR ext:yml OR ext:yaml)
site:example.com filetype:log

# Config / sensitive files
site:example.com inurl:config.php
site:example.com inurl:wp-config
site:example.com inurl:backup
site:example.com inurl:".git"

# Combine operators
site:example.com intitle:"index of"
site:example.com intext:"password" filetype:txt
```

Full operator reference: [GHDB](https://www.exploit-db.com/google-hacking-database)

### GitHub Dorking

```bash
# Search on github.com
org:ExampleCorp password
org:ExampleCorp secret
org:ExampleCorp api_key
org:ExampleCorp "example.com" password
"example.com" token
"example.com" DB_PASSWORD

# Tools (Kali: sudo apt install trufflehog gitleaks)
trufflehog github --org=ExampleCorp --results=verified   # verified = the credential still works

# gitleaks ≥8.19: `detect`/`protect` are deprecated → `git` (history) and `dir` (plain files)
gitleaks git -v /path/to/cloned/repo
gitleaks dir -v /path/to/directory
```

### Wayback Machine / Historical Pages

```bash
# Web: https://web.archive.org/

# gau — fetch all URLs from Wayback + OTX + Common Crawl
go install github.com/lc/gau/v2/cmd/gau@latest
gau example.com | tee gau_output.txt

# waybackurls
go install github.com/tomnomnom/waybackurls@latest
echo "example.com" | waybackurls | tee wayback_output.txt

# Look for: old endpoints, forgotten subdomains, leaked params, backup files
grep -E "\.php|\.asp|\.aspx|\.jsp" gau_output.txt
grep -E "backup|config|admin|test|dev" gau_output.txt
grep -E "\.sql|\.bak|\.zip|\.tar" gau_output.txt
```

### Cloud Storage Enumeration

```bash
# S3 buckets — common naming patterns
# https://buckets.grayhatwarfare.com/

# Manual checks
curl https://s3.amazonaws.com/example
curl https://example.s3.amazonaws.com
curl https://example-backup.s3.amazonaws.com
curl https://example-dev.s3.amazonaws.com

# s3scanner (current version is Go — sa7mon/S3Scanner). Single-dash flags;
# `scan --buckets-file` was the old Python v2 syntax
go install github.com/sa7mon/s3scanner@latest
s3scanner -bucket-file buckets.txt -enumerate          # -enumerate lists objects in readable buckets
s3scanner -provider gcp -bucket example-backup         # other providers: gcp, digitalocean, linode, …

# Azure blobs
# https://example.blob.core.windows.net/
# Google Cloud
# https://storage.googleapis.com/example
```

---

## Active DNS Enumeration

### Zone Transfer

```bash
# Identify name servers first
dig NS example.com
nslookup -type=NS example.com

# Attempt zone transfer against each NS
dig axfr @ns1.example.com example.com
dig axfr @ns2.example.com example.com

# Also check: https://hackertarget.com/zone-transfer/
```

### Subdomain Brute Force

```bash
# gobuster 3.8: --do is the domain (-d is now --delay), --resolver has no short form
gobuster dns --do example.com -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt -t 50
gobuster dns --do example.com -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt --resolver 8.8.8.8 -t 50

# ffuf
ffuf -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-110000.txt -u https://FUZZ.example.com -mc 200,301,302,403 -t 50

# dnsenum
dnsenum --dnsserver 8.8.8.8 --enum -p 0 -s 0 -o subdomains.txt -f /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt example.com

# amass v5 (Kali ships 5.1.x) — enum writes to its own asset DB; there is no -o.
# Read the results back out with `amass subs`:
amass enum -passive -d example.com
amass enum -active -d example.com
amass subs -names -d example.com -o amass_output.txt     # add -ip to include addresses

# subfinder (passive)
subfinder -d example.com -o subdomains.txt
subfinder -d example.com -all -recursive

# Resolve discovered subdomains
cat subdomains.txt | dnsx -silent -a -o resolved.txt
```

### Permutation / Alteration Scanning

Static wordlists only find names someone thought to put in a wordlist. Once you have a few real subdomains, **permute them** — organisations name things consistently, so `api.example.com` and `dev.example.com` strongly imply `dev-api`, `api-dev`, `api2`, `staging-api`, `api.dev`. This routinely finds hosts no brute force will, and the seeds come free from the passive pass above.

```bash
# Generate permutations from your existing findings
gotator -sub subdomains.txt -perm permutations.txt -depth 1 -numbers 5 -mindup -adv -md > perms.txt

# dnsgen — alternative generator, reads seeds from stdin
cat subdomains.txt | dnsgen - > perms.txt

# Resolve the (large) candidate list — this is where a mass resolver matters
puredns resolve perms.txt -r resolvers.txt -w resolved-perms.txt

# Or with dnsx if puredns isn't installed
dnsx -l perms.txt -silent -a -o resolved-perms.txt

# Feed survivors straight into the live-host + screenshot pass (httpx-toolkit = ProjectDiscovery httpx on Kali)
cat resolved-perms.txt | httpx-toolkit -silent -sc -title -o live-perms.txt
```

| Flag (gotator) | Description |
|---|---|
| `-sub` | Seed subdomain list |
| `-perm` | Permutation wordlist (words to combine with) |
| `-depth` | How many permutation rounds — `1` is usually plenty |
| `-numbers` | Append/increment numeric suffixes up to N |
| `-mindup` | Reduce duplicate output |
| `-adv` | Advanced permutation mode |

> [!warning] Permutation lists explode fast — a few hundred seeds can produce millions of candidates. Always resolve with a mass resolver against a **vetted resolver list**, never against a single public DNS server: you'll get rate-limited, and worse, you'll get wildcard false positives. `puredns` filters wildcards for you; plain `dnsx` does not.

> [!tip] Check for a DNS wildcard before trusting any brute-force or permutation result — `dig random-garbage-string.example.com`. If it resolves, every candidate will "resolve" too, and your findings are noise.

### Subdomain Takeover

A CNAME points to an external service (GitHub Pages, Heroku, AWS S3, Azure, Fastly, etc.) that is no longer registered. Register the service → take over the subdomain.

```bash
# subjack — automated takeover detection
go install github.com/haccer/subjack@latest
subjack -w subdomains.txt -t 50 -timeout 30 -ssl -c ~/go/pkg/mod/github.com/haccer/subjack*/fingerprints.json -o takeover_findings.txt

# nuclei takeover templates (built-in) — tag is more robust than a shifting path
nuclei -l subdomains.txt -tags takeover -o nuclei_takeover.txt

# Manual check — look for CNAME pointing to unclaimed resource
dig sub.example.com CNAME
# If CNAME → something.github.io and GitHub returns 404/no page configured → vulnerable

# Common vulnerable services
# GitHub Pages:  CNAME → user.github.io          → no Pages configured
# Heroku:        CNAME → xxx.herokuapp.com        → app deleted
# AWS S3:        CNAME → bucket.s3.amazonaws.com  → bucket deleted
# Azure:         CNAME → xxx.azurewebsites.net    → app deleted
# Fastly:        CNAME → xxx.fastly.net           → service not configured
```

> [!note] Subdomain takeover = persistent XSS delivery point, credential phishing from trusted subdomain, cookie scope abuse. High severity if the subdomain is in the parent domain's cookie scope.

---

### DNS Manual Queries

```bash
# A record
dig example.com A
dig example.com A @8.8.8.8

# All records — most resolvers now answer ANY with a minimal/refused reply (RFC 8482),
# so query the types you care about explicitly (A, AAAA, MX, NS, TXT, SOA, CNAME)
dig example.com ANY

# MX
dig example.com MX

# TXT (SPF, DMARC, verification tokens)
# SPF reveals: email providers, cloud services, mail relays used by the org
# e.g. "include:amazonses.com include:sendgrid.net ip4:10.0.0.0/8" leaks internal ranges + vendors
dig example.com TXT
dig _dmarc.example.com TXT
# What these records mean + whether the domain is spoofable → [[Standards & Protocols/SPF-DKIM-DMARC|SPF / DKIM / DMARC]]

# Reverse lookup
dig -x 10.10.10.10

# nslookup equivalent
nslookup example.com
nslookup -type=any example.com
nslookup -type=mx example.com
```

### IIS Version → Windows Version

| IIS Version | Windows Server |
|---|---|
| 6.0 | 2003 |
| 7.0 | 2008 |
| 7.5 | 2008 R2 |
| 8.0 | 2012 |
| 8.5 | 2012 R2 |
| 10.0 | 2016 / 2019 / 2022 / 2025 — IIS 10 alone doesn't pin the version; check other tells (TLS 1.3 = 2022+, `Server` build strings, SMB dialect) |

---

## Tech Stack Fingerprinting

### HTTP Headers

```bash
curl -skI https://example.com
curl -sk -D - https://example.com -o /dev/null

# Look for: Server, X-Powered-By, X-AspNet-Version, Set-Cookie names, CF-Ray (Cloudflare)
```

### whatweb

```bash
whatweb https://example.com
whatweb -v https://example.com          # verbose
whatweb -a 3 https://example.com        # aggressive (makes more requests)
whatweb -a 3 --log-json output.json https://example.com
```

### wafw00f — WAF detection

```bash
wafw00f https://example.com
wafw00f -a https://example.com          # try all WAF fingerprints
```

### Wappalyzer

The official CLI/npm package is discontinued — use the **browser extension**, or get the
same tech-detection from `whatweb` / ProjectDiscovery httpx (`httpx-toolkit` on Kali):

```bash
httpx-toolkit -u https://example.com -tech-detect -title -status-code
```

> [!warning] On Kali, plain `httpx` is the *Python* HTTP client. ProjectDiscovery's tool is installed as **`httpx-toolkit`**; see [[Tools/Web/httpx|httpx]].

### eyewitness — screenshot at scale

```bash
eyewitness --web -f urls.txt --timeout 10 -d screenshots/
eyewitness --web --single https://example.com
```

### gowitness — screenshot + report (aquatone's successor)

Full flag/report reference: [[Tools/Web/gowitness|gowitness]]. Browser-tool workflow: [[Techniques/Browser-Driven Testing|Browser-Driven Testing]].

```bash
# aquatone has been ARCHIVED since 2022 and breaks against current Chrome; gowitness is maintained
gowitness scan file -f urls.txt --write-db          # then: gowitness report server  (browse the results)
```

### httpx — probe live hosts

```bash
# From subfinder/amass output — Kali installs ProjectDiscovery httpx as httpx-toolkit
cat subdomains.txt | httpx-toolkit -silent -title -status-code -tech-detect -o live_hosts.txt
cat resolved.txt | httpx-toolkit -silent -title -status-code -follow-redirects
```

### Netcraft

Web: [https://sitereport.netcraft.com](https://sitereport.netcraft.com) — hosting history, tech stack, SSL, risk rating.

---

## Finding the Origin IP Behind a CDN / WAF

A WAF/CDN (Cloudflare, CloudFront, Akamai, Fastly) only protects traffic that goes **through the edge**. Find the origin server's real IP, and if it doesn't restrict inbound traffic to just the CDN's ranges, you can hit it directly with a spoofed `Host:` header — bypassing the WAF, rate limits, and geo/IP rules for the **entire** engagement. One of the highest-leverage recon wins against a CDN-fronted target.

```bash
# 0. Confirm it's actually behind a CDN (else skip this)
dig +short example.com                 # compare against the CDN's published ranges, e.g.:
curl -s https://www.cloudflare.com/ips-v4    # 15 blocks (104.16.0.0/13, 104.24.0.0/14, 172.64.0.0/13, 162.158.0.0/15, …)
#  CloudFront: the CLOUDFRONT entries in https://ip-ranges.amazonaws.com/ip-ranges.json
curl -skI https://example.com | grep -iE 'server:|cf-ray|x-amz-cf|x-akamai|fastly'
```

**1. Historical DNS — the IP from before they moved behind the CDN.** Most reliable single method: the origin was usually directly exposed pre-CDN, and the old A record is archived.
```text
SecurityTrails (historical A records) — https://securitytrails.com/domain/example.com/history/a
viewdns.info IP history               — https://viewdns.info/iphistory/?domain=example.com
crt.sh old certs may name the origin host outright
```

**2. Certificate pivot on internet-wide scan data.** The origin usually still serves the site's TLS cert — search Censys/Shodan for that cert on non-CDN IPs:
```bash
# Shodan/Censys web:  ssl.cert.subject.cn:"example.com"   → any IP NOT in a CDN range = candidate origin
# Automated (Censys API) — CloudFlair; --cloudfront switches it to CloudFront
git clone https://github.com/christophetd/CloudFlair
python3 cloudflair.py --censys-api-id <id> --censys-api-secret <secret> example.com
```

**3. Favicon / live-SAN pivots.** Reuse the favicon hash (see *Favicon Hash Identification* above) to find the same app on a bare IP; or harvest cert SANs straight off live infrastructure (catches origin/internal names never in CT logs):
```bash
echo 203.0.113.0/24 | tlsx -san -cn -silent        # projectdiscovery tlsx — SAN/CN from live certs
```

**4. Records that commonly skip the CDN.** Ops often front only `www`/apex and leave the rest pointing at origin:
```bash
dig +short mail.example.com ftp.example.com direct.example.com origin.example.com cpanel.example.com dev.example.com
dig +short example.com MX          # MX/SPF frequently expose origin or same-subnet mail IPs (see DNS TXT above)
```

**5. Validate a candidate**, then pin it and route everything there:
```bash
# --resolve sends the right SNI *and* Host; a bare -H 'Host:' to the IP sends NO SNI, and the
# origin may then serve its default vhost/cert and look like a miss
curl -sk --resolve example.com:443:<candidate-ip> https://example.com/ | grep -i '<title>'
# Many candidates? hakoriginfinder compares each IP's response to the real site:
prips 203.0.113.0/24 | hakoriginfinder -h https://example.com:443/
# Title/body matches the real site → origin confirmed:
echo '<candidate-ip>  example.com' | sudo tee -a /etc/hosts
```

> [!tip] Once you hold the origin IP, every later phase (fuzzing, exploitation, brute force) goes **straight to origin** — no WAF signature matching, no CDN rate limit, no "under attack" interstitial. Worth real time before concluding a target is well-defended.

> [!note] Why this works, and the SNI/`Host` details that make a candidate look like a miss, are in [[Techniques/SNI & Host Routing Attacks|SNI & Host Routing Attacks]]. Tools: [[Tools/Recon/hakoriginfinder|hakoriginfinder]], [[Tools/Web/tlsx|tlsx]].

> [!warning] An origin that correctly firewalls inbound 80/443 to the CDN's published ranges can't be reached this way (connection refused/timeout = the firewall is doing its job). And a shared-hosting IP can serve the cert without being your target — always confirm with step 5 before trusting a candidate.

---

## Virtual Host Enumeration

```bash
# ffuf — fuzz Host header (vhost mode)
ffuf -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -u http://10.10.10.10 -H "Host: FUZZ.example.com" -fs <default_response_size>

# gobuster vhost mode
gobuster vhost -u http://example.com -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt --append-domain -t 50

# Manual curl test
curl -s -I http://10.10.10.10 -H "Host: dev.example.com"
curl -s http://10.10.10.10 -H "Host: admin.example.com" | grep -i "title\|<h1"

# Batch test from wordlist
while read vhost; do
  echo -n "[$vhost] "
  curl -sk -o /dev/null -w "%{http_code} %{size_download}\n" http://10.10.10.10 -H "Host: ${vhost}.example.com"
done < /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt
```

Add discovered vhosts to `/etc/hosts`:

```bash
echo "10.10.10.10  dev.example.com admin.example.com" | sudo tee -a /etc/hosts
```

---

## Directory & Content Discovery

```bash
# ffuf — directory brute force
ffuf -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -u https://example.com/FUZZ -mc 200,201,301,302,403 -t 50

# ffuf — file brute force
ffuf -w /usr/share/seclists/Discovery/Web-Content/raft-medium-files.txt -u https://example.com/FUZZ -mc 200,201,301,302,403

# ffuf — extension fuzzing
ffuf -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt -u https://example.com/FUZZ -e .php,.asp,.aspx,.jsp,.txt,.bak,.zip,.conf,.log

# gobuster dir
gobuster dir -u https://example.com -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -x php,asp,aspx,txt,bak -t 50 -o gobuster_output.txt

# feroxbuster — recursive
feroxbuster -u https://example.com -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt --depth 3 -x php,html,txt -t 50
```

### Always Check

```bash
curl -sk https://example.com/robots.txt
curl -sk https://example.com/sitemap.xml
curl -sk https://example.com/.well-known/security.txt
curl -sk https://example.com/.git/HEAD          # exposed git repo
curl -sk https://example.com/.env               # exposed env file
curl -sk https://example.com/crossdomain.xml
```

---

## Port Scanning

```bash
# Fast full TCP — find open ports first
nmap -p- --min-rate 5000 -T4 10.10.10.10 -oG allports.txt

# Targeted version + script scan on open ports
nmap -sV -sC -p 22,80,443,8080,8443 10.10.10.10 -oA targeted

# UDP (top 100)
nmap -sU --top-ports 100 10.10.10.10

# OS detection
nmap -O --osscan-guess 10.10.10.10

# Subnet sweep
nmap -sn 10.10.10.0/24

# All common scripts
nmap -sV -sC --script=default,vuln 10.10.10.10
```

### Service-Specific NSE Scripts

```bash
nmap --script http-title,http-headers,http-methods 10.10.10.10 -p 80,443,8080,8443
nmap --script ssl-cert,ssl-enum-ciphers 10.10.10.10 -p 443,8443
nmap --script smb-enum-shares,smb-os-discovery 10.10.10.10 -p 445   # smb-os-discovery needs SMBv1 — silent on modern Windows; use smb2-security-mode / nxc smb instead
nmap --script snmp-info -sU -p 161 10.10.10.10
nmap --script ftp-anon,ftp-bounce 10.10.10.10 -p 21
nmap --script ssh-auth-methods,ssh-hostkey 10.10.10.10 -p 22
nmap --script banner 10.10.10.10
```

---

## Web Crawling

```bash
# ZAP — zap-cli is unmaintained; use ZAP's own headless mode or the packaged baseline scan
zaproxy -cmd -quickurl https://example.com -quickout zap_report.html     # Kali: sudo apt install zaproxy
docker run --rm -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://example.com

# hakrawler (v2 simplified the flags — depth via -d; no -plain)
echo "https://example.com" | hakrawler -d 3 | tee crawl_output.txt

# gospider
gospider -s https://example.com -o output/ -c 10 -d 3

# katana
katana -u https://example.com -d 3 -o katana_output.txt

# Extract unique URLs from crawl
cat crawl_output.txt | grep "example.com" | sort -u > unique_urls.txt
```

---

## Email & OSINT

```bash
# theHarvester — emails, names, IPs, subdomains
theHarvester -d example.com -b hunter,tomba,duckduckgo,crtsh -l 500     # hunter/tomba need API keys; the linkedin source was removed

# LinkedIn — employee enumeration
# https://www.linkedin.com/search/results/people/?keywords=example+corp
# Cross-reference with username-anarchy for AD usernames

# Hunter.io — https://hunter.io/domain-search
# Phonebook.cz — https://phonebook.cz/
# Dehashed — https://dehashed.com/ (leaked credentials)
```

---

## Automation Frameworks

### bbot

Modern OSINT framework — modular, recursive, faster than Recon-ng. Combines subdomain enum, port scanning, web tech fingerprinting, and cloud asset discovery in one pipeline.

```bash
# Install (Kali blocks system pip)
pipx install bbot

# Subdomain enumeration profile (passive sources)
bbot -t example.com -p subdomain-enum

# With active scanning — bbot 2.x has no nmap module; `portscan` (masscan-based) replaced it
bbot -t example.com -p subdomain-enum -m portscan

# Full OSINT (slower, more noise)
bbot -t example.com -f safe passive

# Output — results go to ~/.bbot/scans/<scan-name>/
# output.txt, output.json, output.csv available

# List available modules
bbot --list-modules

# Common modules (names from bbot/modules/ — there is no subfinder/dnsx/httpx module; bbot does that itself)
bbot -t example.com -m crt certspotter shodan_dns
```

> [!note] bbot is recursive — newly discovered subdomains are fed back as targets for further enumeration. Significantly more thorough than a single-pass subfinder run.

---

### Recon-ng

```bash
recon-ng
> marketplace install all
> workspaces create example_com
> modules load recon/domains-hosts/bing_domain_web
> options set SOURCE example.com
> run
> modules load recon/hosts-hosts/resolve
> run
> show hosts
```

### SpiderFoot

```bash
# Web UI
spiderfoot -l 0.0.0.0:5001
# Browse to http://localhost:5001 → New Scan → enter domain

# CLI
spiderfoot -s example.com -m sfp_dnsresolve,sfp_shodan,sfp_crt -o csv > output.csv   # -o is the FORMAT (tab|csv|json), not a filename
spiderfoot -s example.com -u passive -o json > output.json                          # -u picks modules by use case
```

### amass (full passive + active)

```bash
# amass v5 — flags verified against `amass enum -h` / `amass subs -h` on Kali's 5.1.1
# Passive only (no direct contact)
amass enum -passive -d example.com

# Active (brute + alterations + scraping)
amass enum -active -d example.com -brute -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt

# Pull results out of the asset DB (enum has no -o)
amass subs -names -d example.com -o subs.txt
amass subs -names -ip -d example.com          # with addresses

# `amass intel` was REMOVED in v4/v5 — seed by ASN / netblock in enum instead:
amass enum -asn 12345 -d example.com
amass enum -cidr 203.0.113.0/24 -d example.com
# org name → ASN: bgp.he.net or asnmap (above)
```

---

## Vulnerability Research

```bash
# searchsploit — local ExploitDB copy
searchsploit apache 2.4
searchsploit wordpress 5.8
searchsploit -x 12345          # examine exploit
searchsploit -m 12345          # copy to current dir

# Online
# https://www.exploit-db.com/
# https://nvd.nist.gov/vuln/search
# https://www.rapid7.com/db/
# https://packetstormsecurity.com/

# Metasploit search
msfconsole -q -x "search type:exploit apache; exit"
```

---

## Quick Reference — Key Sites

| Purpose | URL |
|---|---|
| Certificate transparency | https://crt.sh |
| Passive DNS / subdomain | https://dnsdumpster.com |
| Passive DNS | https://www.virustotal.com |
| Internet scanning | https://www.shodan.io |
| Internet scanning | https://search.censys.io |
| ASN / BGP lookup | https://bgp.he.net |
| Historical DNS (origin hunt) | https://securitytrails.com |
| IP history (origin hunt) | https://viewdns.info/iphistory |
| Tech fingerprint | https://sitereport.netcraft.com |
| Historical pages | https://web.archive.org |
| Cloud storage | https://buckets.grayhatwarfare.com |
| Google dorks DB | https://www.exploit-db.com/google-hacking-database |
| Default creds | https://github.com/ihebski/DefaultCreds-cheat-sheet |
| Leaked creds | https://dehashed.com |
| Email harvesting | https://hunter.io |
| Domain intel | https://domain.glass |

---

## Checklist

```bash
Passive
[ ] WHOIS — registrant, nameservers, dates
[ ] ASN / IP ranges — bgp.he.net, ARIN/RIPE
[ ] crt.sh — certificate transparency subdomain harvest
[ ] theHarvester — emails, subdomains, IPs
[ ] Google dorks — exposed files, panels, config, backups
[ ] GitHub dorking — leaked secrets, tokens, credentials
[ ] Shodan/Censys — open services, SSL certs, banners
[ ] Wayback Machine / gau — old endpoints, forgotten apps
[ ] Cloud storage — S3, Azure blob, GCS buckets
[ ] LinkedIn/OSINT — employee names → username list

Active
[ ] Zone transfer attempt against all NS records
[ ] Subdomain brute force (gobuster/ffuf/amass/subfinder/bbot)
[ ] Wildcard DNS check before trusting brute-force results (dig random-string.example.com)
[ ] Permutation scan from discovered subdomains (gotator/dnsgen + puredns)
[ ] Subdomain takeover check (subjack/nuclei takeovers/)
[ ] Port scan — full TCP then targeted version/script
[ ] UDP scan (top 100)
[ ] Tech fingerprint — whatweb, wafw00f, HTTP headers
[ ] Behind a CDN/WAF? → hunt the origin IP (historical DNS, cert pivot/CloudFlair, favicon/tlsx, mail records) → validate with Host-header curl → pin in /etc/hosts
[ ] Virtual host enumeration — ffuf Host header fuzz
[ ] Directory brute force — ffuf/gobuster/feroxbuster
[ ] robots.txt, sitemap.xml, .well-known, .git, .env
[ ] Web crawl — hakrawler/katana/gospider
[ ] Screenshot all discovered hosts — eyewitness/gowitness (aquatone is archived)
[ ] Vuln research — searchsploit, ExploitDB, Rapid7 on identified versions
```

---

*Created: 2026-02-27*
*Updated: 2026-12-15*
*Model: claude-opus-5-5*
