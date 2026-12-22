# JoomlaScan

**Tags:** `#joomlascan` `#joomla` `#cms` `#webenumeration` `#web`

Small Python 2 script that brute-forces Joomla **component names** (1,235 `com_*` entries) and reports exposed readme, license, changelog and manifest files plus open directory listings. That is all it does: it has **no vulnerability or CVE data**, no version detection, and no module, plugin or template checks. Unmaintained since September 2022. For a real Joomla assessment, start with the manual checks in [[Tools/Web/joomscan|joomscan]].

**Source:** https://github.com/drego85/JoomlaScan
**Install:** there is no `requirements.txt`. It needs Python 2 with `requests` and `beautifulsoup4`; Python 3 fails with a `SyntaxError`.

```bash
git clone https://github.com/drego85/JoomlaScan && cd JoomlaScan
python2 -c 'import requests, bs4'          # check the dependencies first
python2 joomlascan.py -u http://target.com
```

> [!note] **Lab-checked 2026-12-22** (JoomlaScan 0.5beta, Python 2.7) by reading the source and running it against a mock Joomla site with three components. It found all three when the server sent `Content-Length`, and **none** when it didn't.

---

## Options

| Flag | Reality |
|---|---|
| `-u <url>` | Required, including `http://` or `https://` |
| `-t <n>` | Accepted but **ignored**: a type-check bug keeps it at 10 threads (`-t 30` still printed "10 concurrent threads") |
| `-v` / `-h` | Version / help |

There is no port, user-agent or proxy flag. Put the port in the URL. For a proxy, set `http_proxy` / `https_proxy`, which Python `requests` honours.

---

## Gotchas

- **Silent false negatives.** The script reads the `Content-Length` header and treats a response without one as "not there". Dynamic pages behind Apache, nginx or a CDN often use chunked encoding, so a scan can end with `End Scanner` and no findings on a site full of components. Check first:
  ```bash
  curl -sI 'http://target.com/index.php?option=com_content' | grep -i content-length    # no output = don't trust the scan
  ```
- **Its "LICENSE file found" lines are often the useful ones.** They include `com_x/x.xml`, the component's manifest, which contains the exact version:
  ```bash
  curl -s http://target.com/administrator/components/com_jce/jce.xml | grep -i '<version>'
  ```

---

## ffuf does the same job without the bug

Reuse the component list with a maintained fuzzer:

```bash
ffuf -w comptotestdb.txt -u 'http://target.com/administrator/components/FUZZ/' -mc 200,403 -ac
ffuf -w comptotestdb.txt -u 'http://target.com/index.php?option=FUZZ' -mc 200 -ac
```

`-ac` can hide real pages that look like the error page; see [[Class notes/HTB Academy/CWES Claude/Web Fuzzing|Web Fuzzing]].

> [!note] **See also** — [[Tools/Web/joomscan|joomscan]] (version, admin page, backups, plus the CVE workflow), [[Tools/Web/droopscan|droopscan]], [[Class notes/HTB Academy/CPTS v2 (claude)/Attacking Common Applications#Joomla|Attacking Common Applications → Joomla]].

---

*Created: 2026-03-13*
*Updated: 2026-12-22*
*Model: claude-opus-5-6*
