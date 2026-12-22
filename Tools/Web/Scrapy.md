# Scrapy

**Tags:** `#scrapy` `#webcrawler` `#spider` `#webenumeration` `#web` `#recon`

Python crawling framework. For ordinary recon spidering, use `katana` or Burp's crawler. Scrapy is worth it when you need **custom extraction** across a whole site: every form and its fields, HTML comments, email addresses, API paths inside JavaScript, or data behind a login. It does not execute JavaScript; for that, use [[Tools/Web/Playwright|Playwright]].

**Source:** https://github.com/scrapy/scrapy
**Install:** `pipx install scrapy`, or `sudo apt install python3-scrapy`

> [!note] **Lab-checked 2026-12-22** (Scrapy 2.20.0) against a small mock site with a login form, a comment, a `mailto:` link, an off-site link and a JavaScript file. The spider, the selectors and the proxy behaviour below were all run. Katana commands were not re-run here.

---

## Recon spider

One file, no project needed. It records forms, comments, emails and quoted paths found in JavaScript, and stays on the target host.

```python
# recon.py
import re, scrapy
from urllib.parse import urlsplit
from scrapy.linkextractors import LinkExtractor

class ReconSpider(scrapy.Spider):
    name = "recon"
    custom_settings = {"DEPTH_LIMIT": 3, "ROBOTSTXT_OBEY": False, "LOG_LEVEL": "WARNING"}
    EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
    API = re.compile(r"""["'`](/[\w./{}-]{2,})["'`]""")

    def __init__(self, url, **kw):
        super().__init__(**kw)
        self.start_urls = [url]
        host = urlsplit(url)
        self.allowed_domains = [host.hostname]                  # offsite filter: no port
        self.links = LinkExtractor(allow_domains=[host.netloc]) # compares host:port

    def parse(self, response):
        if not isinstance(response, scrapy.http.TextResponse):
            return
        is_html = isinstance(response, scrapy.http.HtmlResponse)
        yield {
            "url": response.url,
            "emails": sorted(set(self.EMAIL.findall(response.text))),
            "forms": [{"action": f.attrib.get("action"), "method": f.attrib.get("method", "GET"),
                       "inputs": f.css("[name]::attr(name)").getall()} for f in response.css("form")] if is_html else [],
            "comments": [c for c in response.xpath("//comment()").getall() if len(c) > 20] if is_html else [],
            "paths_in_js": sorted(set(self.API.findall(response.text))) if not is_html else [],
        }
        if is_html:
            for link in self.links.extract_links(response):
                yield response.follow(link, self.parse)
            for src in response.css("script::attr(src)").getall():
                yield response.follow(src, self.parse)
```

```bash
scrapy runspider recon.py -a url=http://target.com/ -O recon.json      # -O overwrites, -o appends
jq -r '.[].paths_in_js[]' recon.json | sort -u                         # API paths to fuzz
jq -r '.[].comments[]' recon.json | sort -u
jq -c '.[] | select(.forms != []) | {url, forms}' recon.json
```

> [!warning] **Don't follow raw `href` values.** The usual `for href in response.css('a::attr(href)')…: yield response.follow(href)` loop crashes on the first `mailto:` or `tel:` link (`ValueError: Missing scheme in request url`), and **every link after it on that page is lost**. The crawl still exits normally with partial results. `LinkExtractor` skips those links, and also images and archives.

---

## Selectors (interactive shell)

```bash
scrapy shell 'http://target.com'
```

```python
response.status, response.url, response.headers
response.css('a::attr(href)').getall()                       # links
response.css('input::attr(name)').getall()                   # field names
response.css('script::attr(src)').getall()                   # JS files
response.xpath('//comment()').getall()                       # HTML comments
response.xpath('//@*[starts-with(name(),"data-")]').getall() # data-* attributes ('//@data-*' is invalid XPath)
```

---

## Settings that matter on an engagement

Pass them with `-s NAME=value` or put them in `custom_settings`.

| Setting | Why |
|---|---|
| `USER_AGENT` | The default announces `Scrapy/<version> (+https://scrapy.org)` |
| `DOWNLOAD_DELAY`, `CONCURRENT_REQUESTS_PER_DOMAIN` | Throttle. With `runspider` the default delay is **0** |
| `DEPTH_LIMIT` | Default is unlimited, so calendars and filters can trap the crawl |
| `CLOSESPIDER_PAGECOUNT` | Hard stop after about *n* pages |
| `ROBOTSTXT_OBEY` | Off with `runspider`, **on** in projects made by `startproject` |
| `HTTPCACHE_ENABLED` | Re-run your parsing without hitting the target again |
| `JOBDIR=crawl1` | Pause with Ctrl-C and resume later |

**Through Burp:** use the environment variable. Scrapy has no `HTTP_PROXY` setting, so putting one in `custom_settings` does nothing and your traffic goes direct (lab-confirmed).

```bash
http_proxy=http://127.0.0.1:8080 https_proxy=http://127.0.0.1:8080 scrapy runspider recon.py -a url=http://target.com/
```

**Behind a login:** send your session cookie with the first request by adding this to the spider, and exclude logout links with `LinkExtractor(deny=r"logout|signout", …)`. Crawling as a logged-in user follows *every* link, including "delete" links that work over GET.

```python
    async def start(self):
        for u in self.start_urls:
            yield scrapy.Request(u, cookies={"session": "VALUE"})
```

---

## Quicker alternatives

```bash
# Katana: fast, parses JS for endpoints
katana -u http://target.com -d 3 -jc -silent -ef css,png,jpg,woff | tee endpoints.txt
```

HTB Academy's **ReconSpider** is a ready-made single-file Scrapy spider. The direct download link that used to be here now returns 404, so get it from the Information Gathering module.

> [!note] **See also** — [[Tools/Web/Playwright|Playwright]] (JavaScript-heavy sites), [[Tools/Web/CeWL|CeWL]] (wordlists from page text), [[Class notes/HTB Academy/CWES Claude/Web Fuzzing|Web Fuzzing]] (unlinked content a crawler can't see).

---

*Created: 2026-03-13*
*Updated: 2026-12-22*
*Model: claude-opus-5-6*
