# Notes — How to Write Notes Like CWES Claude / CPTS v2 (claude)

Reference for creating new notes that match the style of [[Class notes/HTB Academy/CWES Claude|CWES Claude]] and [[Class notes/HTB Academy/CPTS v2 (claude)|CPTS v2 (claude)]]. Both folders use the same template — read a couple of existing notes in those folders alongside this before writing a new one.

---

## When to use this template

- One note per HTB Academy module/topic (e.g. `Command Injection.md`, `JWT Attacks.md`).
- File name = the topic in Title Case, no module number or "HTB Academy" prefix. Matches how the note gets wikilinked elsewhere (`[[Command Injection]]`).
- Goal is a **standalone reference you'd pull up during an engagement**, not a transcript of the course. Condense the module content into commands, tables, and gotchas — cut narrative explanation.

---

## Skeleton

```markdown
# <Topic Title>

#Tag1 #Tag2 #Tag3 #ToolName #MoreTags

## What is this?

2-4 sentences: what the vuln/technique/tool is, when in an engagement you'd reach for it. End with a "Pairs with" sentence linking related notes: Pairs with [[Other Note]], [[Another Note]].

---

## Tools

| Tool | Use |
|---|---|
| `toolname` | What it's for, one line |
| [ToolWithRepo](https://github.com/owner/repo) | What it's for |

---

## <First Technique/Concept Section>

Short lead-in paragraph if needed, then a table and/or code block.

```bash
command --with FLAGS
```

| Flag | Description |
|---|---|
| `-x` | What it does |

> [!note]
> Gotcha, version difference, or environment quirk worth flagging.

---

## <Next Section>
... repeat pattern ...

---

## Quick Reference

| Goal | Payload / Command |
|---|---|
| Do X | `command x` |
| Do Y | `command y` |

---

*Created: YYYY-MM-DD*
*Updated: YYYY-MM-DD*
*Model: <editing-model>*
```

---

## Section-by-section rules

**Title (`# H1`)** — exactly one, matches the file name.

**Tag line** — directly under the title, no blank-line heading, just a line of `#CamelCase` or `#lowercase` hashtags. Mix of: the topic itself, parent category, every tool named in the note, and any HTB-specific keyword you'd search for later (`#Enumeration`, `#RCE`, `#WebAppAttacks`). 4–12 tags is typical. Match the casing style already used for that concept elsewhere in the vault (check a sibling note) rather than inventing a new casing.

**`## What is this?`** — always the first section, always this exact heading. Definition + when-to-use, 2–4 sentences, ends by linking related notes with `[[wikilinks]]` ("Pairs with...", "See also..."). This is the only prose-heavy section — everything after it should be scannable (tables/code), not paragraphs.

**`## Tools`** — present in almost every note. Table of `Tool | Use` (or `Tool | Install | Primary Use` if install commands aren't one-liners). Two linking rules, in priority order:

1. **If the tool has a vault note under `Tools/`, wikilink to it with the full path** — `[[Tools/Web/wpscan|wpscan]]`, `[[Tools/Payloads & Shells/ysoserial|ysoserial]]` — exactly like the `Services/*.md` notes do. Use the full path (not a bare `[[wpscan]]`) because several tools exist in two folders (a full note plus an un-expanded shadow-folder stub — see `TODO.md`); always point at the fuller note. This is what makes the note↔tool cross-linking bidirectional.
2. **If the tool has no vault note at all, create a stub** under the matching `Tools/` subfolder rather than leaving bare text — `# ToolName` → `**Tags:**` line → 2–4 sentence description → `**Source:**`/`**Install:**` → one usage example pulled from this note → a `> [!note] **See also**` callout linking back to the note(s) that use it → footer. Then link the stub. (A real note to expand later, not a one-line placeholder.) For a genuinely standard pre-installed binary that has no vault note and doesn't warrant one (`curl`, `nc`), leave it as plain `` `code` `` and, if useful, link the upstream docs/repo with `[name](url)`.

**Every linked tool needs a backlink.** Whenever you link a `Tools/` note from a Tools table here — new stub or existing full note — open that tool note and ensure it has a `> [!note] **See also**` callout pointing back to this note (`[[Class notes/HTB Academy/CPTS v2 (claude)/<Note>|<Note>]]` or the CWES-folder equivalent). If it's already referenced from several notes, list them all in the one callout. **Bump that tool note's `*Updated:*` to today — but leave its `*Model:*` alone.** A backlink is a trivial edit; `*Model:*` records who last *reviewed the content*, so re-stamping it on a backlink fakes a review that never happened (see the **Footer** rule below). If it's a legacy note with no footer, add the standard three-line footer (Created = first-commit date via `git log --diff-filter=A --format=%ad --date=short -- <path>`, Updated = today, Model = the model that actually wrote its content, if known — otherwise omit the Model line until the note is reviewed). Same discipline as `Services/template.md`.

**This is not deferrable, and it applies to Service notes too.** The reciprocal backlink is part of *completing* the note being audited — add it inline, before you mark the note done; never batch it into a later "backlink sweep." The same rule covers **any `Services/` note you link as a secondary target** from the note being audited (e.g. a technique note that references `[[Services/Active Directory/Kerberos]]`): open that Service note and ensure it carries a `> [!note] **See also**` callout pointing back here, listing every note that references it, and bump its footer. Tools *and* Services — every vault note you touch as a backlink target must list the note currently being audited. (Soft `Pairs with [[Other Technique Note]]` links between class notes are exempt — those don't need to be made bidirectional.)

**Body sections (`## `)** — one per sub-technique or phase. Separate every top-level `## ` section with a `---` horizontal rule before and after (i.e. the whole doc is `## Section` → content → `---` → `## Section` → content → `---`...). Use `### ` subsections for OS variants (Linux/Windows), tool variants, or ordered steps within a section. Prefer:
- A **flag/parameter reference table** right after the first example command in a section.
- **Multiple small fenced code blocks** over one giant block — each block is a runnable, copy-pasteable variant with a `# comment` above non-obvious lines.
- Real command syntax with placeholders in angle brackets: `<TARGET_IP>`, `<PORT>`, `<collaborator-url>`, `<token>`. Attacker IP in examples is `10.10.14.5` (matches HTB VPN convention used throughout these notes).
- **Port conventions** for attacker-side listeners in examples: reverse shells, pivots and reverse proxies start at **9001** (`nc -lvnp 9001`, chisel `--reverse -p 9001`); web/file servers start at **8001** (`python3 -m http.server 8001`, uploadserver 8002). Not 4444/8000/1234.
- **Install lines** — prefer the Kali package (`sudo apt install <tool>`) and say when a tool is *not* packaged. Python tools go through **pipx** or one-shot **`uvx`**, or a per-tool venv for cloned repos — never `pip install --user` / bare `pip3 install` on Kali (it shadows system packages; it has broken other tools on this VM).
- **Cross-platform** — when a technique or tool has Windows / Linux / macOS variants, cover all three (macOS is the one usually forgotten) and cross-link the per-OS analogs.

**Callouts** — Obsidian callout syntax, used sparingly and only for information that would otherwise cause wasted time on an engagement:
- `> [!note]` — clarification, version difference, path difference between distros.
- `> [!tip]` — a shortcut or better default (e.g. "start with `-ac`, it's faster than manual filtering").
- `> [!warning]` — anything destructive, noisy, or scope-sensitive (uncapped recursion, DoS-risk flags, rate limits).

**Diagrams & images** — when a flow, layout, or relationship is clearer as a picture, use one.

> [!warning] **No ASCII diagrams.** Box-drawing / ASCII-art figures are not acceptable in this vault — they break on reflow, don't scale with the reader's font, and are unreadable on the public GitHub render. Every diagram is either a mermaid block or an `.svg`. This applies retroactively: if you touch a note containing an ASCII figure, convert it.

- **mermaid — first choice.** A fenced ` ```mermaid ` block for flowcharts, sequence/attack flows, graphs, state machines, decision trees. Stays text, diffs cleanly, renders natively in both Obsidian and GitHub.
- **SVG — for what mermaid can't express.** Bit-field/register layouts, memory maps, annotated illustrations, custom topology. Author a **self-contained** `.svg` (no external fonts/scripts/refs), drop it in a `_media/` subfolder beside the note, and embed with `![[diagram.svg]]`. Don't paste raw inline `<svg>` into the body — Obsidian reading-mode is inconsistent and GitHub strips it.

Make diagrams legible in both light *and* dark themes and give SVGs a `<title>`/`<desc>`.

> [!warning] **Validate every diagram before calling it done.**
> - **SVG is XML.** A `<` anywhere in the CSS — even inside a `/* comment */` — is parsed as markup and breaks the file; Obsidian then renders nothing, silently. Wrap style content in `<![CDATA[ ... ]]>` and parse it: `python3 -c "import xml.etree.ElementTree as ET; ET.parse('f.svg')"`.
> - **mermaid has no renderer installed** (no `mmdc`; Kali has no node by default). Run `python3 ~/.claude/scripts/lint-mermaid.py <file.md>` for structural checks, then keep to constructs already proven to render in this vault: `<br/>`, `rect`, `subgraph`, `direction`, `autonumber`, and standard arrows. **Avoid** `classDef`/`class` styling, `<i>`/`<b>` tags, and HTML entities (`&nbsp;`, `&larr;`) in labels — none are demonstrated working here. A lint pass is not a render test; say so rather than implying the diagram is verified.

> [!warning] **`currentColor` does not work in an embedded SVG.** Obsidian renders `![[x.svg]]` as an `<img>`, which makes the SVG an isolated document — `currentColor` resolves to black regardless of theme, so the figure vanishes on a dark background. Set colours explicitly: define light-theme values on `svg { --fg: …; --muted: …; }` and override them in an `@media (prefers-color-scheme: dark)` block (that media query *does* reach an img-embedded SVG). Mid-tone accent colours like `#4a9eff` / `#ff6b7a` read on both themes without a swap.

**A markdown table is not a diagram.** Tabular data stays in a table — this rule is about figures, not about replacing tables. Reserve diagrams for real structure (attack chains, auth flows, trust relationships, network topology, memory layout); don't add decorative pictures.

**Cross-links** — `[[Note Name]]` to other notes, `[[Note Name#Section]]` or same-doc `[[#Section Name]]` to jump to a specific technique instead of repeating it (e.g. Command Injection's API section says "same flags as [[#Directory Fuzzing]]" instead of restating the flag table). Two traps:
- **GitHub-style anchors don't resolve in Obsidian.** `[text](#some-heading)` / `[text](#Some%20Heading)` silently go nowhere — always write `[[#Some Heading|text]]` (the heading text verbatim, not a slug).
- **Inside a table, escape the pipe in an aliased wikilink:** `[[Tools/Web/ffuf\|ffuf]]`. An unescaped `|` splits the cell.

**`## Quick Reference`** — last content section before the footer, in the longer/more technique-dense notes (skip it on short single-concept notes). A `Goal | Payload/Command` copy-paste table condensing the whole doc into one scroll-free cheat sheet.

**Footer** — always the last three lines, after a final `---`:
```
*Created: YYYY-MM-DD*
*Updated: YYYY-MM-DD*
*Model: <editing-model>*
```
- `Created` — the date the note was first written; never change it.
- `Updated` — bump on any material edit (new section, corrected command) **and** on a backlink/trivial edit.
- `Model` — the model that last **reviewed the content** (wrote or re-audited it end to end). Change it only on a real review; a backlink, typo or link fix bumps `Updated` but leaves `Model` alone.
- Set both with the stamp script rather than by hand: `~/.claude/scripts/stamp-model.sh <model-id> -u <file>` (reviewed); for an Updated-only bump, edit the date line directly — the script has no updated-only mode. It ignores the template skeleton inside ``` fences.
- `~/.claude/scripts/audit-queue.sh` lists every in-scope note whose `Model` isn't the current review model — that's how out-of-date notes are found, so a fake `Model` bump hides a note from the queue.

---

## Content judgment calls

- Condense, don't transcribe. If HTB Academy spends three paragraphs motivating a concept, that becomes one sentence in `What is this?`.
- Every command should be runnable as shown once placeholders are filled in — don't leave pseudocode.
- When a technique has a "noisy/manual" and an "automated/tool" version, show both (e.g. manual curl fuzz loop vs. `ffuf`), automated first if it's what you'd actually reach for.
- Don't duplicate content that already lives in another note — link to it instead ([[#Directory Fuzzing]]-style backreferences, or `[[Other Note]]` for a different file).
- It's fine for a note to be long (several hundred lines) if the topic is broad (e.g. `Attacking Common Applications.md`, `Command Injection.md`) — length isn't a problem as long as it stays table/code-dense rather than prose-dense.

---

## Verify by running (do this for every command you can)

A note is only as good as its commands. Before stamping a note reviewed:

1. **Run every command you can on the Kali VM** — against a local mock (a 30-line `python3` `http.server` handler, a throwaway service on a 18xxx port), a user-level instance (`nginx -c`, `apache2 -f`, `mariadbd --datadir=`), a scratch container, or the tool's own test server. Version-pin results that depend on versions ("lab: ffuf 2.3.0").
2. **Bisect version-dependent claims** when it matters (static builds, old release tarballs) instead of guessing when a behaviour changed.
3. **Mark what wasn't tested.** Commands that need Windows, a real cloud tenant, or production gear say so in the text ("not tested here — no Windows host"). Never imply a command was verified when it wasn't.
4. **Record it in the note**: a short `> [!note] **Lab-checked YYYY-MM-DD** …` callout under `What is this?` listing what was exercised, plus "lab: …" annotations on the specific results that surprised you. A lab result that contradicts the old text *is* the correction.
5. **Clean up**: stop every mock server, delete throwaway containers/instances, and restore anything you changed.

---

## Content completeness check (do this for every note, not just formatting)

Refactoring a note into this skeleton is a structural pass — it does not by itself verify the *content* is current. Do both, every time (same discipline as `Services/template.md`):

1. **Inventory what the note currently covers** — list the named techniques/CVEs/tool flags it documents.
2. **Web-search the current state of the art** — e.g. "`<topic>` attack techniques {current year}", "`<primary tool>` new flags/modules" — and diff against the inventory. Look for newer named/numbered technique variants, CVE-numbered additions, and tool syntax drift (verify flags against the tool's own docs, not just old blog posts).
3. **Report gaps before writing hundreds of lines unprompted.** Small gap (a couple of rows/commands) → just fix it. Substantial gap (multiple missing techniques) → summarize and ask whether to add all / stub / skip; don't assume silently.
4. **Match the existing depth when filling gaps** — a full `### ` subsection with a runnable command block, not a lighter-weight summary.
5. **A correction is not an addition.** Fixing wrong commands is the correctness pass; the gap pass must also add capability the note didn't have (a missing technique, a tool's unused-but-important flags, a worked example) — every reviewed note should leave able to do something new.
6. **Diagram check — add one when, and only when, it adds value.** Ask whether the note has something a reader would follow faster as a picture than as prose or a table:
   - **Yes:** a decision with branches, a multi-party exchange (auth flow, relay, callback), an attack chain across hosts or trust boundaries, a memory/packet layout, or numbers where the trend matters.
   - **No:** a straight list of steps, a command reference, a comparison (use a table), or anything the text already makes obvious. Most notes need no new diagram, and "none needed" is a valid result.
   - Check existing diagrams too: fix a wrong one, remove a decorative one. Format and lint rules are under **Diagrams & images** above.

"No issues found" for a note in these folders means **structurally compliant *and* content-checked against current sources** — not just "parses and has the right headings."

---

*Created: 2026-07-31*
*Updated: 2026-12-22*
*Model: claude-opus-5-5*
