# crunch

**Tags:** `#crunch` `#wordlists` `#generation` `#bruteforce` `#passwords`

Pattern and charset-based wordlist generator. Produces every combination for a given length and charset, or follows a pattern with fixed parts. Use it when you know the password's structure (length, prefix, suffix, character types).

**Source:** https://sourceforge.net/projects/crunch-wordlist/
**Install:** `sudo apt install crunch` (pre-installed on Kali)

```bash
crunch <min-len> <max-len> [charset] [options]
```

> [!tip] **For hash cracking, use a mask instead.** Piping crunch into hashcat works, but a mask is generated on the GPU and is far faster for fast hashes: `hashcat -a 3 hash.txt '?u?l?l?l?l?l?d?d'`. Crunch earns its place where the tool only takes a **list**: online guessing, usernames, web fuzzing.

> [!note] **Lab-checked 2026-12-22** (crunch 3.6, hashcat, john, hydra on Kali). Every crunch command was run or size-checked. The hashcat, john and hydra pipes were run against a test hash and a mock HTTP login. The aircrack-ng pipe was not run, since it needs a captured handshake.

---

## Charsets

```bash
crunch 4 4 abcdef0123                                                    # literal characters
crunch 6 8 -f /usr/share/crunch/charset.lst mixalpha-numeric             # named set: needs -f
```

> [!warning] **A set name without `-f` is taken as literal letters.** `crunch 2 2 mixalpha-numeric` gives 169 words made from the letters in that name. With `-f` it gives 3,844. There is no error message.

Common names: `numeric`, `lalpha`, `ualpha`, `mixalpha`, `lalpha-numeric`, `mixalpha-numeric`, `mixalpha-numeric-all` (adds symbols), `hex-lower`. Add `-space` for a space. List them all with `grep -oE '^[a-z0-9-]+' /usr/share/crunch/charset.lst`.

---

## Patterns (`-t`)

| Token | Inserts |
|---|---|
| `@` | lowercase letter |
| `,` | uppercase letter |
| `%` | digit |
| `^` | symbol (33 of them, including space) |

Min and max length **must equal the pattern length**, or crunch refuses to run.

```bash
crunch 8 8 -t ,@@@@@%%            # Capital + 5 lower + 2 digits (Summer22): ~31 billion words
crunch 8 8 -t Admin%%%            # known prefix: 1,000 words
crunch 11 11 -t 'Summer2024^'     # known word + one symbol: 33 words
crunch 4 4 -t 'P@%%' -l 'a@aa'    # -l: treat this @ as a literal → P@00, P@01 …
crunch 3 3 ab + 12 '!$' -t '@%^'  # limit each type: lower=ab, upper=default (+), digits=12, symbols=!$ → 8 words
```

Quote patterns that contain `^`, `!` or `$` so the shell leaves them alone.

---

## Options

| Flag | Description |
|---|---|
| `-o <file>` | Write to a file |
| `-o START -c <n>` | Split every *n* lines. Files are named by first and last word: `000000-299999.txt` |
| `-o START -b <size>` | Split by size, no space: `20mb`, `1gib` |
| `-z gzip` | Compress the `-o` output (also `bzip2`, `lzma`, `7z`) |
| `-d <n><type>` | Max identical characters in a row: `-d 2@` allows `aab`, not `aaa` |
| `-s <word>` / `-e <word>` | Start / stop at a word |
| `-r` | Resume an interrupted `-o` run: same command plus `-r`, without any `-s` |
| `-p <words>` | Permutations, each used once. Must be the **last** option |
| `-q <file>` | Same as `-p`, but permutes the **lines of a file** |
| `-i` | Vary the first character fastest (`aa, ba, ca…`) |
| `-u` | Hide the progress output; must be the last option |

```bash
crunch 1 1 -p dog cat bird        # 6 words: birdcatdog … (the two lengths are required but ignored)
```

Words are joined with no separator, and the count grows as *n!*, so 10 words already gives 3.6 million lines.

---

## Feeding other tools

```bash
crunch 4 4 0123456789 | hashcat -m 0 hash.txt              # hashcat reads stdin when no wordlist is given
crunch 4 4 0123456789 | john --stdin --format=raw-md5 hash.txt
crunch 8 8 0123456789 | aircrack-ng -w - -b <BSSID> capture.cap

# Hydra can't read a pipe: write a file, or use its own generator
crunch 4 4 0123456789 -o pins.txt && hydra -l admin -P pins.txt ssh://target
hydra -l admin -x 4:4:1 ssh://target                       # 4 digits, no wordlist needed
```

> [!warning] **Hydra with crunch can fail silently.** `hydra -P -` stops with `File for passwords not found: -`. Worse, `hydra -P <(crunch …)` runs normally and reports **0 valid passwords** even when the right one is in the list (lab-confirmed): Hydra reads the file more than once, and a pipe can only be read once.

---

## Size check before you run

Crunch prints the size first, then starts straight away. To see only the size:

```bash
crunch 8 8 -f /usr/share/crunch/charset.lst lalpha-numeric 2>&1 >/dev/null | head -7     # 23 TB
```

| Set | Length | Words |
|---|---|---|
| digits | 6 | 1 million |
| digits | 8 | 100 million |
| lower + digits | 6 | 2.2 billion |
| lower + digits | 8 | 2.8 trillion (23 TB on disk) |
| upper + lower + digits | 6 | 57 billion |

> [!note] **See also** — [[Tools/Wordlists/cupp|cupp]] (lists built from personal details), [[Tools/Web/CeWL|CeWL]] (words from a target's website), [[Tools/Wordlists/seclist|SecLists]].

---

*Created: 2026-03-13*
*Updated: 2026-12-22*
*Model: claude-opus-5-6*
