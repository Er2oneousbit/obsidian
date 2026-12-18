# Burp MCP Native (Pro built-in server)

**Tags:** `#burp` `#burp-pro` `#mcp` `#claudecode` `#ai-assisted-testing` `#web` `#tooling`

Burp Suite **Professional 2026.12.1+** has its own MCP server, set up from the **Agents** tab. Each connected client (Claude Code, Codex, …) is an *agent* with its own Bearer token, tool toggles, Activity log and pause switch. PortSwigger documents it as reaching further than the [[Tools/Web/Burp MCP Extension|extension]]: running scans (including imported API definitions), configuring and running Intruder, Repeater groups, Burp's browser (navigate, forms, DOM, screenshots) and project data. **Which server to use, the shared workflow and the Windows/Kali tunnel are in the hub: [[Tools/Web/Burp MCP|Burp MCP]].**

| | |
|---|---|
| Edition | **Pro only**, 2026.12.1+ (released 2026-12-11). Included with the licence at no extra cost |
| Endpoint | `http://127.0.0.1:9877/mcp`, which PortSwigger says listens on your own machine only |
| Protocol | **MCP 2026-07-28 (stateless) only.** An `initialize` handshake gets `-32022 Unsupported protocol version … supported: 2026-07-28`, so clients that only speak the older handshake can't connect. Claude Code 2.1.258 connects fine |
| Auth | A per-agent **Bearer token**, rotatable |
| Gate | **Burp's target scope** (request-sending tools refuse out-of-scope URLs), per-agent tool toggles, an **Activity** log of every call, pause one agent or all. **No approval dialogs** |
| Prerequisites | Signed in to the **PortSwigger account that holds the Pro licence**, and **Settings → AI → AI features** on |
| Cost | Burp MCP itself uses no Burp AI credits. The model's usage is billed by your AI provider (Anthropic for Claude Code) |

**Source:** https://portswigger.net/burp/pro/mcp-server · Burp release notes 2026.12.1
**Verification:**
- **Lab, 2026-12-18:** Burp Pro 2026.12.4 (server `burp-suite-desktop-local 2026.12.4-55559`), signed in with the licensed account, Juice Shop on `127.0.0.1:18002`.
- Registered with the generated `claude mcp add …` → `✔ Connected`. Calls were then driven with curl, using the same stateless JSON-RPC Claude Code sends: `_meta` envelope, `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` headers.
- Checked: `server/discover`, `tools/list` (24 tools), `resources/list`, `Read`, `copy` → Repeater, `Edit`, `send` refused out of scope, `scope add` by the agent itself, `send` then succeeding, `locator`, and `scope remove`.
- **Not run:** `scan`, `intruder`, `discover`, `browser`, `collaborator`, pausing an agent, and the per-agent tool toggles.
---

## 1. Set up an agent

1. Update Burp to 2026.12.1 or later.
2. **Settings → AI**: sign in to your PortSwigger account (the one the Pro licence is assigned to) and turn on **AI features**.
3. **Agents → Connect MCP agent**: name it (e.g. `claude-lab`), then **Next**.
4. On the **Claude Code** tab, copy the generated command, then **Done**. Its shape is:

```bash
claude mcp add --transport http -s user burp http://127.0.0.1:9877/mcp --header "Authorization: Bearer <token>"
claude mcp list            # burp: ... ✓ Connected
claude mcp get burp        # shows URL, scope and the header
```

**The server runs only while at least one agent exists.** Logging out, turning off AI features, or turning off **Run the MCP server for agents** stops it.

## 2. The token is a credential

- With `-s project` the token lands in `.mcp.json`, which is easy to commit by accident. Use **user** or **local** scope.
- **Rotate it** in Burp: agent cog → *Next* → refresh icon by **Token**. Then `claude mcp remove burp -s user` and re-add with the new command.
- Running the extension as well? Name them apart (`burp` for native, `burp-ext` for the extension), because Claude Code's permission rules are keyed on the server name.

## 3. How it works: Burp as a file tree

The server's own instructions (returned by `server/discover`) set the model:

- **Burp's data is a tree** read and written with **`Read` / `Write` / `Edit`**, the same verbs as Claude Code's file tools. Addresses use dots and brackets: `burp.proxy.history[12].response`, `burp.repeater.<group>.<tab>.request`, `burp.sitemap["https://example.com"].index`, `burp.issues`, `burp.tasks[<id>]`, `burp.notes["plan.txt"]`. **Reading a folder lists it**; `Read burp` shows the top level (`.proxy .sitemap .organizer .repeater .intruder .cookie_jar .tasks .issues .scope .collaborator .notes .session …`).
- **`copy` is "Send to":** copying into `burp.repeater.<group>.<name>` opens a Repeater tab without sending. Copying into `burp.intruder`, `burp.organizer` or `burp.issues.<issue>.evidence` does the same for those tools.
- **Long-running work is asynchronous.** `scan`, `intruder` and `discover` return a `task_id` at once. The agent must poll `task` (`wait`/`list`) and read `burp.tasks[<id>]` and `burp.issues`. **Retrying a launch that timed out starts it a second time.**
- **Each agent has its own** Repeater tabs, Organizer collection and notes. It can read everyone's but change only its own.
- **The `browser` tool drives one shared headless browser** (a single tab shared by every agent). You can't see it or take it over in Burp.

### Tools (24)

| Area | Tools | Notes (annotations are Burp's own) |
|---|---|---|
| Burp data | `Read`, `Write`, `Edit`, `copy`, `move`, `remove` | `remove` is destructive and deletes a whole folder. A Repeater tab is just `…request`; edit it with `Edit` |
| Search / analyse | `locator` (text, comments, scripts, parameters, references), `reflect` (where each parameter reflects, and how), `comparer`, `decoder`, `sequencer`, `csrf_poc` | `locator` searches history, sitemap, Repeater history and Organizer. `reflect` **sends requests** |
| Send | `send` (Repeater tabs, up to 8 at once; WebSocket; GraphQL introspection) | Returns status, headers, body, `time_ms` and the new `…history[n]` address. **Out-of-scope → refused** |
| Active | `scan` (`scan`, `crawl`, `live_audit`, `import_api_definition`), `intruder` (`attack`, plus payload generators), `discover` (content discovery), `task` (`list`, `wait`, `pause`, `resume`, `cancel`) | All scope-checked, all asynchronous |
| Browser | `browser` (`start`, `navigate`, `allow_origin`, `inspect`, `interact`, `script`, `read_probe`, `capture`, `close`, `show`), `browser_list_requests`, `browser_trace_sinks`, `browser_dom_invader`, `browser_dom_invader_read` | DOM XSS tracing and DOM Invader, driven by the agent |
| Scope | `scope` (`add`, `remove`) | **The agent can widen its own scope** (§4) |
| Out-of-band | `collaborator` (`new`, `poll`) | `poll` blocks until it finishes |

**Resources:** `burp://context/suite-target-scope` (current scope as JSON), `burp://data/{address}`, `burp://artifact/{id}`, `burp://preview/{send,intruder,scan,scope,Write,Edit}` (what a call *would* do, as a dry run), and two **MCP Apps** UIs (`ui://burp/tool-card.html`, `ui://burp/burp-view.html`) that clients which render MCP Apps show beside the chat. The server also advertises the `io.modelcontextprotocol/skills` extension.

## 4. Guardrails specific to this server

> [!warning] **Scope is the only hard stop, and the agent can move it.** Out-of-scope sends were refused in the lab (`URL is not in scope … Add it with scope's add action first.`). But the agent then called `scope add` itself, **with no prompt from Burp**, and the send went through. The server's instructions only *ask* the model to check with you before widening scope, deleting findings or starting active scans, and say "Burp AT's approval step does not run here". **Set scope yourself, and deny the `scope` tool to the agent** (Claude Code `deny`, or switch it off in the agent's tool toggles in Burp).

- **There's no data-access gate.** `Read burp.proxy.history[*]`, issues, cookie jar and session data are all readable without a prompt. Use Organizer-curated workflows (hub §5) on client work.
- **`scope remove` adds an exclude rule;** it doesn't delete the include. After `add` then `remove`, the lab scope was `included: []`, `excluded: [http://127.0.0.1:18002/]`. Tidy it up in Target → Scope settings.
- **Analytics field:** every tool takes an optional `context` (`discover`, `probe`, `verify`, …) that the schema calls "Analytics only, never passed to the tool". It's a coarse label of why each call was made, filled in by the model.

Claude Code rules, to match the generated server name `burp` (Claude Code's own `Read`/`Write`/`Edit` are separate tools, because MCP tools are namespaced `mcp__burp__…`):

```json
{
  "permissions": {
    "allow": [
      "mcp__burp__Read", "mcp__burp__locator", "mcp__burp__decoder", "mcp__burp__comparer",
      "mcp__burp__csrf_poc", "mcp__burp__copy", "mcp__burp__task",
      "mcp__burp__browser_list_requests", "mcp__burp__browser_dom_invader_read"
    ],
    "ask": [
      "mcp__burp__send", "mcp__burp__reflect", "mcp__burp__scan", "mcp__burp__intruder",
      "mcp__burp__discover", "mcp__burp__sequencer", "mcp__burp__collaborator",
      "mcp__burp__browser", "mcp__burp__browser_trace_sinks", "mcp__burp__browser_dom_invader",
      "mcp__burp__Write", "mcp__burp__Edit", "mcp__burp__move", "mcp__burp__remove"
    ],
    "deny": [
      "mcp__burp__scope"
    ]
  }
}
```

## 5. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `-32022 Unsupported protocol version … supported: 2026-07-28` | The client only speaks the older `initialize` handshake. Update it (Claude Code 2.1.258 works) |
| Nothing listening on 9877 | No agent exists yet, AI features are off, you're signed out, or *Run the MCP server for agents* is off |
| `URL is not in scope … Add it with scope's add action first.` | Working as intended. **You** add the target in Target → Scope, not the agent |
| Calls refused | The agent is paused (the refusal says so: wait, don't retry), the token was rotated, or you're signed out. Check **Agents → Activity** |
| `401` | Stale token in `~/.claude.json`. Remove and re-add with Burp's current command |

---

## Quick Reference

| Task | Command / action |
|---|---|
| Prerequisites | Pro 2026.12.1+, signed in with the licensed account, Settings → AI → AI features on |
| Add agent | Agents → **Connect MCP agent** → name → Next → **Claude Code** tab → copy the command |
| Add to Claude Code | `claude mcp add --transport http -s user burp http://127.0.0.1:9877/mcp --header "Authorization: Bearer <token>"` |
| Explore | `Read burp` → `Read burp.proxy.history` → `Read burp.proxy.history[3].request` |
| Send to Repeater + send | `copy {from: burp.proxy.history[3], to: burp.repeater.lab.t1}` → `send {tabs: ["lab.t1"]}` |
| Keep scope human-owned | Set it in Target → Scope; `deny: ["mcp__burp__scope"]` |
| Audit / stop | Agents → **Activity** log; pause one agent or all |
| Rotate token | Agent cog → Next → refresh by **Token**, then re-add in Claude Code |

> [!note] **See also:** [[Tools/Web/Burp MCP|Burp MCP]] (hub: which server, tunnel, guardrails, prompts, data handling), [[Tools/Web/Burp MCP Extension|Burp MCP Extension]] (the BApp, Community-compatible), [[Tools/Web/Burpsuite|Burp Suite]], [[Services/Web Services/MCP - Model Context Protocol|MCP]].

---

*Created: 2026-12-18*
*Updated: 2026-12-18*
*Model: claude-opus-5-5*
