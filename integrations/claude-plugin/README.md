# privacy-gate-outbound: a Claude Code plugin

Asks you before Claude sends, shares, posts or deletes anything through a connector: Gmail, Google Drive,
Google Calendar, Slack, Teams, Outlook, GitHub and the like. Reading, searching and drafting are left alone.

Each prompt says what Claude wants to do, to whom, and **why it can hurt you**. Two warnings are added when they
apply: the share would make something public, or it goes outside your trusted domains.

```
privacy-gate: Claude wants to run send_message on claude_ai_Gmail.
To: ann@example.com
Subject: "Lab results"
Judgement: found 1 x payment card number, 2 x e-mail address in what is sent.
Why this can hurt you: An e-mail cannot be recalled once it is sent. It can carry private details from your
mailbox or from this conversation to someone else, and text Claude wrote goes out under your name.
Warning: it carries payment card number; check that this recipient should have it.
```

The **judgement** line says what is in the text Claude would send (the body, title, comment ... but not the
recipients), found with the `privacy-v2` detectors of this repository. It names kinds and counts only, never a
value. When a password, key or token is found the call is **refused** (`deny`) rather than asked, and Claude is
told to remove it and try again.

It is one `PreToolUse` hook in Python (standard library only). It never sees your data except the arguments of
the call it is checking, it sends nothing anywhere, and when it cannot read a call or its rules it **asks**
rather than staying silent.

**What it does not do:** what Claude *reads* through a connector still reaches the model. This plugin controls what
goes out, not what comes in.

## Install

```bash
claude --plugin-dir integrations/claude-plugin          # try it in one session
```

or add the folder to a marketplace and `/plugin install privacy-gate-outbound`.

## Rules

[`hooks/rules.json`](hooks/rules.json) maps each tool to an action (`send`, `share`, `invite`, `delete`, ...) and
each action to a decision (`ask`, `deny`, `allow`) and the risk text you are shown. Tools on watched servers whose
names look outbound (`send`, `share`, `post`, `delete`, ...) but are not listed get `unknown_outbound`: ask.

- Make an action stricter: set its `"decision": "deny"`.
- Name your own domains in `"trusted_domains": ["example.com"]` to be warned about everyone else.
- Use your own file: `PRIVACY_GATE_OUTBOUND_RULES=/path/to/rules.json`.

- Ask instead of refusing when a secret is found: `"on_secret": "ask"` (the default is `"deny"`).

### Which servers are watched

Two filters, which must stay in step:

1. The `matcher` in [`hooks/hooks.json`](hooks/hooks.json) decides whether Python starts at all. It matches
   `mcp__<server>__<tool>` only when one `_`- or `-`-separated word of the server name is `gmail`, `google`,
   `drive`, `calendar`, `when-free`, `slack`, `teams`, `outlook`, `notion`, `github`, `linear` or `hubspot`.
   Other MCP servers (code search, local tools, ...) never start the hook.
2. `servers` in `rules.json` is the same list, anchored the same way, checked again inside the hook. A rules
   file of your own can narrow it but not widen it past the matcher.

A test fails when the two disagree. To watch a new connector, add its word to both.

## How the judgement works

- With the `privacy_gate` package importable (Python 3.11+), the hook uses its detector.
- Otherwise it uses [`hooks/privacy-v2.json`](hooks/privacy-v2.json), a copy of
  `src/privacy_gate/guard/privacy-v2.json`, with a standard-library fallback. The fallback has the card (Luhn)
  check but no validators for phone numbers, IBANs, national IDs or private IPs, so it skips those rules, and it
  does not decode encoded text. Refresh the copy with
  `cp src/privacy_gate/guard/privacy-v2.json integrations/claude-plugin/hooks/`; a test checks they are equal.
- At most the first 256 KB of a call is scanned, and the line says so when it is cut.
- If the detector cannot load or fails, the hook still asks and says the text could not be scanned.
- Reads and allowed calls never load the detector.
- There is no model call: the hook runs on every outbound call and must be fast and give the same answer each
  time. On a laptop it takes about 0.1 s, most of it Python starting.

Tests: `python3 -m unittest tests.test_claude_plugin`.
