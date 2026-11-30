# privacy-gate-outbound: a Claude Code plugin

Asks you before Claude sends, shares, posts or deletes anything through a connector: Gmail, Google Drive,
Google Calendar, Slack, Teams, Outlook, GitHub and the like. Reading, searching and drafting are left alone.

Each prompt says what Claude wants to do, to whom, and **why it can hurt you**. Two warnings are added when they
apply: the share would make something public, or it goes outside your trusted domains.

```
privacy-gate: Claude wants to run send_message on claude_ai_Gmail.
To: ann@example.com
Subject: "Lab results"
Why this can hurt you: An e-mail cannot be recalled once it is sent. It can carry private details from your
mailbox or from this conversation to someone else, and text Claude wrote goes out under your name.
```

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

Tests: `python3 -m unittest tests.test_claude_plugin`.
