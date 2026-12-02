# SPDX-License-Identifier: Apache-2.0
"""The Claude Code outbound guard (integrations/claude-plugin): which connector calls ask, what the user is told,
and that it fails closed. No Claude Code, no network."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
HOOKS = HERE / "integrations" / "claude-plugin" / "hooks"
MODULE_PATH = HOOKS / "outbound_guard.py"
RULES_PATH = HOOKS / "rules.json"

spec = importlib.util.spec_from_file_location("outbound_guard", MODULE_PATH)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)
RULES = guard.load_rules(RULES_PATH)


def run(tool_name: str, tool_input: dict | None = None, rules: dict | None = RULES) -> dict | None:
    return guard.run(json.dumps({"tool_name": tool_name, "tool_input": tool_input or {}}), rules)


def decision(result: dict) -> str:
    return result["hookSpecificOutput"]["permissionDecision"]


def why(result: dict) -> str:
    return result["hookSpecificOutput"]["permissionDecisionReason"]


class OutboundGuard(unittest.TestCase):
    def test_gmail_send_asks_and_names_recipient_subject_and_risk(self):
        res = run("mcp__claude_ai_Gmail__send_message", {"to": ["ann@example.com"], "subject": "Lab results"})
        self.assertEqual(decision(res), "ask")
        self.assertIn("ann@example.com", why(res))
        self.assertIn("Lab results", why(res))
        self.assertIn("cannot be recalled", why(res))

    def test_forward_has_its_own_risk(self):
        res = run("mcp__claude_ai_Gmail__forward", {"to": "x@example.com"})
        self.assertIn("whole thread", why(res))

    def test_reads_and_drafts_are_left_alone(self):
        for tool in ("create_draft", "search_threads", "get_message", "list_labels", "label_message"):
            self.assertIsNone(run(f"mcp__claude_ai_Gmail__{tool}"), tool)

    def test_drive_share_to_anyone_warns_public(self):
        res = run(
            "mcp__claude_ai_Google_Drive__share_file", {"fileId": "1", "type": "anyone", "role": "reader"}
        )
        self.assertEqual(decision(res), "ask")
        self.assertIn("re-share", why(res))
        self.assertIn("public", why(res))

    def test_calendar_invite_lists_attendees_from_objects(self):
        res = run(
            "mcp__claude_ai_Google_Calendar__create_event",
            {"summary": "Clinic", "attendees": [{"email": "a@example.com"}, {"email": "b@example.org"}]},
        )
        self.assertEqual(decision(res), "ask")
        self.assertIn("a@example.com", why(res))
        self.assertIn("b@example.org", why(res))
        self.assertIn("every attendee", why(res))

    def test_trusted_domains_flag_outsiders_only(self):
        rules = {**RULES, "trusted_domains": ["example.com"]}
        res = run("mcp__claude_ai_Gmail__send_message", {"to": "a@mail.example.com, b@other.net"}, rules)
        self.assertIn("outside your trusted domains, to: other.net", why(res))
        self.assertNotIn("example.com.", why(res).split("trusted domains")[1])
        inside = run("mcp__claude_ai_Gmail__send_message", {"to": "a@example.com"}, rules)
        self.assertNotIn("trusted domains", why(inside))

    def test_unknown_outbound_tool_on_watched_server_asks(self):
        res = run("mcp__when-free__outlook_send_reply", {"to": "x@example.com"})
        self.assertEqual(decision(res), "ask")
        self.assertIn("looks like it sends", why(res))

    def test_unwatched_servers_and_builtin_tools_are_left_alone(self):
        for tool in ("mcp__yserver-lab__ask_notes", "mcp__foo__delete_thing", "Bash", "Read"):
            self.assertIsNone(run(tool), tool)

    def test_deny_rule_denies(self):
        rules = json.loads(json.dumps(RULES))
        rules["actions"]["send"]["decision"] = "deny"
        self.assertEqual(
            decision(run("mcp__claude_ai_Gmail__send_message", {"to": "x@example.com"}, rules)), "deny"
        )

    def test_fails_closed(self):
        self.assertEqual(decision(guard.run("not json", RULES)), "ask")
        self.assertEqual(decision(run("mcp__claude_ai_Gmail__get_message", rules=None)), "ask")
        broken = {**RULES, "actions": {}}
        self.assertEqual(decision(run("mcp__claude_ai_Gmail__send_message", rules=broken)), "ask")

    def test_as_a_hook_process(self):
        event = {
            "tool_name": "mcp__claude_ai_Gmail__reply",
            "tool_input": {"to": "sub@example.com", "subject": "Hi"},
        }
        env = {k: v for k, v in os.environ.items() if k != "PRIVACY_GATE_OUTBOUND_RULES"}
        proc = subprocess.run(
            [sys.executable, "-I", str(MODULE_PATH)],
            input=json.dumps(event),
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "PreToolUse")
        self.assertEqual(decision(out), "ask")
        self.assertIn("sub@example.com", why(out))

        quiet = subprocess.run(
            [sys.executable, "-I", str(MODULE_PATH)],
            input=json.dumps({"tool_name": "Read", "tool_input": {}}),
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
            check=False,
        )
        self.assertEqual(quiet.stdout, "")


if __name__ == "__main__":
    unittest.main()
