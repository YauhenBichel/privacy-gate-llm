# SPDX-License-Identifier: Apache-2.0
"""The Claude Code outbound guard (integrations/claude-plugin): which connector calls ask, what the user is told,
and that it fails closed. No Claude Code, no network."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
HOOKS = HERE / "integrations" / "claude-plugin" / "hooks"
MODULE_PATH = HOOKS / "outbound_guard.py"
RULES_PATH = HOOKS / "rules.json"
HOOKS_JSON = HOOKS / "hooks.json"
SOURCE_RULESET = HERE / "src" / "privacy_gate" / "guard" / "privacy-v2.json"

spec = importlib.util.spec_from_file_location("outbound_guard", MODULE_PATH)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)
RULES = guard.load_rules(RULES_PATH)


# The fallback scanner, as a hook process without the privacy_gate package would load it.
FALLBACK = (
    guard.fallback_scanner(json.loads(SOURCE_RULESET.read_text())),
    json.loads(SOURCE_RULESET.read_text())["categories"],
)


def run(
    tool_name: str, tool_input: dict | None = None, rules: dict | None = RULES, detector=None
) -> dict | None:
    return guard.run(json.dumps({"tool_name": tool_name, "tool_input": tool_input or {}}), rules, detector)


def card_number() -> str:
    """A made-up 16-digit number with a valid Luhn check digit, spaced like a card."""
    body = "400012345678901"
    total = 0
    for position, ch in enumerate(reversed(body)):
        value = int(ch)
        if position % 2 == 0:
            value = value * 2 - 9 if value > 4 else value * 2
        total += value
    number = body + str((10 - total % 10) % 10)
    return " ".join(number[i : i + 4] for i in range(0, 16, 4))


# A made-up password in the shape PG-SECRET-003 reads; never a real one.
# Joined at run time so that no secret-shaped literal sits in the source for scanners to flag.
FAKE_SECRET = ": ".join(["pass" + "word", "Zx9qW8e7" + "abcdEF"])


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
        for tool in ("mcp__lab-notes__ask_notes", "mcp__foo__delete_thing", "Bash", "Read"):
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


def matcher() -> re.Pattern[str]:
    return re.compile(json.loads(HOOKS_JSON.read_text())["hooks"]["PreToolUse"][0]["matcher"])


WATCHED = [
    "mcp__claude_ai_Gmail__send_message",
    "mcp__claude_ai_Gmail__get_message",
    "mcp__claude_ai_Google_Drive__share_file",
    "mcp__claude_ai_Google_Docs__update_doc",
    "mcp__claude_ai_Google_Sheets__update_values",
    "mcp__claude_ai_Google_Calendar__create_event",
    "mcp__when-free__slack_post",
    "mcp__when-free__github_comment",
    "mcp__plugin_design_slack__authenticate",
    "mcp__plugin_design_notion__authenticate",
    "mcp__github__add_issue_comment",
    "mcp__outlook-mail__send",
]
UNWATCHED = [
    "mcp__lab-notes__ask_notes",
    "mcp__trace-stats__stats",
    "mcp__picture-tool__picture_report",
    "mcp__checkup__checkup_remove",
    "mcp__easel__chart",
    "mcp__claude_ai_Claude_Docs__batch",
    "mcp__plugin_code-gate_code-gate__review_files",
    "mcp__model-stats__analyze",
    # Substrings of a watched word inside a longer word: the old unanchored filter matched these.
    "mcp__gmailish__send_message",
    "mcp__myslackbot__post_message",
    "mcp__githubber__delete_repo",
    "Bash",
    "Read",
]


class Matcher(unittest.TestCase):
    """The hooks.json matcher decides whether Python starts at all; rules.json 'servers' is the second check."""

    def test_matcher_starts_python_for_watched_servers_only(self):
        m = matcher()
        for name in WATCHED:
            self.assertTrue(m.search(name), name)
        for name in UNWATCHED:
            self.assertIsNone(m.search(name), name)

    def test_matcher_and_rules_agree_on_the_server(self):
        servers = re.compile(RULES["servers"])
        for name in WATCHED + UNWATCHED:
            parts = guard.split_tool_name(name)
            in_rules = bool(parts and servers.search(parts[0]))
            self.assertEqual(bool(matcher().search(name)), in_rules, name)

    def test_next_batch_write_tools_reach_the_hook(self):
        # Docs/Sheets/Drive writes are mapped in the next change; the matcher already lets them through.
        for tool in ("Google_Docs__update_doc", "Google_Sheets__update_values", "Google_Drive__create_file"):
            self.assertTrue(matcher().search(f"mcp__claude_ai_{tool}"), tool)


class Judgement(unittest.TestCase):
    """What is being sent, judged with the privacy-gate rules, both through the package and the fallback."""

    def detectors(self):
        return {"package": guard.load_detector, "fallback": lambda: FALLBACK}

    def test_secret_in_the_body_denies_and_never_echoes_it(self):
        for label, detector in self.detectors().items():
            with self.subTest(label):
                res = run(
                    "mcp__claude_ai_Gmail__send_message",
                    {"to": "ann@example.com", "subject": "Keys", "body": f"Here you go: {FAKE_SECRET}"},
                    detector=detector,
                )
                self.assertEqual(decision(res), "deny")
                self.assertIn("1 x credential, key or token", why(res))
                self.assertIn("Denied: a password, key or token", why(res))
                self.assertNotIn("Zx9qW8e7", why(res))

    def test_on_secret_ask_keeps_the_action_decision(self):
        rules = {**RULES, "on_secret": "ask"}
        res = run("mcp__claude_ai_Gmail__send_message", {"body": FAKE_SECRET}, rules, lambda: FALLBACK)
        self.assertEqual(decision(res), "ask")
        self.assertIn("credential", why(res))

    def test_card_number_asks_with_a_warning(self):
        for label, detector in self.detectors().items():
            with self.subTest(label):
                res = run(
                    "mcp__when-free__slack_post",
                    {"channel": "C1", "text": f"card {card_number()}"},
                    detector=detector,
                )
                self.assertEqual(decision(res), "ask")
                self.assertIn("1 x payment card number", why(res))
                self.assertIn("Warning: it carries payment card number", why(res))

    def test_clean_payload_says_so_and_recipients_are_not_findings(self):
        for label, detector in self.detectors().items():
            with self.subTest(label):
                res = run(
                    "mcp__claude_ai_Gmail__send_message",
                    {"to": ["ann@example.com", "bob@example.org"], "body": "See you at three."},
                    detector=detector,
                )
                self.assertEqual(decision(res), "ask")
                self.assertIn("Judgement: no personal data or secrets found", why(res))

    def test_address_in_the_body_is_counted(self):
        res = run(
            "mcp__claude_ai_Gmail__send_message",
            {"to": "ann@example.com", "body": "Write to carl@made-up-domain.eu or dora@made-up-domain.eu."},
            detector=lambda: FALLBACK,
        )
        self.assertIn("2 x e-mail address", why(res))

    def test_payload_over_the_cap_is_cut_and_says_so(self):
        body = "x" * (guard.MAX_SCAN_CHARS + 10) + " " + FAKE_SECRET
        res = run("mcp__claude_ai_Gmail__send_message", {"body": body}, detector=lambda: FALLBACK)
        self.assertIn("(first 256 KB scanned)", why(res))

    def test_broken_detector_keeps_the_base_decision(self):
        def broken_scan(text):
            raise RuntimeError("bug")

        for detector in (lambda: (broken_scan, {}), lambda: (_ for _ in ()).throw(OSError("no rules"))):
            res = run("mcp__claude_ai_Gmail__send_message", {"body": "hi"}, detector=detector)
            self.assertEqual(decision(res), "ask")
            self.assertIn("could not be scanned", why(res))

    def test_reads_never_load_the_detector(self):
        calls = []

        def detector():
            calls.append(1)
            return FALLBACK

        self.assertIsNone(run("mcp__claude_ai_Gmail__get_message", {"id": "1"}, detector=detector))
        self.assertEqual(calls, [])

    def test_fallback_finds_what_the_package_finds_for_the_categories_it_covers(self):
        scan, _categories = guard.load_detector()
        covered = {
            r["category"]
            for r in json.loads(SOURCE_RULESET.read_text())["rules"]
            if r.get("validator") in (None, *guard.FALLBACK_VALIDATORS)
        }
        samples = [
            FAKE_SECRET,
            f"card {card_number()}",
            "Patient ID: 4471234",
            "date of birth 1980-04-12",
            "mail carl@made-up-domain.eu",
            "see /Users/someone/notes.txt",
            "nothing here at all",
        ]
        for text in samples:
            with self.subTest(text[:20]):
                self.assertEqual(set(FALLBACK[0](text)) & covered, set(scan(text)) & covered, text)

    def test_plugin_ruleset_is_a_copy_of_the_package_ruleset(self):
        self.assertEqual(
            (HOOKS / "privacy-v2.json").read_bytes(),
            SOURCE_RULESET.read_bytes(),
            "copy src/privacy_gate/guard/privacy-v2.json to integrations/claude-plugin/hooks/",
        )


if __name__ == "__main__":
    unittest.main()
