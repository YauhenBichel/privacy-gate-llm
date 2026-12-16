# SPDX-License-Identifier: Apache-2.0
"""Claude Code PreToolUse hook: ask before a connector tool sends, shares, posts or deletes.

Reads the hook event as JSON on stdin and, for an outbound call, prints a decision on stdout:

    {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                            "permissionDecision": "ask" | "deny",
                            "permissionDecisionReason": "..."}}

Printing nothing leaves the call to Claude Code's normal permission rules. Standard library only.
When the input cannot be read, the hook fails closed: it asks rather than staying silent.

For an outbound call it also judges what is being sent: the privacy-gate rules (the installed
`privacy_gate` package when this Python has it, else the copy of `privacy-v2.json` next to this file)
read every argument except the recipients. A credential in the payload turns the decision into `deny`
(`"on_secret"` in rules.json); other findings are named, by kind and count, never by value. No model is
called here: the hook runs before every watched call and must stay fast and deterministic.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

RULES_ENV = "PRIVACY_GATE_OUTBOUND_RULES"
DEFAULT_RULES = Path(__file__).resolve().parent / "rules.json"
DETECTOR_RULES = Path(__file__).resolve().parent / "privacy-v2.json"
# Safety limit on how much of a payload is scanned; a judgement on a cut payload says so.
MAX_SCAN_CHARS = 256_000

# Argument names that say who or where a call reaches. Matched case-insensitively.
TARGET_KEYS = {
    "to",
    "cc",
    "bcc",
    "recipients",
    "recipient",
    "attendees",
    "attendee",
    "email",
    "emailaddress",
    "emails",
    "users",
    "user",
    "channel",
    "channel_id",
    "chat",
    "team",
    "repo",
    "type",
    "permission",
    "permissions",
    "domain",
    "sharewith",
}
SUBJECT_KEYS = {"subject", "summary", "title", "name"}
MAX_SHOWN = 8
GENERIC_RISK = (
    "This call reaches outside this session and may not be reversible. Check it before allowing it."
)
PUBLIC_MARKERS = {"anyone", "anyonewithlink", "public", "domain"}
EMAIL = re.compile(r"[^@\s<>,;]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


def load_rules(path: Path | None = None) -> dict[str, Any]:
    path = path or Path(os.environ.get(RULES_ENV) or DEFAULT_RULES)
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def split_tool_name(tool_name: str) -> tuple[str, str] | None:
    """mcp__<server>__<tool> -> (server, tool). Server names may contain single underscores."""
    if not tool_name.startswith("mcp__"):
        return None
    server, sep, tool = tool_name[len("mcp__") :].rpartition("__")
    if not sep or not server or not tool:
        return None
    return server, tool


def action_for(tool_name: str, rules: dict[str, Any]) -> str | None:
    """The action name a tool maps to, or None when the guard has nothing to say about it."""
    parts = split_tool_name(tool_name)
    if parts is None:
        return None
    server, tool = parts
    if not re.search(rules.get("servers", ".*"), server):
        return None
    exact = rules.get("tools", {})
    if tool in exact:
        return exact[tool]
    for pattern, action in rules.get("patterns", []):
        if re.search(pattern, tool):
            return action
    return None


def decide(tool_name: str, rules: dict[str, Any]) -> tuple[str, str]:
    """(decision, risk text). An action missing from 'actions' fails closed: ask, with the generic risk."""
    action = action_for(tool_name, rules)
    if action is None:
        return "allow", ""
    spec = rules.get("actions", {}).get(action) or {}
    decision = spec.get("decision", "ask")
    if decision not in ("ask", "deny", "allow"):
        decision = "ask"
    return decision, spec.get("risk", GENERIC_RISK)


def _flatten(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (str, int, float, bool)):
        return [str(value)]
    if isinstance(value, list):
        return [s for item in value for s in _flatten(item)]
    if isinstance(value, dict):
        # An attendee or permission object: keep the identifying fields, not every field.
        keep = [
            value[k]
            for k in ("email", "emailAddress", "address", "name", "role", "type", "domain")
            if k in value
        ]
        return [s for item in (keep or list(value.values())) for s in _flatten(item)]
    return []


def describe(tool_input: Any) -> tuple[list[str], str | None]:
    """Who or where the call reaches, and its subject, found anywhere in the arguments."""
    targets: list[str] = []
    subject: str | None = None

    def visit(key: str, value: Any) -> None:
        nonlocal subject
        low = key.lower()
        if low in TARGET_KEYS:
            for item in _flatten(value):
                if item and item not in targets:
                    targets.append(item)
        elif low in SUBJECT_KEYS and subject is None and isinstance(value, str):
            subject = value
        else:
            walk(value)

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                visit(str(key), value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(tool_input)
    return targets, subject


def external_domains(targets: list[str], trusted: list[str]) -> list[str]:
    """Domains of e-mail addresses in targets that are not trusted (or a subdomain of a trusted one)."""
    trusted_low = [d.lower().lstrip("@") for d in trusted]
    found: dict[str, None] = {}  # insertion-ordered set
    for target in targets:
        for match in EMAIL.finditer(target):
            domain = match.group(1).lower()
            if not any(domain == t or domain.endswith("." + t) for t in trusted_low):
                found[domain] = None
    return list(found)


def warnings(targets: list[str], rules: dict[str, Any]) -> list[str]:
    found: list[str] = []
    if any(t.lower().replace("_", "").replace(" ", "") in PUBLIC_MARKERS for t in targets):
        found.append("It may make this public: anyone with the link, or your whole domain, could open it.")
    trusted = rules.get("trusted_domains") or []
    if trusted:
        outside = external_domains(targets, trusted)
        if outside:
            found.append(f"It goes outside your trusted domains, to: {', '.join(outside)}.")
    return found


# --- What is being sent -------------------------------------------------------------------------------

#: text -> the category of each finding.
Scan = Callable[[str], list[str]]


def _luhn(text: str) -> bool:
    number = [ord(ch) - 48 for ch in text if "0" <= ch <= "9"]
    if not 13 <= len(number) <= 19:
        return False
    total = 0
    for position, value in enumerate(reversed(number)):
        if position % 2 == 1:
            value = value * 2 - 9 if value > 4 else value * 2
        total += value
    return total % 10 == 0


def _letter_and_digit(text: str) -> bool:
    return any(ch.isascii() and ch.isalpha() for ch in text) and any("0" <= ch <= "9" for ch in text)


# The validators the fallback can run. A rule whose validator is not here is skipped by the fallback
# (phone, IBAN, national ids, private addresses), so the fallback misses some findings, never invents them.
FALLBACK_VALIDATORS: dict[str, Callable[[str], bool]] = {"luhn": _luhn, "letter_and_digit": _letter_and_digit}


def fallback_scanner(data: dict[str, Any]) -> Scan:
    """The ruleset's patterns, `except` and `except_values` on the raw text: no decoding of encoded views."""
    compiled = []
    for rule in data.get("rules", []):
        validator = rule.get("validator")
        if validator and validator not in FALLBACK_VALIDATORS:
            continue
        patterns = []
        for pattern in rule.get("patterns", []):
            regex, group = (
                (pattern, 0) if isinstance(pattern, str) else (pattern["regex"], pattern.get("group", 0))
            )
            patterns.append((re.compile(regex, re.ASCII), int(group)))
        excepts = [re.compile(e, re.ASCII) for e in rule.get("except", []) or []]
        values = {str(v).replace(" ", "").replace("-", "") for v in rule.get("except_values", []) or []}
        check = FALLBACK_VALIDATORS.get(validator) if validator else None
        compiled.append((rule["category"], patterns, check, excepts, values))

    def scan(text: str) -> list[str]:
        found: list[str] = []
        for category, patterns, check, excepts, values in compiled:
            spans: set[tuple[int, int]] = set()
            for regex, group in patterns:
                for match in regex.finditer(text):
                    start, end = match.span(group)
                    value = text[start:end]
                    if start < 0 or start == end or (check is not None and not check(value)):
                        continue
                    if any(e.fullmatch(value) for e in excepts):
                        continue
                    if values and value.replace(" ", "").replace("-", "") in values:
                        continue
                    if not any(s < end and start < e for s, e in spans):
                        spans.add((start, end))
            found.extend(category for _ in spans)
        return found

    return scan


def load_detector(path: Path | None = None) -> tuple[Scan, dict[str, Any]]:
    """(scan, categories): the privacy-gate guard when importable, else the fallback over `path`."""
    try:
        from privacy_gate.guard.detect import detect
        from privacy_gate.guard.rules import Ruleset

        ruleset = Ruleset.load()
    except Exception:  # not installed, or this Python is older than the package needs (it wants 3.11)
        pass
    else:
        categories = {name: {"title": c.title, "action": c.action} for name, c in ruleset.categories.items()}
        return (lambda text: [f.category for f in detect(text, ruleset)]), categories
    with (path or DETECTOR_RULES).open(encoding="utf-8") as fh:
        data = json.load(fh)
    return fallback_scanner(data), data.get("categories", {})


def payload_texts(tool_input: Any) -> list[str]:
    """Every string argument except the recipients: those are reported separately and are addresses by design."""
    texts: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if str(key).lower() not in TARGET_KEYS:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)
        elif isinstance(node, str) and node:
            texts.append(node)

    walk(tool_input)
    return texts


class Judgement:
    """What the rules found in a payload. A plain class: the hook is loaded by path and runs on Python 3.9."""

    def __init__(
        self, titles: dict[str, str] | None = None, blocks: set[str] | None = None, error: bool = False
    ) -> None:
        self.found: Counter[str] = Counter()
        self.titles = titles or {}
        self.blocks = blocks or set()
        self.cut = False
        self.error = error

    def line(self) -> str:
        """One line the user sees: what was found, by kind and count, or that nothing was."""
        if self.error:
            return "Judgement: the payload could not be scanned, so nothing is known about what it carries."
        cut = f" (first {MAX_SCAN_CHARS // 1000} KB scanned)" if self.cut else ""
        if not self.found:
            return f"Judgement: no personal data or secrets found in what is sent{cut}."
        order = sorted(self.found, key=lambda c: (c not in self.blocks, -self.found[c], c))
        parts = [f"{self.found[c]} x {self.titles.get(c, c).lower()}" for c in order]
        return f"Judgement: found {', '.join(parts)} in what is sent{cut}."


def judge(tool_input: Any, detector: tuple[Scan, dict[str, Any]] | None) -> Judgement:
    if detector is None:
        return Judgement(error=True)
    scan, categories = detector
    result = Judgement(
        titles={name: spec.get("title", name) for name, spec in categories.items()},
        blocks={name for name, spec in categories.items() if spec.get("action") == "block"},
    )
    budget = MAX_SCAN_CHARS
    try:
        for text in payload_texts(tool_input):
            if budget <= 0:
                result.cut = True
                break
            if len(text) > budget:
                text, result.cut = text[:budget], True
            budget -= len(text)
            result.found.update(scan(text))
    except Exception:  # a detector bug must not open the gate: report it and keep the base decision
        return Judgement(error=True)
    return result


def reason(
    tool_name: str, tool_input: Any, risk: str, rules: dict[str, Any], judgement: Judgement | None = None
) -> str:
    server, tool = split_tool_name(tool_name) or ("?", tool_name)
    targets, subject = describe(tool_input)
    lines = [f"privacy-gate: Claude wants to run {tool} on {server}."]
    if targets:
        more = f" (+{len(targets) - MAX_SHOWN} more)" if len(targets) > MAX_SHOWN else ""
        lines.append(f"To: {', '.join(targets[:MAX_SHOWN])}{more}")
    if subject:
        lines.append(f'Subject: "{subject[:120]}"')
    if judgement is not None:
        lines.append(judgement.line())
    lines.append(f"Why this can hurt you: {risk}")
    lines.extend(f"Warning: {w}" for w in warnings(targets, rules))
    if judgement is not None:
        carried = sorted(c for c in judgement.found if c in judgement.blocks and c != "secret")
        if carried:
            names = ", ".join(judgement.titles.get(c, c).lower() for c in carried)
            lines.append(f"Warning: it carries {names}; check that this recipient should have it.")
    return "\n".join(lines)


def output(decision: str, why: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": why,
        }
    }


def run(
    raw: str, rules: dict[str, Any] | None, detector: Callable[[], tuple[Scan, dict[str, Any]]] | None = None
) -> dict[str, Any] | None:
    try:
        event = json.loads(raw)
        tool_name = str(event.get("tool_name", ""))
        tool_input = event.get("tool_input", {})
    except (ValueError, AttributeError):
        return output("ask", "privacy-gate: could not read the tool call, so it needs your confirmation.")
    if not tool_name.startswith("mcp__"):
        return None
    if rules is None:
        return output(
            "ask", f"privacy-gate: rules could not be loaded, so {tool_name} needs your confirmation."
        )
    decision, risk = decide(tool_name, rules)
    if decision == "allow":
        return None
    # The detector is loaded only now: unwatched and read-only calls never pay for it.
    try:
        loaded = (detector or load_detector)()
    except Exception:
        loaded = None
    judgement = judge(tool_input, loaded)
    why = reason(tool_name, tool_input, risk, rules, judgement)
    if judgement.found["secret"] and rules.get("on_secret", "deny") == "deny":
        decision = "deny"
        why += "\nDenied: a password, key or token is in what Claude would send. Remove it and try again."
    return output(decision, why)


def main() -> int:
    try:
        rules = load_rules()
    except (OSError, ValueError):
        rules = None
    result = run(sys.stdin.read(), rules)
    if result is not None:
        json.dump(result, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
