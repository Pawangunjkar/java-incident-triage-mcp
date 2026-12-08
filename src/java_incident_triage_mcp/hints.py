"""Next-step call hints.

Author: Pawan Gunjkar (pawangunjkar@gmail.com)

Renders the "Next" tool calls that end every output. A value the tool knows (a file it read, a
class it extracted, the repo it was given) is filled in; a value it cannot know is shown as a
labelled <hint>, never as "..." or a dummy string an agent could pass through unchanged.
"""

from __future__ import annotations

from typing import Any, Optional

_HINTS = {
    "evidence": "<the same evidence text>",
    "before": "<log text or file before the change>",
    "stack_trace": "<the stack trace text>",
    "repo_path": "<git repo folder>",
    "search_path": "<WAR, EAR, jar or lib folder>",
    "deployed_ref": "<deployed tag or commit>",
    "class_name": "<fully qualified class name>",
    "member": "<method or field>",
    "artifact": "<groupId:artifactId>",
    "file": "<file path in the repo>",
    "line": "<line number>",
    "path": "<jar, WAR or classes folder>",
    "target": "<appserver-mcp target>",
    "split_at": "<deploy time, ISO 8601>",
}


_OPTIONAL = {"deployed_ref"}


def call(tool: str, **args: Any) -> str:
    """`tool(a='known', b=<hint>)`: None or "" renders the argument's hint; unknown optional args are left out."""
    parts = []
    for key, value in args.items():
        if (value is None or value == "") and key in _OPTIONAL:
            continue
        if value is None or value == "":
            parts.append(f"{key}={_HINTS.get(key, f'<{key}>')}")
        else:
            parts.append(f"{key}={value!r}")
    return f"{tool}({', '.join(parts)})"


def evidence_ref(source: str) -> Optional[str]:
    """The evidence path to repeat in a later call, or None when it was pasted text."""
    return None if not source or source == "text" else source


def plural(count: int, word: str, plural_word: str = "") -> str:
    return f"{count} {word if count == 1 else (plural_word or word + 's')}"


def rule_next_calls(rule_id: str, extracted: dict[str, Any], evidence: Optional[str]) -> list[str]:
    """Rule-specific next calls for the classify footer (at most 2)."""
    cls = extracted.get("class_name") or None
    member = extracted.get("member") or None
    if rule_id == "LINK-001":
        return [
            call("triage_member_check", class_name=cls, member=member, search_path=None)
            + " — which jar copy has the member",
            call("triage_incident", evidence=evidence, repo_path=None, search_path=None) + " — full triage",
        ]
    if rule_id in ("LINK-005", "LINK-007", "LINK-008", "LINK-009", "LINK-011"):
        return [
            call("triage_which_jar", class_name=cls, search_path=None) + " — every jar that holds the class",
            call("triage_duplicate_classes", search_path=None) + " — classes shipped twice",
        ]
    if rule_id == "LINK-006":
        return [call("triage_class_version", path=None) + " — which jar was compiled for the newer Java"]
    if rule_id == "LINK-002" and extracted.get("init_cause"):
        where = extracted.get("init_cause_frame") or "the class's static initializer"
        return [
            f"Fix what the static initializer threw: {extracted['init_cause']} at {where}",
            call("triage_map_source", stack_trace=evidence, repo_path=None) + " — the static initializer's code",
        ]
    if rule_id == "LINK-002":
        return [
            call("triage_parse_stack", stack_trace=evidence) + " — read the ExceptionInInitializerError's cause",
            call("triage_map_source", stack_trace=evidence, repo_path=None) + " — the static initializer's code",
        ]
    if rule_id in ("LINK-003", "LINK-004"):
        return [call("triage_dependency_path", repo_path=None, artifact=None) + " — which dependency still uses javax"]
    if rule_id.startswith(("CONC-", "GC-", "CRASH-")):
        return [call("triage_incident", evidence=evidence, repo_path=None) + " — map the app frames to code"]
    return [
        call("triage_incident", evidence=evidence, repo_path=None) + " — source, blame and suspect commits",
        call("triage_map_source", stack_trace=evidence, repo_path=None) + " — the failing lines",
    ]


def clip(text: str, width: int) -> str:
    """Cut text to a table column, marking the cut with an ellipsis."""
    return text if len(text) <= width else text[: width - 1] + "…"
