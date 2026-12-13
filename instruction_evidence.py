"""Conservative, local-only preference candidates with source references.

This is deliberately a small recognizer, not a general profile learner. A match
is evidence of wording in a user message, not proof of a permanent preference.
Only fixed, reviewed templates can reach the output; source text never does.
"""

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from model import Message


_RULES = {
    "concise": (
        "Concise answers",
        "Keep answers concise unless I ask for more detail.",
        [r"i prefer (?:concise|short|brief) (?:answers|responses|replies)",
         r"(?:please )?keep (?:your )?(?:answers|responses|replies) (?:concise|short|brief)",
         r"kısa (?:yanıtları|cevapları) tercih ediyorum",
         r"(?:lütfen )?(?:yanıtlarını|cevaplarını) kısa tut",
         r"(?:bitte )?antworte kurz"],
    ),
    "detailed": (
        "Detailed explanations",
        "Explain complex topics step by step when useful.",
        [r"i prefer detailed (?:answers|responses|explanations)",
         r"(?:please )?explain step by step",
         r"(?:lütfen )?adım adım açıkla",
         r"ayrıntılı açıklamaları tercih ediyorum",
         r"(?:bitte )?erkläre schritt für schritt"],
    ),
    "no_emojis": (
        "No emojis",
        "Do not use emojis in your replies.",
        [r"(?:please )?(?:do not|don't) use emojis", r"no emojis",
         r"(?:lütfen )?emoji kullanma", r"(?:bitte )?keine emojis"],
    ),
    "one_question": (
        "One question at a time",
        "When clarification is needed, ask one focused question at a time.",
        [r"(?:please )?ask (?:me )?one question at a time",
         r"(?:lütfen )?her seferinde tek soru sor", r"soruları tek tek sor",
         r"(?:bitte )?stelle nur eine frage auf einmal"],
    ),
}
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_SOURCE_START = re.compile(
    r"(?:\[attached file:|(?:source|web\s*page|web\s*site|document|article|assistant|"
    r"quote|quotation|quoted text|pasted text|copied text|alıntı|kaynak|zitat|from|subject)\s*:|"
    r"(?:the )?(?:web\s*page|web\s*site|document|assistant) (?:says|said)|"
    r"(?:translate|summari[sz]e|çevir|özetle|übersetze)\b)", re.I
)


def direct_user_text(message: Message) -> str:
    """Keep direct prose; conservatively stop at known pasted-source markers.

    Export roles alone are insufficient: Claude's parser appends attachments to
    the user's content. Recognizable quotations, fences and attachments are not
    preference evidence. Unmarked pasted prose cannot reliably be distinguished.
    """
    if str(message.role).strip().lower() not in {"user", "human"}:
        return ""
    content = message.content if isinstance(message.content, str) else ""
    # XML/HTML wrappers often carry quoted or tool content; abstain altogether.
    if re.search(r"<[!/?a-zA-Z]", content):
        return ""
    lines = []
    fence = None
    quoted_paragraph = False
    for raw in content.splitlines():
        line = raw.strip()
        marker = re.match(r"(`{3,}|~{3,})(.*)$", line)
        if marker:
            run, suffix = marker.groups()
            if fence is None:
                fence = (run[0], len(run))
            elif run[0] == fence[0] and len(run) >= fence[1] and not suffix.strip():
                fence = None
            continue
        if fence is not None:
            continue
        if _SOURCE_START.search(line):
            break
        if not line:
            quoted_paragraph = False
        if line.startswith((">", '"', "'", "“", "‘")):
            quoted_paragraph = True
        if quoted_paragraph or raw.startswith(("    ", "\t")):
            continue
        lines.append(line)
    return "\n".join(lines)


def _source_id(value: object, fallback: str) -> str:
    text = str(value) if value is not None else fallback
    # Normal export UUIDs remain directly locatable. Arbitrary identifiers could
    # contain an email, a title or a secret, so only a stable fingerprint leaves.
    return text if _UUID.fullmatch(text) else "ref-" + hashlib.sha256(text.encode()).hexdigest()[:16]


def _source(message: Message) -> dict:
    stamp = None
    if message.time is not None and not isinstance(message.time, bool):
        try:
            stamp = datetime.fromtimestamp(float(message.time), timezone.utc).isoformat().replace("+00:00", "Z")
        except (ValueError, TypeError, OverflowError, OSError):
            pass
    index = message.index if isinstance(message.index, int) and not isinstance(message.index, bool) else None
    return {
        "conversation_id": _source_id(message.conversation_id, "missing-conversation"),
        "message_id": _source_id(message.id, f"missing-message-{index}"),
        "message_index": index,
        "timestamp_utc": stamp,
        "role": "user",
    }


def build_instruction_evidence(messages: Iterable[Message]) -> dict:
    matches = {key: {} for key in _RULES}
    for message in messages:
        text = direct_user_text(message)
        for line in text.splitlines():
            line = re.sub(r"^[-*]\s+", "", line).strip().rstrip(".! ").casefold()
            for key, (_, _, patterns) in _RULES.items():
                if any(re.fullmatch(pattern, line) for pattern in patterns):
                    source = _source(message)
                    identity = (source["conversation_id"], source["message_id"])
                    matches[key][identity] = source
    conflict = bool(matches["concise"] and matches["detailed"])
    candidates = []
    for key, sources in matches.items():
        if not sources:
            continue
        label, suggestion, _ = _RULES[key]
        candidates.append({
            "key": key,
            "label": label,
            "status": "conflict" if conflict and key in {"concise", "detailed"} else "candidate",
            "observation": "Direct user wording matched a supported preference pattern.",
            "suggestion": suggestion,
            "approved": False,
            "sources": list(sources.values()),
        })
    return {
        "schema_version": 1,
        "scope": "Draft suggestions; task-specific wording may not be a lasting preference.",
        "privacy": "No message excerpts or titles. UUID source IDs are retained; other IDs are fingerprinted.",
        "limitations": "Four explicit preference patterns in English, Turkish and German. Supported quotation/source markers are excluded; unmarked prose or unfamiliar quotation formats may still be ambiguous. No preferences are applied automatically.",
        "candidates": candidates,
    }


def draft_instructions(profile: dict) -> str:
    """Return only fixed-template, non-conflicting suggestions for review."""
    return "\n".join("- " + c["suggestion"] for c in profile["candidates"] if c["status"] == "candidate")


def render_instruction_evidence(profile: dict) -> str:
    lines = ["## Preference evidence — review before applying", "", profile["scope"], "",
             "Observed wording and suggested behavior are separate. A match is not a verified personal fact.", "",
             profile["privacy"], ""]
    if not profile["candidates"]:
        lines += ["No supported explicit preferences found. Nothing is inferred from silence, assistant replies, or topic frequency.", ""]
    for candidate in profile["candidates"]:
        lines += [f"### {candidate['label']} — {candidate['status']}", "",
                  "Observation: " + candidate["observation"], "",
                  "Suggestion (unapproved): " + candidate["suggestion"], ""]
        if candidate["status"] == "conflict":
            lines += ["Both short and detailed answers were requested. Decide their scope before using either as a standing instruction.", ""]
        lines += ["| Conversation ID | Message ID | Message index | Date (UTC) |",
                  "|---|---|---|---|"]
        for source in candidate["sources"]:
            lines.append(f"| {source['conversation_id']} | {source['message_id']} | {source['message_index']} | {source['timestamp_utc'] or 'unknown'} |")
        lines.append("")
    lines += ["Limitations: " + profile["limitations"]]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a local, evidence-only draft preference report from an export JSON.")
    parser.add_argument("export_json", type=Path)
    parser.add_argument("--out", type=Path, default=Path("outputs/instruction_evidence"))
    args = parser.parse_args()
    if args.export_json.suffix.lower() != ".json":
        parser.error("Use an extracted ChatGPT conversations.json or Claude export JSON; this command does not extract ZIP files.")
    report_paths = [args.out.with_suffix(suffix) for suffix in (".json", ".md")]
    for path in report_paths:
        same_path = path.resolve() == args.export_json.resolve()
        same_file = path.exists() and args.export_json.exists() and path.samefile(args.export_json)
        if same_path or same_file:
            parser.error("Report output must not overwrite the source export, including through a symlink or hardlink.")
    from extractors.common import detect_and_parse
    _, _, messages, _ = detect_and_parse(str(args.export_json))
    profile = build_instruction_evidence(messages)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.with_suffix(".json").write_text(json.dumps(profile, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    args.out.with_suffix(".md").write_text(render_instruction_evidence(profile) + "\n", encoding="utf-8")
    print(f"Wrote {len(profile['candidates'])} unapproved candidate(s); no account settings were changed.")


if __name__ == "__main__":
    main()
