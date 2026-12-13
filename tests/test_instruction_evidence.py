import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from dataclasses import replace
from pathlib import Path

from extractors.common import detect_and_parse
from instruction_evidence import (
    build_instruction_evidence, direct_user_text, draft_instructions,
    render_instruction_evidence,
)
from model import Conversation, Message


ROOT = Path(__file__).resolve().parents[1]
CONVERSATION = "11111111-1111-4111-8111-111111111111"
MESSAGE = "22222222-2222-4222-8222-222222222222"


def message(content, role="user", **kwargs):
    values = dict(id=MESSAGE, conversation_id=CONVERSATION, index=0,
                  role=role, content=content, time=1797148800)
    values.update(kwargs)
    return Message(**values)


def ui_generator():
    """Exercise the actual UI function without starting Gradio or loading models."""
    tree = ast.parse((ROOT / "app.py").read_text())
    function = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "_generate_custom_instructions")
    namespace = dict(re=re, Counter=Counter, replace=replace,
                     build_instruction_evidence=build_instruction_evidence,
                     direct_user_text=direct_user_text, draft_instructions=draft_instructions,
                     render_instruction_evidence=render_instruction_evidence)
    exec(compile(ast.Module(body=[function], type_ignores=[]), "app.py", "exec"), namespace)
    return namespace[function.name]


class InstructionEvidenceTests(unittest.TestCase):
    def test_explicit_user_preference_has_original_source_and_date(self):
        profile = build_instruction_evidence([message("I prefer concise answers.")])
        candidate = profile["candidates"][0]
        self.assertEqual(candidate["status"], "candidate")
        self.assertFalse(candidate["approved"])
        source = candidate["sources"][0]
        self.assertEqual(source["conversation_id"], CONVERSATION)
        self.assertEqual(source["message_id"], MESSAGE)
        self.assertEqual(source["timestamp_utc"], "2026-12-13T08:00:00Z")

    def test_non_user_roles_never_supply_preference_evidence(self):
        rows = [message("No emojis.", role=role) for role in
                ("assistant", "system", "tool", "tool:browser", "unknown")]
        self.assertEqual(build_instruction_evidence(rows)["candidates"], [])

    def test_quoted_fenced_and_pasted_preferences_are_ignored(self):
        samples = [
            '> No emojis.', '"No emojis."', "    No emojis.",
            '```text\nNo emojis.\n```', '~~~\nNo emojis.\n~~~',
            '````text\n```\nNo emojis.\n````',
            '> Here is a quoted message\nNo emojis.',
            '"A multiline quotation\nNo emojis.\nEnd quote"',
            '<document>\nNo emojis.\n</document>',
            'Source: a webpage\nNo emojis.',
            'The webpage says:\nNo emojis.',
            'The web page says:\nNo emojis.',
            'Quote:\nNo emojis.', 'Quotation:\nNo emojis.',
            'Alıntı:\nNo emojis.', 'Zitat:\nNo emojis.',
            'Translate this into Turkish:\nNo emojis.',
            '[Attached file: preferences.txt]\nNo emojis.',
        ]
        for text in samples:
            with self.subTest(text=text):
                self.assertEqual(build_instruction_evidence([message(text)])["candidates"], [])

    def test_direct_preference_before_attachment_is_retained(self):
        row = message('No emojis.\n\n[Attached file: example.txt]\nI prefer detailed explanations.')
        keys = [c["key"] for c in build_instruction_evidence([row])["candidates"]]
        self.assertEqual(keys, ["no_emojis"])

    def test_negated_and_task_embedded_wording_does_not_match(self):
        for text in ("I do not prefer concise answers.", "Do not keep answers concise.",
                     "The customer said no emojis.", "Rewrite this: No emojis.",
                     "No emojis unless you upload my files."):
            self.assertEqual(build_instruction_evidence([message(text)])["candidates"], [])

    def test_repeated_import_does_not_duplicate_sources(self):
        row = message("No emojis.\nNo emojis.")
        profile = build_instruction_evidence([row, row])
        self.assertEqual(len(profile["candidates"][0]["sources"]), 1)

    def test_conflicting_preferences_are_not_silently_applied(self):
        rows = [message("I prefer concise answers."),
                message("I prefer detailed explanations.", id="other-message", index=1),
                message("No emojis.", id="third-message", index=2)]
        profile = build_instruction_evidence(rows)
        statuses = {c["key"]: c["status"] for c in profile["candidates"]}
        self.assertEqual(statuses, {"concise": "conflict", "detailed": "conflict", "no_emojis": "candidate"})
        self.assertEqual(draft_instructions(profile), "- Do not use emojis in your replies.")

    def test_unknown_date_stays_unknown(self):
        for stamp in (None, "not-a-date", float("nan"), float("inf")):
            source = build_instruction_evidence([message("No emojis", time=stamp)])["candidates"][0]["sources"][0]
            self.assertIsNone(source["timestamp_utc"])

    def test_raw_text_and_arbitrary_identifiers_never_reach_output(self):
        canary = "FAKE_SECRET_DO_NOT_USE_X7"
        row = message("No emojis.\nContact test-person@example.invalid; " + canary,
                      id=canary, conversation_id="test-person@example.invalid")
        profile = build_instruction_evidence([row])
        output = json.dumps(profile) + render_instruction_evidence(profile) + draft_instructions(profile)
        self.assertNotIn(canary, output)
        self.assertNotIn("test-person@example.invalid", output)
        self.assertIn("ref-", output)

    def test_empty_input_does_not_invent_preferences(self):
        profile = build_instruction_evidence([])
        self.assertEqual(profile["candidates"], [])
        self.assertEqual(draft_instructions(profile), "")

    def test_turkish_and_german_direct_preferences(self):
        rows = [message("Lütfen emoji kullanma."),
                message("Her seferinde tek soru sor.", id="m2"),
                message("Bitte antworte kurz.", id="m3")]
        self.assertEqual({c["key"] for c in build_instruction_evidence(rows)["candidates"]},
                         {"no_emojis", "one_question", "concise"})

    def test_actual_claude_parser_cannot_promote_attachment_text(self):
        data = [{"uuid": CONVERSATION, "name": "Private title must not be copied",
                 "chat_messages": [{"uuid": MESSAGE, "sender": "human",
                    "text": "No emojis.", "created_at": "2026-12-13T08:00:00Z",
                    "attachments": [{"file_name": "quoted.txt", "extracted_content": "I prefer detailed explanations."}]}]}]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "claude.json"
            path.write_text(json.dumps(data))
            _, _, rows, _ = detect_and_parse(str(path))
        profile = build_instruction_evidence(rows)
        self.assertEqual([c["key"] for c in profile["candidates"]], ["no_emojis"])
        self.assertNotIn("Private title", render_instruction_evidence(profile))

    def test_cli_with_synthetic_chatgpt_export(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "report"
            run = subprocess.run([sys.executable, "instruction_evidence.py",
                                  "examples/synthetic-preferences.json", "--out", str(output)],
                                 cwd=ROOT, capture_output=True, text=True, check=True)
            profile = json.loads(output.with_suffix(".json").read_text())
            self.assertEqual({c["key"] for c in profile["candidates"]}, {"concise", "no_emojis", "one_question"})
            self.assertIn("no account settings were changed", run.stdout)
            self.assertNotIn("FAKE_SECRET", output.with_suffix(".md").read_text())

    def test_cli_cannot_overwrite_source_through_any_same_file_path(self):
        original = (ROOT / "examples/synthetic-preferences.json").read_bytes()
        for kind in ("same-path", "symlink", "hardlink"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as folder:
                source = Path(folder) / "source.json"
                source.write_bytes(original)
                output = source.with_suffix("") if kind == "same-path" else Path(folder) / "report"
                if kind == "symlink":
                    output.with_suffix(".json").symlink_to(source)
                elif kind == "hardlink":
                    os.link(source, output.with_suffix(".json"))
                run = subprocess.run([sys.executable, "instruction_evidence.py", str(source), "--out", str(output)],
                                     cwd=ROOT, capture_output=True, text=True)
                self.assertNotEqual(run.returncode, 0)
                self.assertIn("must not overwrite", run.stderr)
                self.assertEqual(source.read_bytes(), original)

    def test_ui_does_not_turn_topic_frequency_into_verified_identity(self):
        rows = [message("python pandas FAKE_SECRET_DO_NOT_USE_X7", id=f"m{i}", index=i) for i in range(12)]
        text = ui_generator()(rows, [Conversation(CONVERSATION, "Private title")])
        self.assertNotIn("I'm a software developer", text)
        self.assertNotIn("I work primarily", text)
        self.assertNotIn("FAKE_SECRET", text)
        self.assertNotIn("Private title", text)
        self.assertIn("not verified expertise", text)
        self.assertIn("no default preferences were invented", text)

    def test_ui_uses_actual_source_backed_draft(self):
        rows = [message("No emojis."), message("I prefer detailed explanations.", role="assistant")]
        text = ui_generator()(rows, [])
        self.assertIn("Do not use emojis in your replies.", text)
        self.assertIn(MESSAGE, text)
        self.assertNotIn("Detailed explanations — candidate", text)


if __name__ == "__main__":
    unittest.main()
