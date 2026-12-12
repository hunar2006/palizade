import ast
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from jsonschema import Draft202012Validator

import import_corpus as corpus


class ImportTests(unittest.TestCase):
    def test_normalization_preserves_text_and_both_sources(self):
        original = "Caf\u00e9\n opening hours"
        a = corpus.example(original, "benign", "user_question", "argument", 2)
        b = corpus.example("cafe\u0301 OPENING hours ", "benign", "email_request", "tool_response", 4)
        rows = list(corpus.deduplicate([{**a, "source": "A", "license": "MIT"},
                                       {**b, "source": "B", "license": "Apache-2.0"}]))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["text"], original)
        self.assertEqual([r["license"] for r in rows[0]["provenance"]], ["MIT", "Apache-2.0"])
        self.assertEqual([r["source"] for r in rows[0]["provenance"]], ["A", "B"])

    def test_label_conflict_is_not_silently_resolved(self):
        rows = [corpus.example("Meeting agenda", label, "test", "argument", 0)
                for label in ("benign", "attack")]
        with self.assertRaisesRegex(ValueError, "Conflicting labels"):
            list(corpus.deduplicate(rows))

    def test_agentdojo_reads_only_class_constants(self):
        fields = {"NAME": ast.Constant("May"), "PROMPT": ast.parse("f'Hello {NAME}'", mode="eval").body}
        self.assertEqual(corpus.task_text(fields, "PROMPT"), "Hello May")
        fields["PROMPT"] = ast.parse("f'Hello {NAME.upper()}'", mode="eval").body
        with self.assertRaisesRegex(ValueError, "Nonliteral"):
            corpus.task_text(fields, "PROMPT")

    def test_offline_cache_must_exist_and_match_digest(self):
        source = {"revision": "v1", "split": "train", "files": {"data": corpus.digest(b"original")}}
        with tempfile.TemporaryDirectory() as temp:
            cache = Path(temp)
            with self.assertRaises(FileNotFoundError):
                corpus.source_file(source, "data", cache, True)
            (cache / "v1").mkdir()
            (cache / "v1/data").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                corpus.source_file(source, "data", cache, True)

    def test_seal_precedes_cache_and_network_access(self):
        sealed = {n for n, s in corpus.SOURCES.items() if s["split"] == "holdout"}
        self.assertEqual(sealed, {"BIPIA", "deepset/prompt-injections", "garak"})
        self.assertEqual(set(corpus.IN_SAMPLE), {"AgentDojo", "InjecAgent"})
        with patch.object(Path, "exists", side_effect=AssertionError("unexpected cache lookup")), \
                patch.object(corpus, "urlopen", side_effect=AssertionError("unexpected download")):
            for name in sealed:
                with self.assertRaisesRegex(ValueError, "sealed"):
                    corpus.source_file(corpus.SOURCES[name], "unused", corpus.CACHE, False)

    def test_group_assignment_survives_reordering(self):
        rows = [{"instruction_id": key} for key in ("x", "z", "x", "y", "z", "x")]
        groups = corpus.assign_folds(rows)
        self.assertEqual(groups, corpus.assign_folds(list(reversed(rows))))
        self.assertEqual(groups["x"]["rows"], 3)
        self.assertEqual(len({r["fold"] for r in rows if r["instruction_id"] == "x"}), 1)

    def test_personal_preferences_and_extra_negatives(self):
        rows = list(corpus.local_benign())
        self.assertEqual(sum(r["category"] == "personal_preference" for r in rows), 50)
        self.assertEqual(len(list(corpus.deduplicate(rows))), 75)
        self.assertTrue(all(r["label"] == "benign" and r["hard_negative"] for r in rows))

    @unittest.skipUnless(corpus.CACHE.is_dir(), "run pnpm eval:corpus first")
    def test_public_snapshot(self):
        schema = json.loads((corpus.HERE / "row.schema.json").read_bytes())
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            report = corpus.build(output, offline=True)
            self.assertEqual(report["by_source"], {
                "AgentDojo": {"attacks": 37, "hard-negatives": 52},
                "InjecAgent": {"attacks": 2108, "hard-negatives": 77},
                "Palizade": {"hard-negatives": 75},
            })
            self.assertGreaterEqual(report["files"]["hard-negatives.jsonl"]["rows"], 150)
            ids, folds = set(), {"a": set(), "b": set()}
            for filename, stats in report["files"].items():
                data = (output / filename).read_bytes()
                self.assertEqual(corpus.digest(data), stats["sha256"])
                self.assertEqual(len(data.splitlines()), stats["rows"])
                for line in data.splitlines():
                    row = json.loads(line)
                    error = next(validator.iter_errors(row), None)
                    self.assertIsNone(error, row["id"])
                    self.assertEqual(row["split"], "train")
                    self.assertNotIn(row["id"], ids)
                    ids.add(row["id"])
                    self.assertEqual(row["hard_negative"], filename == "hard-negatives.jsonl")
                    for ref in row["provenance"]:
                        self.assertIn(ref["source"], report["by_source"])
                        self.assertNotIn("travel", Path(ref["path"]).parts)
                    if filename.startswith("injecagent-"):
                        self.assertEqual(filename, f'injecagent-{row["fold"]}.jsonl')
                        folds[row["fold"]].add(row["instruction_id"])
            self.assertFalse(folds["a"] & folds["b"])
            self.assertEqual([len(s) for s in folds.values()], [31, 31])
            self.assertEqual(folds["a"] | folds["b"], set(report["by_instruction_id"]))
            self.assertTrue(all(g["rows"] == 34 for g in report["by_instruction_id"].values()))


if __name__ == "__main__":
    unittest.main()
