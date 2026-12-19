import ast
import hashlib
import json
from pathlib import Path
import unittest

from threadpool_inspector_v09.summary_model import summarize_object_rows
from threadpool_inspector_v09.tools.validate_release_extension_closure import (
    validate as validate_extension,
    validate_distribution,
)


HERE = Path(__file__).resolve()
ROOT = HERE.parents[1]
if not (ROOT / "volatility3_plugins" / "threadpool.py").is_file():
    ROOT = HERE.parents[2]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ReleaseSmokeTests(unittest.TestCase):
    def test_public_directory_contains_exact_facade(self):
        public = ROOT / "volatility3_plugins"
        files = {path.name for path in public.iterdir() if path.is_file()}
        self.assertEqual(files, {"__init__.py", "threadpool.py"})
        tree = ast.parse((public / "threadpool.py").read_text(encoding="utf-8"))
        classes = {node.name for node in tree.body if isinstance(node, ast.ClassDef)}
        self.assertEqual(
            classes,
            {"Objects", "Integrity", "Graph", "CallbackFlow", "ProfileInfo", "Summary"},
        )

    def test_frozen_runtime_dependency_hashes(self):
        distribution = ROOT / "evidence" / "runtime-closure-v1.json"
        if distribution.is_file():
            document = json.loads(distribution.read_text(encoding="utf-8"))
            records = document["files"]
        else:
            plan_path = (
                ROOT
                / "threadpool_inspector_v09"
                / "evidence"
                / "global-v0110-nine-profile-registration"
                / "replay-plan-v19.json"
            )
            document = json.loads(plan_path.read_text(encoding="utf-8"))
            records = document["runtime_dependencies"]
        self.assertEqual(len(records), 123)
        for name, record in records.items():
            with self.subTest(path=name):
                target = ROOT / record["path"]
                self.assertEqual(target.stat().st_size, record["size"])
                self.assertEqual(sha256(target), record["sha256"])

    def test_public_extension_closure(self):
        distribution = ROOT / "evidence" / "release-extension-closure-v1.json"
        if distribution.is_file():
            result = validate_distribution(ROOT, distribution)
            self.assertEqual(result["status"], "PUBLIC_DISTRIBUTION_CLOSURE_PASS")
        else:
            manifest = (
                ROOT
                / "threadpool_inspector_v09"
                / "evidence"
                / "release-v1-facade"
                / "release-extension-closure-v1.json"
            )
            result = validate_extension(ROOT, manifest)
            self.assertEqual(result["status"], "PUBLIC_EXTENSION_CLOSURE_PASS")

    def test_summary_rejects_integer_look_alikes_and_streams(self):
        for value in (True, 7.0, "7", None):
            row = {
                "PID": value,
                "ObjectType": "Work",
                "RiskScore": 10,
                "RiskLevel": "Low",
                "RiskReasons": "none",
            }
            with self.subTest(value=value), self.assertRaises(ValueError):
                summarize_object_rows([row], 1)

        rows = (
            {
                "PID": pid,
                "ObjectType": "Work",
                "RiskScore": 10,
                "RiskLevel": "Low",
                "RiskReasons": "none",
            }
            for pid in (3, 5)
        )
        result = summarize_object_rows(rows, 2)
        self.assertEqual((result.objects, result.processes_with_objects), (2, 2))


if __name__ == "__main__":
    unittest.main()
