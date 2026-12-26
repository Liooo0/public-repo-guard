"""Offline unit tests for public_repo_guard L1/L2/L3 defense layers and wording guardrail."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import public_repo_guard as guard  # noqa: E402


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)


def _init_repo(tmp: Path) -> Path:
    _git(tmp, "init", "-b", "main")
    _git(tmp, "config", "user.name", "tester")
    _git(tmp, "config", "user.email", "tester@users.noreply.github.com")
    return tmp


class TestPublicRepoGuard(unittest.TestCase):
    def test_l1_blocks_denied_classes_and_allows_templates(self):
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            (repo / ".env").write_text("API_KEY=secret\n", encoding="utf-8")
            (repo / ".env.example").write_text("API_KEY=your-key\n", encoding="utf-8")
            (repo / "app.db").write_bytes(b"sqlite")

            eng = guard.GuardEngine(repo)
            eng.scan_worktree()
            targets = {f.target for f in eng.findings}
            self.assertIn(".env", targets)
            self.assertIn("app.db", targets)
            self.assertNotIn(".env.example", targets)

    def test_l2_blocks_real_patterns_and_allows_synthetic_placeholders(self):
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            # Synthetic placeholders should pass cleanly
            (repo / "clean.py").write_text(
                'PHONE = "13800000000"\n'
                'EMAIL = "demo@example.com"\n'
                'TOKEN = "sk-test-placeholder"\n'
                'HOME_DIR = "/Users/<user>/project"\n',
                encoding="utf-8",
            )
            eng_clean = guard.GuardEngine(repo)
            eng_clean.scan_worktree()
            self.assertEqual(len(eng_clean.findings), 0, eng_clean.findings)

            # Real-looking secrets / paths must be flagged
            (repo / "leaky.py").write_text(
                'KEY = "ghp_' + 'A' * 30 + '"\n'
                'DIR = "' + '/' + 'Users/alice/private-docs"\n',
                encoding="utf-8",
            )
            eng_bad = guard.GuardEngine(repo)
            eng_bad.scan_worktree()
            cats = {f.category for f in eng_bad.findings}
            self.assertTrue(any("SECRET" in c or "secret" in c.lower() for c in cats), cats)
            self.assertTrue(any("PATH" in c or "path" in c.lower() for c in cats), cats)

    def test_l3_history_catches_added_then_deleted_secret(self):
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            secret_file = repo / "leaked.py"
            secret_file.write_text('TOKEN = "sk-' + 'Z' * 32 + '"\n', encoding="utf-8")
            _git(repo, "add", "leaked.py")
            _git(repo, "commit", "-m", "add secret accidentally")

            secret_file.unlink()
            (repo / "safe.py").write_text("x = 1\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-m", "delete secret from tip")

            # Tip is clean, but --mode=history MUST catch the historical commit!
            proc_head = subprocess.run(
                [sys.executable, str(ROOT / "public_repo_guard.py"), "--mode=head", "--path", str(repo), "--json"],
                capture_output=True, text=True,
            )
            self.assertEqual(proc_head.returncode, 0, proc_head.stdout + proc_head.stderr)

            proc_hist = subprocess.run(
                [sys.executable, str(ROOT / "public_repo_guard.py"), "--mode=history", "--path", str(repo), "--json"],
                capture_output=True, text=True,
            )
            self.assertNotEqual(proc_hist.returncode, 0)
            report = json.loads(proc_hist.stdout)
            self.assertEqual(report["verdict"], guard.STATUS_FAIL)
            self.assertTrue(any(f["layer"] == "L3_HISTORY" for f in report["findings"]))

    def test_wording_guardrail_forbids_absolute_safety_claims(self):
        with tempfile.TemporaryDirectory() as td:
            repo = _init_repo(Path(td))
            (repo / "hello.py").write_text("print('hi')\n", encoding="utf-8")
            _git(repo, "add", "hello.py")
            _git(repo, "commit", "-m", "init")
            proc = subprocess.run(
                [sys.executable, str(ROOT / "public_repo_guard.py"), "--mode=head", "--path", str(repo), "--md"],
                capture_output=True, text=True,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertIn("**门禁判定**：**PASS**", proc.stdout)
            self.assertIn("No finding detected", proc.stdout)
            # Wording guardrail must be actively enforced on non-disclaimer lines
            body_lines = [l for l in proc.stdout.splitlines() if "措辞防护声明" not in l]
            body = "\n".join(body_lines)
            for forbidden in guard.FORBIDDEN_WORDS:
                self.assertNotIn(forbidden, body)


if __name__ == "__main__":
    unittest.main()
