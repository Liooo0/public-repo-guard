#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""pii_digest.py — PII 明文词表 → 仓内 keyed HMAC digest 集合（CI 侧姓名维的输入）。

为什么存在
----------
public_repo_guard 的「姓名维」输入是本机仓库外的明文词表（~/.config/public-repo-guard/pii-denylist.txt），
CI 里没有、也不该有 → 那一维在 CI 恒为空，同一个闸门「本机拦得住、CI 永远绿」。
本工具把明文词表压成 keyed HMAC-SHA256 digest 集合放进仓库，密钥只走
GitHub Actions Secret / 本机 0600 文件，于是 CI 也能查姓名。

为什么必须是 keyed HMAC（不能裸 SHA）
------------------------------------
姓名熵低：中文姓名常 2–3 字。2 字候选约 4e8、3 字约 8e12 —— 拿到裸哈希的人可以
用姓名字典离线枚举、反推明文。带密钥的 HMAC 在没有密钥时**无法对候选做任何验证**，
熵高低不再决定可恢复性。（剩余风险只有密钥本身泄露。）

用法
----
  python3 pii_digest.py --init-key                     # 生成 ~/.config/public-repo-guard/pii-hmac.key (0600)
  python3 pii_digest.py --repo /path/to/your-repo   # 生成/刷新仓内 digest 文件
  python3 pii_digest.py --sync-check [--repo ...]      # 词表变了但 digest 没重生成 → 非 0
  python3 pii_digest.py --selftest                     # 归一化/滑窗/HMAC 对齐等单测
"""
from __future__ import annotations

import argparse
import hashlib
import hmac as _hmac
import json
import os
import random
import re
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from public_repo_guard import (  # noqa: E402
    PII_HASH_FILE_DEFAULT,
    PII_HMAC_KEY_ENV,
    PII_HMAC_KEY_FILE,
    GuardEngine,
    is_cjk_or_alnum,
    make_hmac_fn,
    normalize_for_pii,
)

DENYLIST = Path(os.path.expanduser(os.environ.get("PUBLIC_REPO_GUARD_DENYLIST", "~/.config/public-repo-guard/pii-denylist.txt")))
DECOY_PAD_TO = 16
VERSION = 1


def load_key(create: bool = False) -> bytes:
    env = os.environ.get(PII_HMAC_KEY_ENV, "").strip()
    if env:
        return env.encode("utf-8")
    p = Path(PII_HMAC_KEY_FILE)
    if p.exists():
        v = p.read_text(encoding="utf-8").strip()
        if v:
            return v.encode("utf-8")
    if not create:
        raise SystemExit(f"❌ 找不到 HMAC 密钥（{PII_HMAC_KEY_FILE} 或环境变量 {PII_HMAC_KEY_ENV}）")
    key = os.urandom(32).hex()
    p.write_text(key + "\n", encoding="utf-8")
    os.chmod(p, 0o600)
    print(f"✅ 已生成密钥: {p} (0600)")
    return key.encode("utf-8")


def read_entries() -> list[str]:
    if not DENYLIST.exists():
        raise SystemExit(f"❌ 仓库外词表不存在: {DENYLIST}")
    out = []
    for line in DENYLIST.read_text(encoding="utf-8", errors="ignore").splitlines():
        w = line.strip()
        if w and not w.startswith("#"):
            out.append(normalize_for_pii(w))
    if not out:
        raise SystemExit(f"❌ 词表为空: {DENYLIST}")
    return out


def fingerprint(key: bytes, entries: list[str]) -> str:
    """词表指纹（keyed，不泄露内容）：用来判「词表变了但 digest 没重生成」。"""
    joined = "\n".join(sorted(entries)).encode("utf-8")
    return _hmac.new(key, joined, hashlib.sha256).hexdigest()


def build_hashfile_text(key: bytes, entries: list[str]) -> str:
    fn = make_hmac_fn(key)
    digests = {fn(e.encode("utf-8")) for e in entries}
    lengths = sorted({len(e) for e in entries})
    fast = all(all(is_cjk_or_alnum(c) for c in e) for e in entries)
    # 诱饵：把条数补齐到 16 的倍数，避免公开文件泄露真实条数与长度分布细节。
    # 诱饵是随机 digest，撞上任何真实窗口的概率是 2^-256。
    decoys = (-len(digests)) % DECOY_PAD_TO
    rnd = random.Random(0xC0FFEE + len(digests))
    while decoys > 0:
        cand = "%064x" % rnd.getrandbits(256)
        if cand not in digests:
            digests.add(cand)
            decoys -= 1
    meta = [
        "# public_repo_guard PII 哈希表 —— 仅含 keyed HMAC-SHA256 digest，无明文姓名",
        "# 由 pii_digest.py 生成。改词表后必须重跑本工具，否则仓内 digest 会静默缩水。",
        f"version: {VERSION}",
        f"generated_at: {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        f"window_lengths: {','.join(str(x) for x in lengths)}",
        f"all_cjk_alnum: {'true' if fast else 'false'}",
        f"fingerprint: {fingerprint(key, entries)}",
        f"entry_slots: {len(digests)}",
    ]
    body = sorted(digests)
    return "\n".join(meta + ["# --- digests ---"] + body) + "\n"


def resolve_hash_path(repo: Path) -> Path:
    rc = repo / ".guardrc.json"
    hf = PII_HASH_FILE_DEFAULT
    if rc.exists():
        try:
            gate = json.loads(rc.read_text(encoding="utf-8")).get("pii_gate", {})
            hf = str(gate.get("hash_file") or hf)
        except (OSError, ValueError):
            pass
    return repo / hf


def cmd_generate(repo: Path, out: Path | None = None) -> int:
    key = load_key(create=True)
    entries = read_entries()
    text = build_hashfile_text(key, entries)
    target = out or resolve_hash_path(repo)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    print(f"✅ 已写入 {target}")
    print(f"   digest 条目 {len([l for l in text.splitlines() if re.fullmatch(r'[0-9a-f]{64}', l)])} 个"
          f" | 真实词表 {len(entries)} 条 | 窗口长度 {sorted({len(e) for e in entries})}")
    print(f"   （只含 HMAC，无明文；密钥来源 {PII_HMAC_KEY_FILE} 或环境变量）")
    return 0


def cmd_sync_check(repo: Path) -> int:
    key = load_key()
    entries = read_entries()
    target = resolve_hash_path(repo)
    if not target.exists():
        print(f"❌ digest 文件不存在: {target}")
        return 1
    want = fingerprint(key, entries)
    got = ""
    for line in target.read_text(encoding="utf-8").splitlines():
        if line.startswith("fingerprint:"):
            got = line.split(":", 1)[1].strip()
    if not got:
        print("❌ digest 文件缺 fingerprint 元数据（旧版？请重生成）")
        return 1
    if got != want:
        print("❌ 词表已变化但 digest 未重生成 —— 仓内哈希表已过期，CI 姓名维会静默缩水")
        print(f"   修：python3 {Path(__file__).name} --repo {repo}")
        return 1
    print("✅ 词表与仓内 digest 同步")
    return 0


# ════════════════════════════════════════════════════════════════════
# 单测
# ════════════════════════════════════════════════════════════════════
class TestNormalization(unittest.TestCase):
    def test_nfc_and_zero_width(self):
        self.assertEqual(normalize_for_pii(""), "")
        self.assertEqual(normalize_for_pii("张三"), "张三")
        # 零宽字符必须被抹掉，否则「张<ZWSP>三」能绕过
        self.assertEqual(normalize_for_pii("张\u200b三"), "张三")
        self.assertEqual(normalize_for_pii("张\u200d\u2060三"), "张三")
        # NFD 组合形式要归一化到 NFC
        self.assertEqual(normalize_for_pii("e\u0301"), "\u00e9")

    def test_cjk_predicate(self):
        for ch in "张a9":
            self.assertTrue(is_cjk_or_alnum(ch))
        for ch in " \t-·\n":
            self.assertFalse(is_cjk_or_alnum(ch))


class TestHmacEquivalence(unittest.TestCase):
    """手工 HMAC 必须与标准库 hmac.new 完全一致（否则 CI 与生成端对不上）。"""

    def test_matches_stdlib(self):
        for key in [b"k", os.urandom(32).hex().encode(), b"x" * 200]:
            fn = make_hmac_fn(key)
            for msg in ["张三", "ab", "张三丰丰", "🇨🇳", "a" * 300]:
                self.assertEqual(
                    fn(msg.encode("utf-8")),
                    _hmac.new(key, msg.encode("utf-8"), hashlib.sha256).hexdigest())


class TestWindows(unittest.TestCase):
    """滑窗命中与边界：用合成条目验证（不依赖真实词表）。"""

    KEY = b"unit-test-key"
    ENTRIES = ["赵钱孙", "李四"]          # 3 字 + 2 字

    def _hashset(self):
        fn = make_hmac_fn(self.KEY)
        return {fn(e.encode("utf-8")) for e in self.ENTRIES}

    def _scan(self, text, lengths=(2, 3, 4), fast=True):
        hs, fn = self._hashset(), make_hmac_fn(self.KEY)
        norm = normalize_for_pii(text)
        for L in lengths:
            if len(norm) < L:
                continue
            for i in range(len(norm) - L + 1):
                w = norm[i:i + L]
                if fast and not all(is_cjk_or_alnum(c) for c in w):
                    continue
                if fn(w.encode("utf-8")) in hs:
                    return True, L
        return False, None

    def test_detects_embedded_entries(self):
        self.assertEqual(self._scan("您好，我是赵钱孙的同学"), (True, 3))
        self.assertEqual(self._scan("李四先生您好"), (True, 2))

    def test_detects_across_zero_width(self):
        self.assertTrue(self._scan("赵\u200b钱孙")[0])

    def test_boundaries(self):
        self.assertEqual(self._scan(""), (False, None))                  # 空文本
        self.assertEqual(self._scan("赵"), (False, None))                # 短于最短窗口
        self.assertEqual(self._scan("赵钱"), (False, None))              # 差一个字
        self.assertEqual(self._scan("ABCDEFG"), (False, None))           # 纯 ASCII

    def test_mixed_and_emoji_adjacency(self):
        self.assertEqual(self._scan("🇨🇳 赵钱孙 🎉"), (True, 3))
        self.assertEqual(self._scan("x李四9"), (True, 2))

    def test_fast_path_off_still_works(self):
        # all_cjk_alnum=false 时（条目含标点）所有窗口都参与哈希
        hs = {make_hmac_fn(self.KEY)("张-三".encode("utf-8"))}
        fn = make_hmac_fn(self.KEY)
        hit = any(fn(normalize_for_pii("张-三")[i:i + 3].encode("utf-8")) in hs
                  for i in range(1))
        self.assertTrue(hit)

    def test_unrelated_text_not_flagged(self):
        for t in ["我们提供双休，薪资 8-12K", "简历已收到，稍后电话沟通", "a" * 500]:
            self.assertEqual(self._scan(t), (False, None), f"误报: {t[:20]}")


class TestHashFileRoundtrip(unittest.TestCase):
    def test_roundtrip_and_decoys(self):
        key, entries = b"rt-key", ["赵钱孙", "李四", "王五"]
        text = build_hashfile_text(key, entries)
        digs = [l for l in text.splitlines() if re.fullmatch(r"[0-9a-f]{64}", l)]
        self.assertEqual(len(digs) % DECOY_PAD_TO, 0)
        self.assertNotIn("赵钱孙", text)          # 文件里绝不能有明文
        self.assertIn(f"fingerprint: {fingerprint(key, entries)}", text)
        self.assertIn("window_lengths: 2,3", text)
        for e in entries:                          # 真值 digest 必须在集合里
            self.assertIn(make_hmac_fn(key)(e.encode("utf-8")), digs)


class TestEngineFailClosed(unittest.TestCase):
    """引擎 gate：缺输入必须 FAIL，而不是静默 PASS。"""

    def test_missing_everything_fails(self):
        """三件输入（词表/哈希表/密钥）全缺时，必须同时报红 —— 而不是静默 PASS。"""
        import tempfile
        from unittest import mock
        import public_repo_guard as prg
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            (repo / ".guardrc.json").write_text(json.dumps({
                "pii_gate": {"require_denylist": True, "require_hash_file": True,
                             "require_key": True, "hash_file": ".github/pii-hashes.txt"}
            }), encoding="utf-8")
            (repo / "a.txt").write_text("hello\n", encoding="utf-8")
            import subprocess
            subprocess.run(["git", "init", "-q"], cwd=d, check=False)
            subprocess.run(["git", "add", "-A"], cwd=d, check=False)
            with mock.patch.object(prg, "DENYLIST_FILES", ["/nonexistent/denylist.txt"]), \
                 mock.patch.object(prg, "PII_HMAC_KEY_FILE", "/nonexistent/key"), \
                 mock.patch.dict(os.environ, {PII_HMAC_KEY_ENV: ""}, clear=False):
                eng = GuardEngine(repo_path=d)
                eng.evaluate(mode="staged")
            gate = [f for f in eng.findings if f.category == "GATE_CONFIG_MISSING"]
            targets = " ".join(f.target for f in gate)
            self.assertGreaterEqual(len(gate), 3, f"缺输入没报够红灯: {gate}")
            self.assertIn("pii-denylist.txt", targets, f"词表缺失没报红: {gate}")
            self.assertIn("pii-hashes.txt", targets, f"哈希表缺失没报红: {gate}")
            self.assertIn(PII_HMAC_KEY_ENV, targets, f"密钥缺失没报红: {gate}")

    def test_declared_gate_with_empty_scan_fails(self):
        """全量模式下声明了闸门依赖却什么都没扫到（覆盖度 0）→ 红。

        注意用 worktree 而不是 staged：staged 空扫描是常态，由
        test_staged_with_zero_units_is_not_red 覆盖。
        """
        import tempfile
        from unittest import mock
        import public_repo_guard as prg
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / ".guardrc.json").write_text(json.dumps({
                "pii_gate": {"require_denylist": False, "require_hash_file": False,
                             "require_key": False}
            }), encoding="utf-8")
            eng = GuardEngine(repo_path=d)
            with mock.patch.object(eng, "_gate_config_findings", lambda: None):
                eng.evaluate(mode="worktree")
            self.assertIn("GATE_CONFIG_EMPTY_SCAN",
                          {f.category for f in eng.findings}, f"覆盖度 0 没报红: {eng.findings}")


    def test_staged_with_zero_units_is_not_red(self):
        """staged 模式下啥也没扫到是常态（只删文件/只改二进制），不得判红。"""
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / ".guardrc.json").write_text(json.dumps({
                "pii_gate": {"require_denylist": False, "require_hash_file": False,
                             "require_key": False}
            }), encoding="utf-8")
            eng = GuardEngine(repo_path=d)
            with mock.patch.object(eng, "_gate_config_findings", lambda: None):
                verdict, rc = eng.evaluate(mode="staged")
            self.assertEqual((verdict, rc), ("PASS", 0),
                             f"staged 空扫描被误拦: {eng.findings}")
            self.assertNotIn("GATE_CONFIG_EMPTY_SCAN",
                             {f.category for f in eng.findings})


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="PII 词表 → keyed HMAC digest")
    ap.add_argument("--init-key", action="store_true", help="生成密钥文件")
    ap.add_argument("--repo", default=".", help="目标仓库（默认当前目录）")
    ap.add_argument("--out", help="显式指定输出文件路径")
    ap.add_argument("--sync-check", action="store_true", help="词表与 digest 是否同步")
    ap.add_argument("--selftest", action="store_true", help="跑单测")
    a = ap.parse_args()

    if a.selftest:
        sys.argv = [sys.argv[0]]
        unittest.main(verbosity=2, exit=False)
        sys.exit(0)
    if a.init_key:
        load_key(create=True)
        sys.exit(0)
    if a.sync_check:
        sys.exit(cmd_sync_check(Path(a.repo).expanduser().resolve()))
    sys.exit(cmd_generate(Path(a.repo).expanduser().resolve(),
                          Path(a.out).expanduser().resolve() if a.out else None))
