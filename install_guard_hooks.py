#!/usr/bin/env python3
"""给所有登记仓库装 public-repo-guard 的 pre-commit 钩子，并逐个真跑拦截测试。

设计原则：
  · 只装 PII 内容门（scripts/public_repo_guard.py）—— 各仓库自身的业务防护闸是仓库专属的，不往别的仓库搬。
  · 已存在 .githooks/pre-commit 的仓库 **不覆盖**（避免踩掉各仓库自己的钩子）。
  · 每个仓库都做一次真拦截测试：造一个含「泄漏特征」的临时文件 → git add → 必须被拦下。
    测试文件用**绝对路径**当触发特征（官方建议里就属于要拦的 L2 类），不写任何真实 PII。
  · 测试后无论成败都清理（restore --staged + 删文件）。

用法：python3 install_guard_hooks.py [--dry-run]
"""
import os
import subprocess
import sys

REPOS_TXT = os.path.expanduser(os.environ.get("PUBLIC_REPO_GUARD_REPOS", "~/.config/public-repo-guard/repos.txt"))
HOOK = """#!/bin/sh
# public-repo-guard 内容门（由 guard_sync.sh 统一下发，勿在仓库内直接改）
cd "$(git rev-parse --show-toplevel)" || exit 1
if [ -f scripts/public_repo_guard.py ]; then
  PYTHONPATH="" /usr/bin/python3 scripts/public_repo_guard.py || exit 1
fi
"""
SMOKE_NAME = "guard_smoketest_PLEASE_IGNORE.py"
SMOKE_BODY = "# 泄漏特征探针：绝对路径（属 L2 要拦的类别）\nP = \"" + "/" + "Users/alice/guard-smoketest-probe/do-not-commit\"\n"


def sh(args, cwd):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True)


def main():
    dry = "--dry-run" in sys.argv
    repos = [x.strip() for x in open(REPOS_TXT, encoding="utf-8") if x.strip()]
    inst, skipped, ok, fail = [], [], [], []
    for repo in repos:
        if not os.path.isdir(os.path.join(repo, ".git")):
            skipped.append((repo, "非 git 仓库"))
            continue
        name = os.path.basename(repo)
        hook_path = os.path.join(repo, ".githooks", "pre-commit")
        if not os.path.exists(hook_path):
            if not dry:
                os.makedirs(os.path.dirname(hook_path), exist_ok=True)
                with open(hook_path, "w", encoding="utf-8") as f:
                    f.write(HOOK)
                os.chmod(hook_path, 0o755)
                sh(["git", "config", "core.hooksPath", ".githooks"], repo)
            inst.append(name)
        else:
            sh(["git", "config", "core.hooksPath", ".githooks"], repo) if not dry else None
            skipped.append((name, "已有钩子，不覆盖"))

        if dry:
            continue
        # ── 真拦截测试 ──
        p = os.path.join(repo, SMOKE_NAME)
        try:
            with open(p, "w", encoding="utf-8") as f:
                f.write(SMOKE_BODY)
            sh(["git", "add", SMOKE_NAME], repo)
            r = sh(["git", "commit", "-m", "guard smoke test (never intended to land)"], repo)
            blocked = r.returncode != 0
            # 兜底：万一真提交进去了，立刻软回退
            if not blocked:
                sh(["git", "reset", "--soft", "HEAD~1"], repo)
            (ok if blocked else fail).append(name)
        except Exception as e:                      # noqa: BLE001
            fail.append(f"{name}({e})")
        finally:
            sh(["git", "restore", "--staged", SMOKE_NAME], repo)
            sh(["git", "checkout", "--", SMOKE_NAME], repo)   # 清掉可能的提交残留
            try:
                os.remove(p)
            except OSError:
                pass

    print(f"新装钩子 {len(inst)} 个: " + (", ".join(inst) if inst else "—"))
    print(f"跳过 {len(skipped)} 个: " + (", ".join(f"{n}({r})" for n, r in skipped) if skipped else "—"))
    if not dry:
        print(f"拦截测试通过 {len(ok)} 个: " + (", ".join(ok) if ok else "—"))
        if fail:
            print(f"❌ 拦截测试失败 {len(fail)} 个: " + ", ".join(fail))
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
