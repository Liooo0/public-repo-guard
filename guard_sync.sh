#!/usr/bin/env bash
# guard_sync.sh — public_repo_guard 的单一权威源同步 / 漂移检查
#
# 为什么需要它：闸门的价值在于「所有项目用同一套 Rule Engine」。
# 一旦每个仓库各改各的副本，判定逻辑就会分叉（实测已发生过一次：--history 分支
# 自写正则 → 合成值白名单在其中失效 → 历史审计永远失败）。
#
# 规则：
#   · 只改权威源 public_repo_guard.py，**永不直接改某个仓库的副本**
#   · 改完跑 guard_sync.sh push  分发到所有登记仓库
#   · 定期/提交前跑 guard_sync.sh check 看有没有仓库的副本漂移了
#
# 用法:
#   guard_sync.sh check        # 对比各仓库副本与权威源的 sha256
#   guard_sync.sh push         # 把权威源分发到各仓库（覆盖副本）
#   guard_sync.sh add <路径>   # 登记一个仓库
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CANONICAL="${PUBLIC_REPO_GUARD_CANONICAL:-$SCRIPT_DIR/public_repo_guard.py}"
REGISTRY="${PUBLIC_REPO_GUARD_REPOS:-$HOME/.config/public-repo-guard/repos.txt}"
REL="scripts/public_repo_guard.py"

[ -f "$REGISTRY" ] || : > "$REGISTRY"
[ -f "$CANONICAL" ] || { echo "❌ 权威源不存在: $CANONICAL"; exit 1; }

sha() { [ -f "$1" ] && shasum -a 256 "$1" | awk '{print $1}' || echo "MISSING"; }
CANON_SHA="$(sha "$CANONICAL")"

cmd="${1:-check}"

case "$cmd" in
  add)
    repo="${2:?用法: guard_sync.sh add <仓库路径>}"
    grep -qxF "$repo" "$REGISTRY" || echo "$repo" >> "$REGISTRY"
    echo "已登记: $repo"
    ;;
  check)
    echo "权威源 sha256: ${CANON_SHA:0:12}  ($CANONICAL)"
    drift=0
    while IFS= read -r repo; do
      [ -z "$repo" ] && continue
      f="$repo/$REL"
      s="$(sha "$f")"
      if [ "$s" = "$CANON_SHA" ]; then
        echo "  ✅ $(basename "$repo")  一致"
      else
        echo "  ⚠️  $(basename "$repo")  漂移（副本 ${s:0:12}）→ 跑 guard_sync.sh push"
        drift=1
      fi
    done < "$REGISTRY"
    exit $drift
    ;;
  push)
    while IFS= read -r repo; do
      [ -z "$repo" ] && continue
      mkdir -p "$repo/scripts"
      cp "$CANONICAL" "$repo/$REL"
      echo "  → $repo/$REL  已同步"
    done < "$REGISTRY"
    echo "完成。各仓库需自行提交。"
    ;;
  *) echo "用法: guard_sync.sh [check|push|add <仓库路径>]"; exit 2;;
esac
