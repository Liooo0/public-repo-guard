# public-repo-guard

[![CI](https://github.com/Liooo0/public-repo-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Liooo0/public-repo-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero%20(stdlib%20only)-brightgreen.svg)](#)

**Six-layer pre-release security & privacy gate for public Git repositories — with keyed HMAC-SHA256 sliding-window PII detection in CI, full Git history auditing, EXIF GPS/serial checks, and multi-repo drift sync. Zero external dependencies.**

面向公开 Git 仓库的六层发布前防泄露安全门禁系统（纯 Python 标准库、零依赖）：覆盖暂存区、工作树、**全量 Git 历史对象**、提交身份、图片/视频 EXIF 元数据与远端暴露面，并用 **Keyed HMAC-SHA256 滑窗哈希表** 解决「CI 里不放明文私密词表却照样拦截真实姓名」的难题。

## Six-Layer Defense Architecture

| Layer | Scope | What It Catches |
| :---: | :--- | :--- |
| **L1** | File Class Gate | `.env`, `.db`/`.sqlite`, `.bak`/backups, `logs/`, exports/receipts, private keys (`id_rsa`, `.pem`), runtime caches (allows `.example`/`.template`/`.sample`) |
| **L2** | Content Gate | API keys (`sk-`, `ghp_`, `AKIA`, DB URIs, private key blocks), phones, national IDs, private emails, local paths (`/Users/<user>`, `/home/<user>`), plus **Keyed HMAC-SHA256 PII denylist** |
| **L3** | Full History Gate | Deleted files still readable by commit SHA across all commits & blobs (`git log --all` + optional `gitleaks` integration) |
| **L4** | Author Identity Gate | Non-noreply personal emails, real names, or local hostnames in commit author/committer metadata |
| **L5** | Media Metadata Gate | EXIF GPS coordinates and camera/lens hardware serial numbers in committed images/videos (via `exiftool` if installed) |
| **L6** | Remote Surface Gate | Read-only audit of exposed remote refs / PR refs |

### Key Design Highlights

1. **Keyed HMAC-SHA256 PII Digest (`pii_digest.py`)**
   - Plaintext PII denylists cannot be committed to public repos, and raw SHA-256 of low-entropy names (e.g. 2–3 CJK characters) can be brute-forced offline.
   - `pii_digest.py` compiles an out-of-repo denylist into a keyed HMAC-SHA256 digest file padded with random decoys (to multiples of 16) + a keyed fingerprint for drift detection. CI loads the HMAC key from a GitHub Actions Secret and fails closed if missing or stale.
2. **Wording Guardrail**
   - Strictly forbids outputting false absolutes ("100% safe", "zero risk"). Every report emits only `PASS` / `PASS WITH NOTES` / `REVIEW REQUIRED` / `FAIL`, explicitly separating *"no finding detected"* from *"proven absent"*.
3. **Exit Code Contract**
   - `0`: `PASS` / `PASS WITH NOTES`
   - `1`: `FAIL` (high-severity leak — block commit/push)
   - `2`: `REVIEW REQUIRED` (medium/advisory items requiring human sign-off)
4. **Single-Source Multi-Repo Sync (`guard_sync.sh` & `install_guard_hooks.py`)**
   - Prevents rule divergence across repositories via SHA-256 drift checks and runs a live smoke test when installing `.githooks/pre-commit`.

## Quick Start

```bash
git clone https://github.com/Liooo0/public-repo-guard.git
cd public-repo-guard

# Scan staged changes (ideal for pre-commit hook)
python3 public_repo_guard.py --mode=staged --path /path/to/repo

# Full pre-release gate (worktree + full git history + author + media + remote)
python3 public_repo_guard.py --mode=release --path /path/to/repo

# Machine-readable JSON or Markdown report
python3 public_repo_guard.py --mode=full --path /path/to/repo --json
python3 public_repo_guard.py --mode=full --path /path/to/repo --md
```

### Optional: Keyed HMAC PII Gate for CI

```bash
# 1. Generate local 0600 HMAC key (store the same key in GitHub Actions Secret)
python3 pii_digest.py --init-key

# 2. Put private names/terms (one per line) in ~/.config/public-repo-guard/pii-denylist.txt
# 3. Compile safe HMAC digest file inside your repo (zero plaintext!)
python3 pii_digest.py --repo /path/to/your-repo

# 4. Verify denylist <-> digest sync
python3 pii_digest.py --sync-check --repo /path/to/your-repo
```

See [PUBLIC_RELEASE_CHECKLIST.md](PUBLIC_RELEASE_CHECKLIST.md) for the full 7-step release SOP.

## Testing

```bash
python3 pii_digest.py --selftest
python3 -m unittest discover -s tests -v
```

## License

[MIT](LICENSE)
