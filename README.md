# gitforensics 🔍🔒

**Git Commit Forensics for Supply Chain Security** — Detect suspicious patterns in git history that indicate compromise.

Analyzes commit metadata, contributor patterns, and code diffs to flag supply chain attack indicators: timestamp manipulation, ghost contributors, maintainer handoffs, obfuscated payloads, and more.

Zero dependencies. Pure Python. Works on any git repo.

## Why?

Supply chain attacks through git repositories are escalating:
- **270-commit malware campaign** (Jan 2026) — attacker created a typosquatting account, copied exact branding, and made 270+ commits to appear legitimate before inserting malicious code
- **xz utils backdoor** (2024) — multi-year social engineering to become a trusted maintainer, then inserting a backdoor
- **event-stream** (2018) — maintainer handoff to an attacker who added cryptocurrency-stealing code

These attacks share patterns: unusual contributor behavior, timestamp anomalies, suspicious code additions, and changes to build/CI infrastructure. gitforensics detects these patterns automatically.

## Install

```bash
# Just download it
curl -O https://raw.githubusercontent.com/kriskimmerle/gitforensics/main/gitforensics.py
chmod +x gitforensics.py

# Or clone
git clone https://github.com/kriskimmerle/gitforensics.git

# Or pip install
pip install gitforensics
```

**Requirements:** Python 3.9+, git

## Usage

```bash
# Analyze current repo
python gitforensics.py

# Analyze specific repo
python gitforensics.py /path/to/repo

# Last 90 days only
python gitforensics.py --since 90d

# Only HIGH and CRITICAL findings
python gitforensics.py --severity HIGH

# Skip diff scanning (faster for large repos)
python gitforensics.py --no-diffs

# JSON output
python gitforensics.py --json

# CI mode: fail on HIGH or CRITICAL findings
python gitforensics.py --check

# Top 10 most severe findings
python gitforensics.py --top 10
```

## Detection Rules

| Rule | Severity | What It Detects |
|------|----------|-----------------|
| **GF01** | HIGH/MED | **Timestamp manipulation** — author date differs from committer date by >1h. Backdated commits appear older than they are. |
| **GF02** | HIGH/MED | **Ghost contributors** — authors who make 1-2 commits with large changes (200+ lines), especially touching sensitive files. |
| **GF03** | MEDIUM | **Commit volume anomaly** — sudden spike (5× median) from a single author. May indicate automated bulk commits to bury malicious changes. |
| **GF04** | LOW | **Sensitive file changes** — modifications to CI/CD configs, build scripts, Dockerfiles, install scripts, .env files. |
| **GF05** | MEDIUM | **Identity mismatch** — author ≠ committer (excluding bots/CI). May indicate impersonation or suspicious cherry-picks. |
| **GF06** | HIGH/MED | **Malicious code patterns** — eval(), exec(), shell=True, os.system(), base64 decode, raw sockets, env var access, reverse shell indicators in added lines. |
| **GF07** | HIGH | **Code obfuscation** — long base64 strings, unicode escapes, chr() concatenation, marshal/pickle deserialization, compressed payloads. |
| **GF08** | MEDIUM | **Large code injection** — commits with high insertion-to-deletion ratio (>20:1 with 1000+ lines). Possible payload drop. |
| **GF09** | HIGH/LOW | **Suspicious email domains** — disposable email providers (guerrillamail, tempmail, etc.) or invalid email formats. |
| **GF10** | HIGH | **Force push** — detected via reflog. History rewriting can hide malicious changes. |
| **GF11** | MEDIUM | **Maintainer handoff** — new contributor becomes dominant (>30% of recent commits) but has minimal older history. The xz-style pattern. |

## Example Output

```
═══════════════════════════════════════════════════════════════════════════
  🔍 Git Forensics Report
  Commits: 847  Authors: 23  Findings: 12
═══════════════════════════════════════════════════════════════════════════

  🟠 HIGH     [GF07] Obfuscation detected: long base64 string
     @ a3f2b1c8 by new-contributor
      Found 3 instance(s) of 'long base64 string' in commit.
      Subject: "refactor: optimize build configuration"

  🟠 HIGH     [GF02] Ghost contributor — few commits, large changes
     @ a3f2b1c8 by new-contributor
      'new-contributor' <anon@tempmail.com> made only 2 commit(s)
      but changed 847 lines. Touched sensitive files: setup.py

  🟡 MEDIUM   [GF11] Potential maintainer handoff
     by suspicious-dev
      'suspicious-dev' authored 45% of recent commits (28) but only
      2% of older history (3). New dominant contributor may warrant
      review (cf. xz-style attacks).

  ───────────────────────────────────────────────────────────────────────

  Summary:
    HIGH    : 4
    MEDIUM  : 6
    LOW     : 2

  ⚠ Multiple HIGH findings — review recommended.
```

## CI Integration

```yaml
# GitHub Actions
- name: Git forensics check
  run: python gitforensics.py --check --since 30d --no-diffs
```

Exit codes:
- `0` — No HIGH or CRITICAL findings
- `1` — HIGH/CRITICAL findings found (or error)

## Performance

- **With diff scanning** (`default`): ~1-2 min for repos with 1000+ commits (samples last 100)
- **Without diffs** (`--no-diffs`): seconds even on large repos
- **With --since**: limits git log window for faster results

## Real-World Scenarios

### Detecting a 270-Commit Spam Attack
```bash
gitforensics --since 90d
# GF02: Ghost contributor with large changes
# GF03: Commit volume anomaly (234 commits in one week)
# GF09: Disposable email detected
```

### Catching an xz-Style Maintainer Takeover
```bash
gitforensics --since 1y
# GF11: New contributor now authors 60% of recent commits
# GF04: Sensitive file changes (Makefile, .github/workflows/)
# GF01: Timestamps don't match (commits appear backdated)
```

### Pre-Merge PR Review
```bash
git fetch origin pull/123/head:pr-123
git checkout pr-123
gitforensics --since 30d --check
# GF06: eval() found in added lines
# GF07: base64-encoded string in diff
# Exit code 1 → block merge
```

## Limitations

- **False positives**: Squash merges naturally create timestamp differences (GF01). Security tools (like our own skillsafe) will trigger GF06/GF07 because they contain patterns they detect.
- **Sampling**: Diff scanning samples the 100 most recent commits. Use `--since` to focus on the relevant window.
- **Not a replacement**: This is a forensic screening tool. Findings should be investigated, not blindly acted upon.

## The Research

- [Anomalicious: Automated Detection of Anomalous Commits](https://patricegodefroid.github.io/public_psfiles/icse2021.pdf) — ICSE 2021
- [Backstabber's Knife Collection](https://arxiv.org/abs/2005.09535) — Taxonomy of supply chain attacks
- [A Look In the Mirror: Attacks on Open Source Ecosystems](https://dl.acm.org/doi/10.1145/3607199.3607217) — ACM 2023
- [ReversingLabs 2026 Supply Chain Report](https://www.globenewswire.com/news-release/2026/01/27/3226752/0/en/) — 73% increase in malicious packages

## License

MIT
