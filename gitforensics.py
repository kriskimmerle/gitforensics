#!/usr/bin/env python3
"""gitforensics - Git Commit Forensics for Supply Chain Security.

Zero-dependency tool that analyzes git history for suspicious patterns
indicating supply chain compromise, backdoor insertion, or contributor
impersonation.

Inspired by real attacks:
- 270-commit sustained malware campaign (3D printing repo, Jan 2026)
- xz utils backdoor (2024) — multi-year social engineering + code injection
- event-stream (2018) — maintainer handoff + malicious code

Usage:
    gitforensics                      # scan current repo
    gitforensics /path/to/repo        # scan specific repo
    gitforensics --since 90d          # only last 90 days
    gitforensics --json               # JSON output
    gitforensics --check              # CI mode (exit 1 on HIGH/CRITICAL)
"""

from __future__ import annotations

import argparse
import ast
import json
import math
import os
import re
import subprocess
import sys
import textwrap
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


# ── Terminal Colors ──────────────────────────────────────────────────────────

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
YELLOW = "\033[33m"
GREEN = "\033[32m"
CYAN = "\033[36m"
MAGENTA = "\033[35m"
BRIGHT_RED = "\033[31;1m"
BRIGHT_GREEN = "\033[32;1m"
BRIGHT_YELLOW = "\033[33;1m"


# ── Data Models ──────────────────────────────────────────────────────────────

@dataclass
class Finding:
    rule: str        # e.g. "GF01"
    severity: str    # CRITICAL, HIGH, MEDIUM, LOW, INFO
    title: str
    detail: str
    commit: str = ""  # short SHA
    author: str = ""
    file: str = ""
    line: str = ""


@dataclass
class CommitInfo:
    sha: str
    author_name: str
    author_email: str
    author_date: str       # ISO format
    committer_name: str
    committer_email: str
    committer_date: str    # ISO format
    subject: str
    files_changed: list[str] = field(default_factory=list)
    insertions: int = 0
    deletions: int = 0


# ── Git Helpers ──────────────────────────────────────────────────────────────

def _run_git(args: list[str], cwd: str, timeout: int = 120) -> str:
    try:
        result = subprocess.run(
            ["git"] + args,
            capture_output=True, text=True, cwd=cwd,
            timeout=timeout
        )
        return result.stdout.strip()
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return ""


def _parse_since(since: str) -> str | None:
    if not since:
        return None
    m = re.match(r'^(\d+)([dDwWmMyY])$', since)
    if m:
        num, unit = int(m.group(1)), m.group(2).lower()
        mapping = {'d': 'days', 'w': 'weeks', 'm': 'months', 'y': 'years'}
        return f"--since={num} {mapping.get(unit, 'days')} ago"
    return f"--since={since}"


def _get_commits(repo_path: str, since: str | None = None) -> list[CommitInfo]:
    """Parse git log into structured commit objects."""
    # Use a custom format with delimiters
    sep = "---GF_SEP---"
    fmt = f"%H{sep}%an{sep}%ae{sep}%aI{sep}%cn{sep}%ce{sep}%cI{sep}%s"
    git_args = ["log", f"--pretty=format:{fmt}", "--numstat"]
    if since:
        git_args.append(since)

    output = _run_git(git_args, repo_path)
    if not output:
        return []

    commits: list[CommitInfo] = []
    current: CommitInfo | None = None

    for line in output.split("\n"):
        if sep in line:
            if current:
                commits.append(current)
            parts = line.split(sep)
            if len(parts) >= 8:
                current = CommitInfo(
                    sha=parts[0][:12],
                    author_name=parts[1],
                    author_email=parts[2],
                    author_date=parts[3],
                    committer_name=parts[4],
                    committer_email=parts[5],
                    committer_date=parts[6],
                    subject=parts[7],
                )
        elif current and line.strip():
            parts = line.split("\t")
            if len(parts) == 3:
                try:
                    a, d = int(parts[0]) if parts[0] != "-" else 0, int(parts[1]) if parts[1] != "-" else 0
                    current.insertions += a
                    current.deletions += d
                    current.files_changed.append(parts[2])
                except ValueError:
                    pass

    if current:
        commits.append(current)
    return commits


# ── Detection Rules ──────────────────────────────────────────────────────────

# Sensitive files that should trigger extra scrutiny when modified
SENSITIVE_FILES = {
    "setup.py", "setup.cfg", "pyproject.toml", "Makefile",
    "Dockerfile", "docker-compose.yml", "docker-compose.yaml",
    ".github/workflows/", ".gitlab-ci.yml", ".travis.yml",
    "Jenkinsfile", ".circleci/", "bitbucket-pipelines.yml",
    "package.json", "Cargo.toml", "Gemfile", "go.mod",
    ".pre-commit-config.yaml", ".husky/", ".git-hooks/",
    "install.sh", "postinstall", "preinstall",
    ".bashrc", ".zshrc", ".profile", ".env",
}

# Patterns in diffs that suggest malicious intent
MALICIOUS_DIFF_PATTERNS = [
    (r'eval\s*\(', "eval() call"),
    (r'exec\s*\(', "exec() call"),
    (r'subprocess\.(?:call|run|Popen)\s*\(.*shell\s*=\s*True', "shell=True subprocess"),
    (r'os\.system\s*\(', "os.system() call"),
    (r'__import__\s*\(', "dynamic import"),
    (r'compile\s*\(.*exec', "compile+exec"),
    (r'base64\.(?:b64decode|decodebytes)\s*\(', "base64 decode"),
    (r'\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){5,}', "hex-encoded payload"),
    (r'socket\.(?:socket|connect)\s*\(', "raw socket operation"),
    (r'urllib\.request\.urlopen\s*\(', "URL fetch"),
    (r'requests\.(?:get|post)\s*\(', "HTTP request"),
    (r'curl\s+', "curl command"),
    (r'wget\s+', "wget command"),
    (r'\.encode\(\).*\.decode\(\)', "encode/decode chain"),
    (r'os\.environ\[', "environment variable access"),
    (r'getenv\s*\(', "environment variable access"),
    (r'open\s*\([^)]*["\'](?:/etc/passwd|/etc/shadow|~/.ssh)', "sensitive file access"),
    (r'chmod\s+[0-7]*7[0-7]*\s', "world-executable chmod"),
    (r'(?:nc|ncat|netcat)\s+-[el]', "reverse shell indicator"),
    (r'(?:0\.0\.0\.0|INADDR_ANY)', "bind to all interfaces"),
    (r'cryptography|pycryptodome|Crypto\.Cipher', "crypto library usage"),
    (r'keylog|keystroke|clipboard', "keylogger/clipboard indicator"),
]

# Patterns suggesting obfuscation
OBFUSCATION_PATTERNS = [
    (r'[a-zA-Z0-9+/]{60,}={0,2}', "long base64 string"),
    (r'\\u[0-9a-f]{4}(?:\\u[0-9a-f]{4}){5,}', "unicode escape sequence"),
    (r'chr\(\d+\)\s*\+\s*chr\(\d+\)', "chr() concatenation"),
    (r'[_]{2,}[a-zA-Z]{1,2}[_]{2,}', "obfuscated variable names"),
    (r'lambda\s+_\s*:\s*_\s*\(', "obfuscated lambda"),
    (r'getattr\s*\(.*getattr', "nested getattr chains"),
    (r'(?:exec|eval)\s*\(\s*(?:bytes|bytearray)', "exec/eval on bytes"),
    (r'zlib\.decompress\s*\(', "compressed payload"),
    (r'marshal\.loads?\s*\(', "marshal deserialization"),
    (r'pickle\.loads?\s*\(', "pickle deserialization"),
]


def _gf01_timestamp_manipulation(commits: list[CommitInfo]) -> list[Finding]:
    """GF01: Detect author/committer date mismatches (backdating)."""
    findings: list[Finding] = []
    for c in commits:
        try:
            author_dt = datetime.fromisoformat(c.author_date)
            commit_dt = datetime.fromisoformat(c.committer_date)
            diff = abs((author_dt - commit_dt).total_seconds())
            # More than 1 hour difference is suspicious
            if diff > 3600:
                hours = diff / 3600
                sev = "HIGH" if hours > 24 else "MEDIUM"
                findings.append(Finding(
                    rule="GF01", severity=sev,
                    title="Timestamp manipulation detected",
                    detail=(f"Author date ({c.author_date[:19]}) differs from committer date "
                            f"({c.committer_date[:19]}) by {hours:.0f}h. "
                            "May indicate backdating to appear older."),
                    commit=c.sha[:8], author=c.author_name,
                ))
        except (ValueError, TypeError):
            continue
    return findings


def _gf02_ghost_contributors(commits: list[CommitInfo]) -> list[Finding]:
    """GF02: Detect contributors who appear briefly and make large changes."""
    findings: list[Finding] = []
    author_commits: dict[str, list[CommitInfo]] = defaultdict(list)
    for c in commits:
        author_commits[c.author_email].append(c)

    total_commits = len(commits)
    if total_commits < 10:
        return findings

    for email, author_cs in author_commits.items():
        if len(author_cs) <= 2:
            total_changes = sum(c.insertions + c.deletions for c in author_cs)
            # Small number of commits with large changes
            if total_changes > 200:
                sensitive_touched = []
                for c in author_cs:
                    for f in c.files_changed:
                        if any(sf in f for sf in SENSITIVE_FILES):
                            sensitive_touched.append(f)
                sev = "HIGH" if sensitive_touched else "MEDIUM"
                detail = (f"'{author_cs[0].author_name}' <{email}> made only "
                          f"{len(author_cs)} commit(s) but changed {total_changes} lines.")
                if sensitive_touched:
                    detail += f" Touched sensitive files: {', '.join(sensitive_touched[:3])}"
                findings.append(Finding(
                    rule="GF02", severity=sev,
                    title="Ghost contributor — few commits, large changes",
                    detail=detail,
                    commit=author_cs[0].sha[:8],
                    author=author_cs[0].author_name,
                ))
    return findings


def _gf03_commit_volume_anomaly(commits: list[CommitInfo]) -> list[Finding]:
    """GF03: Detect sudden spikes in commit volume from a single author."""
    findings: list[Finding] = []
    if len(commits) < 20:
        return findings

    # Group by author + week
    author_weekly: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for c in commits:
        try:
            dt = datetime.fromisoformat(c.author_date)
            week_key = dt.strftime("%Y-W%W")
            author_weekly[c.author_email][week_key] = (
                author_weekly[c.author_email].get(week_key, 0) + 1
            )
        except (ValueError, TypeError):
            continue

    for email, weeks in author_weekly.items():
        if len(weeks) < 3:
            continue
        counts = sorted(weeks.values())
        median_idx = len(counts) // 2
        median = counts[median_idx]
        if median == 0:
            median = 1
        for week, count in weeks.items():
            if count > median * 5 and count > 10:
                # Find author name from commits
                author_name = email
                for c in commits:
                    if c.author_email == email:
                        author_name = c.author_name
                        break
                findings.append(Finding(
                    rule="GF03", severity="MEDIUM",
                    title="Commit volume anomaly",
                    detail=(f"'{author_name}' had {count} commits in week {week}, "
                            f"vs median of {median}. May indicate automated/bulk commits "
                            "to bury malicious changes."),
                    author=author_name,
                ))
    return findings


def _gf04_sensitive_file_changes(commits: list[CommitInfo]) -> list[Finding]:
    """GF04: Flag changes to CI/CD, build scripts, and security-sensitive files."""
    findings: list[Finding] = []
    for c in commits:
        for f in c.files_changed:
            for sf in SENSITIVE_FILES:
                if sf in f:
                    # Check if it's a new contributor changing build files
                    findings.append(Finding(
                        rule="GF04", severity="LOW",
                        title="Sensitive file modified",
                        detail=f"'{f}' modified by {c.author_name}. "
                               "Build/CI/config changes deserve extra review.",
                        commit=c.sha[:8], author=c.author_name, file=f,
                    ))
                    break
    return findings


def _gf05_identity_mismatch(commits: list[CommitInfo]) -> list[Finding]:
    """GF05: Detect author != committer (possible impersonation)."""
    findings: list[Finding] = []
    for c in commits:
        if (c.author_email != c.committer_email and
            c.committer_email not in ("noreply@github.com",
                                       "noreply@gitlab.com",
                                       "action@github.com")):
            # Exclude common CI/merge bot patterns
            if any(bot in c.committer_email.lower() for bot in
                   ("bot", "ci", "action", "merge", "dependabot", "renovate",
                    "noreply", "github-actions")):
                continue
            if any(bot in c.committer_name.lower() for bot in
                   ("bot", "ci", "action", "merge", "dependabot", "renovate")):
                continue
            findings.append(Finding(
                rule="GF05", severity="MEDIUM",
                title="Author/committer identity mismatch",
                detail=(f"Author: {c.author_name} <{c.author_email}>, "
                        f"Committer: {c.committer_name} <{c.committer_email}>. "
                        "May indicate impersonation or rebased/cherry-picked commit."),
                commit=c.sha[:8], author=c.author_name,
            ))
    return findings


def _gf06_malicious_patterns(repo_path: str, commits: list[CommitInfo],
                              since: str | None = None) -> list[Finding]:
    """GF06: Scan diffs for known malicious code patterns."""
    findings: list[Finding] = []
    # Sample recent commits for diff analysis (limit to avoid timeout)
    sample = commits[:100]

    for c in sample:
        git_args = ["show", "--format=", "--unified=0", c.sha]
        diff = _run_git(git_args, repo_path, timeout=10)
        if not diff:
            continue

        # Only look at added lines
        added_lines = [l[1:] for l in diff.split("\n") if l.startswith("+") and not l.startswith("+++")]
        diff_text = "\n".join(added_lines)

        for pattern, desc in MALICIOUS_DIFF_PATTERNS:
            matches = re.findall(pattern, diff_text, re.IGNORECASE)
            if matches:
                # Determine severity based on pattern
                critical_terms = ("eval", "exec", "os.system", "shell=True",
                                  "reverse shell", "base64", "marshal", "pickle")
                is_critical = any(t in desc.lower() for t in critical_terms)
                findings.append(Finding(
                    rule="GF06", severity="HIGH" if is_critical else "MEDIUM",
                    title=f"Suspicious code pattern: {desc}",
                    detail=(f"Found {len(matches)} instance(s) of '{desc}' "
                            f"in added lines. Subject: \"{c.subject[:60]}\""),
                    commit=c.sha[:8], author=c.author_name,
                ))
    return findings


def _gf07_obfuscation(repo_path: str, commits: list[CommitInfo]) -> list[Finding]:
    """GF07: Detect obfuscated code in diffs."""
    findings: list[Finding] = []
    sample = commits[:100]

    for c in sample:
        git_args = ["show", "--format=", "--unified=0", c.sha]
        diff = _run_git(git_args, repo_path, timeout=10)
        if not diff:
            continue

        added_lines = [l[1:] for l in diff.split("\n") if l.startswith("+") and not l.startswith("+++")]
        diff_text = "\n".join(added_lines)

        for pattern, desc in OBFUSCATION_PATTERNS:
            matches = re.findall(pattern, diff_text)
            if matches:
                findings.append(Finding(
                    rule="GF07", severity="HIGH",
                    title=f"Obfuscation detected: {desc}",
                    detail=(f"Found {len(matches)} instance(s) of '{desc}' "
                            f"in commit. Subject: \"{c.subject[:60]}\""),
                    commit=c.sha[:8], author=c.author_name,
                ))
    return findings


def _gf08_large_binary_or_encoded(commits: list[CommitInfo]) -> list[Finding]:
    """GF08: Detect unusually large single-file changes (possible blob injection)."""
    findings: list[Finding] = []
    for c in commits:
        if c.insertions > 1000 and c.deletions < 50:
            # Large addition with minimal deletion = possible payload drop
            ratio = c.insertions / max(c.deletions, 1)
            if ratio > 20:
                findings.append(Finding(
                    rule="GF08", severity="MEDIUM",
                    title="Large code injection",
                    detail=(f"+{c.insertions}/-{c.deletions} lines (ratio: {ratio:.0f}:1). "
                            f"Files: {', '.join(c.files_changed[:3])}. "
                            f"Subject: \"{c.subject[:60]}\""),
                    commit=c.sha[:8], author=c.author_name,
                ))
    return findings


def _gf09_email_domain_anomaly(commits: list[CommitInfo]) -> list[Finding]:
    """GF09: Detect contributors using suspicious email domains."""
    findings: list[Finding] = []
    suspicious_domains = {
        "guerrillamail.com", "tempmail.com", "throwaway.email",
        "mailinator.com", "yopmail.com", "10minutemail.com",
        "trashmail.com", "fakeinbox.com", "sharklasers.com",
        "guerrillamailblock.com", "grr.la", "dispostable.com",
    }
    seen: set[str] = set()
    for c in commits:
        email = c.author_email.lower()
        if email in seen:
            continue
        seen.add(email)
        domain = email.split("@")[-1] if "@" in email else ""
        if domain in suspicious_domains:
            findings.append(Finding(
                rule="GF09", severity="HIGH",
                title="Disposable email used",
                detail=(f"'{c.author_name}' uses disposable email provider "
                        f"'{domain}'. May indicate throwaway identity."),
                commit=c.sha[:8], author=c.author_name,
            ))
        elif not domain or "." not in domain:
            findings.append(Finding(
                rule="GF09", severity="LOW",
                title="Invalid email format",
                detail=f"'{c.author_name}' has unusual email: '{email}'.",
                commit=c.sha[:8], author=c.author_name,
            ))
    return findings


def _gf10_force_push_indicators(repo_path: str) -> list[Finding]:
    """GF10: Check reflog for force pushes (history rewriting)."""
    findings: list[Finding] = []
    reflog = _run_git(["reflog", "--format=%H %gD %gs", "-n", "200"], repo_path)
    if not reflog:
        return findings

    for line in reflog.split("\n"):
        if "forced-update" in line.lower() or "force" in line.lower():
            findings.append(Finding(
                rule="GF10", severity="HIGH",
                title="Force push detected",
                detail=f"History was rewritten: {line[:80]}. "
                       "Force pushes can hide malicious changes.",
            ))
    return findings


def _gf11_maintainer_handoff(commits: list[CommitInfo]) -> list[Finding]:
    """GF11: Detect potential maintainer handoff (xz-style attack)."""
    findings: list[Finding] = []
    if len(commits) < 30:
        return findings

    # Split history into halves
    mid = len(commits) // 2
    recent = commits[:mid]
    older = commits[mid:]

    recent_authors = Counter(c.author_email for c in recent)
    older_authors = Counter(c.author_email for c in older)

    # Find authors dominant in recent history but absent in older
    for email, count in recent_authors.items():
        recent_pct = count / len(recent) * 100
        old_count = older_authors.get(email, 0)
        old_pct = old_count / max(len(older), 1) * 100

        if recent_pct > 30 and old_pct < 5 and count > 5:
            name = email
            for c in commits:
                if c.author_email == email:
                    name = c.author_name
                    break
            findings.append(Finding(
                rule="GF11", severity="MEDIUM",
                title="Potential maintainer handoff",
                detail=(f"'{name}' authored {recent_pct:.0f}% of recent commits "
                        f"({count}) but only {old_pct:.0f}% of older history ({old_count}). "
                        "New dominant contributor may warrant review (cf. xz-style attacks)."),
                author=name,
            ))
    return findings


# ── Analysis Engine ──────────────────────────────────────────────────────────

def analyze(repo_path: str, since: str | None = None,
            scan_diffs: bool = True) -> tuple[list[Finding], dict[str, Any]]:
    """Run all forensic rules and return findings + stats."""
    since_arg = _parse_since(since) if since else None
    commits = _get_commits(repo_path, since_arg)

    if not commits:
        return [], {"total_commits": 0, "total_authors": 0}

    findings: list[Finding] = []

    # Run all rules
    findings.extend(_gf01_timestamp_manipulation(commits))
    findings.extend(_gf02_ghost_contributors(commits))
    findings.extend(_gf03_commit_volume_anomaly(commits))
    findings.extend(_gf04_sensitive_file_changes(commits))
    findings.extend(_gf05_identity_mismatch(commits))
    findings.extend(_gf08_large_binary_or_encoded(commits))
    findings.extend(_gf09_email_domain_anomaly(commits))
    findings.extend(_gf10_force_push_indicators(repo_path))
    findings.extend(_gf11_maintainer_handoff(commits))

    if scan_diffs:
        findings.extend(_gf06_malicious_patterns(repo_path, commits, since_arg))
        findings.extend(_gf07_obfuscation(repo_path, commits))

    # Deduplicate (same rule + same commit)
    seen_keys: set[str] = set()
    deduped: list[Finding] = []
    for f in findings:
        key = f"{f.rule}:{f.commit}:{f.file}:{f.detail[:50]}"
        if key not in seen_keys:
            seen_keys.add(key)
            deduped.append(f)

    # Sort: CRITICAL > HIGH > MEDIUM > LOW > INFO
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    deduped.sort(key=lambda f: severity_order.get(f.severity, 5))

    # Compute stats
    unique_authors = len(set(c.author_email for c in commits))
    stats = {
        "total_commits": len(commits),
        "total_authors": unique_authors,
        "findings_by_severity": {
            "CRITICAL": sum(1 for f in deduped if f.severity == "CRITICAL"),
            "HIGH": sum(1 for f in deduped if f.severity == "HIGH"),
            "MEDIUM": sum(1 for f in deduped if f.severity == "MEDIUM"),
            "LOW": sum(1 for f in deduped if f.severity == "LOW"),
            "INFO": sum(1 for f in deduped if f.severity == "INFO"),
        },
        "total_findings": len(deduped),
    }

    return deduped, stats


# ── Output Formatters ────────────────────────────────────────────────────────

SEVERITY_COLORS = {
    "CRITICAL": BRIGHT_RED,
    "HIGH": RED,
    "MEDIUM": YELLOW,
    "LOW": CYAN,
    "INFO": DIM,
}

SEVERITY_ICONS = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🔵",
    "INFO": "⚪",
}


def _format_rich(findings: list[Finding], stats: dict[str, Any],
                 max_findings: int | None = None,
                 min_severity: str = "LOW") -> str:
    lines: list[str] = []
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    min_sev_num = sev_order.get(min_severity.upper(), 3)

    lines.append(f"\n{BOLD}{'═' * 75}{RESET}")
    lines.append(f"{BOLD}  🔍 Git Forensics Report{RESET}")
    lines.append(f"  {DIM}Commits: {stats['total_commits']}  "
                 f"Authors: {stats['total_authors']}  "
                 f"Findings: {stats['total_findings']}{RESET}")
    lines.append(f"{BOLD}{'═' * 75}{RESET}\n")

    # Filter by severity
    filtered = [f for f in findings if sev_order.get(f.severity, 5) <= min_sev_num]
    if max_findings:
        filtered = filtered[:max_findings]

    if not filtered:
        lines.append(f"  {GREEN}✓ No suspicious patterns found.{RESET}\n")
        return "\n".join(lines)

    # Group by rule
    current_rule = ""
    for f in filtered:
        color = SEVERITY_COLORS.get(f.severity, "")
        icon = SEVERITY_ICONS.get(f.severity, "")

        ref = f"[{f.rule}]"
        commit_ref = f" @ {f.commit}" if f.commit else ""
        author_ref = f" by {f.author}" if f.author else ""

        lines.append(f"  {color}{icon} {f.severity:<8}{RESET} {DIM}{ref}{RESET} {BOLD}{f.title}{RESET}")
        lines.append(f"  {DIM}  {commit_ref}{author_ref}{RESET}")

        # Wrap detail
        wrapped = textwrap.wrap(f.detail, width=69, initial_indent="    ",
                                subsequent_indent="    ")
        for w in wrapped:
            lines.append(f"  {w}")
        lines.append("")

    # Summary
    lines.append(f"  {'─' * 71}")
    lines.append(f"\n  {BOLD}Summary:{RESET}")
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        count = stats["findings_by_severity"].get(sev, 0)
        if count:
            color = SEVERITY_COLORS.get(sev, "")
            lines.append(f"    {color}{sev:<8}{RESET}: {count}")

    # Risk assessment
    critical = stats["findings_by_severity"].get("CRITICAL", 0)
    high = stats["findings_by_severity"].get("HIGH", 0)
    if critical > 0:
        lines.append(f"\n  {BRIGHT_RED}⚠ CRITICAL findings require immediate investigation.{RESET}")
    elif high > 3:
        lines.append(f"\n  {RED}⚠ Multiple HIGH findings — review recommended.{RESET}")
    elif high > 0:
        lines.append(f"\n  {YELLOW}ℹ Some findings warrant review.{RESET}")
    else:
        lines.append(f"\n  {GREEN}✓ No high-severity concerns.{RESET}")
    lines.append("")

    return "\n".join(lines)


def _format_json(findings: list[Finding], stats: dict[str, Any]) -> str:
    return json.dumps({
        "stats": stats,
        "findings": [
            {
                "rule": f.rule,
                "severity": f.severity,
                "title": f.title,
                "detail": f.detail,
                "commit": f.commit,
                "author": f.author,
                "file": f.file,
            }
            for f in findings
        ],
    }, indent=2)


# ── Main ─────────────────────────────────────────────────────────────────────

RULES_HELP = """
Rules:
  GF01  Timestamp manipulation (author vs committer date mismatch)
  GF02  Ghost contributors (few commits, large changes)
  GF03  Commit volume anomaly (sudden spikes)
  GF04  Sensitive file changes (CI/CD, build scripts)
  GF05  Author/committer identity mismatch
  GF06  Malicious code patterns in diffs (eval, exec, shell, etc.)
  GF07  Code obfuscation (base64, marshal, pickle, unicode escapes)
  GF08  Large code injection (high insertion, low deletion)
  GF09  Suspicious email domains (disposable providers)
  GF10  Force push indicators (history rewriting)
  GF11  Maintainer handoff detection (xz-style attack)
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gitforensics",
        description="Git Commit Forensics for Supply Chain Security",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Analyzes git history for patterns indicating supply chain compromise.

            Examples:
              gitforensics                     Analyze current repo
              gitforensics /path/to/repo       Analyze specific repo
              gitforensics --since 90d         Last 90 days only
              gitforensics --severity HIGH     Only HIGH and CRITICAL
              gitforensics --no-diffs          Skip diff scanning (faster)
              gitforensics --json              JSON output
              gitforensics --check             CI mode (exit 1 on HIGH+)
        """) + RULES_HELP,
    )
    parser.add_argument("path", nargs="?", default=".",
                        help="Repository path (default: current directory)")
    parser.add_argument("--since", type=str, default=None,
                        help="Time range: 30d, 90d, 6m, 1y")
    parser.add_argument("--top", type=int, default=None,
                        help="Show only top N findings")
    parser.add_argument("--severity", type=str, default="LOW",
                        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
                        help="Minimum severity to show (default: LOW)")
    parser.add_argument("--no-diffs", action="store_true",
                        help="Skip diff scanning (much faster on large repos)")
    parser.add_argument("--check", action="store_true",
                        help="CI mode: exit 1 if HIGH or CRITICAL findings")
    parser.add_argument("--json", action="store_true",
                        help="JSON output")
    parser.add_argument("--version", action="version",
                        version="gitforensics 1.0.0")

    args = parser.parse_args(argv)

    repo_path = os.path.abspath(args.path)
    if not os.path.isdir(repo_path):
        print(f"Error: {args.path} is not a directory", file=sys.stderr)
        return 1

    if not _run_git(["rev-parse", "--git-dir"], repo_path):
        print(f"Error: {args.path} is not a git repository", file=sys.stderr)
        return 1

    findings, stats = analyze(
        repo_path,
        since=args.since,
        scan_diffs=not args.no_diffs,
    )

    if args.json:
        print(_format_json(findings, stats))
    else:
        print(_format_rich(findings, stats,
                           max_findings=args.top,
                           min_severity=args.severity))

    if args.check:
        critical = stats["findings_by_severity"].get("CRITICAL", 0)
        high = stats["findings_by_severity"].get("HIGH", 0)
        return 1 if (critical + high) > 0 else 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
