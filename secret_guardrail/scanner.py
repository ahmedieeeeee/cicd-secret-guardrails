"""Secret scanner for CI/CD: regex rules + Shannon entropy + allowlist.

Stdlib only. Findings never echo the full secret (redacted preview only),
so CI logs do not become a second leak.
"""
from __future__ import annotations
import fnmatch, math, os, re
from collections import Counter
from dataclasses import dataclass, asdict
from pathlib import Path

@dataclass
class Finding:
    rule: str
    severity: str
    path: str
    line: int
    preview: str  # redacted
    entropy: float | None = None
    def to_dict(self): return asdict(self)

def shannon_entropy(s: str) -> float:
    if not s: return 0.0
    n = len(s)
    return -sum((c/n) * math.log2(c/n) for c in Counter(s).values())

def _redact(v: str) -> str:
    v = v.strip().strip("\"'")
    return (v[:4] + "…" + v[-2:]) if len(v) > 8 else "****"

# (rule, severity, regex, group holding secret)
RULES = [
    ("aws-access-key-id", "critical", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), 1),
    ("aws-secret-access-key", "critical",
     re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})"), 1),
    ("github-token", "critical",
     re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"), 1),
    ("private-key", "critical",
     re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----)"), 1),
    ("slack-token", "high", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"), 1),
    ("google-api-key", "high", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"), 1),
    ("jwt", "medium", re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"), 1),
    ("generic-password", "high",
     re.compile(r"(?i)(?:password|passwd|pwd|secret|api[_-]?key|auth[_-]?token)\b\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']"), 1),
    ("basic-auth-url", "high",
     re.compile(r"\bhttps?://[^/\s:@]+:([^/\s:@]{4,})@"), 1),
]

PLACEHOLDERS = {"changeme","password","example","placeholder","your-password","your_password",
                "xxxxxxxx","test1234","redacted","<password>","${{ secrets.password }}"}
SKIP_DIRS = {".git","__pycache__","node_modules",".venv","venv"}
SKIP_EXT = {".png",".jpg",".jpeg",".gif",".pdf",".zip",".pkl",".ico",".woff",".woff2"}

def load_allowlist(path: str | Path | None) -> list[str]:
    """Allowlist file: one fnmatch pattern per line (paths or literal values), # comments."""
    if not path or not Path(path).exists(): return []
    return [l.strip() for l in Path(path).read_text(errors="ignore").splitlines()
            if l.strip() and not l.strip().startswith("#")]

def _allowed(value: str, path: str, allowlist: list[str]) -> bool:
    return any(fnmatch.fnmatch(path, p) or fnmatch.fnmatch(value, p) or p in value
               for p in allowlist)

def scan_text(text: str, path: str = "<text>", allowlist: list[str] | None = None,
              entropy_threshold: float = 4.5, check_entropy: bool = True) -> list[Finding]:
    allowlist = allowlist or []
    findings: list[Finding] = []
    seen: set[tuple[int,str]] = set()
    for lineno, line in enumerate(text.splitlines(), 1):
        if "secret-guardrail: allow" in line:
            continue  # inline suppression, deliberate and visible in review
        # unified-diff mode: only scan added lines when line starts with + (not +++ header)
        content = line
        for rule, sev, rx, grp in RULES:
            for m in rx.finditer(content):
                value = m.group(grp)
                if value.lower() in PLACEHOLDERS or value.startswith("${{"):
                    continue
                if _allowed(value, path, allowlist):
                    continue
                key = (lineno, _redact(value))
                if key in seen: continue
                seen.add(key)
                findings.append(Finding(rule, sev, path, lineno, _redact(value),
                                        round(shannon_entropy(value), 2)))
        if check_entropy:
            for m in re.finditer(r"(?i)(?:key|token|secret|credential)\w*\s*[:=]\s*[\"']([A-Za-z0-9+/=_-]{20,})[\"']", line):
                value = m.group(1)
                ent = shannon_entropy(value)
                if ent >= entropy_threshold and value.lower() not in PLACEHOLDERS \
                   and not _allowed(value, path, allowlist) \
                   and (lineno, _redact(value)) not in seen:
                    seen.add((lineno, _redact(value)))
                    findings.append(Finding("high-entropy-string", "medium", path, lineno,
                                            _redact(value), round(ent, 2)))
    return findings

def scan_diff(diff_text: str, allowlist=None) -> list[Finding]:
    """Scan only added (+) lines of a unified diff, keeping file/line context."""
    findings, current, lineno = [], "<diff>", 0
    for raw in diff_text.splitlines():
        if raw.startswith("+++ b/"): current = raw[6:]
        elif raw.startswith("@@"):
            m = re.search(r"\+(\d+)", raw); lineno = int(m.group(1)) - 1 if m else 0
        elif raw.startswith("+") and not raw.startswith("+++"):
            lineno += 1
            findings += scan_text(raw[1:], current, allowlist)
            for f in findings:
                if f.line == 1: f.line = lineno
        elif not raw.startswith("-"):
            lineno += 1
    return findings

def scan_file(path: str | Path, allowlist=None) -> list[Finding]:
    p = Path(path)
    if p.suffix.lower() in SKIP_EXT: return []
    try: text = p.read_text(errors="ignore")
    except OSError: return []
    return scan_text(text, str(p), allowlist)

def scan_paths(paths, allowlist=None) -> list[Finding]:
    findings = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for name in files:
                    findings += scan_file(Path(root) / name, allowlist)
        elif p.exists():
            findings += scan_file(p, allowlist)
    return findings
