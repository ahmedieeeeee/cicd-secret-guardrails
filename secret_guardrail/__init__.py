"""CI/CD secret guardrail: scan files/diffs for leaked credentials."""
from .scanner import Finding, scan_text, scan_file, scan_paths, shannon_entropy, load_allowlist
__all__ = ["Finding", "scan_text", "scan_file", "scan_paths", "shannon_entropy", "load_allowlist"]
__version__ = "1.0.0"
