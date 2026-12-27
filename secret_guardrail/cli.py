"""CLI. Exit codes: 0 = clean, 1 = secrets found, 2 = usage/IO error."""
from __future__ import annotations
import argparse, json, sys
from .scanner import scan_paths, scan_diff, load_allowlist

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="secret-guardrail",
        description="Scan files/directories (or a git diff on stdin with --diff) for leaked secrets.")
    ap.add_argument("paths", nargs="*", default=["."], help="files or directories (default: .)")
    ap.add_argument("--diff", action="store_true", help="read unified diff from stdin, scan added lines only")
    ap.add_argument("--allowlist", default=".secret-allowlist", help="allowlist file (default .secret-allowlist)")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    args = ap.parse_args(argv)
    allowlist = load_allowlist(args.allowlist)
    try:
        findings = scan_diff(sys.stdin.read(), allowlist) if args.diff else scan_paths(args.paths, allowlist)
    except OSError as e:
        print(f"error: {e}", file=sys.stderr); return 2
    if args.format == "json":
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"{f.path}:{f.line}: [{f.severity}] {f.rule} ({f.preview}) entropy={f.entropy}")
        print(f"{'FAIL' if findings else 'OK'}: {len(findings)} secret(s) found")
    return 1 if findings else 0

if __name__ == "__main__":
    raise SystemExit(main())
