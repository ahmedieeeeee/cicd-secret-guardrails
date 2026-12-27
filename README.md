# CI/CD Secret Guardrails

A dependency-free Python secret scanner that stops credentials leaking into
git history and CI logs — run it as a **pre-commit hook**, in **GitHub
Actions**, or as a CLI over files, directories, and diffs.

Built by **Syed Ahmed Rizwan** — MITS-AI (Master of Information Technology
Security – Artificial Intelligence in Security), Ontario Tech University,
graduating December 2027. **Status: complete** — 30 tests passing.

## What this does

- **Detects** AWS access keys and secret keys, GitHub tokens (`ghp_…`,
  `github_pat_…`), private-key headers (RSA/EC/OpenSSH/PGP), Slack tokens,
  Google API keys, JWTs, generic `password = "…"` assignments, and
  credentials embedded in URLs.
- **Entropy check**: Shannon entropy flags high-randomness values assigned
  to key/token/secret variables even when no known format matches.
- **Diff mode** (`--diff`): scans only *added* lines of a unified diff, so
  a PR or staged commit is judged on what it introduces, not on history.
- **Allowlist** (`.secret-allowlist`, fnmatch on path or value) plus an
  inline `# secret-guardrail: allow` suppression for proven false positives
  (test fixtures, docs) — deliberate and visible in code review.
- **Safe output**: findings show a redacted preview (`AKIA…LE`), never the
  full secret, so CI logs don't become a second leak.
- **Exit codes for pipelines**: `0` clean, `1` secrets found, `2` error —
  the job fails and the merge is blocked.
- Placeholders (`changeme`), `${{ secrets.… }}` references, and
  `os.environ[...]` lookups correctly produce no findings.

## What I learned

- The cheapest breach to prevent is the credential that never leaks;
  automated checks belong in the pipeline and the commit hook, not in a
  wiki page nobody reads during a deadline.
- Regex formats catch known providers, but entropy catches the long tail —
  and entropy alone false-positives on hashes and IDs, so combining both
  (and scoping entropy to secret-named variables) matters.
- False-positive handling is a security feature: an allowlist that's
  explicit and reviewed keeps developers trusting the gate instead of
  bypassing it.
- Scanning diffs instead of whole repos makes adoption painless on legacy
  codebases — you block *new* leaks from day one.

## Real-world use

Leaked credentials in repos are a top cause of cloud compromises. Banks,
SaaS teams, and open-source projects run exactly this pattern (gitleaks,
truffleHog, GitHub secret scanning) as a merge gate. This project
implements the same core mechanics from scratch: rules, entropy, diff
scanning, allowlists, and pipeline exit codes.

## Run it

```bash
python3 -m secret_guardrail .                 # scan a directory
git diff --cached | python3 -m secret_guardrail --diff   # staged changes
python3 -m secret_guardrail --format json src/
python3 examples/demo.py                      # redacted-findings demo
python3 -m unittest discover -s tests -v      # 30 tests
```

Pre-commit hook: `cp hooks/pre-commit .git/hooks/ && chmod +x .git/hooks/pre-commit`

GitHub Actions: `.github/workflows/secret-scan.yml` runs tests, scans the
repo, and scans the PR diff on push/PR to `main` and `my-work`.

## Honest scope

Signature + entropy detection, not a replacement for GitHub Advanced
Security or gitleaks in production: it won't verify whether a found
credential is live, scan git history/blobs, or catch every provider
format. Demo/test secrets are fake fixtures (allowlisted). If a real
secret is ever committed, rotate it first — deleting the line is not enough.

## Layout

```
secret_guardrail/   scanner.py (rules, entropy, allowlist) · cli.py
tests/              30 unittest tests
examples/demo.py    runnable demo
hooks/pre-commit    staged-diff gate
.github/workflows/  secret-scan.yml (main + my-work)
.secret-allowlist   fixtures/examples false positives
```

MIT License.
