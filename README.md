# 🦇 GitHub-Batman

**Git history forensics for authorized security reviews.**

GitHub-Batman scans a Git repository's **entire history**, not just the files you can see today. It reports leaked secrets, sensitive data, and commits that people assumed were gone: deleted files, force-pushed branches, dangling objects. It also maps every domain the code has ever referenced.

![Python](https://img.shields.io/badge/python-3.9%2B-blue) ![Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen) ![Output](https://img.shields.io/badge/output-Markdown%20%7C%20JSON%20%7C%20SARIF-orange) ![License](https://img.shields.io/badge/license-MIT-lightgrey)

> ⚠️ **Authorized use only.** Scan only repositories you own or have written permission to audit. The tool records who authorized each scan and **never** uses a discovered credential against a live system.

---

## Table of contents

- [Why](#why)
- [Features](#features)
- [Project structure](#project-structure)
- [Requirements and installation](#requirements-and-installation)
- [Credentials setup](#credentials-setup)
- [Usage](#usage)
  - [1. Web UI](#1-web-ui)
  - [2. Command line](#2-command-line)
  - [3. Kaggle notebook (single repo or whole organization)](#3-kaggle-notebook-single-repo-or-whole-organization)
  - [4. Claude Code subagent](#4-claude-code-subagent)
  - [5. CI / GitHub Actions](#5-ci--github-actions)
- [Command-line reference](#command-line-reference)
- [Output and reading a report](#output-and-reading-a-report)
- [Suppressing false positives](#suppressing-false-positives)
- [How it works](#how-it-works)
- [Safety design](#safety-design)
- [Known limits](#known-limits)
- [Tests](#tests)
- [Credits](#credits)
- [License](#license)

---

## Why

Deleting a secret in a new commit does not remove it. The old commit still has it, and so do any other branches, tags, the reflog, unreachable objects, or commits GitHub kept after a force-push. Most scanners only check the current tree, or only reachable history. GitHub-Batman goes looking for everything that is still recoverable and shows **exactly where** each finding lives and **how to verify it by hand**.

## Features

| Area | What it finds |
|---|---|
| **Leaked secrets** | Cloud and API keys (AWS, GCP, Azure, GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, Telegram, …), private keys, database URLs, JWTs, and generic hard-coded credentials. Provider-specific rules check structure offline (GitHub CRC32 checksum, JWT header decoding, Luhn for card numbers). |
| **Sensitive data** | PII (e-mail lists, payment card numbers), internal URLs and IPs, credential and config files (`.env`, `id_rsa`, `credentials.json`, …). |
| **Recoverable history** | Files deleted from HEAD but still in history, unreachable and dangling commits, reflog-only commits, and commits that were **force-pushed over or sat on deleted branches** (recovered from GitHub's API). Each one comes with its hash, message, author, files changed and a restore command. |
| **Domains** | Every domain and subdomain referenced across history. With `--resolve-domains` they are checked in DNS, which flags dead domains and dangling-CNAME takeover candidates. |
| **Third-party scanners** | Optionally merges results from `gitleaks`, `trufflehog`, `semgrep`, `trivy`, `codeql` and `ggshield` into one deduplicated report. |
| **Reports** | Markdown, JSON, SARIF (GitHub code scanning) and `reproduce.md` with manual verification commands for every finding. |

There are four ways to run it: a **local web UI**, a **CLI**, a **Kaggle notebook** that can scan whole GitHub organizations, and a **Claude Code subagent** that triages the findings.

## Project structure

```
github-batman/
├── github_batman.py               # The scanner (single file, standard library only)
├── batman_web.py                  # Local web UI server (loopback only, token-protected)
├── batman_tools.py                # Adapters for external scanners (gitleaks, trufflehog, semgrep, ...)
├── web/                           # Front-end of the web UI (HTML/CSS/JS)
├── github_batman_kaggle.ipynb     # Kaggle notebook: repo or whole-organization scans
├── make_kaggle_notebook.py        # Rebuilds the notebook with the current scanner embedded
├── agents/github-batman.md        # Claude Code subagent definition
├── examples/
│   └── batman-config.example.json # Example suppression / threshold config
├── tests/                         # Unit + integration tests (synthetic repos, fake secrets)
├── USER_MANUAL.md                 # Full manual
└── README.md
```

## Requirements and installation

| Need | Details |
|---|---|
| **Python** | 3.9 or newer. Only the standard library is used, so there is nothing to `pip install`. |
| **Git** | Any reasonably recent version on your `PATH`. |
| **Network** | Only for GitHub targets and GitHub history recovery. Local clones need none. |
| *Optional* | `gitleaks`, `trufflehog`, `semgrep`, `trivy`, `codeql`, `ggshield` for extra coverage; `gh` for `--use-gh-auth`; `dig` for exact DNS answers. |

```bash
git clone https://github.com/Prince-71-Cloud/github-batman.git
cd github-batman

# check the setup
python3 --version
git --version
python3 github_batman.py --version
python3 github_batman.py --tools-list     # which optional scanners are installed
```

## Credentials setup

Every credential is **optional**. The scanner works on public repos and local clones with none. Never put a token on the command line or in a file inside this repo. Use environment variables or a secret manager.

| Variable | Used for | Recommended setup |
|---|---|---|
| `GITHUB_TOKEN` (or `GH_TOKEN`) | Private repos, organization listing, and force-push / deleted-branch recovery. It also raises the GitHub API limit from 60 to 5,000 requests/hour. | **Fine-grained PAT, read-only**: *Contents: Read* + *Metadata: Read*, limited to the repos you audit. For a whole organization, pick the org as resource owner. A classic token needs `repo` (private) or `public_repo`. Authorize it for SSO if the org uses it. Never use a token with write access. |
| `BATMAN_GITHUB_API` | GitHub Enterprise Server | The API base URL, e.g. `https://github.example.com/api/v3`. |
| `GITGUARDIAN_API_KEY` | Only for `--tools ggshield` | ggshield **uploads scanned content to GitGuardian**, so it also requires `--allow-third-party-upload`. Skip it for confidential code. |
| `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID` | Kaggle notebook: notifications when a scan ends | Create a bot with @BotFather, message it, then read `chat.id` from `https://api.telegram.org/bot<token>/getUpdates`. Use a **private** chat, because the report zip contains finding locations. |

```bash
export GITHUB_TOKEN=github_pat_xxx       # set in your shell, not in a file inside the repo
# or reuse the GitHub CLI login:
python3 github_batman.py owner/name --use-gh-auth --authorized-by "I own this repo"
```

The token goes to git through environment config, never the command line. It is scrubbed from logs and reports and never written to disk.

## Usage

### 1. Web UI

```bash
python3 batman_web.py
```

This prints a private link like `http://127.0.0.1:8765/?token=...` and opens it. From the browser you can:

- start scans from a form (you must confirm authorization first),
- watch the live log, then filter findings and download reports,
- click **Run demo scan** to see a full report on a synthetic repo full of fake secrets,
- run the built-in **self-test**, and clean up temp clones under *History → Storage and cleanup*.

Useful flags: `--port 9000`, `--no-browser`, `--max-jobs 4`, `--keep-days 7`, `--data-dir DIR` (default `~/.github-batman/web`). It binds to `127.0.0.1` only. Binding anywhere else needs `--allow-remote`, which is not recommended because the server speaks plain HTTP.

### 2. Command line

```bash
# A public GitHub repo (mirror-cloned to a temp dir, deleted afterwards)
python3 github_batman.py owner/name --authorized-by "I own this repo"

# A private repo (token read from the environment)
export GITHUB_TOKEN=...
python3 github_batman.py https://github.com/my-org/private-repo --authorized-by "Security team, engagement #42"

# A local clone: also inspects reflog + dangling objects. The repo is never modified.
python3 github_batman.py ~/code/my-repo --authorized-by "client audit, SOW #123"

# Maximum coverage: external scanners + DNS check of referenced domains
python3 github_batman.py owner/name --authorized-by "..." --tools all --resolve-domains

# Scan a commit SHA you found elsewhere (e.g. GH Archive) that is no longer on any branch
python3 github_batman.py owner/name --authorized-by "..." --lost-sha 1a2b3c4d...

# Keep the mirror clone (including recovered commits) for manual follow-up
python3 github_batman.py owner/name --authorized-by "..." --save-clone ~/batman-clones

# Print all detection rules
python3 github_batman.py --list-rules

# Delete leftover temp clones from interrupted scans (preview first)
python3 github_batman.py --clean-temp --dry-run
python3 github_batman.py --clean-temp
```

**Exit codes:** `0` means no active finding at or above `--fail-on`, `1` means findings at or above it, `2` means the target could not be scanned.

### 3. Kaggle notebook (single repo or whole organization)

`github_batman_kaggle.ipynb` runs the scanner in the cloud and can scan **every repository in a GitHub organization or user account**.

1. Import the notebook into Kaggle. It has the scanner embedded, so no dataset upload is needed.
2. Session options: **Internet: On**, **Accelerator: None** (the scanner doesn't use a GPU).
3. **Add-ons → Secrets**: add `GITHUB_TOKEN`, plus `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` if you want notifications.
4. In the settings cell, set `TARGET` and `AUTHORIZED_BY`:
   - `"owner/name"` for one repo
   - `"https://github.com/my-org"` for every repo in an org or user account
   - `"demo"` for a synthetic two-repo org with fake secrets
5. Optional filters: forks, archived, private, name globs, `MAX_REPOS`, `MAX_REPO_SIZE_MB`. Scans run in parallel with a per-repo timeout. With `RESUME = True`, finished repos are skipped after an interruption.
6. **Run All**. For long org scans, use **Save Version → Save & Run All** so it runs in the background.

Output: one report folder per repo, plus `ORG-REPORT.md`, `org-repos.csv`, `org-findings.csv` and a zip. With Telegram configured, you get a summary and the zip when the scan finishes.

> Keep the notebook **private**. Saved versions keep everything in `/kaggle/working`. Review results from the version's log/viewer page rather than leaving the editor open during a background run.

After changing `github_batman.py`, rebuild the notebook so it embeds the new code:

```bash
python3 make_kaggle_notebook.py
```

### 4. Claude Code subagent

`agents/github-batman.md` defines an agent that runs the scanner, verifies and triages findings, removes false positives, and writes the final report.

```bash
mkdir -p .claude/agents && cp agents/github-batman.md .claude/agents/   # this project only
# or: cp agents/github-batman.md ~/.claude/agents/                      # all projects
```

Then ask Claude Code: *"Use the github-batman agent to audit github.com/owner/name. I own it."*

The agent treats everything in the target repo as untrusted input, never prints full secret values, and never tests credentials.

### 5. CI / GitHub Actions

```yaml
name: secret-history-scan
on: [push, pull_request]
jobs:
  batman:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0            # full history is required
      - name: Scan
        run: |
          python3 tools/github_batman.py . \
            --authorized-by "CI scan of ${{ github.repository }}" \
            --format md,json,sarif --out batman-out --fail-on high --no-recover
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: batman-out/findings.sarif
```

## Command-line reference

| Option | Meaning |
|---|---|
| `TARGET` | GitHub URL, `owner/name`, any git URL, or local path |
| `--authorized-by TEXT` | Ownership/permission statement recorded at the top of the report |
| `--out DIR` | Output folder (default `./batman-report-<name>-<timestamp>`) |
| `--format md,json,sarif,repro` | Output formats (default `md,json,repro`) |
| `--stdout` | Also print the Markdown report |
| `--fail-on {critical,high,medium,low,never}` | Exit 1 at or above this severity (default `high`) |
| `--min-severity LEVEL` | Hide findings below this level |
| `--config FILE` | Suppressions/thresholds JSON. **Must be outside the scanned repo** |
| `--no-recover` | Skip GitHub force-push / branch-deletion recovery |
| `--lost-sha SHA` (repeatable) | Extra deleted-commit SHAs to recover and scan |
| `--recover-remote URL`, `--github-repo owner/name` | Point recovery at a specific remote or API repo |
| `--use-gh-auth` | Use `gh auth token` when no token env var is set |
| `--resolve-domains`, `--max-domains N` | DNS-check referenced domains (DNS queries only, no HTTP) |
| `--tools LIST` | `gitleaks,trufflehog,semgrep,trivy,codeql,ggshield` or `all` (first four) |
| `--tools-list` | Show installed external scanners |
| `--allow-third-party-upload` | Required for ggshield (uploads content to GitGuardian) |
| `--tool-timeout`, `--semgrep-config`, `--import-sarif FILE`, `--no-gate-tools` | Tune external tools, merge an existing SARIF, base the exit code on Batman's own findings only |
| `--no-fsck`, `--no-entropy`, `--max-commits N`, `--skip-path GLOB` | Narrow the scan (each is reported as a coverage gap) |
| `--save-clone DIR` / `--keep-clone` | Keep the mirror clone (it contains the leaked material, so handle it carefully) |
| `--clean-temp [--dry-run]`, `--clean-tool-cache` | Remove leftover temp clones and scanner caches |
| `--list-rules`, `-v`, `--version` | Show the rules, verbose log, version |

See [USER_MANUAL.md](USER_MANUAL.md) for every option in detail.

## Output and reading a report

Each scan writes `batman-report-<name>-<timestamp>/`:

| File | Contents |
|---|---|
| `report.md` | The human-readable report |
| `findings.json` | Machine-readable findings, including reproduce commands per finding |
| `findings.sarif` | For GitHub code scanning (with `--format sarif`) |
| `reproduce.md` | Commands to verify each finding by hand |

Every finding has these fields:

- **Type**: AWS key, GitHub token, private key, deleted credential file, PII, internal URL, …
- **Location**: path:line, commit, branch/tag, author, date
- **Status**: *current tree*, *history only*, or *unreachable / deleted commit only*
- **Evidence**: redacted to a short prefix and suffix, never the full value
- **Confidence**: high / medium / low, with a one-line reason
- **Remediation**: rotate or revoke first, then purge history (git-filter-repo / BFG), then add push protection

Findings are sorted by severity, then recency. After them come the **recoverable history** section, the **false positives filtered** (with reasons), and a summary: counts by severity, the top three actions, and what could not be verified.

> 🔒 Reports contain locations and redacted evidence. **Keep them private.** The `.gitignore` already excludes them.

## Suppressing false positives

Copy [`examples/batman-config.example.json`](examples/batman-config.example.json) to a location **outside** the repo you are scanning (the scanner refuses a config inside the target, so a repo cannot allowlist itself):

```json
{
  "min_severity": "low",
  "fail_on": "high",
  "ignore": [
    { "fingerprint": "0123456789", "rule": "jwt",
      "reason": "Sample token from vendor docs; verified revoked", "expires": "2027-06-30" }
  ],
  "ignore_paths": [
    { "glob": "vendor/**", "reason": "Third-party code scanned in its own repository" }
  ]
}
```

```bash
python3 github_batman.py owner/name --config ~/batman-config.json --authorized-by "..."
```

Every suppression needs a `reason` and is pinned to a finding fingerprint. Suppressed findings remain visible in the report.

## How it works

1. **Inventory**: branches, tags, PR refs, stash, reflog, plus shallow, submodule and LFS flags.
2. **Reachable history**: `git log -p --all` is streamed and every added line in every commit is scanned. A secret is caught in the commit that *introduced* it.
3. **Unreachable objects** (local clones): `git fsck --unreachable --no-reflogs` (read-only), then unreachable commits and dangling blobs are scanned.
4. **Rewritten GitHub history**: the Repository Activity API (`force_push`, `branch_deletion`) and the Events API give the "before" SHAs. Orphaned commits are fetched by SHA into the temp mirror and scanned.
5. **Detection**: provider rules first (prefix + length + offline checksums), then keyword-assignment and entropy heuristics. Base64 blobs are decoded and rescanned. Each secret produces one finding.
6. **False-positive reduction**: placeholders, documented example keys, template files, public certificates, lockfiles, hashes and UUIDs, and code references such as `process.env.X`. Confidence is lowered for test, docs and example paths. Everything filtered is listed with a reason.
7. **Status**: each finding is classified as current tree, history only, or unreachable/deleted only.

## Safety design

- **Read-only** on local repos. A test hashes the whole `.git` folder before and after a scan to prove it.
- **Hostile repos can't run code**: git runs with hooks, fsmonitor, external diff/textconv and the `ext::` transport disabled.
- **Secrets stay in memory**: outputs contain only redacted evidence and a truncated hash fingerprint.
- **Tokens never leak**: they are passed through the environment, scrubbed from errors, never stored in job files, and never sent back to the browser.
- **No credential testing**: the only network calls are git clone/fetch of the target, the GitHub API, and DNS (when `--resolve-domains` is used).
- **Web UI hardening**: loopback-only, per-run access token, Host/Origin/CSRF checks, and input validation against option injection and path traversal.
- **Suppressions cannot come from the scanned repo.**

## Known limits

- Pattern and entropy detection can miss custom formats, obfuscated values and secrets split across lines.
- Binary files and Git LFS contents are not scanned. Submodules are separate repos.
- Shallow clones hide history.
- Commits that GitHub garbage-collected, or that were never pushed, cannot be recovered. The Events API covers about 90 days.
- Issues, PR comments, wikis, Actions logs, release assets and forks are out of scope.
- Remote targets are mirror-cloned, so the owner's local-only reflog and dangling objects need a scan of their own clone.

Each report lists the gaps that applied to that run.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

- `tests/test_batman.py` covers the scanner: deleted files, reflog-only and dangling commits, base64-wrapped secrets, placeholders, PII, suppressions, force-push recovery against a fake GitHub API, and a check that no full secret ever appears in output.
- `tests/test_web.py` starts the real web server and tests auth, CSRF, input validation, token handling and a full demo job.
- `tests/test_tools.py` covers the external-scanner adapters.

All test secrets are **generated at runtime** and are fake. Scanners (including this one) may still flag a few fixture strings in `tests/`, such as a PEM header with a random body, a `*.internal` hostname or a UUID. These are expected false positives, not leaks.

## Credits

Several design ideas came from [skill-scanner](https://github.com/FrancoisChastel/skill-scanner): suppressions kept outside the target, evidence over scores, confidence-based severity, decode-and-rescan, and SARIF/exit-code CI integration. Deleted-commit discovery follows the `github-deleted-commits` approach.

## Disclaimer

This tool is for **education, defensive security and authorized auditing**. You are responsible for having permission to scan any repository you point it at. If you find a real leak in someone else's project, report it privately through the project's security policy rather than publishing it.

## License

[MIT](LICENSE). The license covers the code, not permission to scan anyone else's repositories.
