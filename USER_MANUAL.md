# GitHub-Batman User Manual

GitHub-Batman audits a Git repository's **entire history** for leaked secrets, sensitive data and recoverable history: every branch and tag, deleted files, reflog-only and dangling commits, and (for GitHub repos) commits that were force-pushed over or lost with a deleted branch.

You can run it three ways:

| Way | Best for |
| --- | --- |
| **Web UI** (`batman_web.py`) | Interactive work: start scans from a form, watch progress, filter findings, download reports |
| **Command line** (`github_batman.py`) | Scripting and CI (SARIF output, exit codes) |
| **Claude Code subagent** (`agents/github-batman.md`) | Asking Claude to audit a repo and explain the results |

All three use the same scanner, so results are identical.

## Contents

- [1. Before you start](#1-before-you-start)
- [2. Quick start in 2 minutes](#2-quick-start-in-2-minutes)
- [3. Using the web UI](#3-using-the-web-ui)
- [4. Using the command line](#4-using-the-command-line)
- [5. Reading a report](#5-reading-a-report) (findings, deleted commits, domains, other scanners, steps to reproduce)
- [6. Suppressing false positives](#6-suppressing-false-positives)
- [7. Running in CI](#7-running-in-ci)
- [8. Using the Claude Code subagent](#8-using-the-claude-code-subagent)
- [9. GitHub tokens and private repositories](#9-github-tokens-and-private-repositories)
- [10. Troubleshooting](#10-troubleshooting)
- [11. Security notes](#11-security-notes)
- [12. Limits](#12-limits)

## 1. Before you start

**Authorization.** Only scan repositories you own or have written permission to audit. The tool refuses to start from the UI until you tick the authorization box and say who authorized the scan, and it records that statement at the top of every report.

**Requirements**

| Need | Details |
| --- | --- |
| Python | 3.9 or newer (developed and tested on 3.13). The scanner and the web UI use only the standard library. Nothing to `pip install`. |
| Git | On your `PATH` (tested with 2.43; any reasonably recent version should work). |
| Network | Only for GitHub URLs and for GitHub history recovery. Local clones need none. |
| Optional | External scanners for more coverage: `gitleaks`, `trufflehog`, `semgrep`, `trivy`, `codeql`, `ggshield` (see [section 5.4](#54-other-scanners-gitleaks-trufflehog-semgrep-trivy-codeql-ggshield)); `gh` for `--use-gh-auth`; `dig` for exact DNS answers. |

Check your setup:

```
python3 --version
git --version
python3 github_batman.py --version
```

## 2. Quick start in 2 minutes

**Web UI**

```
python3 batman_web.py
```

The terminal prints a link like `http://127.0.0.1:8765/?token=...` and your browser opens it. Then:

1. Click **Run demo scan** in the left sidebar. It builds a synthetic repository with planted fake secrets and scans it, so you can see a full report without touching anything real.
2. Open the **Findings** tab and expand a card.
3. When you are ready, go to **New scan**, enter a repository, tick the authorization box and press **Start scan**.

**Command line**

```
python3 github_batman.py owner/name --authorized-by "I own this repo"
```

The report is written to `./batman-report-<name>-<timestamp>/report.md`, with `reproduce.md` next to it: the commands to check every finding by hand (see [section 5.5](#55-steps-to-reproduce)).

## 3. Using the web UI

### 3.1 Starting and stopping

```
python3 batman_web.py [--port 8765] [--no-browser] [--data-dir DIR] [--max-jobs 2] [--keep-days 30]
```

| Option | Meaning |
| --- | --- |
| `-p`, `--port N` | Port to listen on (or set `BATMAN_WEB_PORT`). Without it, 8765 is tried first and the next free port is used if it is taken. `0` picks any free port. If a port you asked for is busy, you are asked for another one (or the server exits with a message when there is no terminal). |
| `--no-browser` | Print the link but do not open a browser tab. |
| `--data-dir DIR` | Where job logs and reports are kept. Default `~/.github-batman/web`. |
| `--max-jobs N` | Scans that run at once. Extra scans wait in a queue. Default 2. |
| `--keep-days N` | Finished jobs older than N days are deleted at start-up. `0` keeps everything. |
| `--host`, `--allow-remote` | Bind to another address. See [section 11](#11-security-notes) before using these. |
| `--allowed-host NAME` | Accept an additional `Host` header value (trusted reverse proxy only). |

Stop the server with `Ctrl+C`. Running scans are cancelled and their temporary clones are removed.

**The access link.** Every start generates a fresh random token and prints it as part of the link. The first visit swaps the token for a cookie and removes it from the address bar. If you lose the link, stop and restart the server. To use a fixed token (for example in a service wrapper) set the environment variable `BATMAN_WEB_TOKEN` before starting.

### 3.2 The screen

| Area | What it does |
| --- | --- |
| Header chips | Shows whether git is found, whether a GitHub token is available, and how many of the six extra scanners are installed. |
| **New scan** | The scan form. |
| **History** | Every job, newest first, with its severity summary. Delete old ones here. |
| **Rules** | The detection rules and their default severity and confidence. |
| **Manual** | This document. |
| **Run demo scan** | Scans a built-in synthetic repository. |
| **Run self-test** | Runs the project's test suite on your machine and reports pass or fail. |
| Theme button | Switches dark and light. |

### 3.3 The New scan form

| Field | Notes |
| --- | --- |
| **Repository** | `owner/name`, a `https://github.com/...` URL, any `https://`, `ssh://` or `git@` Git URL, or an absolute path to a local clone. |
| **Authorization** | Required. Tick the box and write who authorized the audit, for example `Owner of the repo` or `Client audit, SOW 123`. |
| **GitHub token** | Optional. Needed for private repositories and strongly recommended for history recovery. See [section 9](#9-github-tokens-and-private-repositories). |
| **Keep for this session** | Holds the token in the server's memory so you do not retype it. It is never written to disk. |

**Advanced options**

| Option | Default | Meaning |
| --- | --- | --- |
| Recover force-pushed / deleted-branch commits | on | Asks GitHub for commits that history rewrites hid, and scans them. Needs network. |
| Check unreachable objects and reflog | on | Local clones only. Reads dangling commits, blobs and reflog entries. |
| Check domains found in the code with DNS | on | Looks up the public domains and subdomains found in the code to flag dead and dangling ones. Sends DNS queries only. See [section 5.3](#53-domains). |
| Include the generic high-entropy rule | on | Finds unknown secret formats. Turn it off if the result is too noisy. |
| Extra scanners (own section of the form) | the installed ones, except CodeQL and ggshield | One tick box per scanner, with its version or an install hint. Uninstalled tools are greyed out. See [section 5.4](#54-other-scanners-gitleaks-trufflehog-semgrep-trivy-codeql-ggshield). |
| Use my `gh auth token` | off | Borrows the token from your GitHub CLI login when no other token is set. |
| Fail (exit 1) at or above | high | Severity at which the job is marked as a gate failure. |
| Hide findings below | low | Raise it to see only the serious items. |
| Limit to newest N commits | all | Not recommended. Older history stays unchecked and is listed as a gap. |
| GitHub repo for API lookups | auto | Only for non-github.com remotes such as a mirror. |
| Extra deleted-commit SHAs | none | Full 40-character SHAs you know about, one per line, for example from GH Archive. |
| Skip paths | none | Globs such as `vendor/**`. Skipped paths are listed as a gap in the report. |
| Save the clone to | empty (clone deleted) | A full folder path on this machine, such as `~/batman-clones`. The mirror clone is kept there instead of being deleted. See [section 3.7](#37-keeping-the-cloned-repository). |

### 3.4 Watching a scan

The job page shows a live log, a stage hint and a **Cancel** button. A typical scan runs through four stages: inventory, reachable history, unreachable objects, GitHub recovery. Large repositories can take minutes. You can leave the page; the job keeps running and appears in **History**.

If a job ends as **failed**, the log explains why. The usual causes are a wrong target, a private repo without a token, or no network.

### 3.5 Reading the results

When the job finishes, tabs appear:

| Tab | What you will find |
| --- | --- |
| **Overview** | Severity counts (click one to filter), a gate banner, the **top three actions**, how much of the repository was covered, and the authorization statement. |
| **Findings** | One card per secret or sensitive item. Filter by severity, status, confidence or category, search by text, and sort. |
| **Deleted commits** | Every commit that no branch or tag reaches: full hash, message, author, date, files changed, why it is gone, findings inside it, and a command to restore it. Copy all hashes or download a CSV. |
| **Domains** | Domains and subdomains referenced in the code, with a DNS verdict (takeover candidate, dead domain, dead subdomain, alive, unknown, internal). Filter, search, copy or download as CSV. |
| **Deleted files** | Sensitive files deleted from `HEAD` but still in history. |
| **Filtered** | Everything dismissed as a false positive, with the reason and example locations. |
| **Not verified** | What this scan could not check. Read this before declaring a repository clean. |
| **Report & downloads** | `report.md`, `reproduce.md` (steps to reproduce), `findings.json`, `findings.sarif` and `run.log`, plus the Markdown report inline. |

Each finding card carries the same fields as the report (see [section 5](#5-reading-a-report)), a **Steps to reproduce** section with the commands to check it by hand and a **Copy commands** button (see [section 5.5](#55-steps-to-reproduce)), and two helpers: **Copy ignore snippet** and **Copy summary**.

### 3.6 Cleaning up after a scan or test

A scan deletes its own temporary clone when it ends. Three places let you remove what remains. Every delete button asks you to click a second time within a few seconds.

- **On the job page**, once a job has finished, the **Clean up** card has **Delete working files** (for example the demo repository; the reports and the log stay) and **Delete this job** (removes the reports too).
- **In History**, open **Storage and cleanup**. It shows how much space is used and lets you delete: the working files of all finished jobs; leftover temporary clones (from scans that were killed or run with `--keep-clone`; they contain the scanned secrets); the external scanners' cache (rules and databases that are downloaded again when needed); or all finished jobs. A running scan is never touched, and the scanner cache cannot be cleared while a scan runs.
- **On the command line:** `python3 github_batman.py --clean-temp` deletes leftover temporary clones, `--dry-run` only lists them, and `--clean-tool-cache` also empties the scanners' cache.

Your own repositories and your report folders are never deleted. Only directories this tool created in the system temp folder (named `batman-` plus eight random characters) are removed, only if you own them, and never while the scan that made them is still running. Symbolic links are not followed. Clones you kept with **Save the clone to** (`--save-clone`) are yours: no cleanup touches them.

Reports contain locations and redacted evidence, so delete jobs you no longer need. Finished jobs also expire automatically after `--keep-days`.

### 3.7 Keeping the cloned repository

By default a remote repository is mirror-cloned into a temporary folder (`/tmp/batman-xxxxxxxx/repo.git`) and deleted when the scan ends, even if the scan fails or is stopped. To keep the clone, choose a folder:

```bash
python3 github_batman.py owner/name --save-clone ~/batman-clones --authorized-by "I own this repo"
```

In the web UI, fill in **Save the clone to** under **Advanced options**.

- **Where it goes:** `<folder>/<repo>.git`, for example `~/batman-clones/widgets.git`. The folder is created if it does not exist. An existing clone is never overwritten: the next scan of the same repository saves `widgets-20261210-153000.git` instead.
- **What it holds:** a bare mirror (every branch, tag and pull-request ref, no working tree), plus the force-pushed and deleted-branch commits the scan fetched from GitHub, under `refs/batman-lost/<sha>`. GitHub may garbage-collect those commits later, so the saved clone can be the only copy left.
- **Where it is shown:** the scan prints `Clone saved at <path>`. `report.md` names it at the top. `findings.json` has it under `saved_clones`. The web UI shows it on the job's Overview tab. The first step of `reproduce.md` then becomes `cd <path>`, so you can check the findings without cloning again.
- **Local targets** are scanned in place and are never copied. If the scan clones the GitHub origin to recover deleted commits, that mirror is saved as `<repo>.git`. The folder may not be inside the scanned repository.
- **Privacy:** the clone is created readable only by you (mode 700). It holds the leaked secrets in plain text: keep it out of shared and synced folders, and delete the clone's folder when you are done.
- **Credentials:** a token given through `GITHUB_TOKEN` or the web UI is never written into the clone. A user name and password typed into the URL are removed from the clone's saved remote address.

`--keep-clone` is the older option: it keeps the whole temporary folder at a random path, and `--clean-temp` deletes it later.

### 3.8 Self-test

**Run self-test** executes the unit and integration tests on your machine, including a fake GitHub API and a throwaway repository with planted fake secrets. A green banner means the scanner behaves as specified in your environment. It never touches your repositories.

## 4. Using the command line

```
python3 github_batman.py TARGET [options]
```

`TARGET` is a GitHub URL, `owner/name`, another Git URL or a local path.

**Examples**

```
# A public GitHub repo
python3 github_batman.py owner/name --authorized-by "I own this repo"

# A private repo (token from the environment, never on the command line)
export GITHUB_TOKEN=...
python3 github_batman.py https://github.com/org/private-repo --authorized-by "Client audit SOW 123"

# A local clone: also checks reflog and dangling objects; the repo is never modified
python3 github_batman.py ~/code/myrepo --authorized-by "My own repo"

# Everything CI needs
python3 github_batman.py . --format md,json,sarif --fail-on high --out batman-out

# A recovered SHA you found elsewhere
python3 github_batman.py owner/name --lost-sha 0123456789abcdef0123456789abcdef01234567
```

**Options**

| Option | Meaning |
| --- | --- |
| `--authorized-by TEXT` | Ownership or permission statement recorded in the report. |
| `--out DIR` | Output directory. Default `./batman-report-<name>-<timestamp>`. |
| `--format LIST` | Any of `md`, `json`, `sarif`, `repro`, comma separated. Default `md,json,repro`. `repro` writes `reproduce.md` (section 5.5). |
| `--stdout` | Also print the Markdown report. |
| `--config FILE` | Suppressions and thresholds. Must live **outside** the scanned repo. |
| `--fail-on LEVEL` | `critical`, `high`, `medium`, `low` or `never`. Default `high`. |
| `--min-severity LEVEL` | Hide findings below this level. |
| `--no-recover` | Do not query GitHub for rewritten history. |
| `--recover-remote URL` | Fetch lost commits from this remote. |
| `--github-repo OWNER/NAME` | Use this repo for API lookups when the remote is not github.com. |
| `--lost-sha SHA` | Extra commit to recover and scan. Repeatable. |
| `--use-gh-auth` | Use `gh auth token` when no token variable is set. |
| `--no-fsck` | Skip unreachable-object enumeration. |
| `--no-entropy` | Disable the generic high-entropy rule. |
| `--resolve-domains` | Look up the public domains found in the code via DNS and flag dead and dangling ones. DNS queries only. |
| `--max-domains N` | Resolve at most N domains (default 300). The rest are listed as not checked. |
| `--max-commits N` | Limit history depth. Not recommended. |
| `--skip-path GLOB` | Skip matching paths. Repeatable. Reported as a gap. |
| `--tools LIST` | Run external scanners and merge their findings: any of `gitleaks,trufflehog,semgrep,trivy,codeql,ggshield`, or `all` (= the first four). Not-installed tools are reported, never fatal. |
| `--tools-list` | Show which external scanners are installed (with install hints) and exit. |
| `--with-gitleaks` | Old name for `--tools gitleaks`. |
| `--allow-third-party-upload` | Required to run `ggshield`, which uploads content to GitGuardian. See 5.4. |
| `--semgrep-config LIST` | Semgrep rulesets (default `p/security-audit,p/owasp-top-ten,p/secrets`). Registry names, or an absolute path to a local rules file on the CLI. |
| `--tool-timeout SECONDS` | Time limit per external scanner (default 900). |
| `--import-sarif FILE` | Merge findings from a SARIF file produced elsewhere (for example a CodeQL run from GitHub Actions). Repeatable. |
| `--no-gate-tools` | Findings from other scanners do not affect the `--fail-on` exit code (by default they do). |
| `--save-clone FOLDER` | Keep the mirror clone as `FOLDER/<repo>.git`, with the commits recovered from GitHub. Never overwrites an existing clone. **It contains the secrets.** See [section 3.7](#37-keeping-the-cloned-repository). |
| `--keep-clone` | Keep the temporary folder with the mirror clone at a random path. **It contains the secrets.** Remove it later with `--clean-temp`. |
| `--clean-temp` | Delete leftover temporary clones from killed or `--keep-clone` scans, then exit. Add `--dry-run` to only list them. |
| `--clean-tool-cache` | Also empty the external scanners' private cache (`~/.github-batman/tool-home`). |
| `--list-rules` | Print all detection rules and exit. |
| `-v` | Verbose progress on stderr. |

**Exit codes**

| Code | Meaning |
| --- | --- |
| 0 | Finished. No active finding at or above `--fail-on`. |
| 1 | Finished. At least one active finding at or above `--fail-on`. |
| 2 | Could not run: bad target, unusable config, missing git. |
| 130 | Interrupted. Temporary files were cleaned up. |

## 5. Reading a report

### 5.1 Findings

Every finding has the same fields.

| Field | Meaning |
| --- | --- |
| **Type** | What it is, for example `AWS access key ID` or `Private key`. |
| **Location** | File path and line, commit hash, branch or tag, author and date. If the same secret appears many times, the card shows the newest and lists the rest. |
| **Status** | `current tree`: still present in `HEAD`. `history only`: removed from the latest code but retrievable from history. `unreachable/deleted commit only`: exists only in the reflog, a dangling object or a GitHub-recovered commit. |
| **Evidence** | The match with the middle removed. Values shorter than 12 characters are not shown at all. Full secrets are never printed anywhere. |
| **Confidence** | `high`, `medium` or `low` with a one-line reason. Provider prefix plus valid length or checksum is high. A generic entropy match is low. |
| **Remediation** | The concrete next step. |
| **Fingerprint** | A short stable ID used to suppress a finding. |

**Severity and confidence**

- Findings are ordered by severity, then by recency.
- Low confidence lowers severity by one level.
- Findings in test, docs and example paths have their confidence reduced. Env files are the exception: `.env.test` or `tests/.env` usually feed real test runs (CI, end-to-end tests) with live credentials, so they are not downgraded. Templates such as `.env.example` still are.
- A keyword-named secret whose name suggests write or admin power (`OAUTH`, `MANAGEMENT`, `ADMIN`, `ROOT`, `MASTER`, `DEPLOY`, `WRITE`, `SERVICE_ROLE`, `PAT`, ...) is raised one level, up to high.
- A UUID-shaped value is usually a record ID. Under a secret-like name it is kept at low confidence, because some providers issue UUID keys; under a name that says it is an ID (`token_id`, `secretId`) it is filtered.
- One secret is reported once, even when several rules matched it in different files: the most specific rule leads, the finding takes the highest severity seen, and every place it appears is listed.

**Status decides urgency**

| Status | What to do |
| --- | --- |
| current tree | Rotate the credential **first**, then remove it from the code. |
| history only | Rotate. Deleting the file did not help: anyone with a clone still has it. |
| unreachable / deleted commit only | Rotate. GitHub keeps such commits reachable by SHA until it garbage-collects them. |

**Always rotate first.** Rewriting history with `git filter-repo` or BFG removes the copy in your repository, but it cannot take back a secret that someone already cloned or that a bot already scraped. Treat every real exposed credential as compromised.

### 5.2 Deleted commits

Deleted commits are commits that no branch or tag reaches any more. Each one is listed with:

| Field | Meaning |
| --- | --- |
| Hash | The full 40-character hash. Copy it, or copy all hashes at once. |
| Message | The full commit message (subject and body). |
| Author and committer | Name, e-mail and dates. |
| Parents | The commit it was built on, so you can see where it branched off. |
| Files changed | Added, modified and deleted files (first 60). |
| Why it is gone | `reflog only` (left behind by an amend, reset or rebase), `dangling` (reflog expired, not yet garbage-collected), `force-pushed over`, `deleted branch`, `overwritten push`, `supplied SHA`, or `hash only` when GitHub reported it but it could no longer be fetched. For GitHub cases it also shows the ref, the time and who did it. |
| Findings in it | Any secrets found inside this commit. Click one to jump to the finding. |
| Restore | A command that brings it back, for example `git branch recovered-1a2b3c4d <hash>`. For GitHub-only commits it is `git fetch origin <hash>` followed by a branch. |

Local clones show reflog and dangling commits. GitHub force-push and deleted-branch commits are found through the GitHub API (see [section 9](#9-github-tokens-and-private-repositories)). They are never removed by cloning, but GitHub may garbage-collect them after a while.

### 5.3 Domains

Every added line in the whole history is searched for domain names, including lines in deleted and unreachable commits. Lock files, vendored code and well-known public sites (w3.org, github.com, and similar) are skipped, as are reserved names such as `example.com`.

With the DNS check on, each public name gets one of these verdicts:

| Verdict | Meaning | What to do |
| --- | --- | --- |
| **takeover candidate** | The name is a CNAME to a hosting service (GitHub Pages, Heroku, S3, Azure and so on) whose target no longer exists. Someone may be able to claim that target and serve content on your name. | Remove the DNS record, or reclaim the resource. |
| **dead domain** | The whole domain does not exist in DNS. It may have expired or never been registered. | Check with a registrar or WHOIS. If it is free, anyone could register it and receive traffic or mail meant for your code. Remove or replace the references. |
| **dead subdomain** | The name does not exist but its parent domain does, or it is a CNAME to a name with no address. | The code points at something decommissioned. Remove it or fix it. |
| **no address** | The name exists in DNS but has no A/AAAA records (it may only carry mail or TXT records). A registered domain cannot be claimed by someone else. | Usually nothing. If the code expects to reach a server there, the reference is stale. |
| **alive** | The name resolves. | Nothing. This says nothing about whether the service behind it is healthy. |
| **unknown** | The resolver gave no usable answer (timeout, SERVFAIL). | Re-run later or from another network. |
| **internal** | A private suffix such as `.internal`, `.local`, `.lan` or `.corp`. Not checked, because public DNS cannot answer for it. | Internal names in source are worth a look on their own: they reveal your network layout. |
| **not checked** | The DNS check was off, or the limit or time budget was reached. | Re-scan with the DNS check on. |

Each row shows whether the name is still in the current code, only in history, or only in deleted commits, how often it appears, and where it was first seen.

**Notes and privacy**

- The check sends DNS queries to your resolver, so your resolver can see which names the repository mentions. Nothing is sent to those hosts themselves: no HTTP, no connections. If that matters for a client repository, turn the check off.
- If `dig` is installed it is used, which gives exact answers (NXDOMAIN versus no records, and CNAME targets). Without `dig`, the system resolver is used. It cannot detect CNAMEs or tell NXDOMAIN from a name with no address records, so takeover candidates cannot be found. The Domains tab says which resolver was used.
- If DNS does not answer for a few well-known control names (you are offline, or DNS is blocked), nothing is judged and every name shows `unknown`. This prevents an offline machine from reporting everything as dead.
- Split-horizon DNS can make a name that only exists inside your company look dead from outside. Check dead results before acting.
- Registration status is not checked: "may have expired" is a reason to look it up, not proof.

The report ends with the totals by severity, the **top three immediate actions** and the **areas that could not be fully verified**.

### 5.4 Other scanners (gitleaks, trufflehog, semgrep, trivy, codeql, ggshield)

github-batman can run well-known security tools over the same repository and merge their results, so one report covers secrets, code flaws, vulnerable dependencies and misconfigurations. In the web UI tick them under **Extra scanners**; on the command line use `--tools`.

```bash
python3 github_batman.py --tools-list                      # what is installed
python3 github_batman.py ~/code/repo --tools all           # gitleaks, trufflehog, semgrep, trivy
python3 github_batman.py ~/code/repo --tools semgrep,codeql --semgrep-config p/python,p/owasp-top-ten
```

| Scanner | Finds | Covers | Notes |
| --- | --- | --- | --- |
| gitleaks | Secrets | All history | Runs with its own config; the repo's `.gitleaks.toml` and `.gitleaksignore` are not used. |
| TruffleHog | Secrets | All history | Runs with `--no-verification`: it never tests a credential against a live service, so its results are "unverified" (never "valid" or "revoked"). |
| Semgrep | Code flaws (SAST) | Current tree (HEAD) | Needs network access to semgrep.dev for the rulesets. Metrics are off, and `# nosem` comments and `.semgrepignore` are ignored. |
| Trivy | Vulnerable dependencies, IaC and Docker misconfigurations, secrets | Current tree (HEAD) | Downloads its vulnerability database on first use. |
| CodeQL | Deep code flaws (SAST) | Current tree (HEAD) | **Opt-in: name it explicitly.** Only for languages that need no build (Python, JavaScript/TypeScript, Ruby, Java/Kotlin, C#, GitHub Actions): the repository's build is never run, because that would execute untrusted code. CodeQL's licence is free for open-source code and research; private code needs GitHub Advanced Security. |
| ggshield (GitGuardian) | Secrets | All history | **Opt-in and consent required** (`--allow-third-party-upload`, or the tick box in the UI). It sends the scanned content to GitGuardian, a third party, and GitGuardian also checks whether the secrets are valid. That conflicts with this tool's default rule that nothing leaves your machine and no credential is tested, so it is off unless you decide otherwise. Needs `GITGUARDIAN_API_KEY` in the environment of the process (the UI server reads it from its own environment; it is passed to ggshield only). |

**How to read the results**

- The **Other scanners** tab shows one row per scanner (status, version, time, count) and one table of findings, with severity, location, CWE where known, and a link to the matching github-batman finding.
- In `report.md`, what github-batman did not report (code flaws, vulnerable dependencies, secrets only another tool found) is listed first and in full. Matches of secrets github-batman already reported are counted per finding instead of repeated; `findings.json` has every one.
- A secret found by both github-batman and another scanner at the same place is marked **also found by** (on the finding card and in the report). Two independent detections raise confidence.
- **Only this scanner** marks a secret that another tool found and github-batman did not. Check those by hand: they are either a real miss or a false positive.
- Statuses: `ok`; `not-installed` (with install command); `blocked` (ggshield without consent); `skipped` (nothing to scan or a missing key); `error`; `timeout` (results are incomplete). A tool that did not run never fails the scan.
- Secret values are redacted on arrival, even if the tool printed them in full. Code snippets from SAST tools are not stored.
- Tree scanners see only the current tree. The report lists this under "Not verified".
- By default these findings count toward `--fail-on` (a Semgrep ERROR is `high`). Use `--no-gate-tools` to keep the gate based on github-batman's own findings.
- Severity mapping: gitleaks and TruffleHog `high`; GitGuardian `critical` if it reports the secret valid, else `high`; Semgrep ERROR `high`, WARNING `medium`, INFO `low`; CodeQL by `security-severity` (9 or more `critical`, 7 or more `high`, 4 or more `medium`); Trivy as reported.

**How they are run safely.** No shell is used. Each tool gets a minimal environment (no `GITHUB_TOKEN`, no cloud credentials), a private home folder under `~/.github-batman/tool-home`, a private working folder outside the repository, and a time limit; on a timeout the whole process group is killed. Tools that read the current tree get an exported copy of HEAD from which symlinks and tool configuration and ignore files (`.semgrepignore`, `.trivyignore`, `.gitleaksignore`, ...) were removed, so the repository cannot silence a scanner. Your repository is never modified.

**Other tools.** Any scanner that writes SARIF (including CodeQL in GitHub Actions) can be merged with `--import-sarif FILE`. GitHub's own secret scanning and CodeQL run on GitHub's servers and are not run from here; import their SARIF instead.

### 5.5 Steps to reproduce

Every scan also writes `reproduce.md`: plain `git` and `dig` commands that let you, or whoever receives your report, check each finding by hand without this tool. Finding numbers and fingerprints match `report.md`. The same steps are in `findings.json` (`reproduce` on each finding) and on each finding card in the web UI, with a **Copy commands** button.

1. **Get the repository.** For a remote target: `git clone --mirror <url> <name>.git` and `cd` into it. A mirror has every branch, tag and pull-request ref, as the scan saw them, and no working tree, so nothing from the repository runs. For a local target: `cd` into the clone that was scanned, because reflog entries and dangling objects exist only there.
2. **Per finding**, depending on what it is:

| Step | Command (example) | What it proves |
| --- | --- | --- |
| Show it | `git show <sha>:<path> \| grep -n -o -E -e '.{0,40}sk_l.{25}IxN.{0,20}'` | The secret is at that place. **Prints it in full.** |
| Show a deleted file | `git show '<sha>^:.env'` | The file's contents just before it was deleted. |
| The commit | `git show --stat --format=fuller <sha>` | Author, date, message and files match the report. |
| Current code | `git grep -c -E -e 'sk_l.{25}IxN' HEAD -- <path>` | Output: still in the code. No output: history only. Prints counts, not the secret. |
| History | `git log --all --reflog -G'sk_l.{25}IxN' -- <path>` | Every commit that added or removed it. |
| Refs | `git for-each-ref --contains <sha>` | Which branches, tags and PR refs carry it; no output for deleted commits. |
| Deleted commits | `git fetch origin <sha>` | GitHub still serves a force-pushed or deleted-branch commit. Also given as a `github.com/.../commit/<sha>` link. |

   Each step says what you should see when the finding is real (*Expected*).
3. **Domains** get `dig` commands with the expected answer (NXDOMAIN, a dangling CNAME, no address), plus the command that shows where the code mentions them.
4. **Deleted commits** get a command to view each one, and **other scanners' findings** a command to view the flagged lines.

How it stays safe:

- The commands find a secret again by the prefix, suffix and length that the redacted evidence already shows (`sk_l` + 25 characters + `IxN`). `reproduce.md` never contains a secret.
- Only the "show" steps print secrets. Run them on your own machine, not on a shared screen, and quote the redacted evidence in tickets, not their output.
- Every command only reads. Every value taken from the repository (paths, names) is shell-quoted, so a hostile file name cannot run anything.
- **Never test a credential to confirm it** (logging in, calling an API). That is an access to someone else's system. The steps prove the secret was committed, which is enough to rotate it or report it.

## 6. Suppressing false positives

Create a JSON file **outside** the repository you scan. A repository cannot allowlist itself.

```json
{
  "min_severity": "low",
  "fail_on": "high",
  "ignore": [
    {
      "fingerprint": "0123456789",
      "rule": "jwt",
      "reason": "Sample token from vendor docs; verified revoked",
      "expires": "2027-06-30"
    }
  ],
  "ignore_paths": [
    { "glob": "vendor/**", "reason": "Third-party code scanned in its own repo" }
  ]
}
```

Run with `--config path/to/batman-config.json`.

Rules for suppressions:

- Every entry needs a `reason`.
- An ignore is pinned to a fingerprint, which is computed from the rule and the matched value. If the value changes, the finding comes back.
- When one secret was matched by several rules, the finding lists the other rules' fingerprints too ("also ..." in the report, `also_fingerprints` in `findings.json`). An ignore entry for any of them suppresses the finding.
- Suppressed findings stay visible in the report, marked as suppressed. Nothing is hidden silently.
- In the web UI, open a finding and press **Copy ignore snippet**, paste it into your config file and write a real reason.

## 7. Running in CI

**GitHub Actions**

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
          fetch-depth: 0        # full history is required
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

Notes:

- Use `fetch-depth: 0`. A shallow clone hides history and the report will say so.
- Keep suppressions in a separate protected location and pass them with `--config`.
- Upload the output folder as a private artifact only. It contains redacted evidence and locations.

## 8. Using the Claude Code subagent

Copy the definition into your project or your user folder:

```
mkdir -p .claude/agents
cp agents/github-batman.md .claude/agents/
```

Then ask Claude Code, for example: *"Use the github-batman agent to audit this repo. I own it."*

The agent runs the scanner, treats everything inside the repository as untrusted data, never tests discovered credentials against live systems and ends with the severity totals, the top three actions and the gaps.

## 9. GitHub tokens and private repositories

A token is optional for public repositories and required for private ones. It also raises the GitHub API rate limit from 60 to 5,000 requests per hour and lets the Activity API list force-pushes.

**Recommended token:** a fine-grained personal access token limited to the single repository, with read-only **Contents** and **Metadata**. Do not use a token with write access.

| Where the token can come from | Notes |
| --- | --- |
| The form field in the UI | Used for this scan only unless you tick *Keep for this session*. |
| `GITHUB_TOKEN` or `GH_TOKEN` environment variable | Read by both the CLI and the server. |
| `gh auth token` | Only if you opt in with `--use-gh-auth` or the checkbox. |

The token is passed to git through environment variables, never through the command line, and is scrubbed from logs and reports. It is never stored in job files, never sent back to the browser and never used for anything except cloning and the history queries.

## 10. Troubleshooting

| Symptom | Fix |
| --- | --- |
| Browser shows "401" or "unauthorized" | Open the full link printed in the terminal, including `?token=...`. If it was lost, restart the server. |
| "Host not allowed" | You opened the UI through a name other than `127.0.0.1` or `localhost`. Use the printed link, or add `--allowed-host`. |
| Port already in use | Choose one yourself: `python3 batman_web.py --port 9000`. Without `--port` the next free port is picked automatically and printed. |
| "git not found" chip is red | Install git and make sure it is on `PATH`. |
| Job fails with an authentication error | The repository is private or does not exist. Add a token. |
| "Rate limit" in the log | Add a token. |
| "Recovery skipped" in Not verified | No GitHub remote, no network, or recovery disabled. Pass `--github-repo` or `--lost-sha` if you know where the history is. |
| "Shallow clone" in Not verified | The local clone is shallow. Run `git fetch --unshallow` and scan again. |
| Domains all show "unknown" | DNS was not reachable from your machine, so nothing was judged. Check your connection or resolver and re-scan. |
| No takeover candidates ever appear | `dig` is not installed, so CNAME records cannot be seen. Install `dnsutils` (Debian/Ubuntu) or `bind-utils` (Fedora/RHEL). |
| Disk fills up with `batman-xxxxxxxx` folders in the temp directory | Scans that were killed (power loss, `kill -9`) cannot clean up. Run `python3 github_batman.py --clean-temp`, or use **Storage and cleanup** in History. |
| Too many low-confidence findings | Turn off the generic high-entropy rule, raise **Hide findings below**, or suppress known ones. |
| Scan is slow | Very large histories take minutes. Use `--skip-path` for generated or vendored folders. Skipped paths are listed as a gap. |
| Exit code 2 | The log's last line names the cause: bad target, config inside the scanned repo, or a bad option. |
| Self-test fails | Copy the log from the job page when asking for help. |

## 11. Security notes

- **The server is local.** It listens on `127.0.0.1` only and refuses other addresses unless you pass `--allow-remote`. It speaks plain HTTP, so do not expose it to a network. If you really need remote access, put it behind an SSH tunnel or an authenticated HTTPS reverse proxy.
- **Access control.** A random per-run token, an `HttpOnly` `SameSite=Strict` cookie, a `Host` allow-list (against DNS rebinding) and an `Origin` check on every change request protect the API from other websites and other local users.
- **Repository content is untrusted.** File names, commit messages and secrets can contain anything, including HTML. The UI renders them as plain text and sets a strict content security policy with no inline scripts.
- **Your repository is not modified.** Local scans are read-only. Git runs with hooks, filters, external diff and external helpers disabled.
- **No credential is ever tried.** Findings are never validated against live services. That is deliberate: testing a stolen-looking credential is itself an access. TruffleHog runs with verification off. The one exception you can choose is ggshield, which sends content to GitGuardian and lets it validate secrets; it needs an explicit consent every time.
- **External scanners run isolated.** No tokens in their environment, their own configuration, a private home folder, a time limit, and a copy of HEAD with the repository's own scanner config removed. They still run code you installed on your machine, so install them from their official sources.
- **Reports are sensitive.** They list where secrets are, even though values are redacted. Keep them private and delete jobs you no longer need.
- **`--save-clone` and `--keep-clone` keep real secrets on disk.** Use them only when you must, keep the folder private, and delete it afterwards (`--clean-temp` removes `--keep-clone` folders; delete a `--save-clone` folder yourself).

## 12. Limits

- Detection is pattern, checksum and entropy based. It will miss secrets with no recognizable shape (for example a plain password in prose) and may flag look-alikes. Read the **Filtered** and **Not verified** tabs.
- Binary files are not searched, except for their file names.
- Domain extraction is pattern based: names built at run time (`"api-" + env + ".example.org"`) or written without a URL scheme and with an uncommon ending (anything but `.com`, `.net`, `.org`, `.io` and a few more) are missed. Domains only found in base64 or compressed data are not extracted.
- Secrets inside nested submodules, Git LFS objects and compressed archives are not opened. The report lists submodules and LFS use as gaps.
- GitHub recovery depends on what GitHub still keeps. Commits that were never pushed, or that GitHub has already garbage-collected, cannot be recovered. The recovery path was verified against a simulated API only, not live against github.com.
- A remote clone contains no reflog or dangling objects, so those checks apply to local clones only.
- **Verification status of the scanner integrations.** All six were run for real on 2026-12-10 (Kali Linux, x86_64) against the built-in demo repository: gitleaks 8.30.1, TruffleHog 3.100.1, Semgrep 1.189.0 (registry rulesets), Trivy 0.76.2, CodeQL 2.27.6 and ggshield 1.57.0 (GitGuardian API). Each finished with status `ok`, and its findings were parsed, merged into the report and matched to github-batman's own findings. That is one small synthetic repository: CodeQL was exercised for Python only, and other languages, very large histories and other tool versions have not been tried. The automated tests still use stand-in programs that print each tool's documented output format, so they check command lines, isolation, parsing, redaction and failure handling without the tools installed. On a new machine, check with `--tools-list` and a first scan on a test repository.
- Other scanners are only as current as their rules and databases. Semgrep and Trivy need network access to fetch them.
- A clean report is not proof of a clean repository. It means nothing was found by these methods within the covered scope.
