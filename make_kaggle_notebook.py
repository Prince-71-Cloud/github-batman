"""Build github_batman_kaggle.ipynb: scan one repo, a whole GitHub organization/user, or a demo, on Kaggle.

Run this after changing the scanner:  python3 make_kaggle_notebook.py [output.ipynb]
The notebook embeds a compressed copy of github_batman.py, batman_tools.py and tests/fixture_repo.py,
so it runs without a Kaggle Dataset. An attached dataset with github_batman.py takes precedence.
"""
import base64
import io
import json
import os
import re
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
EMBED = ["github_batman.py", "batman_tools.py", "tests/fixture_repo.py"]
OUT_PATH = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "github_batman_kaggle.ipynb")

buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=9) as tar:
    for rel in EMBED:
        info = tar.gettarinfo(os.path.join(HERE, rel), arcname=rel)
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        info.mtime = 0
        with open(os.path.join(HERE, rel), "rb") as fh:
            tar.addfile(info, fh)
B64 = base64.b64encode(buf.getvalue()).decode()
VERSION = re.search(r'^VERSION = "([^"]+)"', open(os.path.join(HERE, "github_batman.py")).read(), re.M).group(1)

cells = []


def md(text):
    cells.append({"cell_type": "markdown", "metadata": {}, "source": text.strip("\n").splitlines(keepends=True)})


def code(text, hidden=False):
    meta = {"jupyter": {"source_hidden": True, "outputs_hidden": False}, "collapsed": False} if hidden else {}
    cells.append({"cell_type": "code", "metadata": meta, "execution_count": None, "outputs": [],
                  "source": text.strip("\n").splitlines(keepends=True)})


md(r"""
# GitHub-Batman on Kaggle: repository and organization scans

Scans the **full history** of one repository, or of **every repository in a GitHub organization (or user account)**, for leaked secrets, sensitive data, recoverable deleted commits and domains, using `github_batman.py`. For an organization the notebook lists its repositories through the GitHub API, scans each one, and combines the results into one organization report.

> **Authorized use only.** Scan organizations and repositories you own or have written permission to audit.

### Before you run
1. **No upload needed**: the scanner is embedded in this notebook (cell 2). To use a newer copy instead, attach a Kaggle Dataset containing `github_batman.py` with **Add Input**; it takes precedence.
2. **Session options** (right panel): **Internet: On** (needs a phone-verified Kaggle account) and **Accelerator: None** (the scanner does not use a GPU, so don't spend GPU quota).
3. **Add-ons → Secrets** → add `GITHUB_TOKEN` and attach it to this notebook. Strongly recommended for organizations: without it only public repos are listed and the GitHub API allows 60 requests/hour. For private repos the token needs read access to them (classic token: `repo` scope; fine-grained: the organization as resource owner with *Contents: read*; SSO organizations: authorize the token for SSO).
4. **Keep this notebook private.** Logs, reports and everything in `/kaggle/working` are kept when you *Save Version*.
5. **Telegram (optional)**: add the secrets `TELEGRAM_BOT_TOKEN` (from @BotFather) and `TELEGRAM_CHAT_ID` (message your bot, then open `https://api.telegram.org/bot<token>/getUpdates` and copy `chat.id`). When the scan ends the notebook sends a summary and the report zip, before Kaggle saves the version, so you get the results even if the save fails.
6. **Large organizations**: an interactive session ends after ~12 h (or sooner when idle). Use **Save Version → Save & Run All** to run in the background, set `MAX_REPOS` / `MAX_REPO_SIZE_MB`, and rerun the scan cell after an interruption: with `RESUME = True` finished repositories are skipped.

Edit the settings cell, then **Run All**.
""")

md("## 1. Settings")
code(r'''
# What to scan:
#   organization or user: "https://github.com/my-org", "github.com/my-org" or "my-org"
#   one repository:       "https://github.com/owner/name" or "owner/name"
#   "demo":               a synthetic two-repo organization full of fake secrets (needs tests/)
TARGET = "demo"
AUTHORIZED_BY = ""          # required: who authorized this scan, e.g. "Security team, engagement #42"

# --- organization / account scans ---
INCLUDE_PRIVATE = True      # private/internal repos the token can read
INCLUDE_FORKS = False       # forks mostly repeat upstream history
INCLUDE_ARCHIVED = True     # archived repos still leak secrets
ONLY_REPOS = []             # scan only names matching these globs, e.g. ["api-*", "infra"]
SKIP_REPOS = []             # never scan these, e.g. ["*-docs", "website"]
MAX_REPOS = 0               # 0 = all; otherwise the N most recently pushed
MAX_REPO_SIZE_MB = 2000     # skip repos bigger than this (GitHub's reported size); 0 = no limit
PARALLEL = 2                # repositories scanned at the same time (Kaggle CPU sessions have 4 cores)
REPO_TIMEOUT_MIN = 60       # stop one repository's scan after this many minutes
RESUME = True               # skip repositories that already have a finished report in this run folder

# --- scan options (every repository) ---
RESOLVE_DOMAINS = True      # check referenced domains in DNS (dead domains, takeover candidates)
RECOVER_DELETED = True      # ask GitHub for force-pushed / deleted-branch commits (uses API requests)
TOOLS = []                  # extra scanners: any of "gitleaks", "trufflehog", "semgrep", "trivy", "ggshield"
SKIP_PATHS = []             # fnmatch globs of paths to skip, e.g. ["vendor/*", "*.min.js"]
FORMATS = "md,json,repro"   # add ",sarif" for SARIF files
SAVE_CLONE = False          # keep mirror clones in /kaggle/working/clones (they contain the secrets!)
SHOW_REPORT = True          # render a short preview of the report in the notebook (full files are in the zip)
SHOW_MAX_KB = 30            # cap on Markdown shown per cell: big outputs crash Kaggle's HTML render on Save Version (exit 137)
EXTRA_ARGS = []             # any other github_batman.py flags, e.g. ["--max-commits", "5000"]

GITHUB_TOKEN_SECRET = "GITHUB_TOKEN"        # Kaggle secret name; "" to skip
GITGUARDIAN_SECRET = "GITGUARDIAN_API_KEY"  # only used when "ggshield" is in TOOLS

# --- Telegram notification when the scan is done (optional) ---
TELEGRAM_TOKEN_SECRET = "TELEGRAM_BOT_TOKEN"  # Kaggle secret holding the bot token from @BotFather; "" = no Telegram
TELEGRAM_CHAT_SECRET = "TELEGRAM_CHAT_ID"     # Kaggle secret holding your chat id (or a private group's id)
TELEGRAM_SEND_ZIP = True    # also send the report zip (it contains finding evidence: send it only to a private chat)
''')

md("## 2. Embedded scanner code\nCompressed copy of `github_batman.py`, `batman_tools.py` and `tests/fixture_repo.py` (hidden; regenerate with `make_kaggle_notebook.py`).")
code('EMBEDDED_VERSION = "' + VERSION + '"\nEMBEDDED_CODE = """\n' + "\n".join(B64[i:i + 100] for i in range(0, len(B64), 100)) + '\n"""', hidden=True)

md("## 3. Set up: find the code, check Python, git and internet")
code(r'''
import concurrent.futures, csv, fnmatch, glob, json, os, pathlib, re, shutil, signal, subprocess, sys, threading, time
import urllib.error, urllib.parse, urllib.request

ON_KAGGLE = os.path.isdir("/kaggle/input")
WORK = pathlib.Path("/kaggle/working") if ON_KAGGLE else pathlib.Path.cwd()

import base64, io, tarfile

hits = sorted(glob.glob("/kaggle/input/**/github_batman.py", recursive=True)) if ON_KAGGLE else []
if not hits and not ON_KAGGLE and os.path.isfile("github_batman.py"):
    hits = [os.path.abspath("github_batman.py")]
CODE = WORK / "batman" if ON_KAGGLE else pathlib.Path(hits[0]).parent if hits else WORK / "batman"
if hits and ON_KAGGLE:
    # attached dataset wins; /kaggle/input is read-only, so work from a copy
    shutil.copytree(pathlib.Path(hits[0]).parent, CODE, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__", "batman-report-*"))
    print("code: attached dataset", pathlib.Path(hits[0]).parent)
elif not hits:
    CODE.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(base64.b64decode(EMBEDDED_CODE)), mode="r:gz") as tar:
        if hasattr(tarfile, "data_filter"):
            tar.extractall(CODE, filter="data")
        else:
            tar.extractall(CODE)
    print(f"code: copy embedded in this notebook (github-batman {EMBEDDED_VERSION})")
SCANNER = str(CODE / "github_batman.py")
print("code folder:", CODE)

assert sys.version_info >= (3, 9), f"Python 3.9+ needed, this is {sys.version}"
if not shutil.which("git"):
    print("git missing, installing ...")
    subprocess.run("apt-get -qq update && apt-get -qq install -y git", shell=True, check=True)
print(subprocess.run(["git", "--version"], capture_output=True, text=True).stdout.strip(), "| Python", sys.version.split()[0])
print("github-batman", subprocess.run([sys.executable, SCANNER, "--version"], capture_output=True, text=True).stdout.strip())

try:
    urllib.request.urlopen("https://github.com", timeout=10)
    print("internet: ok")
except urllib.error.HTTPError:
    print("internet: ok")                 # any HTTP answer means we are online
except Exception as e:
    print(f"internet: NOT reachable ({e}). Turn on Settings -> Internet, or only the demo will work.")
''')

md("## 4. Load secrets (GitHub token, Telegram)")
code(r'''
def kaggle_secret(name):
    if not name:
        return ""
    try:
        from kaggle_secrets import UserSecretsClient
        return UserSecretsClient().get_secret(name) or ""
    except Exception as e:
        print(f"secret {name!r} not loaded ({type(e).__name__}); add it under Add-ons -> Secrets and attach it to this notebook")
        return ""

if not (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")):
    tok = kaggle_secret(GITHUB_TOKEN_SECRET)
    if tok:
        os.environ["GITHUB_TOKEN"] = tok
TOKEN = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
print("GitHub token:", "set (value hidden)" if TOKEN else "not set: public repos only, 60 API requests/hour")

if "ggshield" in TOOLS and not os.environ.get("GITGUARDIAN_API_KEY"):
    key = kaggle_secret(GITGUARDIAN_SECRET)
    if key:
        os.environ["GITGUARDIAN_API_KEY"] = key

TG_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN") or kaggle_secret(TELEGRAM_TOKEN_SECRET)
TG_CHAT = (os.environ.get("TELEGRAM_CHAT_ID") or (kaggle_secret(TELEGRAM_CHAT_SECRET) if TG_TOKEN else "")).strip()

def tg_send(text, file=None):
    """Send a Telegram message, or a document with the text as caption. Never prints the token."""
    if not (TG_TOKEN and TG_CHAT):
        return False
    url = f"https://api.telegram.org/bot{TG_TOKEN}/" + ("sendDocument" if file else "sendMessage")
    try:
        if file:
            boundary = "batman" + os.urandom(8).hex()
            parts = []
            for k, v in (("chat_id", TG_CHAT), ("caption", text[:1024])):
                parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
            parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="document"; filename="{pathlib.Path(file).name}"\r\n'
                         f'Content-Type: application/zip\r\n\r\n'.encode() + pathlib.Path(file).read_bytes() + b"\r\n")
            body = b"".join(parts) + f"--{boundary}--\r\n".encode()
            req = urllib.request.Request(url, data=body, headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
        else:
            req = urllib.request.Request(url, data=urllib.parse.urlencode({"chat_id": TG_CHAT, "text": text[:4096]}).encode())
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.load(r).get("ok", False)
    except urllib.error.HTTPError as e:
        try:
            why = json.load(e).get("description", "")
        except Exception:
            why = ""
        print(f"Telegram: HTTP {e.code} {why}".replace(TG_TOKEN, "***"))
    except Exception as e:
        print(f"Telegram: {type(e).__name__}".replace(TG_TOKEN, "***"))
    return False

if TG_TOKEN and TG_CHAT:
    print("Telegram:", "ok, notifications on" if tg_send("GitHub-Batman: Kaggle notebook started, scanning " + str(TARGET)) else "set but the test message failed (check the token, the chat id, and that you pressed Start in the bot)")
elif TELEGRAM_TOKEN_SECRET:
    print("Telegram: off (secrets", TELEGRAM_TOKEN_SECRET, "/", TELEGRAM_CHAT_SECRET, "not both set)")
''')

md("## 5. Install extra scanners (only if `TOOLS` is set)")
code(r'''
BIN = pathlib.Path("/usr/local/bin")
if not os.access(BIN, os.W_OK):
    BIN = pathlib.Path.home() / ".local" / "bin"
    BIN.mkdir(parents=True, exist_ok=True)
    os.environ["PATH"] = f"{BIN}:{os.environ['PATH']}"

def sh(cmd):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if r.returncode:
        print((r.stdout + r.stderr).strip()[-800:])
    return r.returncode == 0

def latest_tag(repo):
    req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest", headers={"Accept": "application/vnd.github+json"})
    if TOKEN:
        req.add_header("Authorization", f"Bearer {TOKEN}")
    return json.load(urllib.request.urlopen(req, timeout=20))["tag_name"]

INSTALL = {
    "gitleaks":   lambda: (lambda t: sh(f"curl -sSfL https://github.com/gitleaks/gitleaks/releases/download/{t}/gitleaks_{t[1:]}_linux_x64.tar.gz"
                                         f" | tar -xz -C {BIN} gitleaks"))(latest_tag("gitleaks/gitleaks")),
    "trufflehog": lambda: sh(f"curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b {BIN}"),
    "trivy":      lambda: sh(f"curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b {BIN}"),
    "semgrep":    lambda: sh(f"{sys.executable} -m pip install -q semgrep"),
    "ggshield":   lambda: sh(f"{sys.executable} -m pip install -q ggshield"),
}
for t in TOOLS:
    if shutil.which(t):
        print(f"{t}: already installed")
    elif t not in INSTALL:
        print(f"{t}: no automatic install here (codeql needs a manual bundle download); it will be skipped")
    else:
        print(f"{t}: installing ...", end=" ", flush=True)
        try:
            ok = INSTALL[t]()
        except Exception as e:
            ok = False
            print(e, end=" ")
        print("ok" if ok and shutil.which(t) else "FAILED")

if TOOLS:
    print(subprocess.run([sys.executable, SCANNER, "--tools-list"], capture_output=True, text=True).stdout)
''')

md("## 6. Find the repositories to scan\nFor an organization or user this lists every repository through the GitHub API and applies the filters from the settings cell.")
code(r'''
API = "https://api.github.com"

def gh_get(path, params=None):
    """GET a GitHub API path; returns (json, headers), or (None, headers) on 404. Waits out short rate-limit resets."""
    url = path if path.startswith("http") else API + path
    if params:
        url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                                               "User-Agent": "github-batman-notebook"})
    if TOKEN:
        req.add_header("Authorization", f"Bearer {TOKEN}")
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r), r.headers
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None, e.headers
            if e.code in (403, 429) and (e.headers.get("X-RateLimit-Remaining") == "0" or e.headers.get("Retry-After")):
                wait = int(e.headers.get("Retry-After") or max(5, int(e.headers.get("X-RateLimit-Reset", "0")) - time.time() + 2))
                if wait > 900:
                    raise SystemExit(f"GitHub API rate limit reached; it resets in {wait // 60} min. Add a GITHUB_TOKEN secret.")
                print(f"rate limited, waiting {wait}s ...")
                time.sleep(wait)
                continue
            if e.code == 401:
                raise SystemExit("GitHub rejected the token (401): check the GITHUB_TOKEN secret.")
            raise
        except urllib.error.URLError:
            if attempt == 3:
                raise
            time.sleep(5 * (attempt + 1))
    raise SystemExit(f"GitHub API request failed: {url}")

def gh_paged(path, params):
    out, url, p = [], path, dict(params, per_page=100)
    while url:
        data, headers = gh_get(url, p)
        if data is None:
            break
        out += data
        m = re.search(r'<([^>]+)>;\s*rel="next"', headers.get("Link", "") or "")
        url, p = (m.group(1), None) if m else (None, None)
    return out

def api_remaining():
    data, _ = gh_get("/rate_limit")
    return (data or {}).get("resources", {}).get("core", {}).get("remaining", 0)

def parse_target(t):
    t = t.strip()
    if t.lower() == "demo":
        return "demo", "demo"
    path = re.sub(r"^(https?://)?(www\.)?github\.com/", "", t).split("?")[0].split("#")[0].strip("/")
    path = re.sub(r"^orgs/", "", path)
    parts = [x for x in path.split("/") if x]
    if not parts or not re.fullmatch(r"[A-Za-z0-9_.-]+", parts[0]):
        raise SystemExit(f"Cannot read TARGET {t!r}: use an organization URL, owner/name or 'demo'.")
    if len(parts) == 1 or parts[1] in ("repositories", "people", "teams", "projects", "packages"):
        return "account", parts[0]
    return "repo", f"{parts[0]}/{re.sub(r'[.]git$', '', parts[1])}"

def matches(name, globs):
    return any(fnmatch.fnmatch(name.lower(), g.lower()) or fnmatch.fnmatch(name.split("/")[-1].lower(), g.lower()) for g in globs)

MODE, NAME = parse_target(TARGET)
if MODE != "demo" and not AUTHORIZED_BY.strip():
    raise SystemExit("Set AUTHORIZED_BY in the settings cell: only scan what you own or are permitted to audit.")
AUTH = AUTHORIZED_BY.strip() or "Built-in demo fixture (synthetic data)"
repos, skipped = [], []

if MODE == "demo":
    sys.path.insert(0, str(CODE / "tests"))
    try:
        import fixture_repo
    except ImportError:
        raise SystemExit("Demo needs tests/fixture_repo.py (embedded copy, or tests/ in the attached dataset).")
    demo_root = pathlib.Path("/tmp") / f"batman-demo-{int(time.time())}"
    for n in ("payments-api", "web-frontend"):
        d = demo_root / n
        d.mkdir(parents=True)
        fixture_repo.build_fixture_repo(str(d))
        repos.append({"name": f"demo-org/{n}", "target": str(d), "private": False, "size_mb": 0, "pushed_at": "", "local": True})
    ACCOUNT, KIND = "demo-org", "Organization (synthetic)"

elif MODE == "repo":
    info, _ = gh_get(f"/repos/{NAME}")
    if info is None:
        raise SystemExit(f"{NAME}: not found (private repos need a token with access).")
    repos.append({"name": info["full_name"], "target": info["html_url"], "private": info["private"],
                  "size_mb": round(info["size"] / 1024, 1), "pushed_at": info.get("pushed_at") or ""})
    ACCOUNT, KIND = info["owner"]["login"], "single repository"

else:
    acct, _ = gh_get(f"/users/{NAME}")
    if acct is None:
        raise SystemExit(f"GitHub account {NAME!r} not found.")
    ACCOUNT, KIND = acct["login"], acct["type"]
    if KIND == "Organization":
        listed = gh_paged(f"/orgs/{ACCOUNT}/repos", {"type": "all"})
    else:
        me = gh_get("/user")[0] if TOKEN else None
        if me and me["login"].lower() == ACCOUNT.lower():
            listed = gh_paged("/user/repos", {"affiliation": "owner", "visibility": "all"})
        else:
            listed = gh_paged(f"/users/{ACCOUNT}/repos", {"type": "owner"})
    listed.sort(key=lambda r: r.get("pushed_at") or "", reverse=True)
    for r in listed:
        size_mb = round(r.get("size", 0) / 1024, 1)
        why = ("private" if r["private"] and not INCLUDE_PRIVATE else
               "fork" if r["fork"] and not INCLUDE_FORKS else
               "archived" if r["archived"] and not INCLUDE_ARCHIVED else
               "not in ONLY_REPOS" if ONLY_REPOS and not matches(r["full_name"], ONLY_REPOS) else
               "in SKIP_REPOS" if matches(r["full_name"], SKIP_REPOS) else
               f"larger than {MAX_REPO_SIZE_MB} MB" if MAX_REPO_SIZE_MB and size_mb > MAX_REPO_SIZE_MB else "")
        if why:
            skipped.append((r["full_name"], why))
            continue
        repos.append({"name": r["full_name"], "target": r["html_url"], "private": r["private"], "size_mb": size_mb,
                      "pushed_at": r.get("pushed_at") or "", "archived": r["archived"]})
    if MAX_REPOS and len(repos) > MAX_REPOS:
        skipped += [(r["name"], f"over MAX_REPOS={MAX_REPOS}") for r in repos[MAX_REPOS:]]
        repos = repos[:MAX_REPOS]
    if not TOKEN:
        print("No token: only public repositories are listed.")

print(f"{KIND}: {ACCOUNT} -> {len(repos)} repositor{'y' if len(repos) == 1 else 'ies'} to scan, {len(skipped)} skipped")
for r in repos:
    print(f"  + {r['name']:<55} {'private ' if r.get('private') else ''}{r['size_mb']} MB  pushed {r['pushed_at'][:10]}")
for n, why in skipped:
    print(f"  - {n:<55} skipped: {why}")
if not repos:
    raise SystemExit("Nothing to scan: check the target and the filters.")
''')

md("## 7. Scan\nEach repository gets its own folder with `report.md`, `reproduce.md`, `findings.json` and `scan.log`. Rerun this cell after an interruption: finished repositories are skipped (`RESUME`).")
code(r'''
RUN_DIR = WORK / "reports" / re.sub(r"[^A-Za-z0-9._-]+", "-", ACCOUNT if MODE != "repo" else repos[0]["name"])
RUN_DIR.mkdir(parents=True, exist_ok=True)
print_lock, api_lock = threading.Lock(), threading.Lock()
API_FLOOR = 200          # keep this many API requests in reserve; below it, deleted-commit recovery is skipped

def repo_dir(name):
    return RUN_DIR / re.sub(r"[^A-Za-z0-9._-]+", "__", name)

def summarize(fj):
    s = json.loads(fj.read_text())["summary"]
    return {"findings": s["total"], **{k: s["by_severity"].get(k, 0) for k in ("critical", "high", "medium", "low")},
            "current_tree": s["by_status"].get("current tree", 0), "deleted_commits": s["deleted_commits"],
            "dead_domains": s["domains"]["dead"], "takeover_candidates": s["domains"]["takeover_candidates"],
            "tool_findings": s["tool_findings"]["total"]}

def scan_one(repo):
    out = repo_dir(repo["name"])
    fj = out / "findings.json"
    if RESUME and fj.exists():
        return {"repo": repo["name"], "status": "done (earlier run)", "seconds": 0, "note": "", **summarize(fj)}
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    cmd = [sys.executable, SCANNER, repo["target"], f"--authorized-by={AUTH}", f"--out={out}", f"--format={FORMATS}", "--fail-on=never"]
    note = ""
    recover = RECOVER_DELETED and not repo.get("local")
    if recover and TOKEN:
        with api_lock:
            if api_remaining() < API_FLOOR:
                recover, note = False, "deleted-commit recovery skipped: GitHub API budget low"
    elif recover and not TOKEN:
        note = "no token: deleted-commit recovery limited"
    if not recover:
        cmd.append("--no-recover")
    if RESOLVE_DOMAINS:
        cmd.append("--resolve-domains")
    if TOOLS:
        cmd.append("--tools=" + ",".join(TOOLS))
        if "ggshield" in TOOLS:
            cmd.append("--allow-third-party-upload")   # ggshield sends content to GitGuardian
    cmd += [f"--skip-path={p}" for p in SKIP_PATHS]
    if SAVE_CLONE:
        cmd.append(f"--save-clone={WORK / 'clones'}")
    cmd += EXTRA_ARGS

    t0 = time.time()
    with open(out / "scan.log", "w") as log:
        p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, cwd=str(CODE), start_new_session=True)
        try:
            rc = p.wait(timeout=REPO_TIMEOUT_MIN * 60 if REPO_TIMEOUT_MIN else None)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGTERM)          # the scanner deletes its temp clone on SIGTERM
            try:
                p.wait(timeout=60)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                p.wait()
            rc = "timeout"
    secs = round(time.time() - t0)
    if rc == 0 and fj.exists():
        return {"repo": repo["name"], "status": "done", "seconds": secs, "note": note, **summarize(fj)}
    tail = [l.strip() for l in (out / "scan.log").read_text(errors="replace").splitlines() if l.strip()][-1:]
    status = f"timeout after {REPO_TIMEOUT_MIN} min" if rc == "timeout" else f"error (exit {rc})"
    return {"repo": repo["name"], "status": status, "seconds": secs, "note": (tail[0][:200] if tail else note)}

results, t_all = [], time.time()
print(f"Scanning {len(repos)} repositor{'y' if len(repos) == 1 else 'ies'}, {PARALLEL} at a time -> {RUN_DIR}\n")
with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, PARALLEL)) as pool:
    futs = {pool.submit(scan_one, r): r for r in repos}
    for i, f in enumerate(concurrent.futures.as_completed(futs), 1):
        try:
            res = f.result()
        except Exception as e:
            res = {"repo": futs[f]["name"], "status": "error", "seconds": 0, "note": f"{type(e).__name__}: {e}"}
        results.append(res)
        sev = ", ".join(f"{res.get(k, 0)} {k}" for k in ("critical", "high", "medium", "low") if res.get(k))
        line = f"[{i}/{len(repos)}] {res['repo']:<50} {res['status']:<18}"
        if "findings" in res:
            line += f" {res['findings']} findings" + (f" ({sev})" if sev else "")
        if res.get("seconds"):
            line += f"  {res['seconds']}s"
        if res.get("note"):
            line += f"\n       {res['note']}"
        with print_lock:
            print(line, flush=True)

order = {r["name"]: i for i, r in enumerate(repos)}
results.sort(key=lambda r: order.get(r["repo"], 0))
(RUN_DIR / "scan-status.json").write_text(json.dumps({"target": TARGET, "account": ACCOUNT, "kind": KIND, "authorized_by": AUTH,
                                                      "skipped": skipped, "results": results}, indent=2))
failed = [r for r in results if not r["status"].startswith("done")]
print(f"\nFinished in {round(time.time() - t_all)}s: {len(results) - len(failed)} scanned, {len(failed)} failed"
      + (" (rerun this cell to retry them)" if failed else ""))
''')

md("## 8. Organization report\nCombines every repository's `findings.json` into `ORG-REPORT.md`, `org-repos.csv` and `org-findings.csv` (one row per finding, evidence redacted).")
code(r'''
from IPython.display import Markdown, display

def show_md(text, name=""):
    """Render Markdown, cut at SHOW_MAX_KB on a line boundary so the saved notebook stays small."""
    limit = SHOW_MAX_KB * 1024
    if len(text.encode()) > limit:
        cut = text.encode()[:limit].decode(errors="ignore").rsplit("\n", 1)[0]
        text = cut + f"\n\n---\n*Preview cut at {SHOW_MAX_KB} KB. Full {name or 'report'} is in the run folder and the zip below.*\n"
    display(Markdown(text))

SEV = ["critical", "high", "medium", "low"]
rows = []
for r in results:
    fj = repo_dir(r["repo"]) / "findings.json"
    if not fj.exists():
        continue
    for f in json.loads(fj.read_text())["findings"]:
        if f.get("suppressed"):
            continue
        o = (f.get("occurrences") or [{}])[0]
        rows.append({"repo": r["repo"], "severity": f["severity"], "type": f["type"], "status": f["status"],
                     "confidence": f["confidence"], "path": o.get("path", ""), "line": o.get("line") or "",
                     "commit": (o.get("commit") or "")[:12], "occurrences": f.get("occurrence_count", 1),
                     "evidence": f.get("evidence", ""), "fingerprint": f["fingerprint"]})
rows.sort(key=lambda x: (SEV.index(x["severity"]) if x["severity"] in SEV else 9, x["repo"]))

repo_cols = ["repo", "status", "findings", *SEV, "current_tree", "deleted_commits", "dead_domains", "takeover_candidates", "tool_findings", "seconds", "note"]
with open(RUN_DIR / "org-repos.csv", "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=repo_cols, extrasaction="ignore")
    w.writeheader()
    w.writerows(results)
with open(RUN_DIR / "org-findings.csv", "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=["repo", "severity", "type", "status", "confidence", "path", "line", "commit", "occurrences", "evidence", "fingerprint"])
    w.writeheader()
    w.writerows(rows)

done = [r for r in results if r["status"].startswith("done")]
tot = {k: sum(r.get(k, 0) for r in done) for k in ["findings", *SEV, "current_tree", "deleted_commits", "dead_domains", "takeover_candidates"]}
cell = lambda v: str(v).replace("|", "\\|").replace("\n", " ")
L = [f"# GitHub-Batman organization report: {ACCOUNT}", "",
     f"- **Target:** {TARGET} ({KIND})",
     f"- **Authorization:** {AUTH}",
     f"- **Scanned:** {len(done)} of {len(results)} repositories" + (f"; {len(skipped)} skipped by filters" if skipped else ""),
     f"- **Findings:** {tot['findings']} ({', '.join(f'{tot[k]} {k}' for k in SEV)}); {tot['current_tree']} still in the current tree",
     f"- **Recoverable deleted commits:** {tot['deleted_commits']} · **dead domains:** {tot['dead_domains']} · **takeover candidates:** {tot['takeover_candidates']}",
     "", "Evidence is redacted. Every repository folder has the full `report.md` and `reproduce.md` (manual verification steps).", "",
     "## Repositories", "", "| Repository | Status | Findings | Critical | High | Medium | Low | In current tree | Deleted commits | Dead domains |",
     "|---|---|---|---|---|---|---|---|---|---|"]
for r in sorted(results, key=lambda r: tuple(-r.get(k, 0) for k in SEV)):
    L.append(f"| [{r['repo']}]({repo_dir(r['repo']).name}/report.md) | {cell(r['status'])} | {r.get('findings', '-')} | "
             + " | ".join(str(r.get(k, "-")) for k in [*SEV, "current_tree", "deleted_commits", "dead_domains"]) + " |")
top = [x for x in rows if x["severity"] in ("critical", "high")]
if top:
    L += ["", f"## Critical and high findings ({len(top)})", "", "| Severity | Repository | Type | Status | Location | Evidence |", "|---|---|---|---|---|---|"]
    for x in top[:200]:
        loc = f"{x['path']}:{x['line']}" if x["line"] else x["path"]
        L.append(f"| {x['severity']} | {x['repo']} | {cell(x['type'])} | {x['status']} | `{cell(loc)}` {('@ ' + x['commit']) if x['commit'] else ''} | `{cell(x['evidence'])}` |")
    if len(top) > 200:
        L.append(f"| … | {len(top) - 200} more in org-findings.csv | | | | |")
if failed:
    L += ["", "## Not scanned (errors / timeouts)", ""] + [f"- **{r['repo']}**: {r['status']}. {r.get('note', '')}" for r in failed]
if skipped:
    L += ["", "## Skipped by filters", ""] + [f"- {n}: {why}" for n, why in skipped]
L += ["", "## Next steps", "",
      "1. **Rotate/revoke every critical and high credential now**, including history-only and deleted-commit ones: they stay retrievable from clones, forks and GitHub's cache.",
      "2. Remove secrets still in the current tree; purge history with `git filter-repo` and ask GitHub Support to drop cached views of deleted commits.",
      "3. Turn on secret scanning and push protection for the whole organization, and add a CI secret scan."]
(RUN_DIR / "ORG-REPORT.md").write_text("\n".join(L) + "\n")

print(f"Wrote {RUN_DIR / 'ORG-REPORT.md'}, org-repos.csv, org-findings.csv ({len(rows)} findings)")
if SHOW_REPORT:
    show_md("\n".join(L), "ORG-REPORT.md")
''')

md("Details for one repository (report and manual verification steps):")
code(r'''
SHOW_REPO = results[0]["repo"] if results else ""     # e.g. "my-org/api"
d = repo_dir(SHOW_REPO)
for f in ("report.md", "reproduce.md"):
    if (d / f).exists() and SHOW_REPORT:
        show_md((d / f).read_text(), f"{SHOW_REPO}/{f}")
''')

md("## 9. Download\nZips the whole run folder (organization report + every repository's reports) into `/kaggle/working`; download it from the **Output** panel or the link.")
code(r'''
from IPython.display import FileLink
zip_path = shutil.make_archive(str(WORK / f"{RUN_DIR.name}-{time.strftime('%Y%m%d-%H%M%S')}"), "zip", root_dir=RUN_DIR.parent, base_dir=RUN_DIR.name)
print(zip_path, f"({os.path.getsize(zip_path) // 1024} KB)")
display(FileLink(os.path.relpath(zip_path, WORK)))

if TG_TOKEN and TG_CHAT:
    sev = {k: sum(1 for x in rows if x["severity"] == k) for k in SEV}
    types = {}
    for x in rows:
        if x["severity"] in ("critical", "high"):
            types[x["type"]] = types.get(x["type"], 0) + 1
    msg = [f"GitHub-Batman scan finished: {TARGET}",
           f"{len(done)} scanned, {len(failed)} failed, {len(rows)} findings",
           " | ".join(f"{k} {v}" for k, v in sev.items())]
    if types:
        msg += ["", "Critical/high by type:"] + [f"- {t}: {n}" for t, n in sorted(types.items(), key=lambda kv: -kv[1])[:15]]
    if failed:
        msg += ["", "Not scanned: " + ", ".join(r["repo"] for r in failed[:20])]
    text = "\n".join(msg)
    size_mb = os.path.getsize(zip_path) / 2**20
    if TELEGRAM_SEND_ZIP and size_mb <= 49:
        sent = tg_send(text, zip_path)
    else:
        sent = tg_send(text + (f"\n\nZip is {size_mb:.0f} MB (Telegram bots can send 50 MB): download it from Kaggle's Output panel." if TELEGRAM_SEND_ZIP else ""))
    print("Telegram:", "sent" if sent else "failed (see message above)")
''')

md("## 10. Clean up (run before *Save Version* if you don't want reports kept)\nSet `CONFIRM = True` to delete reports, zips, saved clones and leftover temp clones.")
code(r'''
CONFIRM = False
if CONFIRM:
    for p in [WORK / "reports", WORK / "clones", *WORK.glob("*.zip")]:
        if not p.exists():
            continue
        shutil.rmtree(p, ignore_errors=True) if p.is_dir() else p.unlink()
        print("deleted", p)
    for p in glob.glob("/tmp/batman-demo-*"):
        shutil.rmtree(p, ignore_errors=True)
    print(subprocess.run([sys.executable, SCANNER, "--clean-temp"], capture_output=True, text=True).stdout)
else:
    print("Nothing deleted. Set CONFIRM = True and rerun this cell.")
''')

nb = {
    "cells": cells,
    "metadata": {
        "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
        "language_info": {"name": "python"},
        "kaggle": {"isInternetEnabled": True, "isGpuEnabled": False, "language": "python", "sourceType": "notebook"},
    },
    "nbformat": 4,
    "nbformat_minor": 4,
}
with open(OUT_PATH, "w") as f:
    json.dump(nb, f, indent=1)
print(f"wrote {OUT_PATH}: {len(cells)} cells, embedded github-batman {VERSION} ({len(B64) // 1024} KB)")
