#!/usr/bin/env python3
"""github-batman web UI: a local, browser-based front end for github_batman.py.

    python3 batman_web.py            # prints a URL with a one-time access token; opens your browser

What it is
  A small stdlib-only HTTP server that runs the scanner as a subprocess, streams its log, stores
  the reports and renders them in a findings explorer. It also has a built-in Demo scan (a
  synthetic repo full of FAKE secrets) and a Self-test button that runs the unit-test suite.

Security model (it drives a security tool and can read local repos, so it is locked down)
  * Binds to 127.0.0.1 only (refuses anything else unless --allow-remote).
  * Every request needs the per-run access token (cookie set by the printed URL, or header).
  * Host-header allow-list (blocks DNS-rebinding) and Origin check on every mutating request
    (blocks cross-site requests); SameSite=Strict HttpOnly cookie; strict CSP, no inline script.
  * Scans only start after the user ticks the authorization box and states who authorised it.
  * Inputs are validated; subprocesses are started without a shell and with option-injection-safe
    argument forms. GitHub tokens live in process memory / the child's environment only and are
    never written to disk, logs or API responses.
  * Report data is repository-controlled text: the UI renders it with textContent only.
"""
from __future__ import annotations

import argparse
import http.cookies
import http.server
import importlib.util
import json
import os
import re
import secrets
import shutil
import signal
import socketserver
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser

HERE = os.path.dirname(os.path.abspath(__file__))
SCANNER = os.path.join(HERE, "github_batman.py")
WEB_DIR = os.path.join(HERE, "web")
TESTS_DIR = os.path.join(HERE, "tests")
MANUAL = os.path.join(HERE, "USER_MANUAL.md")
VERSION = "1.0.0"

JOB_ID = re.compile(r"^[0-9a-f]{12}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
GH_REPO = re.compile(r"^[A-Za-z0-9_.\-]{1,100}/[A-Za-z0-9_.\-]{1,100}$")
TOKEN_RX = re.compile(r"^[A-Za-z0-9_\-.=]{8,255}$")
SEVERITIES = ("critical", "high", "medium", "low")
TOOL_NAMES = ("gitleaks", "trufflehog", "semgrep", "trivy", "codeql", "ggshield")
SEMGREP_REF = re.compile(r"^[pr]/[A-Za-z0-9_.\-/]{1,120}$")


def tools_module():
    """batman_tools.py, loaded by path (same module the scanner uses)."""
    mod = sys.modules.get("batman_tools")
    if mod is None:
        spec = importlib.util.spec_from_file_location("batman_tools", os.path.join(HERE, "batman_tools.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["batman_tools"] = mod
        spec.loader.exec_module(mod)
    return mod
MAX_BODY = 256 * 1024
DEFAULT_PORT = 8765
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8"), "/favicon.svg": ("favicon.svg", "image/svg+xml")}
DOWNLOADS = {"report.md": "text/markdown; charset=utf-8", "reproduce.md": "text/markdown; charset=utf-8", "findings.json": "application/json",
             "findings.sarif": "application/sarif+json", "run.log": "text/plain; charset=utf-8"}


class BadRequest(Exception):
    def __init__(self, msg: str, status: int = 400):
        super().__init__(msg)
        self.status = status


# --------------------------------------------------------------------------
# request validation
# --------------------------------------------------------------------------

def validate_target(raw) -> str:
    if not isinstance(raw, str):
        raise BadRequest("Target is required.")
    t = raw.strip()
    if not t or len(t) > 500 or "\n" in t or "\r" in t or "\x00" in t:
        raise BadRequest("Target must be a single line of at most 500 characters.")
    if t.startswith("-"):
        raise BadRequest("Target must not start with '-'.")
    p = os.path.expanduser(t)
    if os.path.isdir(p):
        return os.path.abspath(p)
    if re.search(r"github\.com[/:][^/\s]+/[^/\s#?]+", t) or re.fullmatch(r"[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+", t):
        return t
    if re.match(r"^(https://|http://|ssh://|git@|file://)", t):
        return t
    raise BadRequest("Not a directory on this machine and not a recognisable Git/GitHub URL or owner/name.")


def clean_bool(v, default=False) -> bool:
    return default if v is None else bool(v)


def build_scan_command(body: dict, outdir: str) -> tuple[list, dict]:
    """Validate the request and build the scanner argv. Returns (argv, safe_options_for_display)."""
    target = validate_target(body.get("target"))
    if body.get("authorized") is not True:
        raise BadRequest("You must confirm you own this repository or have permission to audit it.")
    ab = str(body.get("authorized_by") or "").strip()
    if not ab or len(ab) > 200 or "\n" in ab or "\x00" in ab:
        raise BadRequest("Say who authorised this review (1 to 200 characters, single line).")
    o = body.get("options") or {}
    if not isinstance(o, dict):
        raise BadRequest("options must be an object.")
    fail_on = o.get("fail_on", "high")
    if fail_on not in SEVERITIES + ("never",):
        raise BadRequest("Invalid fail_on.")
    min_sev = o.get("min_severity", "low")
    if min_sev not in SEVERITIES:
        raise BadRequest("Invalid min_severity.")
    cmd = [sys.executable, "-I", SCANNER, target, "--out", outdir, "--format", "md,json,sarif,repro", "-v",
           f"--authorized-by={ab}", f"--fail-on={fail_on}", f"--min-severity={min_sev}"]
    shown = {"fail_on": fail_on, "min_severity": min_sev}
    for key, flag in (("no_fsck", "--no-fsck"), ("no_entropy", "--no-entropy"),
                      ("use_gh_auth", "--use-gh-auth"), ("check_domains", "--resolve-domains"), ("no_gate_tools", "--no-gate-tools")):
        if clean_bool(o.get(key)):
            cmd.append(flag)
            shown[key] = True
    tools = o.get("tools") or []
    if clean_bool(o.get("with_gitleaks")) and "gitleaks" not in tools:      # old option name
        tools = list(tools) + ["gitleaks"]
    if not isinstance(tools, list) or len(tools) > len(TOOL_NAMES) or any(t not in TOOL_NAMES for t in tools):
        raise BadRequest("tools must be a list of: " + ", ".join(TOOL_NAMES))
    if tools:
        tools = [t for i, t in enumerate(tools) if t not in tools[:i]]
        if "ggshield" in tools and not clean_bool(o.get("allow_third_party_upload")):
            raise BadRequest("ggshield uploads the scanned content to GitGuardian (a third party that also validates secrets). Tick the consent box to use it, or untick ggshield.")
        cmd.append("--tools=" + ",".join(tools))
        shown["tools"] = tools
        if "ggshield" in tools:
            cmd.append("--allow-third-party-upload")
            shown["allow_third_party_upload"] = True
        sc = (o.get("semgrep_config") or "").strip()
        if sc and "semgrep" in tools:
            refs = [x.strip() for x in sc.split(",")]
            if len(refs) > 10 or not all(SEMGREP_REF.match(x) for x in refs):
                raise BadRequest("Semgrep rulesets must be registry names like p/security-audit (comma separated, at most 10).")
            cmd.append("--semgrep-config=" + ",".join(refs))
            shown["semgrep_config"] = ",".join(refs)
        tt = o.get("tool_timeout")
        if tt not in (None, "", 0):
            try:
                tt = int(tt)
            except (TypeError, ValueError):
                raise BadRequest("tool_timeout must be a number of seconds.")
            if not 30 <= tt <= 7200:
                raise BadRequest("tool_timeout must be between 30 and 7200 seconds.")
            cmd.append(f"--tool-timeout={tt}")
            shown["tool_timeout"] = tt
    md = o.get("max_domains")
    if md not in (None, "", 0):
        try:
            md = int(md)
        except (TypeError, ValueError):
            raise BadRequest("max_domains must be a number.")
        if not 1 <= md <= 5000:
            raise BadRequest("max_domains must be between 1 and 5000.")
        cmd.append(f"--max-domains={md}")
        shown["max_domains"] = md
    if not clean_bool(o.get("recover"), True):
        cmd.append("--no-recover")
        shown["recover"] = False
    sv = o.get("save_clone")
    if sv not in (None, ""):
        if not isinstance(sv, str) or len(sv) > 500 or any(c in sv for c in "\n\r\x00"):
            raise BadRequest("Save the clone to: a single-line folder path of at most 500 characters.")
        sv = os.path.expanduser(sv.strip())
        if not os.path.isabs(sv):
            raise BadRequest("Save the clone to: give a full path such as ~/batman-clones or /home/you/clones.")
        if os.path.exists(sv) and not os.path.isdir(sv):
            raise BadRequest("Save the clone to: that path exists and is not a folder.")
        cmd.append("--save-clone=" + os.path.normpath(sv))
        shown["save_clone"] = os.path.normpath(sv)
    mc = o.get("max_commits")
    if mc not in (None, "", 0):
        try:
            mc = int(mc)
        except (TypeError, ValueError):
            raise BadRequest("max_commits must be a number.")
        if not 1 <= mc <= 10_000_000:
            raise BadRequest("max_commits out of range.")
        cmd.append(f"--max-commits={mc}")
        shown["max_commits"] = mc
    shas = o.get("lost_shas") or []
    if not isinstance(shas, list) or len(shas) > 200:
        raise BadRequest("lost_shas must be a list of at most 200 SHAs.")
    for s in shas:
        if not isinstance(s, str) or not HEX40.match(s.strip().lower()):
            raise BadRequest(f"Not a full 40-character commit SHA: {str(s)[:20]!r}")
        cmd.append(f"--lost-sha={s.strip().lower()}")
    if shas:
        shown["lost_shas"] = len(shas)
    skips = o.get("skip_paths") or []
    if not isinstance(skips, list) or len(skips) > 20:
        raise BadRequest("skip_paths must be a list of at most 20 globs.")
    for g in skips:
        if not isinstance(g, str) or not g.strip() or len(g) > 200 or "\n" in g:
            raise BadRequest("Invalid skip path glob.")
        cmd.append(f"--skip-path={g.strip()}")
    if skips:
        shown["skip_paths"] = [g.strip() for g in skips]
    gr = (o.get("github_repo") or "").strip()
    if gr:
        if not GH_REPO.match(gr):
            raise BadRequest("github_repo must look like owner/name.")
        cmd.append(f"--github-repo={gr}")
        shown["github_repo"] = gr
    token = body.get("token")
    if token not in (None, ""):
        if not isinstance(token, str) or not TOKEN_RX.match(token.strip()):
            raise BadRequest("That does not look like a GitHub token (letters, digits, _ - . only).")
    shown["target"] = target
    shown["authorized_by"] = ab
    return cmd, shown


# --------------------------------------------------------------------------
# jobs
# --------------------------------------------------------------------------

class Job:
    def __init__(self, jid: str, kind: str, directory: str, target: str = "", options: dict | None = None):
        self.id = jid
        self.kind = kind
        self.dir = directory
        self.target = target
        self.options = options or {}
        self.status = "queued"
        self.created = time.time()
        self.started: float | None = None
        self.ended: float | None = None
        self.exit_code: int | None = None
        self.summary: dict | None = None
        self.proc: subprocess.Popen | None = None
        self.cancel_requested = False

    def meta(self) -> dict:
        return {"id": self.id, "kind": self.kind, "target": self.target, "options": self.options, "status": self.status,
                "created": self.created, "started": self.started, "ended": self.ended, "exit_code": self.exit_code,
                "summary": self.summary}

    @classmethod
    def from_meta(cls, m: dict, directory: str) -> "Job":
        j = cls(m["id"], m.get("kind", "scan"), directory, m.get("target", ""), m.get("options"))
        j.status = m.get("status", "failed")
        j.created, j.started, j.ended = m.get("created", 0), m.get("started"), m.get("ended")
        j.exit_code, j.summary = m.get("exit_code"), m.get("summary")
        if j.status in ("queued", "running"):
            j.status = "interrupted"
        return j


class App:
    def __init__(self, data_dir: str, token: str, max_jobs: int):
        self.data_dir = data_dir
        self.jobs_dir = os.path.join(data_dir, "jobs")
        os.makedirs(self.jobs_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(data_dir, 0o700)
            os.chmod(self.jobs_dir, 0o700)
        except OSError:
            pass
        self.token = token
        self.port = 0
        self.allowed_hosts: set[str] = set()
        self.jobs: dict[str, Job] = {}
        self.lock = threading.RLock()
        self.slots = threading.BoundedSemaphore(max_jobs)
        self.session_github_token: str | None = None
        self.tmp_root: str | None = None        # where scans put temp clones (default: the system temp dir); tests override
        self.tool_cache: str | None = None      # external scanners' private home (default ~/.github-batman/tool-home); tests override
        self._load()

    # -- persistence
    def _load(self) -> None:
        for name in os.listdir(self.jobs_dir):
            d = os.path.join(self.jobs_dir, name)
            mp = os.path.join(d, "job.json")
            if JOB_ID.match(name) and os.path.isfile(mp):
                try:
                    with open(mp) as fh:
                        self.jobs[name] = Job.from_meta(json.load(fh), d)
                except Exception:
                    pass

    def purge_older_than(self, days: int) -> int:
        if days <= 0:
            return 0
        cutoff, n = time.time() - days * 86400, 0
        with self.lock:
            for jid, j in list(self.jobs.items()):
                if j.status not in ("queued", "running") and j.created < cutoff:
                    shutil.rmtree(j.dir, ignore_errors=True)
                    del self.jobs[jid]
                    n += 1
        return n

    # -- storage and cleanup
    KEEP = {"out", "run.log", "job.json", "job.json.tmp"}

    def active(self) -> bool:
        return any(j.status in ("queued", "running") for j in self.jobs.values())

    def work_files(self, job: Job) -> list[str]:
        """Everything in the job folder except the reports and the log (for example the demo's synthetic repository). Never the scan target."""
        try:
            return [os.path.join(job.dir, n) for n in sorted(os.listdir(job.dir)) if n not in self.KEEP]
        except OSError:
            return []

    def _size(self, path: str) -> int:
        bt = tools_module()
        if os.path.islink(path):
            return 0
        return bt.dir_size(path) if os.path.isdir(path) else (os.path.getsize(path) if os.path.exists(path) else 0)

    def storage(self) -> dict:
        bt = tools_module()
        with self.lock:
            jobs = {}
            for jid, j in self.jobs.items():
                work = sum(self._size(p) for p in self.work_files(j))
                jobs[jid] = {"bytes": bt.dir_size(j.dir), "work_bytes": work, "active": j.status in ("queued", "running")}
        strays = bt.stray_temp_dirs(self.tmp_root)
        cache = self.tool_cache or bt.tool_cache_dir()
        return {"jobs": jobs, "jobs_total": len(jobs), "jobs_bytes": sum(v["bytes"] for v in jobs.values()),
                "work_bytes": sum(v["work_bytes"] for v in jobs.values() if not v["active"]),
                "stray": {"count": len(strays), "bytes": sum(d["bytes"] for d in strays), "items": [{"name": d["name"], "bytes": d["bytes"], "age": d["age"]} for d in strays]},
                "tool_cache_bytes": bt.dir_size(cache) if os.path.isdir(cache) else 0, "any_active": self.active(), "data_dir": self.data_dir}

    def cleanup(self, what: list[str], job_id: str | None = None) -> dict:
        """what: job_files (working files of one finished job, or of all), stray_temp, finished_jobs, tool_cache. Reports are kept except by finished_jobs."""
        bt = tools_module()
        freed: dict[str, int] = {}
        with self.lock:
            if job_id is not None:
                job = self.jobs.get(job_id)
                if job is None:
                    raise BadRequest("Unknown job", 404)
                if job.status in ("queued", "running"):
                    raise BadRequest("Cancel the job before cleaning it.", 409)
            if "job_files" in what:
                targets = [self.jobs[job_id]] if job_id else [j for j in self.jobs.values() if j.status not in ("queued", "running")]
                n = 0
                for j in targets:
                    for p in self.work_files(j):
                        try:
                            if os.path.islink(p) or not os.path.isdir(p):
                                n += 0 if os.path.islink(p) else os.path.getsize(p)
                                os.unlink(p)
                            else:
                                n += bt.remove_tree(p)
                        except OSError:
                            pass
                freed["job_files"] = n
            if "finished_jobs" in what:
                n = 0
                for jid, j in list(self.jobs.items()):
                    if j.status in ("queued", "running"):
                        continue
                    n += bt.dir_size(j.dir)
                    shutil.rmtree(j.dir, ignore_errors=True)
                    del self.jobs[jid]
                freed["finished_jobs"] = n
            if "stray_temp" in what:
                n = 0
                for d in bt.stray_temp_dirs(self.tmp_root):
                    try:
                        n += bt.remove_tree(d["path"])
                    except OSError:
                        pass
                freed["stray_temp"] = n
            if "tool_cache" in what:
                if self.active():
                    raise BadRequest("A scan is running and may be using the scanner cache. Try again when it has finished.", 409)
                freed["tool_cache"] = bt.clear_dir_contents(self.tool_cache or bt.tool_cache_dir())
        return {"freed": freed, "freed_total": sum(freed.values())}

    def save(self, job: Job) -> None:
        tmp = os.path.join(job.dir, "job.json.tmp")
        with open(tmp, "w") as fh:
            json.dump(job.meta(), fh)
        os.replace(tmp, os.path.join(job.dir, "job.json"))

    def new_job(self, kind: str, target: str = "", options: dict | None = None) -> Job:
        jid = secrets.token_hex(6)
        d = os.path.join(self.jobs_dir, jid)
        os.makedirs(d, mode=0o700)
        job = Job(jid, kind, d, target, options)
        with self.lock:
            self.jobs[jid] = job
            self.save(job)
        return job

    # -- running
    def _env(self, job_token: str | None) -> dict:
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUNBUFFERED"] = "1"
        tok = job_token or self.session_github_token
        if tok:
            env["GITHUB_TOKEN"] = tok
            env.pop("GH_TOKEN", None)
        return env

    def start(self, job: Job, cmd: list, job_token: str | None = None, prepare=None, cwd: str | None = None) -> None:
        t = threading.Thread(target=self._run, args=(job, cmd, job_token, prepare, cwd), daemon=True)
        t.start()

    def _run(self, job: Job, cmd: list, job_token: str | None, prepare, cwd: str | None) -> None:
        log_path = os.path.join(job.dir, "run.log")
        scrub = [x for x in (job_token, self.session_github_token) if x]

        def emit(fh, line: str) -> None:
            for s in scrub:
                line = line.replace(s, "***")
            fh.write(line.rstrip("\n") + "\n")
            fh.flush()

        with self.slots:
            with self.lock:
                if job.cancel_requested:
                    job.status, job.ended = "cancelled", time.time()
                    self.save(job)
                    return
                job.status, job.started = "running", time.time()
                self.save(job)
            with open(log_path, "a", encoding="utf-8", errors="replace") as lf:
                try:
                    if prepare:
                        prepare(lambda m: emit(lf, m))
                    emit(lf, "$ " + " ".join(os.path.basename(c) if c == sys.executable else c for c in cmd[:3]) + " …")
                    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=self._env(job_token),
                                            cwd=cwd or HERE, text=True, encoding="utf-8", errors="replace", bufsize=1)
                    with self.lock:
                        job.proc = proc
                        if job.cancel_requested:
                            proc.terminate()
                    assert proc.stdout is not None
                    try:
                        for line in proc.stdout:
                            emit(lf, line)
                    finally:
                        proc.stdout.close()
                    proc.wait()
                    job.exit_code = proc.returncode
                except Exception as e:  # noqa: BLE001
                    emit(lf, f"[ui] failed to run: {e}")
                    job.exit_code = 2
            with self.lock:
                job.proc = None
                job.ended = time.time()
                if job.cancel_requested:
                    job.status = "cancelled"
                elif job.kind == "selftest":
                    job.status = "done" if job.exit_code == 0 else "failed"
                else:
                    job.status = "done" if job.exit_code in (0, 1) else "failed"
                fj = os.path.join(job.dir, "out", "findings.json")
                if job.kind != "selftest" and os.path.isfile(fj):
                    try:
                        with open(fj) as fh:
                            d = json.load(fh)
                        job.summary = d.get("summary")
                    except Exception:
                        pass
                self.save(job)

    def cancel(self, job: Job) -> bool:
        with self.lock:
            if job.status not in ("queued", "running"):
                return False
            job.cancel_requested = True
            if job.status == "queued":
                job.status, job.ended = "cancelled", time.time()
                self.save(job)
                return True
            if job.proc and job.proc.poll() is None:
                job.proc.terminate()      # scanner traps SIGTERM and cleans up its temp clone
                p = job.proc

                def reaper():
                    try:
                        p.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        p.kill()
                threading.Thread(target=reaper, daemon=True).start()
            return True

    def shutdown(self) -> None:
        with self.lock:
            for j in self.jobs.values():
                if j.proc and j.proc.poll() is None:
                    j.cancel_requested = True
                    j.proc.terminate()


def prepare_demo(job_dir: str):
    """Returns a prepare() callback that builds the synthetic demo repo inside the job dir."""
    def prepare(say) -> None:
        sys.path.insert(0, TESTS_DIR)
        try:
            import fixture_repo  # type: ignore
        finally:
            sys.path.pop(0)
        repo = os.path.join(job_dir, "demo-repo")
        os.makedirs(repo, exist_ok=True)
        say("[ui] building synthetic demo repository (FAKE secrets, generated just now)...")
        fixture_repo.build_fixture_repo(repo)
        fixture_repo.write_demo_dns(os.path.join(job_dir, "demo-dns.json"))
        fixture_repo.write_demo_tools(os.path.join(job_dir, "demo-tools.json"), repo)
        say("[ui] demo repository ready; DNS answers and the external scanners' output are simulated (no real lookups, no tool was run)")
    return prepare


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------

class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "batman-web"
    sys_version = ""
    app: App
    protocol_version = "HTTP/1.1"
    _raw = None

    # ---- plumbing
    def log_message(self, fmt, *args):  # never log query strings (they can carry the access token)
        path = urllib.parse.urlsplit(self.path).path
        if not path.startswith("/api/jobs/") or self.command != "GET":
            sys.stderr.write(f"[web] {self.command} {path} {args[1] if len(args) > 1 else ''}\n")

    def _send(self, status: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                         "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        if status >= 400 and self.command in ("POST", "DELETE"):
            # a rejected request may leave an unread body on the socket; never parse it as the next request
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, status: int = 200, extra: dict | None = None) -> None:
        self._send(status, json.dumps(obj).encode(), "application/json; charset=utf-8", extra)

    def _err(self, status: int, msg: str) -> None:
        self._json({"error": msg}, status)

    def _authed(self) -> bool:
        tok = self.app.token
        hdr = self.headers.get("X-Batman-Token")
        if hdr and secrets.compare_digest(hdr, tok):
            return True
        ck = self.headers.get("Cookie")
        if ck:
            try:
                c = http.cookies.SimpleCookie(ck)
                if "batman_session" in c and secrets.compare_digest(c["batman_session"].value, tok):
                    return True
            except http.cookies.CookieError:
                pass
        return False

    def _gate(self) -> bool:
        """Host allow-list (DNS rebinding), then auth, then Origin for mutations. Returns False if answered."""
        host = (self.headers.get("Host") or "").lower()
        if host not in self.app.allowed_hosts:
            self._err(403, "Host not allowed")
            return False
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/" and self.command == "GET":
            q = urllib.parse.parse_qs(parsed.query)
            t = (q.get("token") or [""])[0]
            if t and secrets.compare_digest(t, self.app.token):
                self._send(302, b"", "text/plain", {"Location": "/", "Set-Cookie":
                           f"batman_session={self.app.token}; Path=/; HttpOnly; SameSite=Strict"})
                return False
        if not self._authed():
            self._send(401, b"<!doctype html><title>github-batman</title><p>Unauthorized. Open the full URL (with ?token=...) "
                       b"that batman_web.py printed in your terminal.</p>", "text/html; charset=utf-8")
            return False
        if self.command in ("POST", "DELETE"):
            origin = self.headers.get("Origin")
            if not origin or urllib.parse.urlsplit(origin).netloc.lower() not in self.app.allowed_hosts:
                self._err(403, "Bad or missing Origin")
                return False
            if self.command == "POST" and not (self.headers.get("Content-Type") or "").startswith("application/json"):
                self._err(415, "JSON only")
                return False
        return True

    def _read_raw(self) -> bytes:
        """Read the request body exactly once (so keep-alive framing stays correct even if a handler ignores it)."""
        if self._raw is None:
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                raise BadRequest("Bad Content-Length")
            if n < 0 or n > MAX_BODY:
                self.close_connection = True
                raise BadRequest("Request too large", 413)
            self._raw = self.rfile.read(n) if n else b""
        return self._raw

    def _body(self) -> dict:
        raw = self._read_raw() or b"{}"
        try:
            d = json.loads(raw)
        except json.JSONDecodeError:
            raise BadRequest("Invalid JSON")
        if not isinstance(d, dict):
            raise BadRequest("JSON object expected")
        return d

    # ---- verbs
    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def _dispatch(self, method: str) -> None:
        self._raw = None
        try:
            if not self._gate():
                return
            if method in ("POST", "DELETE"):
                self._read_raw()
            path = urllib.parse.urlsplit(self.path).path
            if method == "GET" and path in STATIC:
                return self._static(path)
            if not path.startswith("/api/"):
                return self._err(404, "Not found")
            self._api(method, path[5:].strip("/").split("/"))
        except BadRequest as e:
            self._err(e.status, str(e))
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as e:  # noqa: BLE001
            sys.stderr.write(f"[web] internal error: {type(e).__name__}: {e}\n")
            self._err(500, "Internal error (see the terminal running batman_web.py)")

    def _static(self, path: str) -> None:
        name, ctype = STATIC[path]
        fp = os.path.join(WEB_DIR, name)
        if not os.path.isfile(fp):
            return self._err(404, f"{name} missing: reinstall the web/ folder")
        with open(fp, "rb") as fh:
            self._send(200, fh.read(), ctype)

    # ---- API
    def _job(self, jid: str) -> Job:
        if not JOB_ID.match(jid or ""):
            raise BadRequest("Bad job id", 404)
        j = self.app.jobs.get(jid)
        if not j:
            raise BadRequest("No such job", 404)
        return j

    def _api(self, method: str, parts: list) -> None:
        app = self.app
        if method == "GET" and parts == ["doctor"]:
            return self._json(doctor(app))
        if method == "GET" and parts == ["rules"]:
            return self._json({"rules": list_rules()})
        if method == "GET" and parts == ["manual"]:
            for cand in (MANUAL, os.path.join(HERE, "README.md")):
                if os.path.isfile(cand):
                    with open(cand, encoding="utf-8") as fh:
                        return self._json({"markdown": fh.read(), "source": os.path.basename(cand)})
            return self._json({"markdown": "# Manual not found\n\nUSER_MANUAL.md is missing.", "source": ""})
        if method == "POST" and parts == ["token"]:
            b = self._body()
            t = b.get("token")
            if t in (None, ""):
                app.session_github_token = None
            elif isinstance(t, str) and TOKEN_RX.match(t.strip()):
                app.session_github_token = t.strip()
            else:
                raise BadRequest("That does not look like a GitHub token.")
            return self._json({"session_token_set": bool(app.session_github_token)})
        if parts == ["jobs"]:
            if method == "GET":
                with app.lock:
                    items = sorted((j.meta() for j in app.jobs.values()), key=lambda m: -m["created"])
                return self._json({"jobs": items})
            if method == "POST":
                return self._create_scan()
        if method == "GET" and parts == ["storage"]:
            return self._json(self.app.storage())
        if method == "POST" and parts == ["cleanup"]:
            body = self._body()
            what = body.get("what")
            ok = {"job_files", "stray_temp", "finished_jobs", "tool_cache"}
            if not isinstance(what, list) or not what or any(w not in ok for w in what):
                raise BadRequest("what must be a list of: " + ", ".join(sorted(ok)))
            jid = body.get("job_id")
            if jid is not None and (not isinstance(jid, str) or not JOB_ID.match(jid)):
                raise BadRequest("Invalid job id.")
            if jid is not None and set(what) != {"job_files"}:
                raise BadRequest("With job_id only job_files can be cleaned.")
            return self._json(self.app.cleanup(what, jid))
        if method == "POST" and parts == ["demo"]:
            return self._create_demo()
        if method == "POST" and parts == ["selftest"]:
            return self._create_selftest()
        if len(parts) >= 2 and parts[0] == "jobs":
            job = self._job(parts[1])
            rest = parts[2:]
            if method == "GET" and not rest:
                return self._job_status(job)
            if method == "GET" and rest == ["result"]:
                fp = os.path.join(job.dir, "out", "findings.json")
                if not os.path.isfile(fp):
                    raise BadRequest("No result yet", 404)
                with open(fp, "rb") as fh:
                    return self._send(200, fh.read(), "application/json; charset=utf-8")
            if method == "GET" and len(rest) == 2 and rest[0] == "download":
                name = rest[1]
                if name not in DOWNLOADS:
                    raise BadRequest("Unknown file", 404)
                fp = os.path.join(job.dir, "run.log" if name == "run.log" else os.path.join("out", name))
                if not os.path.isfile(fp):
                    raise BadRequest("File not available", 404)
                with open(fp, "rb") as fh:
                    return self._send(200, fh.read(), DOWNLOADS[name],
                                      {"Content-Disposition": f'attachment; filename="batman-{job.id}-{name}"'})
            if method == "POST" and rest == ["cancel"]:
                return self._json({"cancelled": app.cancel(job)})
            if method == "DELETE" and not rest:
                if job.status in ("queued", "running"):
                    raise BadRequest("Cancel the job before deleting it.", 409)
                with app.lock:
                    shutil.rmtree(job.dir, ignore_errors=True)
                    app.jobs.pop(job.id, None)
                return self._json({"deleted": True})
        raise BadRequest("Not found", 404)

    def _job_status(self, job: Job) -> None:
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        try:
            off = max(0, int((q.get("offset") or ["0"])[0]))
        except ValueError:
            off = 0
        log, new_off = "", off
        lp = os.path.join(job.dir, "run.log")
        if os.path.isfile(lp):
            with open(lp, "rb") as fh:
                fh.seek(off)
                chunk = fh.read(200_000)
                new_off = off + len(chunk)
                log = chunk.decode("utf-8", "replace")
        self._json({"job": job.meta(), "log": log, "offset": new_off,
                    "has_result": os.path.isfile(os.path.join(job.dir, "out", "findings.json"))})

    def _create_scan(self) -> None:
        body = self._body()
        app = self.app
        cmd, shown = build_scan_command(body, "@OUT@")          # validates everything before a job exists
        job = app.new_job("scan", shown["target"], shown)
        cmd[cmd.index("--out") + 1] = os.path.join(job.dir, "out")
        tok = body.get("token")
        tok = tok.strip() if isinstance(tok, str) and tok.strip() else None
        if tok and body.get("remember_token"):
            app.session_github_token = tok
        app.save(job)
        app.start(job, cmd, tok)
        self._json({"id": job.id}, 202)

    def _create_demo(self) -> None:
        if not os.path.isfile(os.path.join(TESTS_DIR, "fixture_repo.py")):
            raise BadRequest("tests/fixture_repo.py is missing; the demo needs the tests/ folder.")
        app = self.app
        job = app.new_job("demo", "Built-in demo repository (synthetic)", {"authorized_by": "Built-in demo fixture (synthetic data)"})
        out = os.path.join(job.dir, "out")
        cmd = [sys.executable, "-I", SCANNER, os.path.join(job.dir, "demo-repo"), "--out", out, "--format", "md,json,sarif,repro", "-v",
               "--no-recover", "--fail-on=never", "--resolve-domains", f"--dns-fixture={os.path.join(job.dir, 'demo-dns.json')}",
               "--tools=gitleaks,trufflehog,semgrep,trivy", f"--tools-fixture={os.path.join(job.dir, 'demo-tools.json')}",
               "--authorized-by=Built-in demo fixture (synthetic data, generated by batman_web.py)"]
        app.start(job, cmd, None, prepare=prepare_demo(job.dir))
        self._json({"id": job.id}, 202)

    def _create_selftest(self) -> None:
        if not os.path.isdir(TESTS_DIR):
            raise BadRequest("The tests/ folder is missing.")
        app = self.app
        job = app.new_job("selftest", "Unit-test suite (tests/)", {})
        cmd = [sys.executable, "-W", "ignore", "-m", "unittest", "discover", "-s", "tests", "-p", "test_[bt]*.py", "-v"]  # test_batman.py + test_tools.py, not test_web.py: it would start a nested self-test
        app.start(job, cmd, None, cwd=HERE)
        self._json({"id": job.id}, 202)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# --------------------------------------------------------------------------
# environment helpers
# --------------------------------------------------------------------------

def _run(cmd: list, timeout: int = 20) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or r.stderr).strip()
    except Exception:
        return ""


def _tools_status() -> dict:
    try:
        return tools_module().availability()
    except Exception:  # noqa: BLE001
        return {}


def doctor(app: App) -> dict:
    git_v = _run(["git", "--version"]).replace("git version ", "")
    return {
        "ui_version": VERSION,
        "scanner_version": _run([sys.executable, "-I", SCANNER, "--version"]),
        "python": sys.version.split()[0],
        "git": git_v or None,
        "gh_cli": bool(shutil.which("gh")),
        "tools": _tools_status(),
        "gitguardian_key": bool(os.environ.get("GITGUARDIAN_API_KEY")),
        "env_token": bool(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")),
        "session_token": bool(app.session_github_token),
        "tests_available": os.path.isdir(TESTS_DIR),
        "data_dir": app.data_dir,
        "jobs": len(app.jobs),
    }


def list_rules() -> list:
    out = _run([sys.executable, "-I", SCANNER, "--list-rules"])
    rules = []
    for line in out.splitlines()[1:]:
        m = re.match(r"^(\S+)\s+(\S+)\s+(\S+)\s+(.*)$", line)
        if m:
            rules.append({"id": m.group(1), "severity": m.group(2), "confidence": m.group(3), "type": m.group(4)})
    return rules


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

def make_server(host: str, port: int, data_dir: str, token: str, max_jobs: int = 2) -> tuple[Server, App]:
    app = App(data_dir, token, max_jobs)
    H = type("BoundHandler", (Handler,), {"app": app})
    srv = Server((host, port), H)
    app.port = srv.server_address[1]
    app.allowed_hosts = {f"127.0.0.1:{app.port}", f"localhost:{app.port}", f"[::1]:{app.port}"}
    return srv, app


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Local browser UI for github-batman.")
    ap.add_argument("--host", default="127.0.0.1", help="Bind address (default 127.0.0.1; anything else needs --allow-remote)")
    ap.add_argument("--allow-remote", action="store_true", help="Allow binding to a non-loopback address (plain HTTP: not recommended)")
    ap.add_argument("-p", "--port", type=int, default=None,
                    help="Port to listen on (also BATMAN_WEB_PORT). Default: 8765, or the next free port if that is taken; 0 = any free port")
    ap.add_argument("--data-dir", default=os.path.expanduser("~/.github-batman/web"), help="Where job logs/reports are stored (default ~/.github-batman/web)")
    ap.add_argument("--max-jobs", type=int, default=2, help="Concurrent scans (default 2; extra jobs queue)")
    ap.add_argument("--keep-days", type=int, default=30, help="Delete finished jobs older than N days at start (0 = keep forever)")
    ap.add_argument("--no-browser", action="store_true", help="Do not open a browser tab")
    ap.add_argument("--allowed-host", action="append", default=[], help="Extra Host header value to accept (e.g. behind a trusted proxy)")
    args = ap.parse_args(argv)
    if args.host not in ("127.0.0.1", "localhost", "::1") and not args.allow_remote:
        print("Refusing to bind to a non-loopback address without --allow-remote. This UI can scan local repositories and "
              "uses plain HTTP; keep it on localhost (use an SSH tunnel for remote access).", file=sys.stderr)
        return 2
    if not os.path.isfile(SCANNER):
        print(f"Cannot find the scanner next to this file: {SCANNER}", file=sys.stderr)
        return 2
    token = os.environ.get("BATMAN_WEB_TOKEN") or secrets.token_urlsafe(24)
    bind = "127.0.0.1" if args.host == "localhost" else args.host
    wanted = args.port
    if wanted is None and os.environ.get("BATMAN_WEB_PORT"):
        try:
            wanted = int(os.environ["BATMAN_WEB_PORT"])
        except ValueError:
            print("BATMAN_WEB_PORT must be a number.", file=sys.stderr)
            return 2
    if wanted is not None and not (0 <= wanted <= 65535):
        print("Port must be between 0 and 65535.", file=sys.stderr)
        return 2
    explicit = wanted is not None
    port = wanted if explicit else DEFAULT_PORT
    srv = app = None
    while srv is None:
        try:
            srv, app = make_server(bind, port, args.data_dir, token, args.max_jobs)
        except OSError as e:
            if not explicit:
                # default port taken: use the next free one, and say so
                for cand in range(DEFAULT_PORT + 1, DEFAULT_PORT + 21):
                    try:
                        srv, app = make_server(bind, cand, args.data_dir, token, args.max_jobs)
                        print(f"Port {DEFAULT_PORT} is in use; using {cand} instead (choose one with --port N).", file=sys.stderr)
                        break
                    except OSError:
                        continue
                if srv is None:
                    srv, app = make_server(bind, 0, args.data_dir, token, args.max_jobs)
                    print(f"Ports {DEFAULT_PORT}-{DEFAULT_PORT + 20} are in use; using a free one.", file=sys.stderr)
                break
            if sys.stdin.isatty():
                try:
                    ans = input(f"Port {port} is not available ({e.strerror or e}). Enter another port, or press Enter for any free port: ").strip()
                except EOFError:
                    ans = ""
                if ans == "":
                    port = 0
                elif ans.isdigit() and int(ans) <= 65535:
                    port = int(ans)
                else:
                    print("Not a valid port.", file=sys.stderr)
                continue
            print(f"Could not start the server on port {port}: {e}. Pick another with --port N, or use --port 0 for any free port.", file=sys.stderr)
            return 2
    app.allowed_hosts.update(h.lower() for h in args.allowed_host)
    purged = app.purge_older_than(args.keep_days)
    url = f"http://127.0.0.1:{app.port}/?token={token}"
    print(f"github-batman web UI {VERSION}")
    print(f"  Open:  {url}")
    print(f"  Data:  {app.data_dir}" + (f"  (purged {purged} old job(s))" if purged else ""))
    print("  Keep this URL private: it contains the access token for this run. Press Ctrl+C to stop.")
    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    def _term(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _term)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.shutdown()
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
