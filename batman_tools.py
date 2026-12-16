"""External scanner integrations for github-batman (standard library only).

Adapters: gitleaks, trufflehog, ggshield (GitGuardian), semgrep, codeql, trivy, plus generic SARIF import.

Design rules (they follow the project's safety rules):
  * Nothing is ever tested against live systems: trufflehog runs with --no-verification. ggshield uploads content to a
    third party that also validates secrets, so it needs an explicit opt-in. CodeQL is opt-in because of its licence terms.
  * The scanned repository is untrusted: tools get their own config, run with a private HOME and a minimal environment,
    from a private working directory, and tree scanners read an exported copy of HEAD from which tool config/ignore files
    were removed (a repo must not be able to allowlist itself).
  * Findings are redacted on ingest. Raw tool output (which can contain full secrets) is deleted right after parsing.
"""
from __future__ import annotations

import hashlib
import json
import mmap
import os
import re
import shutil
import signal
import subprocess
import tarfile
import tempfile
import time
from typing import Callable, Optional

SEVERITIES = ("critical", "high", "medium", "low")

TOOLS: dict[str, dict] = {
    "gitleaks": {"label": "gitleaks", "bin": "gitleaks", "kind": "secrets", "scope": "history",
                 "what": "Secrets across all git history", "install": "brew install gitleaks | go install github.com/zricethezav/gitleaks/v8@latest | docker run zricethezav/gitleaks"},
    "trufflehog": {"label": "TruffleHog", "bin": "trufflehog", "kind": "secrets", "scope": "history",
                   "what": "Secrets across all git history (verification disabled: no live credential checks)",
                   "install": "brew install trufflehog | curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh | sh -s -- -b /usr/local/bin"},
    "ggshield": {"label": "GitGuardian ggshield", "bin": "ggshield", "kind": "secrets", "scope": "history", "gated": "upload",
                 "what": "Secrets across git history, scanned by GitGuardian's cloud API (uploads content; GitGuardian validates secrets)",
                 "install": "pip install ggshield  (and set GITGUARDIAN_API_KEY)"},
    "semgrep": {"label": "Semgrep", "bin": "semgrep", "kind": "sast", "scope": "tree",
                "what": "Static analysis of the current tree (security rules)", "install": "pip install semgrep | brew install semgrep"},
    "codeql": {"label": "CodeQL", "bin": "codeql", "kind": "sast", "scope": "tree", "gated": "explicit",
               "what": "Deep static analysis of the current tree (security-extended queries; languages that need no build)",
               "install": "download the CodeQL bundle from github.com/github/codeql-action/releases and put `codeql` on PATH (licence: free for open source and research; private code needs GitHub Advanced Security)"},
    "trivy": {"label": "Trivy", "bin": "trivy", "kind": "deps", "scope": "tree",
              "what": "Vulnerable dependencies, IaC misconfigurations and secrets in the current tree",
              "install": "brew install trivy | apt install trivy | docker run aquasec/trivy"},
}
DEFAULT_ALL = ("gitleaks", "trufflehog", "semgrep", "trivy")      # what "all" means; ggshield and codeql only by name
CODEQL_LANGS = {   # languages CodeQL can extract without running the repository's build (untrusted code must not be built)
    "python": (".py",), "javascript-typescript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"), "ruby": (".rb",),
    "java-kotlin": (".java", ".kt"), "csharp": (".cs",)}
CODEQL_PACK = {"python": "python", "javascript-typescript": "javascript", "ruby": "ruby", "java-kotlin": "java", "csharp": "csharp", "actions": "actions"}
STRIP_NAMES = {".semgrepignore", ".gitleaks.toml", ".gitleaksignore", ".trivyignore", ".trivyignore.yaml", "trivy.yaml", "trivy.yml",
               ".trufflehogignore", ".gitguardian.yaml", ".gitguardian.yml", ".codeqlignore", "codeql-config.yml", "codeql-config.yaml"}
PASS_ENV = ("PATH", "LANG", "LC_ALL", "TZ", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "no_proxy", "all_proxy",
            "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO", "TMPDIR")
SEMGREP_DEFAULT = ("p/security-audit", "p/owasp-top-ten", "p/secrets")
SEMGREP_CFG_RX = re.compile(r"^(?:[pr]/[A-Za-z0-9_.\-/]{1,120})$")


def tool_home() -> str:
    d = os.path.join(os.path.expanduser("~"), ".github-batman", "tool-home")
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


# --------------------------------------------------------------------------
# cleanup of temporary material (cloned repos, tool caches)
# --------------------------------------------------------------------------
TEMP_RX = re.compile(r"^batman-[a-z0-9_]{8}$")        # exactly what tempfile.mkdtemp(prefix="batman-") makes; never `batman-report-*`
OWNER_MARKER = ".github-batman-owner"


def dir_size(path: str) -> int:
    """Total bytes below path, never following symlinks."""
    total = 0
    for dp, dn, fn in os.walk(path, followlinks=False):
        for n in fn:
            try:
                total += os.lstat(os.path.join(dp, n)).st_size
            except OSError:
                pass
    return total


def pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def remove_tree(path: str) -> int:
    """Delete a directory we created. Refuses symlinks and directories owned by someone else. Returns bytes freed."""
    st = os.lstat(path)
    if not stat_is_dir(st) or st.st_uid != os.getuid():
        raise PermissionError(f"refusing to delete {path}: not a directory of ours")
    size = dir_size(path)

    def fix(func, p, _exc):          # read-only git object files/dirs
        try:
            os.chmod(os.path.dirname(p), 0o700)
            os.chmod(p, 0o700)
            func(p)
        except OSError:
            pass
    shutil.rmtree(path, onerror=fix)
    return size


def stat_is_dir(st) -> bool:
    import stat as _s
    return _s.S_ISDIR(st.st_mode)


def stray_temp_dirs(root: Optional[str] = None, min_age: int = 900) -> list[dict]:
    """Temp clones/work dirs left behind by scans that were killed (or kept with --keep-clone).
    A directory is skipped while the process that made it is still running; one without an owner marker must be at least min_age seconds old."""
    root = root or tempfile.gettempdir()
    out = []
    try:
        names = os.listdir(root)
    except OSError:
        return out
    now = time.time()
    for n in sorted(names):
        if not TEMP_RX.match(n):
            continue
        p = os.path.join(root, n)
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if not stat_is_dir(st) or st.st_uid != os.getuid():
            continue
        pid = 0
        try:
            with open(os.path.join(p, OWNER_MARKER)) as fh:
                pid = int(fh.read().strip() or 0)
        except (OSError, ValueError):
            pass
        if pid and pid_alive(pid):
            continue
        age = int(now - st.st_mtime)
        if not pid and age < min_age:
            continue
        out.append({"path": p, "name": n, "bytes": dir_size(p), "age": age})
    return out


def tool_cache_dir() -> str:
    return os.path.join(os.path.expanduser("~"), ".github-batman", "tool-home")


def clear_dir_contents(path: str) -> int:
    freed = 0
    if not os.path.isdir(path) or os.path.islink(path):
        return 0
    for n in os.listdir(path):
        p = os.path.join(path, n)
        try:
            if os.path.isdir(p) and not os.path.islink(p):
                freed += remove_tree(p)
            else:
                freed += os.lstat(p).st_size
                os.unlink(p)
        except OSError:
            pass
    return freed


def tool_env(home: str, extra: Optional[dict] = None) -> dict:
    env = {k: os.environ[k] for k in PASS_ENV if k in os.environ}
    env.update(HOME=home, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull, GIT_TERMINAL_PROMPT="0",
               GIT_CONFIG_COUNT="4", GIT_CONFIG_KEY_0="core.fsmonitor", GIT_CONFIG_VALUE_0="false", GIT_CONFIG_KEY_1="core.hooksPath",
               GIT_CONFIG_VALUE_1=os.devnull, GIT_CONFIG_KEY_2="protocol.ext.allow", GIT_CONFIG_VALUE_2="never",
               GIT_CONFIG_KEY_3="diff.external", GIT_CONFIG_VALUE_3="", SEMGREP_SEND_METRICS="off", DO_NOT_TRACK="1",
               SEMGREP_ENABLE_VERSION_CHECK="0", CODEQL_EXTRACTOR_PYTHON_DISABLE_LIBRARY_EXTRACTION="true")
    env.update(extra or {})
    return env


def _spawn(cmd: list, env: dict, cwd: str, timeout: int, out_path: str, err_path: str) -> tuple[Optional[int], bool]:
    """Run without a shell, in its own session; kill the whole group on timeout or on any interruption."""
    with open(out_path, "wb") as fo, open(err_path, "wb") as fe:
        p = subprocess.Popen(cmd, stdout=fo, stderr=fe, stdin=subprocess.DEVNULL, env=env, cwd=cwd, start_new_session=True)
        try:
            return p.wait(timeout=timeout), False
        except subprocess.TimeoutExpired:
            _kill(p)
            return None, True
        except BaseException:
            _kill(p)
            raise


def _kill(p: subprocess.Popen) -> None:
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        pass
    try:
        p.wait(timeout=10)
    except Exception:  # noqa: BLE001
        pass


def _tail(path: str, n: int = 300) -> str:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - 2000))
            txt = fh.read().decode("utf-8", "replace").strip()
        return " ".join(txt.split())[-n:]
    except OSError:
        return ""


_VERSION_RX = re.compile(r"\d+\.\d+(?:\.\d+)?")
_GO_BUILDINFO_MAGIC = b"\xff Go buildinf:"


def _go_module_version(path: str) -> str:
    """Main-module version from a Go binary's embedded build info (Go 1.18+ layout).

    `go install pkg@vX` records vX here even though the tool's own `version` command then
    prints a placeholder ("version is set by build process"). Returns "" for (devel) builds.
    """
    try:
        with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            i = m.find(_GO_BUILDINFO_MAGIC)
            if i < 0 or not (m[i + 15] & 2):          # flag 2: strings are inline (Go >= 1.18)
                return ""
            pos, strings = i + 32, []
            for _ in range(2):                        # Go version string, then module info
                n = shift = 0
                while True:
                    b = m[pos]
                    pos += 1
                    n |= (b & 0x7F) << shift
                    shift += 7
                    if b < 0x80 or shift > 35:
                        break
                if n > (1 << 20):
                    return ""
                strings.append(bytes(m[pos:pos + n]).decode("utf-8", "replace"))
                pos += n
    except (OSError, ValueError, IndexError):
        return ""
    for line in strings[1].splitlines():
        parts = line.split("\t")
        if parts[0] == "mod" and len(parts) >= 3:
            v = _VERSION_RX.search(parts[2])
            return v.group(0) if v else ""
    return ""


def _package_version(path: str) -> str:
    """Version of the dpkg or rpm package that owns `path` (distro builds often report 'dev')."""
    real = os.path.realpath(path)

    def run(cmd: list) -> str:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL)
            return r.stdout.strip() if r.returncode == 0 else ""
        except (OSError, subprocess.TimeoutExpired):
            return ""

    out = ""
    if shutil.which("dpkg-query"):
        owner = run(["dpkg-query", "-S", real])          # "pkg[:arch]: /path"
        if owner and ": " in owner:
            pkg = owner.splitlines()[0].split(": ", 1)[0].split(",")[0].strip()
            out = run(["dpkg-query", "-W", "-f=${Version}", pkg])
    if not out and shutil.which("rpm"):
        out = run(["rpm", "-qf", "--qf", "%{VERSION}", real])
    v = _VERSION_RX.search(out)
    return v.group(0) if v else ""


def _version_of(path: str, args: list, home: str) -> str:
    try:
        r = subprocess.run([path] + args, capture_output=True, text=True, timeout=15, env=tool_env(home), stdin=subprocess.DEVNULL)
        # Only the first line: later lines can hold dates and timestamps (trivy prints its DB's "UpdatedAt: ... 09:47:28.59110995").
        first = next((ln for ln in ((r.stdout or "") + "\n" + (r.stderr or "")).splitlines() if ln.strip()), "")
        m = _VERSION_RX.search(first)
        if m:
            return m.group(0)
    except (OSError, subprocess.TimeoutExpired):
        pass
    # The binary printed a placeholder ("dev", "version is set by build process"): ask the build info, then the package manager.
    return _go_module_version(path) or _package_version(path)


def availability() -> dict[str, dict]:
    home = tool_home()
    out = {}
    for name, spec in TOOLS.items():
        exe = shutil.which(spec["bin"])
        ver = ""
        if exe:
            ver = _version_of(exe, ["version", "--format=terse"] if name == "codeql" else ["version"] if name == "gitleaks" else ["--version"], home)
        out[name] = {"installed": bool(exe), "version": ver, "label": spec["label"], "what": spec["what"], "scope": spec["scope"],
                     "gated": spec.get("gated", ""), "install": spec["install"]}
    return out


def _supports(exe: str, sub: list, flag: str, home: str) -> bool:
    try:
        r = subprocess.run([exe] + sub + ["--help"], capture_output=True, text=True, timeout=15, env=tool_env(home), stdin=subprocess.DEVNULL)
        return flag in (r.stdout or "") + (r.stderr or "")
    except (OSError, subprocess.TimeoutExpired):
        return False


def _has_subcommand(exe: str, sub: str, home: str) -> bool:
    try:
        r = subprocess.run([exe, "--help"], capture_output=True, text=True, timeout=15, env=tool_env(home), stdin=subprocess.DEVNULL)
        return bool(re.search(rf"^\s{{1,6}}{re.escape(sub)}\s", (r.stdout or "") + (r.stderr or ""), re.M))
    except (OSError, subprocess.TimeoutExpired):
        return False


# --------------------------------------------------------------------------
# normalisation
# --------------------------------------------------------------------------

def _mk(tool: str, rule: str, title: str, sev: str, category: str, file: str, line, commit: str = "", message: str = "", evidence: str = "",
        verified=None, cwe=None, link: str = "", scope: str = "tree") -> dict:
    sev = sev if sev in SEVERITIES else "medium"
    try:
        line = int(line or 0)
    except (TypeError, ValueError):
        line = 0
    fid = hashlib.sha256(f"{tool}\0{rule}\0{file}\0{line}\0{commit}\0{message[:80]}".encode()).hexdigest()[:10]
    return {"id": fid, "tool": tool, "rule": str(rule)[:120], "title": str(title or rule)[:200], "severity": sev, "category": category, "file": str(file)[:500],
            "line": line, "commit": commit if re.fullmatch(r"[0-9a-f]{40}", commit or "") else "", "message": str(message)[:400], "evidence": evidence,
            "verified": verified, "cwe": list(cwe or [])[:6], "link": link if str(link).startswith("https://") else "", "scope": scope, "batman": "", "new": False}


def _sev_from_text(s: str) -> str:
    s = (s or "").lower()
    return {"critical": "critical", "high": "high", "error": "high", "medium": "medium", "moderate": "medium", "warning": "medium", "low": "low",
            "info": "low", "note": "low", "unknown": "low", "negligible": "low"}.get(s, "medium")


def parse_gitleaks(text: str, redact: Callable[[str], str]) -> list[dict]:
    data = json.loads(text or "[]") or []
    out = []
    for d in data:
        sec = d.get("Secret") or ""
        ev = "(redacted by gitleaks)" if not sec or set(sec) <= {"*", "R", "E", "D", "A", "C", "T"} else redact(sec)
        out.append(_mk("gitleaks", d.get("RuleID", ""), d.get("Description") or d.get("RuleID", ""), "high", "secret", d.get("File", ""), d.get("StartLine"),
                       d.get("Commit", ""), f"{d.get('Author', '')}: {d.get('Message', '')}".strip(": ")[:160], ev, scope="history"))
    return out


def parse_trufflehog(text: str, redact: Callable[[str], str]) -> list[dict]:
    out = []
    for ln in (text or "").splitlines():
        ln = ln.strip()
        if not ln.startswith("{"):
            continue
        try:
            d = json.loads(ln)
        except ValueError:
            continue
        if "DetectorName" not in d:
            continue
        git = ((d.get("SourceMetadata") or {}).get("Data") or {}).get("Git") or {}
        raw = d.get("Raw") or ""
        verified = True if d.get("Verified") else None     # we never verify: None means "not checked", never "invalid"
        out.append(_mk("trufflehog", d.get("DetectorName", ""), f"{d.get('DetectorName', 'secret')} secret", "high", "secret", git.get("file", ""), git.get("line"),
                       git.get("commit", ""), f"decoder {d.get('DecoderName', '')}; verification disabled", redact(raw) if raw else "", verified, scope="history"))
    return out


def parse_ggshield(text: str, redact: Callable[[str], str]) -> list[dict]:
    doc = json.loads(text or "{}")
    out: list[dict] = []

    def walk(node, commit: str) -> None:
        if isinstance(node, dict):
            c = commit
            for k in ("id", "commit", "sha"):
                v = node.get(k)
                if isinstance(v, str) and re.fullmatch(r"[0-9a-f]{40}", v):
                    c = v
            if isinstance(node.get("incidents"), list):
                fname = node.get("filename", "")
                for inc in node["incidents"]:
                    validity = str(inc.get("validity", "")).lower()
                    for oc in (inc.get("occurrences") or [{}]):
                        out.append(_mk("ggshield", inc.get("type") or oc.get("type") or "secret", f"{inc.get('type') or oc.get('type') or 'Secret'} (GitGuardian)",
                                       "critical" if validity == "valid" else "high", "secret", fname, oc.get("line_start"), c,
                                       f"validity: {validity or 'unknown'} (checked by GitGuardian, not by this tool)", redact(oc.get("match", "")) if oc.get("match") else "",
                                       True if validity == "valid" else (False if validity == "invalid" else None), scope="history"))
            for v in node.values():
                walk(v, c)
        elif isinstance(node, list):
            for x in node:
                walk(x, commit)
    walk(doc, "")
    return out


def parse_semgrep(text: str, tree: str) -> list[dict]:
    doc = json.loads(text or "{}")
    out = []
    for r in doc.get("results", []):
        ex = r.get("extra", {})
        md = ex.get("metadata", {}) or {}
        cwe = md.get("cwe") or []
        cwe = [cwe] if isinstance(cwe, str) else cwe
        cwe = [re.match(r"CWE-\d+", c).group(0) for c in cwe if isinstance(c, str) and re.match(r"CWE-\d+", c)]
        path = r.get("path", "")
        if tree and path.startswith(tree.rstrip("/") + "/"):
            path = path[len(tree.rstrip("/")) + 1:]
        refs = md.get("references") or []
        cat = "secret" if "secret" in (r.get("check_id", "") + str(md.get("category", ""))).lower() else "sast"
        out.append(_mk("semgrep", (r.get("check_id") or "").split(".")[-1] or r.get("check_id", ""), (ex.get("message") or r.get("check_id", "")).split("\n")[0],
                       _sev_from_text(ex.get("severity", "")), cat, path, (r.get("start") or {}).get("line"), "", ex.get("message", ""),
                       "", None, cwe, refs[0] if refs else "", "tree"))
    return out


def parse_trivy(text: str) -> list[dict]:
    doc = json.loads(text or "{}")
    out = []
    for res in doc.get("Results", []) or []:
        target = res.get("Target", "")
        for v in res.get("Vulnerabilities") or []:
            fixed = v.get("FixedVersion") or ""
            out.append(_mk("trivy", v.get("VulnerabilityID", ""), v.get("Title") or f"{v.get('PkgName', '')} {v.get('VulnerabilityID', '')}", _sev_from_text(v.get("Severity", "")),
                           "dependency", target, 0, "", f"{v.get('PkgName', '')} {v.get('InstalledVersion', '')}" + (f" -> fixed in {fixed}" if fixed else " (no fix available)"),
                           "", None, v.get("CweIDs") or [], v.get("PrimaryURL") or "", "tree"))
        for m in res.get("Misconfigurations") or []:
            out.append(_mk("trivy", m.get("ID", ""), m.get("Title", ""), _sev_from_text(m.get("Severity", "")), "misconfig", target,
                           (m.get("CauseMetadata") or {}).get("StartLine"), "", (m.get("Message") or m.get("Description") or "") + (f" Fix: {m['Resolution']}" if m.get("Resolution") else ""),
                           "", None, [], m.get("PrimaryURL") or "", "tree"))
        for s in res.get("Secrets") or []:
            out.append(_mk("trivy", s.get("RuleID", ""), s.get("Title", "Secret"), _sev_from_text(s.get("Severity", "")), "secret", target, s.get("StartLine"), "",
                           f"{s.get('Category', '')} (value not stored)", "", None, [], "", "tree"))
    return out


def parse_sarif(doc: dict, tool: str, tree: str = "", scope: str = "tree", category: str = "sast") -> list[dict]:
    out = []
    for run in doc.get("runs", []) or []:
        drv = (run.get("tool") or {}).get("driver") or {}
        rules = {r.get("id"): r for r in (drv.get("rules") or [])}
        for ext in (run.get("tool") or {}).get("extensions") or []:
            for r in ext.get("rules") or []:
                rules.setdefault(r.get("id"), r)
        for res in run.get("results", []) or []:
            rid = res.get("ruleId") or (res.get("rule") or {}).get("id") or ""
            rule = rules.get(rid, {})
            props = rule.get("properties") or {}
            sev = None
            try:
                ss = float(props.get("security-severity"))
                sev = "critical" if ss >= 9 else "high" if ss >= 7 else "medium" if ss >= 4 else "low"
            except (TypeError, ValueError):
                pass
            sev = sev or _sev_from_text(res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning")
            cwe = []
            for t in props.get("tags") or []:
                m = re.search(r"cwe-(\d+)", str(t), re.I)
                if m and f"CWE-{int(m.group(1))}" not in cwe:
                    cwe.append(f"CWE-{int(m.group(1))}")
            locs = res.get("locations") or [{}]
            ploc = (locs[0].get("physicalLocation") or {})
            uri = (ploc.get("artifactLocation") or {}).get("uri", "")
            uri = re.sub(r"^file://", "", uri)
            if tree and uri.startswith(tree.rstrip("/") + "/"):
                uri = uri[len(tree.rstrip("/")) + 1:]
            title = (rule.get("shortDescription") or {}).get("text") or rule.get("name") or rid
            fp = res.get("partialFingerprints") or {}
            commit = fp.get("commitSha", "") if isinstance(fp.get("commitSha", ""), str) else ""
            cat = category
            if "secret" in (rid + " " + " ".join(map(str, props.get("tags") or []))).lower():
                cat = "secret"
            out.append(_mk(tool, rid, title, sev, cat, uri, (ploc.get("region") or {}).get("startLine"), commit, (res.get("message") or {}).get("text", ""),
                           "", None, cwe, rule.get("helpUri") or "", scope))
    return out


# --------------------------------------------------------------------------
# tree export
# --------------------------------------------------------------------------

def export_head(git, dest: str, max_file: int = 20_000_000) -> int:
    """Materialise HEAD (read-only `git archive`) into dest: regular files only (no symlinks/devices), tool config removed. -> file count."""
    os.makedirs(dest, exist_ok=True)
    p = subprocess.Popen(git._cmd(["archive", "--format=tar", "HEAD"]), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=git.env)
    n = 0
    root = os.path.realpath(dest)
    try:
        with tarfile.open(fileobj=p.stdout, mode="r|") as tf:
            for m in tf:
                name = os.path.normpath(m.name)
                if name.startswith(("/", "..")) or ".." in name.split(os.sep) or not (m.isfile() or m.isdir()):
                    continue
                if os.path.basename(name) in STRIP_NAMES:
                    continue
                target = os.path.realpath(os.path.join(root, name))
                if target != root and not target.startswith(root + os.sep):
                    continue
                if m.isdir():
                    os.makedirs(target, exist_ok=True)
                    continue
                if m.size > max_file:
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                src = tf.extractfile(m)
                if src is None:
                    continue
                with open(target, "wb") as fo:
                    shutil.copyfileobj(src, fo)
                n += 1
    finally:
        if p.stdout:
            p.stdout.close()
        p.wait()
    return n


def detect_languages(tree: str) -> list[str]:
    counts = {k: 0 for k in CODEQL_LANGS}
    actions = False
    for dp, dn, fn in os.walk(tree):
        dn[:] = [d for d in dn if d not in ("node_modules", ".git", "vendor", "dist", "build")]
        rel = os.path.relpath(dp, tree)
        if rel.replace(os.sep, "/").startswith(".github/workflows"):
            actions = actions or any(f.endswith((".yml", ".yaml")) for f in fn)
        for f in fn:
            ext = os.path.splitext(f)[1].lower()
            for lang, exts in CODEQL_LANGS.items():
                if ext in exts:
                    counts[lang] += 1
    langs = [k for k, v in sorted(counts.items(), key=lambda kv: -kv[1]) if v][:4]
    return langs + (["actions"] if actions else [])


# --------------------------------------------------------------------------
# adapters: each returns (findings, note)
# --------------------------------------------------------------------------

class Ctx:
    def __init__(self, git, repo_dir: str, work: str, home: str, timeout: int, redact: Callable[[str], str], log: Callable[[str], None], opts: dict,
                 fixture: Optional[dict] = None):
        self.git, self.repo_dir, self.work, self.home, self.timeout, self.redact, self.log, self.opts, self.fixture = git, repo_dir, work, home, timeout, redact, log, opts, fixture
        self._tree: Optional[str] = None
        self.deadline = time.time() + timeout

    def tree(self) -> Optional[str]:
        if self._tree is None:
            if not self.git.ok("rev-parse", "--verify", "-q", "HEAD"):
                self._tree = ""
            else:
                d = os.path.join(self.work, "tree")
                self._tree = d if export_head(self.git, d) else ""
        return self._tree or None

    def remaining(self) -> int:
        return max(30, int(self.deadline - time.time()))


class Skip(Exception):
    """Tool could not run for a reason that is not an error (nothing to scan, gated)."""


def _run_cmd(ctx: Ctx, name: str, cmd: list, cwd: str, extra_env: Optional[dict] = None) -> tuple[str, str]:
    out_p, err_p = os.path.join(ctx.work, f"{name}.out"), os.path.join(ctx.work, f"{name}.err")
    rc, timed = _spawn(cmd, tool_env(ctx.home, extra_env), cwd, ctx.remaining(), out_p, err_p)
    if timed:
        raise TimeoutError(f"timed out after {ctx.timeout}s")
    return out_p, err_p if rc not in (0, 1) else ""


def run_gitleaks(ctx: Ctx, exe: str) -> tuple[list[dict], str]:
    if ctx.fixture is not None:
        return parse_gitleaks(ctx.fixture.get("gitleaks", "[]"), ctx.redact), "fixture"
    cfg, rep, ign = (os.path.join(ctx.work, n) for n in ("gitleaks.toml", "gitleaks-report.json", "gitleaksignore"))
    with open(cfg, "w") as fh:
        fh.write("[extend]\nuseDefault = true\n")      # our config: the target repo cannot supply allowlists
    open(ign, "w").close()
    new_syntax = _has_subcommand(exe, "git", ctx.home)       # gitleaks >= 8.19 has `git`; older versions only `detect`
    cmd = [exe, "git", ctx.repo_dir] if new_syntax else [exe, "detect", "--source", ctx.repo_dir]
    cmd += ["--config", cfg, "--report-format", "json", "--report-path", rep, "--redact", "--no-banner", "--no-color", "--exit-code", "0", "--log-opts", "--all"]
    sub = ["git"] if new_syntax else ["detect"]
    for flag, val in (("--ignore-gitleaks-allow", None), ("--gitleaks-ignore-path", ign)):
        if _supports(exe, sub, flag, ctx.home):
            cmd += [flag] + ([val] if val else [])
    out_p, err = _run_cmd(ctx, "gitleaks", cmd, ctx.work, {"GITLEAKS_CONFIG": cfg})
    if not os.path.isfile(rep):
        raise RuntimeError("no report produced: " + _tail(os.path.join(ctx.work, "gitleaks.err")))
    try:
        with open(rep, encoding="utf-8") as fh:
            f = parse_gitleaks(fh.read(), ctx.redact)
    finally:
        os.unlink(rep)
    return f, "history scanned with git log --all; inline `gitleaks:allow` comments ignored where the version supports it"


def run_trufflehog(ctx: Ctx, exe: str) -> tuple[list[dict], str]:
    if ctx.fixture is not None:
        return parse_trufflehog(ctx.fixture.get("trufflehog", ""), ctx.redact), "fixture"
    cmd = [exe, "git", "file://" + os.path.abspath(ctx.repo_dir), "--json", "--no-verification", "--no-update"]
    out_p, err = _run_cmd(ctx, "trufflehog", cmd, ctx.work)
    try:
        with open(out_p, encoding="utf-8", errors="replace") as fh:
            f = parse_trufflehog(fh.read(), ctx.redact)
    finally:
        os.unlink(out_p)
    return f, "verification disabled by design (no live credential checks), so findings are 'unverified'; `trufflehog:ignore` comments in code cannot be disabled"


def run_ggshield(ctx: Ctx, exe: str) -> tuple[list[dict], str]:
    if not ctx.opts.get("allow_upload"):
        raise Skip("blocked: ggshield uploads scanned content to GitGuardian, which also validates secrets. Re-run with --allow-third-party-upload to accept that.")
    if ctx.fixture is not None:
        return parse_ggshield(ctx.fixture.get("ggshield", "{}"), ctx.redact), "fixture"
    key = os.environ.get("GITGUARDIAN_API_KEY")
    if not key:
        raise Skip("GITGUARDIAN_API_KEY is not set")
    empty = os.path.join(ctx.work, "ggshield.yaml")
    open(empty, "w").close()
    cmd = [exe, "--config-path", empty, "secret", "scan", "repo", ctx.repo_dir, "--json", "--exit-zero"]     # empty config: the repo cannot configure ignores
    extra = {"GITGUARDIAN_API_KEY": key}
    if os.environ.get("GITGUARDIAN_API_URL"):
        extra["GITGUARDIAN_API_URL"] = os.environ["GITGUARDIAN_API_URL"]
    out_p, err = _run_cmd(ctx, "ggshield", cmd, ctx.work, extra)
    try:
        with open(out_p, encoding="utf-8", errors="replace") as fh:
            txt = fh.read()
        if not txt.strip().startswith("{"):
            raise RuntimeError("unexpected output: " + _tail(os.path.join(ctx.work, "ggshield.err")))
        f = parse_ggshield(txt, ctx.redact)
    finally:
        os.unlink(out_p)
    return f, "content was sent to GitGuardian's API (third party); its 'valid' flag means GitGuardian checked the secret, not this tool"


def semgrep_configs(opts: dict) -> list[str]:
    raw = opts.get("semgrep_config")
    items = [x.strip() for x in raw.split(",")] if raw else list(SEMGREP_DEFAULT)
    out = []
    for it in items:
        if SEMGREP_CFG_RX.match(it) or (os.path.isabs(it) and os.path.exists(it)):
            out.append(it)
        else:
            raise ValueError(f"semgrep config {it!r} must be a registry ref like p/security-audit or an existing absolute path")
    return out


def run_semgrep(ctx: Ctx, exe: str) -> tuple[list[dict], str]:
    tree = ctx.tree() if ctx.fixture is None else ""
    if ctx.fixture is not None:
        return parse_semgrep(ctx.fixture.get("semgrep", "{}"), ""), "fixture"
    if not tree:
        raise Skip("no HEAD tree to scan")
    rep = os.path.join(ctx.work, "semgrep.json")
    cmd = [exe, "scan", "--metrics=off", "--disable-version-check", "--disable-nosem", "--json", "--output", rep,
           "--timeout", "30", "--max-target-bytes", "2000000"]
    for c in semgrep_configs(ctx.opts):
        cmd += ["--config", c]
    cmd.append(tree)
    out_p, err = _run_cmd(ctx, "semgrep", cmd, ctx.work)
    if not os.path.isfile(rep):
        err = _tail(os.path.join(ctx.work, "semgrep.err"), 400)
        if re.search(r"semgrep\.dev|Failed to download|connection|resolve|HTTP", err, re.I):
            raise RuntimeError("could not download the rule set (semgrep.dev unreachable from this network). Allow semgrep.dev, or pass --semgrep-config with a local rules file. " + err[-160:])
        raise RuntimeError("no report produced: " + err)
    with open(rep, encoding="utf-8") as fh:
        f = parse_semgrep(fh.read(), tree)
    os.unlink(rep)
    return f, "current tree (HEAD) only; `nosem` comments disabled; rules: " + ", ".join(semgrep_configs(ctx.opts))


def run_trivy(ctx: Ctx, exe: str) -> tuple[list[dict], str]:
    if ctx.fixture is not None:
        return parse_trivy(ctx.fixture.get("trivy", "{}")), "fixture"
    tree = ctx.tree()
    if not tree:
        raise Skip("no HEAD tree to scan")
    rep = os.path.join(ctx.work, "trivy.json")
    cmd = [exe, "fs", "--scanners", "vuln,secret,misconfig", "--format", "json", "--output", rep, "--quiet", "--no-progress",
           "--timeout", f"{max(60, ctx.remaining())}s", tree]
    _run_cmd(ctx, "trivy", cmd, ctx.work)
    if not os.path.isfile(rep):
        raise RuntimeError("no report produced: " + _tail(os.path.join(ctx.work, "trivy.err")))
    with open(rep, encoding="utf-8") as fh:
        f = parse_trivy(fh.read())
    os.unlink(rep)
    return f, "current tree (HEAD) only; needs network once to fetch Trivy's vulnerability database"


def run_codeql(ctx: Ctx, exe: str) -> tuple[list[dict], str]:
    if ctx.fixture is not None:
        return parse_sarif(json.loads(ctx.fixture.get("codeql", "{}") or "{}"), "codeql"), "fixture"
    tree = ctx.tree()
    if not tree:
        raise Skip("no HEAD tree to scan")
    langs = detect_languages(tree)
    if not langs:
        raise Skip("no CodeQL-supported language without a build step found (python, javascript/typescript, ruby, java/kotlin, c#, GitHub Actions); C/C++, Go and Swift need a build and are not run on untrusted code")
    findings: list[dict] = []
    notes = []
    for lang in langs:
        db = os.path.join(ctx.work, f"codeql-db-{lang}")
        sarif = os.path.join(ctx.work, f"codeql-{lang}.sarif")
        ctx.log(f"[tools] codeql: building {lang} database...")
        try:
            _run_cmd(ctx, "codeql-create", [exe, "database", "create", db, f"--language={lang}", f"--source-root={tree}", "--build-mode=none", "--overwrite", "--threads=2"], ctx.work)
            if not os.path.isdir(db):
                notes.append(f"{lang}: database creation failed ({_tail(os.path.join(ctx.work, 'codeql-create.err'), 160)})")
                continue
            suite = f"codeql/{CODEQL_PACK[lang]}-queries:codeql-suites/{CODEQL_PACK[lang]}-security-extended.qls"
            ctx.log(f"[tools] codeql: analysing {lang}...")
            _run_cmd(ctx, "codeql-analyze", [exe, "database", "analyze", db, "--format=sarif-latest", f"--output={sarif}", "--download", "--threads=2", suite], ctx.work)
            if os.path.isfile(sarif):
                with open(sarif, encoding="utf-8") as fh:
                    findings += parse_sarif(json.load(fh), "codeql", tree, "tree", "sast")
            else:
                notes.append(f"{lang}: analysis produced no results ({_tail(os.path.join(ctx.work, 'codeql-analyze.err'), 160)})")
        except TimeoutError:
            notes.append(f"{lang}: timed out")
            break
        finally:
            shutil.rmtree(db, ignore_errors=True)
    return findings, "current tree (HEAD) only; languages: " + ", ".join(langs) + (". " + "; ".join(notes) if notes else "")


ADAPTERS = {"gitleaks": run_gitleaks, "trufflehog": run_trufflehog, "ggshield": run_ggshield, "semgrep": run_semgrep, "trivy": run_trivy, "codeql": run_codeql}


# --------------------------------------------------------------------------
# orchestration + correlation
# --------------------------------------------------------------------------

def parse_tool_list(spec: Optional[str]) -> list[str]:
    if not spec:
        return []
    out: list[str] = []
    for it in re.split(r"[,\s]+", spec.strip().lower()):
        if not it:
            continue
        if it == "all":
            out += [t for t in DEFAULT_ALL if t not in out]
        elif it in TOOLS:
            if it not in out:
                out.append(it)
        else:
            raise ValueError(f"unknown tool {it!r}; choose from: all, " + ", ".join(TOOLS))
    return out


def correlate(tool_findings: list[dict], batman_findings: list, mark: Callable[[object, str], None]) -> None:
    """Secret findings from external tools are matched to Batman findings: same path and commit, preferring the same line.
    File-name rules (no line) never absorb a content finding, or a `.env` file rule would swallow every secret inside it."""
    by_path: dict[str, list] = {}
    for f in batman_findings:
        if f.rule_id.startswith("file-"):
            continue
        for o in f.occs:
            by_path.setdefault(o.path, []).append((f, o))
    for tf in tool_findings:
        if tf["category"] != "secret":
            continue
        cands = by_path.get(tf["file"], [])
        if tf["commit"]:
            cands = [(f, o) for f, o in cands if o.sha == tf["commit"]]
        else:                                   # tree scanners have no commit: only the current-tree occurrence can match
            cands = [(f, o) for f, o in cands if o.source == "reachable" and f.status != "history only"]
        hit = None
        if tf["line"]:
            exact = [(f, o) for f, o in cands if o.line == tf["line"]]
            if exact:
                hit = exact[0][0]
            elif cands:                         # multi-line secrets / differing line bases: nearest line in the same commit
                hit = min(cands, key=lambda fo: abs((fo[1].line or 10**6) - tf["line"]))[0]
        elif cands:
            hit = cands[0][0]
        if hit is not None:
            tf["batman"] = hit.fp
            mark(hit, tf["tool"])
        else:
            tf["new"] = True


def run_tools(names: list[str], git, repo_dir: str, work: str, batman_findings: list, redact: Callable[[str], str], log: Callable[[str], None],
              opts: dict, timeout: int = 900, fixture: Optional[dict] = None, sarif_imports: Optional[list] = None,
              mark: Callable[[object, str], None] = lambda f, t: None) -> tuple[list[dict], list[dict]]:
    """-> (tool_status_rows, findings). Never raises for a single tool's failure."""
    home = tool_home()
    os.makedirs(work, mode=0o700, exist_ok=True)
    ctx = Ctx(git, repo_dir, work, home, timeout, redact, log, opts, fixture)
    rows, allf = [], []
    for name in names:
        spec = TOOLS[name]
        row = {"name": name, "label": spec["label"], "kind": spec["kind"], "scope": spec["scope"], "status": "ok", "version": "", "seconds": 0.0, "count": 0, "new": 0, "note": ""}
        exe = shutil.which(spec["bin"])
        if fixture is not None:
            row["version"] = "fixture"
            if name not in fixture:
                continue
        elif not exe:
            row.update(status="not-installed", note="not installed: " + spec["install"])
            rows.append(row)
            continue
        else:
            row["version"] = _version_of(exe, ["version", "--format=terse"] if name == "codeql" else ["version"] if name == "gitleaks" else ["--version"], home)
        ctx.deadline = time.time() + timeout
        log(f"[tools] running {spec['label']} ({spec['scope']})...")
        t0 = time.time()
        try:
            found, note = ADAPTERS[name](ctx, exe or "")
            seen, uniq = set(), []
            for f in found:
                if f["id"] not in seen:
                    seen.add(f["id"])
                    uniq.append(f)
            row.update(count=len(uniq), note=note)
            allf += uniq
        except Skip as e:
            row.update(status="blocked" if str(e).startswith("blocked") else "skipped", note=str(e))
        except TimeoutError as e:
            row.update(status="timeout", note=f"{e}; results are incomplete or missing")
        except Exception as e:  # noqa: BLE001
            row.update(status="error", note=f"{type(e).__name__}: {str(e)[:300]}")
        row["seconds"] = round(time.time() - t0, 1)
        rows.append(row)
    for path in sarif_imports or []:
        t0 = time.time()
        row = {"name": "sarif:" + os.path.basename(path), "label": "Imported SARIF: " + os.path.basename(path), "kind": "import", "scope": "unknown", "status": "ok",
               "version": "", "seconds": 0.0, "count": 0, "new": 0, "note": "findings imported from a SARIF file you supplied"}
        try:
            if os.path.getsize(path) > 100_000_000:
                raise ValueError("file larger than 100 MB")
            with open(path, encoding="utf-8") as fh:
                doc = json.load(fh)
            tname = ((doc.get("runs") or [{}])[0].get("tool", {}).get("driver", {}).get("name") or "sarif").lower()[:30]
            f = parse_sarif(doc, tname, "", "unknown", "sast")
            row.update(count=len(f), label=f"Imported SARIF ({tname})")
            allf += f
        except Exception as e:  # noqa: BLE001
            row.update(status="error", note=f"{type(e).__name__}: {str(e)[:200]}")
        row["seconds"] = round(time.time() - t0, 1)
        rows.append(row)
    correlate(allf, batman_findings, mark)
    for r in rows:
        r["new"] = sum(1 for f in allf if f["tool"] == r["name"] and f["new"])
    sev_rank = {s: i for i, s in enumerate(SEVERITIES)}
    allf.sort(key=lambda f: (sev_rank[f["severity"]], f["tool"], f["file"], f["line"]))
    shutil.rmtree(os.path.join(work, "tree"), ignore_errors=True)
    return rows, allf
