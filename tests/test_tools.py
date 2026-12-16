"""Tests for the external-scanner integration (batman_tools.py + the --tools CLI).

Semgrep is exercised for real (with a local rules file: the sandbox cannot reach the rule registry).
gitleaks, trufflehog, ggshield, trivy and codeql are exercised against STUB executables that
emit each tool's documented output format and record how they were called. That proves our
command lines, isolation, parsing, redaction, correlation and failure handling - it does NOT prove the real
tools behave identically; run `python3 github_batman.py --tools-list` and a real scan to cover that.
Every "secret" is generated at runtime (see fixture_repo.py).
Run:  python3 -m unittest discover -s tests -p test_tools.py -v
"""
import atexit
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

from fixture_repo import Secrets, build_fixture_repo, commit, sh, write

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "github_batman.py")
spec = importlib.util.spec_from_file_location("batman_tools_under_test", os.path.join(ROOT, "batman_tools.py"))
bt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bt)

STUB = r'''#!/usr/bin/env python3
import json, os, sys, time, subprocess
NAME = "__NAME__"
LOG = "__LOG__"
argv = sys.argv[1:]
mode = open(os.path.join(LOG, "mode")).read().strip() if os.path.exists(os.path.join(LOG, "mode")) else ""
def val(flag):
    for i, a in enumerate(argv):
        if a == flag and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith(flag + "="):
            return a.split("=", 1)[1]
def record(extra=None):
    tree = argv[-1] if argv else ""
    listing = []
    if os.path.isdir(tree):
        for dp, dn, fn in os.walk(tree):
            listing += [os.path.relpath(os.path.join(dp, n), tree) for n in dn + fn]
    d = {"argv": argv, "cwd": os.getcwd(), "home": os.environ.get("HOME"), "env_keys": sorted(os.environ), "listing": listing,
         "ggkey": os.environ.get("GITGUARDIAN_API_KEY"), "gitleaks_config": os.environ.get("GITLEAKS_CONFIG")}
    d.update(extra or {})
    with open(os.path.join(LOG, NAME + ".json"), "w") as fh:
        json.dump(d, fh)
def data(name):
    with open(os.path.join(LOG, name)) as fh:
        return fh.read()
if argv[:1] in (["version"], ["--version"]) or argv[:2] == ["version", "--format=terse"]:
    print({"gitleaks": "8.21.2", "trufflehog": "trufflehog 3.88.0", "ggshield": "ggshield, version 1.57.0", "trivy": "Version: 0.58.0", "codeql": "2.20.0"}[NAME]); sys.exit(0)
if "--help" in argv:
    print("Commands:\n  git   scan git repositories\nFlags:\n  --gitleaks-ignore-path\n  --ignore-gitleaks-allow\n  --config-path"); sys.exit(0)
if mode == "sleep":
    child = subprocess.Popen(["sleep", "300"])
    open(os.path.join(LOG, NAME + ".pids"), "w").write(f"{os.getpid()} {child.pid}")
    time.sleep(300)
if NAME == "gitleaks":
    record()
    with open(val("--report-path"), "w") as fh:
        fh.write(data("gitleaks.report.json"))
elif NAME == "trufflehog":
    record()
    if "--no-verification" not in argv:
        sys.stderr.write("refusing: would verify credentials\n"); sys.exit(3)
    print("🐷🔑🐷  TruffleHog. Unearth your secrets. 🐷🔑🐷")
    sys.stdout.write(data("trufflehog.out"))
elif NAME == "ggshield":
    if "secret" in argv:
        record()
        sys.stdout.write(data("ggshield.out"))
elif NAME == "trivy":
    record()
    with open(val("--output"), "w") as fh:
        fh.write(data("trivy.report.json"))
elif NAME == "codeql":
    record({"codeql_cmd": argv})
    if argv[:2] == ["database", "create"]:
        os.makedirs(argv[2], exist_ok=True)
        open(os.path.join(LOG, "codeql.create.json"), "w").write(json.dumps(argv))
    elif argv[:2] == ["database", "analyze"]:
        open(val("--output"), "w").write(data("codeql.sarif"))
        open(os.path.join(LOG, "codeql.analyze.json"), "w").write(json.dumps(argv))
'''


def make_stubs(bin_dir, log_dir, names):
    os.makedirs(bin_dir, exist_ok=True)
    os.makedirs(log_dir, exist_ok=True)
    for n in names:
        p = os.path.join(bin_dir, n)
        with open(p, "w") as fh:
            fh.write(STUB.replace("__NAME__", n).replace("__LOG__", log_dir))
        os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)


def jload(p):
    with open(p) as fh:
        return json.load(fh)


def rd(p):
    with open(p) as fh:
        return fh.read()


def wr(p, t):
    with open(p, "w") as fh:
        fh.write(t)


SCANNER_BINS = {spec["bin"] for spec in bt.TOOLS.values()}
_SYSTEM_BIN = None


def system_bin() -> str:
    """/usr/bin and /bin as symlinks, minus the real scanners, so a test only ever sees the stubs it asked for.

    A real scanner installed system-wide (e.g. a distro's /usr/bin/trivy) would otherwise be found and run.
    """
    global _SYSTEM_BIN
    if _SYSTEM_BIN is None:
        d = tempfile.mkdtemp(prefix="bt-sysbin-")
        atexit.register(shutil.rmtree, d, True)
        for src in ("/usr/bin", "/bin"):
            try:
                names = os.listdir(src)
            except OSError:
                continue
            for n in names:
                link = os.path.join(d, n)
                if n not in SCANNER_BINS and not os.path.lexists(link):
                    os.symlink(os.path.join(src, n), link)
        _SYSTEM_BIN = d
    return _SYSTEM_BIN


class Base(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="bt-")
        self.addCleanup(shutil.rmtree, self.td, True)
        self.bin, self.log, self.home = (os.path.join(self.td, n) for n in ("bin", "log", "home"))
        os.makedirs(self.home)

    def run_tool(self, *args, names=(), path_extra="", env=None):
        make_stubs(self.bin, self.log, names)
        e = {"PATH": self.bin + ":" + system_bin() + (":" + path_extra if path_extra else ""), "HOME": self.home, "LANG": "C.UTF-8"}
        e.update(env or {})
        return subprocess.run([sys.executable, "-I", SCRIPT, *args], capture_output=True, text=True, env=e, timeout=300)

    def stub_log(self, name):
        return jload(os.path.join(self.log, name + ".json"))

    def all_text(self, out):
        t = ""
        for root, _, fs in os.walk(out):
            for f in fs:
                t += rd(os.path.join(root, f))
        return t


def _go_buildinfo(main_version: str) -> bytes:
    """Bytes of a Go 1.18+ build-info blob whose main module has `main_version`."""
    def s(text: str) -> bytes:
        b = text.encode()
        n, out = len(b), bytearray()
        while True:
            out.append((n & 0x7F) | (0x80 if n > 0x7F else 0))
            n >>= 7
            if not n:
                return bytes(out) + b
    mod = "0w\xaf\x0c\x92t\x08\x02A\xe1\xc1\x07\xe6\xd6\x18\xe6path\tgithub.com/x/tool\nmod\tgithub.com/x/tool\t" + main_version + "\th1:abc=\n\xf92C1\x86\x18 r\x00\x82B\x10A\x16\xd8\xf2"
    return b"\xff Go buildinf:" + bytes([8, 2]) + b"\x00" * 16 + s("go1.26.5") + s(mod)


class VersionDetectionTests(unittest.TestCase):
    def _fake_tool(self, printed: str, payload: bytes = b"") -> str:
        d = tempfile.mkdtemp(prefix="batman-ver-test-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "tool")
        with open(p, "wb") as f:
            f.write(f"#!/bin/sh\necho '{printed}'\nexit 0\n".encode() + payload)
        os.chmod(p, 0o755)
        return p

    def test_printed_version_wins(self):
        self.assertEqual(bt._version_of(self._fake_tool("gitleaks 8.30.1", _go_buildinfo("v9.9.9")), ["version"], tempfile.gettempdir()), "8.30.1")

    def test_placeholder_falls_back_to_go_build_info(self):
        exe = self._fake_tool("version is set by build process", b"\x00" * 100 + _go_buildinfo("v8.30.1"))
        self.assertEqual(bt._version_of(exe, ["version"], tempfile.gettempdir()), "8.30.1")

    def test_timestamps_after_the_first_line_are_ignored(self):
        exe = self._fake_tool("Version: dev\nVulnerability DB:\n  UpdatedAt: 2026-12-10 09:47:28.59110995 +0000 UTC")
        self.assertNotEqual(bt._version_of(exe, ["--version"], tempfile.gettempdir()), "28.59110995")

    def test_devel_build_and_no_build_info_give_blank(self):
        self.assertEqual(bt._go_module_version(self._fake_tool("Version: dev", _go_buildinfo("(devel)"))), "")
        self.assertEqual(bt._go_module_version(self._fake_tool("Version: dev")), "")


class ParserTests(unittest.TestCase):
    redact = staticmethod(lambda v: v[:4] + "…" + v[-3:])

    def test_gitleaks_redacts_even_if_tool_did_not(self):
        sec = "AKIA" + "Q" * 16
        out = bt.parse_gitleaks(json.dumps([{"RuleID": "aws-access-token", "Description": "AWS", "File": "a.env", "StartLine": 3, "Commit": "a" * 40, "Secret": sec,
                                             "Author": "x", "Message": "m"}]), self.redact)
        self.assertEqual(len(out), 1)
        self.assertNotIn(sec, json.dumps(out))
        self.assertEqual((out[0]["file"], out[0]["line"], out[0]["commit"], out[0]["category"], out[0]["scope"]), ("a.env", 3, "a" * 40, "secret", "history"))

    def test_gitleaks_already_redacted_value_not_mangled(self):
        out = bt.parse_gitleaks(json.dumps([{"RuleID": "r", "File": "f", "StartLine": 1, "Commit": "b" * 40, "Secret": "REDACTED"}]), self.redact)
        self.assertEqual(out[0]["evidence"], "(redacted by gitleaks)")

    def test_trufflehog_jsonl_skips_noise_and_never_claims_verified(self):
        raw = "x" * 30
        lines = "banner line\n" + json.dumps({"SourceMetadata": {"Data": {"Git": {"commit": "c" * 40, "file": "k/s.yaml", "line": 7}}}, "DetectorName": "Github",
                                               "DecoderName": "BASE64", "Verified": False, "Raw": raw}) + "\n{not json\n" + json.dumps({"level": "info", "msg": "done"}) + "\n"
        out = bt.parse_trufflehog(lines, self.redact)
        self.assertEqual(len(out), 1)
        self.assertNotIn(raw, json.dumps(out))
        self.assertIsNone(out[0]["verified"])      # None = "not checked", never "invalid"
        self.assertEqual((out[0]["file"], out[0]["line"], out[0]["commit"]), ("k/s.yaml", 7, "c" * 40))

    def test_ggshield_nested_scans(self):
        doc = {"id": "r", "type": "scan-repo", "scans": [{"id": "d" * 40, "type": "commit", "entities_with_incidents": [{"filename": "a/b.py", "incidents": [
            {"type": "AWS Keys", "validity": "valid", "occurrences": [{"match": "S" * 40, "line_start": 12}]},
            {"type": "Generic Password", "validity": "no_checker", "occurrences": [{"match": "P" * 20, "line_start": 3}]}]}]}]}
        out = bt.parse_ggshield(json.dumps(doc), self.redact)
        self.assertEqual([o["severity"] for o in out], ["critical", "high"])
        self.assertEqual(out[0]["commit"], "d" * 40)
        self.assertNotIn("S" * 40, json.dumps(out))
        self.assertTrue(out[0]["verified"] is True and out[1]["verified"] is None)

    def test_semgrep_maps_severity_and_cwe_and_strips_tree_prefix(self):
        doc = {"results": [{"check_id": "x.y.rule-a", "path": "/tmp/t/tree/src/a.py", "start": {"line": 4}, "extra": {"severity": "ERROR", "message": "bad thing\nmore",
               "lines": "SECRET = 'leak'", "metadata": {"cwe": ["CWE-89: SQL Injection"], "references": ["https://example.org/r"]}}}]}
        out = bt.parse_semgrep(json.dumps(doc), "/tmp/t/tree")
        self.assertEqual((out[0]["file"], out[0]["line"], out[0]["severity"], out[0]["cwe"]), ("src/a.py", 4, "high", ["CWE-89"]))
        self.assertNotIn("leak", json.dumps(out))      # snippets are never stored

    def test_trivy_three_result_kinds_and_no_secret_value(self):
        doc = {"Results": [{"Target": "requirements.txt", "Vulnerabilities": [{"VulnerabilityID": "CVE-2099-1", "PkgName": "libx", "InstalledVersion": "1.0", "FixedVersion": "1.1", "Severity": "CRITICAL", "Title": "boom"}]},
                           {"Target": "Dockerfile", "Misconfigurations": [{"ID": "DS002", "Title": "root user", "Severity": "HIGH", "Message": "Specify USER", "CauseMetadata": {"StartLine": 1}}]},
                           {"Target": "app.cfg", "Secrets": [{"RuleID": "aws-key", "Title": "AWS", "Severity": "CRITICAL", "StartLine": 2, "Category": "AWS", "Match": "KEY=" + "Z" * 20}]}]}
        out = bt.parse_trivy(json.dumps(doc))
        self.assertEqual([(o["category"], o["severity"]) for o in out], [("dependency", "critical"), ("misconfig", "high"), ("secret", "critical")])
        self.assertNotIn("Z" * 20, json.dumps(out))
        self.assertIn("fixed in 1.1", out[0]["message"])

    def test_sarif_security_severity_and_cwe(self):
        sarif = {"runs": [{"tool": {"driver": {"name": "CodeQL", "rules": [{"id": "py/sql-injection", "shortDescription": {"text": "SQL injection"},
                 "properties": {"security-severity": "9.8", "tags": ["security", "external/cwe/cwe-089"]}}]}},
                 "results": [{"ruleId": "py/sql-injection", "level": "error", "message": {"text": "bad"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "file:///w/tree/db.py"}, "region": {"startLine": 9}}}]}]}]}
        out = bt.parse_sarif(sarif, "codeql", "/w/tree")
        self.assertEqual((out[0]["severity"], out[0]["cwe"], out[0]["file"], out[0]["line"]), ("critical", ["CWE-89"], "db.py", 9))

    def test_parse_tool_list(self):
        self.assertEqual(bt.parse_tool_list("all"), list(bt.DEFAULT_ALL))
        self.assertNotIn("codeql", bt.parse_tool_list("all"))
        self.assertNotIn("ggshield", bt.parse_tool_list("all"))
        self.assertEqual(bt.parse_tool_list("semgrep, codeql ,semgrep"), ["semgrep", "codeql"])
        with self.assertRaises(ValueError):
            bt.parse_tool_list("semgrep;rm -rf /")

    def test_semgrep_config_validation(self):
        self.assertEqual(bt.semgrep_configs({"semgrep_config": "p/python,p/owasp-top-ten"}), ["p/python", "p/owasp-top-ten"])
        for bad in ("https://evil.example/rules.yml", "../x.yml", "p/a b", "--config=x", "relative.yml"):
            with self.assertRaises(ValueError, msg=bad):
                bt.semgrep_configs({"semgrep_config": bad})


class FixtureScanTests(Base):
    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp(prefix="btfx-")
        cls.repo = os.path.join(cls.root, "repo")
        os.makedirs(cls.repo)
        cls.secrets = build_fixture_repo(cls.repo)
        # hostile repo-supplied tool config + a symlink: tree scanners must never see them
        write(cls.repo, ".gitleaks.toml", "[allowlist]\npaths = ['''.*''']\n")
        write(cls.repo, ".trivyignore", "CVE-2099-1\n")
        write(cls.repo, ".semgrepignore", "src/\n")
        os.symlink("/etc/passwd", os.path.join(cls.repo, "evil_link"))
        write(cls.repo, "src/vuln.py", "import subprocess\n\ndef run(c):\n    return subprocess.call(c, shell=True)  # nosem\n")
        commit(cls.repo, "add vuln + hostile configs", 7)
        base = subprocess.run([sys.executable, "-I", SCRIPT, cls.repo, "--no-recover", "--out", os.path.join(cls.root, "base"), "--fail-on", "never"], capture_output=True, text=True)
        assert base.returncode == 0, base.stderr
        cls.base = jload(os.path.join(cls.root, "base", "findings.json"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root, True)

    def aws_occ(self):
        f = next(x for x in self.base["findings"] if x["occurrences"] and any(o["path"] == ".env" for o in x["occurrences"]) and "AWS" in x["type"].upper())
        o = next(o for o in f["occurrences"] if o["path"] == ".env")
        return f, o

    def prepare(self, extra_gitleaks=True):
        f, o = self.aws_occ()
        s = self.secrets
        rep = [{"RuleID": "aws-access-token", "Description": "AWS Access Key", "File": o["path"], "StartLine": o["line"], "Commit": o["commit"], "Secret": s.aws_id, "Author": "d", "Message": "m"}]
        if extra_gitleaks:
            rep.append({"RuleID": "generic-api-key", "Description": "Generic API Key", "File": "only/gitleaks.txt", "StartLine": 2, "Commit": o["commit"], "Secret": s.api_token})
        os.makedirs(self.log, exist_ok=True)
        wr(os.path.join(self.log, "gitleaks.report.json"), json.dumps(rep))
        th = [{"SourceMetadata": {"Data": {"Git": {"commit": o["commit"], "file": o["path"], "line": o["line"]}}}, "DetectorName": "AWS", "DecoderName": "PLAIN", "Verified": False, "Raw": s.aws_id + s.aws_secret}]
        wr(os.path.join(self.log, "trufflehog.out"), "\n".join(json.dumps(x) for x in th) + "\n")
        wr(os.path.join(self.log, "trivy.report.json"), json.dumps({"Results": [{"Target": "requirements.txt", "Vulnerabilities": [{"VulnerabilityID": "CVE-2099-7", "PkgName": "libx", "InstalledVersion": "1.0", "Severity": "HIGH", "Title": "x"}]}]}))
        sarif = {"runs": [{"tool": {"driver": {"name": "CodeQL", "rules": [{"id": "py/command-line-injection", "shortDescription": {"text": "Command injection"}, "properties": {"security-severity": "9.8", "tags": ["external/cwe/cwe-078"]}}]}},
                           "results": [{"ruleId": "py/command-line-injection", "level": "error", "message": {"text": "uses user input"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/vuln.py"}, "region": {"startLine": 4}}}]}]}]}
        wr(os.path.join(self.log, "codeql.sarif"), json.dumps(sarif))
        wr(os.path.join(self.log, "ggshield.out"), json.dumps({"scans": [{"id": o["commit"], "entities_with_incidents": [{"filename": o["path"], "incidents": [{"type": "AWS Keys", "validity": "valid", "occurrences": [{"match": s.aws_secret, "line_start": o["line"] + 1}]}]}]}]}))
        return f, o

    def scan(self, tools, *extra, names=("gitleaks", "trufflehog", "trivy", "ggshield", "codeql"), env=None):
        out = os.path.join(self.td, "out")
        r = self.run_tool(self.repo, "--no-recover", "--out", out, "--fail-on", "never", "--format", "md,json,sarif", "--tools", tools, *extra, names=names, env=env)
        return r, out

    def test_stub_tools_correlate_redact_and_report(self):
        f, o = self.prepare()
        r, out = self.scan("gitleaks,trufflehog,trivy", env={"GITHUB_TOKEN": "ghp_" + "t" * 36})
        self.assertEqual(r.returncode, 0, r.stderr)
        d = jload(os.path.join(out, "findings.json"))
        rows = {x["name"]: x for x in d["tools"]}
        self.assertEqual({k: v["status"] for k, v in rows.items()}, {"gitleaks": "ok", "trufflehog": "ok", "trivy": "ok"})
        self.assertEqual(rows["gitleaks"]["count"], 2)
        self.assertEqual(rows["gitleaks"]["new"], 1)           # the made-up path is only found by gitleaks
        self.assertEqual(rows["trufflehog"]["new"], 0)
        bf = next(x for x in d["findings"] if x["fingerprint"] == f["fingerprint"])
        self.assertEqual(sorted(bf["also_found_by"]), ["gitleaks", "trufflehog"])
        self.assertIn("Also found by:", rd(os.path.join(out, "report.md")))
        self.assertEqual(d["summary"]["tool_findings"]["only_found_by_tool"], 1)
        # SARIF: one run per tool, original run untouched
        names = [x["tool"]["driver"]["name"] for x in jload(os.path.join(out, "findings.sarif"))["runs"]]
        self.assertEqual(names[0], "github-batman")
        self.assertEqual(sorted(names[1:]), ["gitleaks", "trivy", "trufflehog"])
        # no full secret anywhere in any output or on stdout/stderr
        blob = self.all_text(out) + r.stdout + r.stderr
        for sec in (self.secrets.aws_id, self.secrets.aws_secret, self.secrets.api_token, self.secrets.gh):
            self.assertNotIn(sec, blob)
        # raw tool output is not left on disk
        self.assertFalse([x for x in os.listdir(out) if x not in ("report.md", "findings.json", "findings.sarif")])

    def test_isolation_of_tool_processes(self):
        self.prepare()
        r, out = self.scan("gitleaks,trufflehog,trivy", env={"GITHUB_TOKEN": "ghp_" + "t" * 36, "GITGUARDIAN_API_KEY": "gg_key_value", "AWS_SECRET_ACCESS_KEY": "ambient"})
        self.assertEqual(r.returncode, 0, r.stderr)
        for n in ("gitleaks", "trufflehog", "trivy"):
            lg = self.stub_log(n)
            self.assertEqual(lg["home"], os.path.join(self.home, ".github-batman", "tool-home"), n)
            self.assertFalse(lg["cwd"].startswith(self.repo), n)
            for k in ("GITHUB_TOKEN", "GH_TOKEN", "GITGUARDIAN_API_KEY", "AWS_SECRET_ACCESS_KEY"):
                self.assertNotIn(k, lg["env_keys"], f"{n} saw {k}")
            self.assertEqual(lg["env_keys"].count("SEMGREP_SEND_METRICS"), 1)
        gl = self.stub_log("gitleaks")
        self.assertNotIn(self.repo, gl["gitleaks_config"])               # our own config, not the repo's
        self.assertIn("--redact", gl["argv"])
        self.assertIn("--ignore-gitleaks-allow", gl["argv"])
        self.assertIn("--gitleaks-ignore-path", gl["argv"])
        self.assertIn("--no-verification", self.stub_log("trufflehog")["argv"])

    def test_tree_export_drops_repo_configs_symlinks_and_history_only_files(self):
        self.prepare()
        r, out = self.scan("trivy")
        self.assertEqual(r.returncode, 0, r.stderr)
        listing = self.stub_log("trivy")["listing"]
        for bad in (".gitleaks.toml", ".trivyignore", ".semgrepignore", "evil_link", ".env", "deploy/id_rsa"):
            self.assertNotIn(bad, listing)
        self.assertIn("src/vuln.py", listing)
        self.assertTrue(rd(os.path.join(out, "report.md")).count("CURRENT tree") >= 1)

    def test_ggshield_blocked_without_consent_and_never_executed(self):
        self.prepare()
        r, out = self.scan("ggshield", env={"GITGUARDIAN_API_KEY": "k"})
        row = jload(os.path.join(out, "findings.json"))["tools"][0]
        self.assertEqual(row["status"], "blocked")
        self.assertIn("--allow-third-party-upload", row["note"])
        self.assertFalse(os.path.exists(self.stub_log.__self__.log + "/ggshield.json"))      # the scan command was never run

    def test_ggshield_with_consent_needs_key_and_receives_only_its_key(self):
        self.prepare()
        r, out = self.scan("ggshield", "--allow-third-party-upload")
        self.assertEqual(jload(os.path.join(out, "findings.json"))["tools"][0]["status"], "skipped")
        r, out2 = self.scan("ggshield", "--allow-third-party-upload", env={"GITGUARDIAN_API_KEY": "gg_key_value", "GITHUB_TOKEN": "ghp_" + "t" * 36})
        d = jload(os.path.join(out2, "findings.json"))
        self.assertEqual(d["tools"][0]["status"], "ok", d["tools"][0])
        lg = self.stub_log("ggshield")
        self.assertEqual(lg["ggkey"], "gg_key_value")
        self.assertNotIn("GITHUB_TOKEN", lg["env_keys"])
        self.assertEqual(d["tool_findings"][0]["severity"], "critical")
        self.assertNotIn(self.secrets.aws_secret, self.all_text(out2))
        self.assertNotIn("gg_key_value", self.all_text(out2) + r.stdout + r.stderr)
        self.assertIn("third party", d["tools"][0]["note"])

    def test_codeql_is_opt_in_build_mode_none_and_severity_mapped(self):
        self.prepare()
        r, out = self.scan("all")
        self.assertNotIn("codeql", [x["name"] for x in jload(os.path.join(out, "findings.json"))["tools"]])
        r, out = self.scan("codeql")
        d = jload(os.path.join(out, "findings.json"))
        self.assertEqual(d["tools"][0]["status"], "ok", d["tools"][0])
        create = json.loads(rd(os.path.join(self.log, "codeql.create.json")))
        self.assertIn("--build-mode=none", create)
        self.assertFalse([a for a in create if a.startswith("--command")])      # never runs the repo's build
        self.assertIn("--language=python", create)
        tf = d["tool_findings"][0]
        self.assertEqual((tf["severity"], tf["file"], tf["line"], tf["cwe"]), ("critical", "src/vuln.py", 4, ["CWE-78"]))

    def test_timeout_kills_whole_process_group_and_is_reported(self):
        self.prepare()
        make_stubs(self.bin, self.log, ["trufflehog"])
        wr(os.path.join(self.log, "mode"), "sleep")
        t0 = time.time()
        r, out = self.scan("trufflehog", "--tool-timeout", "3", names=("trufflehog",))
        self.assertLess(time.time() - t0, 60)
        row = jload(os.path.join(out, "findings.json"))["tools"][0]
        self.assertEqual(row["status"], "timeout")
        time.sleep(0.5)
        for pid in map(int, rd(os.path.join(self.log, "trufflehog.pids")).split()):
            try:
                state = rd(f"/proc/{pid}/stat").rsplit(")", 1)[1].split()[0]
            except (FileNotFoundError, ProcessLookupError):
                continue
            self.assertEqual(state, "Z", f"pid {pid} is still running (state {state})")      # a zombie is dead, just not reaped by this sandbox's init
        self.assertIn("Scanner TruffleHog: timeout", "\n".join(jload(os.path.join(out, "findings.json"))["unverified"]))

    def test_missing_tools_are_reported_not_fatal(self):
        r = self.run_tool(self.repo, "--no-recover", "--out", os.path.join(self.td, "o"), "--fail-on", "never", "--tools", "all", names=())
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = jload(os.path.join(self.td, "o", "findings.json"))["tools"]
        self.assertEqual({x["name"]: x["status"] for x in rows}, {n: "not-installed" for n in bt.DEFAULT_ALL})
        self.assertIn("install", rows[0]["note"])

    def test_unknown_tool_and_bad_semgrep_config_exit_2(self):
        for args in (["--tools", "nope"], ["--tools", "semgrep", "--semgrep-config", "https://evil.example/r.yml"], ["--import-sarif", "/nonexistent.sarif"]):
            r = self.run_tool(self.repo, "--no-recover", "--out", os.path.join(self.td, "o"), *args)
            self.assertEqual(r.returncode, 2, args)

    def test_with_gitleaks_alias_and_tools_list(self):
        self.prepare()
        r = self.run_tool(self.repo, "--no-recover", "--out", os.path.join(self.td, "o"), "--fail-on", "never", "--with-gitleaks", names=("gitleaks",))
        self.assertEqual(jload(os.path.join(self.td, "o", "findings.json"))["tools"][0]["name"], "gitleaks")
        r = self.run_tool("--tools-list", names=("gitleaks", "ggshield"))
        self.assertEqual(r.returncode, 0)
        self.assertRegex(r.stdout, r"gitleaks\s+installed 8\.21\.2")
        self.assertIn("opt-in", r.stdout)

    def test_import_sarif(self):
        self.prepare()
        p = os.path.join(self.td, "ext.sarif")
        shutil.copy(os.path.join(self.log, "codeql.sarif"), p)
        r = self.run_tool(self.repo, "--no-recover", "--out", os.path.join(self.td, "o"), "--fail-on", "never", "--import-sarif", p)
        d = jload(os.path.join(self.td, "o", "findings.json"))
        self.assertEqual(d["tools"][0]["kind"], "import")
        self.assertEqual(d["tool_findings"][0]["severity"], "critical")

    def test_real_semgrep_with_local_rules_ignores_repo_ignore_and_nosem(self):
        if not shutil.which("semgrep"):
            self.skipTest("semgrep not installed")
        rules = os.path.join(self.td, "rules.yml")
        wr(rules, "rules:\n  - id: shell-true\n    languages: [python]\n    severity: ERROR\n    message: subprocess with shell=True (CWE-78)\n"
                  "    pattern: subprocess.call(..., shell=True)\n    metadata: {cwe: ['CWE-78: OS Command Injection']}\n")
        out = os.path.join(self.td, "out")
        r = self.run_tool(self.repo, "--no-recover", "--out", out, "--fail-on", "never", "--tools", "semgrep", "--semgrep-config", rules,
                          path_extra=os.path.dirname(shutil.which("semgrep")))
        d = jload(os.path.join(out, "findings.json"))
        self.assertEqual(d["tools"][0]["status"], "ok", d["tools"][0])
        hits = [t for t in d["tool_findings"] if t["file"] == "src/vuln.py"]
        self.assertEqual(len(hits), 1, "repo .semgrepignore or a `# nosem` comment suppressed the finding")
        self.assertEqual((hits[0]["severity"], hits[0]["line"], hits[0]["cwe"]), ("high", 4, ["CWE-78"]))

    def test_gate_includes_tool_findings_unless_disabled(self):
        if not shutil.which("semgrep"):
            self.skipTest("semgrep not installed")
        clean = os.path.join(self.td, "clean")
        os.makedirs(clean)
        sh(clean, "git", "init", "-q", "-b", "main")
        write(clean, "a.py", "import subprocess\nsubprocess.call('ls', shell=True)\n")
        commit(clean, "c", 1)
        rules = os.path.join(self.td, "rules.yml")
        wr(rules, "rules:\n  - id: shell-true\n    languages: [python]\n    severity: ERROR\n    message: m\n    pattern: subprocess.call(..., shell=True)\n")
        base = [clean, "--no-recover", "--out", os.path.join(self.td, "o"), "--tools", "semgrep", "--semgrep-config", rules]
        pe = os.path.dirname(shutil.which("semgrep"))
        self.assertEqual(self.run_tool(*base, path_extra=pe).returncode, 1)
        self.assertEqual(self.run_tool(*base, "--no-gate-tools", path_extra=pe).returncode, 0)


class CliCleanupTests(Base):
    def mk(self, name, pid):
        p = os.path.join(self.tmpdir, name)
        os.makedirs(os.path.join(p, "repo.git", "objects"))
        wr(os.path.join(p, "repo.git", "objects", "o"), "x" * 50)
        os.chmod(os.path.join(p, "repo.git", "objects", "o"), 0o444)
        if pid:
            wr(os.path.join(p, ".github-batman-owner"), str(pid))
        return p

    def setUp(self):
        super().setUp()
        self.tmpdir = os.path.join(self.td, "tmp")
        os.makedirs(self.tmpdir)
        pr = subprocess.Popen([sys.executable, "-c", "pass"])
        pr.wait()
        self.dead = pr.pid

    def test_dry_run_then_clean_leaves_everything_else(self):
        gone = self.mk("batman-leftover", self.dead)
        live = self.mk("batman-running1", os.getpid())
        report = self.mk("batman-report-x", self.dead)
        user_repo = os.path.join(self.td, "my-repo")
        os.makedirs(user_repo)
        r = self.run_tool("--clean-temp", "--dry-run", env={"TMPDIR": self.tmpdir})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("would delete", r.stdout)
        self.assertIn("batman-leftover", r.stdout)
        self.assertNotIn("batman-running1", r.stdout)
        self.assertTrue(os.path.exists(gone))
        r = self.run_tool("--clean-temp", env={"TMPDIR": self.tmpdir})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(gone))
        for keep in (live, report, user_repo):
            self.assertTrue(os.path.exists(keep), keep)
        self.assertIn("freed", r.stdout)

    def test_tool_cache_only_with_flag(self):
        cache = os.path.join(self.home, ".github-batman", "tool-home")
        os.makedirs(os.path.join(cache, "semgrep"))
        wr(os.path.join(cache, "semgrep", "rules"), "r" * 300)
        self.run_tool("--clean-temp", env={"TMPDIR": self.tmpdir})
        self.assertTrue(os.path.exists(os.path.join(cache, "semgrep", "rules")))
        r = self.run_tool("--clean-tool-cache", env={"TMPDIR": self.tmpdir})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(os.listdir(cache), [])

    def test_scan_marks_its_temp_dir_and_removes_it(self):
        repo = os.path.join(self.td, "r")
        os.makedirs(repo)
        sh(repo, "git", "init", "-q", "-b", "main")
        write(repo, "a.txt", "hello\n")
        commit(repo, "c", 1)
        r = self.run_tool(repo, "--no-recover", "--out", os.path.join(self.td, "o"), "--fail-on", "never", "--keep-clone", env={"TMPDIR": self.tmpdir})
        self.assertEqual(r.returncode, 0, r.stderr)
        kept = [n for n in os.listdir(self.tmpdir) if n.startswith("batman-")]
        self.assertEqual(len(kept), 1)                              # --keep-clone left one behind, with its owner marker
        self.assertTrue(os.path.exists(os.path.join(self.tmpdir, kept[0], ".github-batman-owner")))
        r = self.run_tool("--clean-temp", env={"TMPDIR": self.tmpdir})
        self.assertFalse([n for n in os.listdir(self.tmpdir) if n.startswith("batman-")])
        r = self.run_tool(repo, "--no-recover", "--out", os.path.join(self.td, "o2"), "--fail-on", "never", env={"TMPDIR": self.tmpdir})
        self.assertFalse([n for n in os.listdir(self.tmpdir) if n.startswith("batman-")])      # normal scans clean up after themselves


if __name__ == "__main__":
    unittest.main()
