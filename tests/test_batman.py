"""End-to-end tests for github-batman.

Every "secret" is generated at runtime from a seeded RNG, so no credential-looking
string is stored in this file (and nothing here can trip a real scanner).
Run:  python3 -m unittest discover -s tests -v
"""
import base64
import collections
import hashlib
import http.server
import json
import os
import shutil
import subprocess
import tempfile
import threading
import sys
import unittest

from fixture_repo import DEMO_DNS, Secrets, build_fixture_repo, commit, sh, write, write_demo_dns

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "github_batman.py")


def tree_digest(root):
    h = hashlib.sha256()
    for dp, dn, fn in sorted(os.walk(os.path.join(root, ".git"))):
        dn.sort()
        for f in sorted(fn):
            p = os.path.join(dp, f)
            h.update(p.encode())
            with open(p, "rb") as fh:
                h.update(fh.read())
    return h.hexdigest()


def read(path):
    with open(path) as fh:
        return fh.read()


def jload(path):
    with open(path) as fh:
        return json.load(fh)


def jdump(obj, path):
    with open(path, "w") as fh:
        json.dump(obj, fh)


def run_tool(*args, env=None):
    e = dict(os.environ, **(env or {}))
    return subprocess.run(["python3", "-I", SCRIPT, *args], capture_output=True, text=True, env=e)


class FixtureRepoTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="batman-test-")
        cls.repo = repo = os.path.join(cls.tmp, "repo")
        os.makedirs(repo)
        cls.s = s = build_fixture_repo(repo)
        cls.before = tree_digest(repo)
        cls.out = os.path.join(cls.tmp, "out")
        cls.proc = run_tool(repo, "--out", cls.out, "--no-recover", "--authorized-by", "test fixture", "--format", "md,json,sarif")
        cls.after = tree_digest(repo)
        cls.data = jload(os.path.join(cls.out, "findings.json"))
        cls.md = read(os.path.join(cls.out, "report.md"))

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def by_rule(self, rule):
        return [f for f in self.data["findings"] if f["rule"] == rule]

    def test_exit_code_and_summary(self):
        self.assertEqual(self.proc.returncode, 1, self.proc.stderr)
        self.assertIn("finding(s)", self.proc.stdout)

    def test_no_full_secret_in_any_output(self):
        blobs = [self.md, json.dumps(self.data), read(os.path.join(self.out, "findings.sarif")), self.proc.stdout, self.proc.stderr]
        for secret in self.s.every():
            for b in blobs:
                self.assertNotIn(secret, b)

    def test_local_repo_untouched(self):
        self.assertEqual(self.before, self.after, "scanner modified the target repository")
        self.assertFalse(os.path.exists(os.path.join(self.repo, ".git", "lost-found")))

    def test_deleted_aws_pair_history_only_and_paired(self):
        sec = self.by_rule("aws-secret-access-key")
        self.assertEqual(len(sec), 1)
        self.assertEqual(sec[0]["status"], "history only")
        kid = self.by_rule("aws-access-key-id")
        self.assertEqual(len(kid), 1)
        self.assertEqual(kid[0]["confidence"], "high")
        self.assertEqual(kid[0]["severity"], "critical")
        self.assertEqual(kid[0]["occurrences"][0]["path"], ".env")

    def test_github_token_current_tree_checksum(self):
        gh = [f for f in self.by_rule("github-token") if f["occurrences"][0]["path"] == "src/app.py"]
        self.assertEqual(len(gh), 1)
        self.assertEqual(gh[0]["status"], "current tree")
        self.assertEqual(gh[0]["confidence"], "high")
        self.assertIn("checksum verified", gh[0]["confidence_reason"])

    def test_decode_and_rescan_base64(self):
        gh = [f for f in self.by_rule("github-token") if f["occurrences"][0]["path"] == "k8s/secret.yaml"]
        self.assertEqual(len(gh), 1)
        self.assertIn("base64-decoded", gh[0]["evidence"])

    def test_deleted_private_key_file_and_content(self):
        pk = self.by_rule("private-key")
        self.assertEqual(len(pk), 1)
        self.assertEqual(pk[0]["status"], "history only")
        self.assertEqual(pk[0]["confidence"], "high")
        fk = self.by_rule("file-private-key")
        self.assertTrue(any(f["occurrences"][0]["path"] == "deploy/id_rsa" and "deleted" in f["status_detail"] for f in fk))

    def test_env_file_deleted(self):
        envs = [f for f in self.by_rule("file-env") if f["occurrences"][0]["path"] == ".env"]
        self.assertEqual(len(envs), 1)
        self.assertEqual(envs[0]["status"], "history only")

    def test_reflog_and_dangling_commits(self):
        st = self.by_rule("stripe-live-key")
        self.assertEqual(len(st), 1)
        self.assertEqual(st[0]["status"], "unreachable/deleted commit only")
        self.assertIn("reflog", st[0]["status_detail"])
        db = self.by_rule("db-url-credentials")
        self.assertEqual(len(db), 1)
        self.assertIn("dangling", db[0]["status_detail"])
        self.assertGreaterEqual(len(self.data["unreachable_commits"]), 2)

    def test_heuristic_and_pii_rules(self):
        self.assertTrue(self.by_rule("generic-secret-assignment"))
        self.assertTrue(self.by_rule("jwt"))
        self.assertTrue(self.by_rule("pii-email-list"))
        self.assertTrue(self.by_rule("payment-card"))
        self.assertTrue(self.by_rule("internal-url"))

    def test_one_secret_one_finding(self):
        """Provider rules must win over heuristic rules on the same secret."""
        at = collections.defaultdict(set)
        for f in self.data["findings"]:
            for o in f["occurrences"]:
                if o["source"] == "reachable":
                    at[(o["path"], o["line"])].add(f["rule"])
        self.assertEqual(at[(".env", 1)], {"aws-access-key-id"})
        self.assertEqual(at[(".env", 2)], {"aws-secret-access-key"})
        self.assertEqual(at[("src/app.py", 2)], {"github-token"})
        self.assertEqual(at[("k8s/secret.yaml", 4)], {"github-token"})

    def test_decoded_secret_status_is_current_tree(self):
        gh = [f for f in self.by_rule("github-token") if f["occurrences"][0]["path"] == "k8s/secret.yaml"][0]
        self.assertEqual(gh["status"], "current tree")

    def test_internal_url_evidence_is_useful_but_redacted(self):
        ev = self.by_rule("internal-url")[0]["evidence"]
        self.assertIn(".internal", ev)
        self.assertNotIn("billing", ev)
        self.assertNotIn("8080", ev)

    def test_self_noise_filters(self):
        """Alphabet constants and f-string interpolation must not be reported."""
        reasons = " | ".join(self.data["filtered"].keys())
        self.assertIn("charset/alphabet constant", reasons)
        self.assertIn("placeholder", reasons)
        self.assertFalse([f for f in self.by_rule("db-url-credentials") if f["occurrences"][0]["path"].endswith(".py")])

    def test_report_has_no_duplicate_notes(self):
        self.assertNotIn("- Note: content contains a PRIVATE KEY block", self.md)

    def test_placeholders_filtered_and_reported(self):
        paths = {o["path"] for f in self.data["findings"] for o in f["occurrences"]}
        self.assertNotIn("README.md", paths)
        self.assertNotIn(".env.example", paths)
        self.assertNotIn("src/settings.py", paths)
        reasons = " | ".join(self.data["filtered"].keys())
        self.assertIn("known public example credential", reasons)
        self.assertIn("placeholder", reasons)
        self.assertIn("public certificate", reasons)
        self.assertIn("## False positives filtered", self.md)

    def test_report_structure(self):
        for h in ("**Authorization:** test fixture", "## Findings", "## Recoverable history", "**Top three actions:**", "**Not fully verified:**"):
            self.assertIn(h, self.md)
        first = self.md.index("### 1. [")
        self.assertIn("[CRITICAL]", self.md[first:first + 40])
        for field in ("**Type:**", "**Location:**", "**Status:**", "**Evidence:**", "**Confidence:**", "**Remediation:**"):
            self.assertIn(field, self.md)

    def test_sarif_valid(self):
        sarif = jload(os.path.join(self.out, "findings.sarif"))
        self.assertEqual(sarif["version"], "2.1.0")
        active = [f for f in self.data["findings"] if not f["suppressed"]]
        self.assertEqual(len(sarif["runs"][0]["results"]), len(active))

    def test_config_inside_repo_refused_and_outside_suppresses(self):
        inside = os.path.join(self.repo, "batman.json")
        write(self.repo, "batman.json", "{}")
        try:
            r = run_tool(self.repo, "--out", os.path.join(self.tmp, "o2"), "--no-recover", "--config", inside)
            self.assertEqual(r.returncode, 2)
            self.assertIn("outside the target", r.stdout + r.stderr)
        finally:
            os.unlink(inside)
            sh(self.repo, "git", "status", "--porcelain", check=False)
        fp = self.by_rule("jwt")[0]["fingerprint"]
        cfg = os.path.join(self.tmp, "ext.json")
        jdump({"ignore": [{"fingerprint": fp, "reason": "fixture token, rotated"}]}, cfg)
        r = run_tool(self.repo, "--out", os.path.join(self.tmp, "o3"), "--no-recover", "--config", cfg)
        md = read(os.path.join(self.tmp, "o3", "report.md"))
        self.assertIn("Suppressed by external config", md)
        self.assertIn("fixture token, rotated", md)
        jdump({"ignore": [{"fingerprint": fp, "reason": ""}]}, cfg)
        r = run_tool(self.repo, "--out", os.path.join(self.tmp, "o4"), "--no-recover", "--config", cfg)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("reason", r.stdout + r.stderr)


class _Api(http.server.BaseHTTPRequestHandler):
    payload = {}

    def do_GET(self):
        key = "force_push" if "force_push" in self.path else ("branch_deletion" if "branch_deletion" in self.path else "events")
        body = json.dumps(self.payload.get(key, [])).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class RecoveryTest(unittest.TestCase):
    """Force-push scenario: the leaking commit exists only on the 'server' as an orphan."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="batman-rec-")
        cls.s = Secrets(seed=11)
        s = cls.s
        cls.origin = os.path.join(cls.tmp, "origin.git")
        sh(cls.tmp, "git", "init", "-q", "--bare", "-b", "main", cls.origin)
        sh(cls.origin, "git", "config", "uploadpack.allowAnySHA1InWant", "true")
        work = os.path.join(cls.tmp, "work")
        os.makedirs(work)
        sh(work, "git", "init", "-q", "-b", "main")
        write(work, "README.md", "hello\n")
        commit(work, "init", 1)
        write(work, "ci/deploy.py", f'TOKEN = "{s.gh_lost}"\n')
        cls.lost = commit(work, "add deploy script", 2)
        sh(work, "git", "remote", "add", "origin", cls.origin)
        sh(work, "git", "push", "-q", "origin", "main")
        sh(work, "git", "reset", "-q", "--hard", "HEAD~1")
        write(work, "ci/deploy.py", "TOKEN = os.environ['TOKEN']\n")
        commit(work, "add deploy script (fixed)", 3)
        sh(work, "git", "push", "-q", "-f", "origin", "main")
        cls.url = "file://" + cls.origin
        cls.work = work

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _check(self, proc, out):
        self.assertEqual(proc.returncode, 1, proc.stderr)
        data = jload(os.path.join(out, "findings.json"))
        gh = [f for f in data["findings"] if f["rule"] == "github-token"]
        self.assertEqual(len(gh), 1, data["findings"])
        self.assertEqual(gh[0]["status"], "unreachable/deleted commit only")
        self.assertIn("force-pushed", gh[0]["status_detail"])
        self.assertTrue(any(o["source"] == "github-lost" for o in gh[0]["occurrences"]))
        self.assertTrue(any(e["sha"] == self.lost for e in data["recovered_rewritten_history"]))
        for b in (json.dumps(data), read(os.path.join(out, "report.md")), proc.stdout, proc.stderr):
            self.assertNotIn(self.s.gh_lost, b)
        return data

    def test_user_supplied_sha_on_remote_target(self):
        out = os.path.join(self.tmp, "o1")
        p = run_tool(self.url, "--out", out, "--lost-sha", self.lost)
        self._check(p, out)

    def test_github_api_discovery_via_fake_server(self):
        _Api.payload = {"force_push": [{"before": self.lost, "after": "1" * 40, "ref": "refs/heads/main",
                                        "timestamp": "2026-03-03T10:00:00Z", "activity_type": "force_push", "actor": {"login": "dev-bot"}}]}
        srv = http.server.HTTPServer(("127.0.0.1", 0), _Api)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            out = os.path.join(self.tmp, "o2")
            env = {"BATMAN_GITHUB_API": f"http://127.0.0.1:{srv.server_port}", "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}
            p = run_tool(self.work, "--out", out, "--recover-remote", self.url, "--github-repo", "acme/widgets", env=env)
            data = self._check(p, out)
            ev = [e for e in data["recovered_rewritten_history"] if e["sha"] == self.lost][0]
            self.assertEqual(ev["event"], "force_push")
            self.assertEqual(ev["actor"], "dev-bot")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_save_clone_keeps_mirror_with_recovered_commits(self):
        keep = os.path.join(self.tmp, "kept")
        out = os.path.join(self.tmp, "o4")
        p = run_tool(self.url, "--out", out, "--lost-sha", self.lost, "--save-clone", keep)
        data = self._check(p, out)
        clone = os.path.join(keep, "origin.git")
        self.assertEqual(data["saved_clones"], [{"path": clone, "role": "scanned", "lost_commits": True}])
        self.assertEqual(os.stat(clone).st_mode & 0o777, 0o700)
        self.assertEqual(sh(clone, "git", "rev-parse", "--is-bare-repository").stdout.strip(), "true")
        self.assertIn(f"refs/batman-lost/{self.lost}", sh(clone, "git", "for-each-ref", "--format=%(refname)").stdout)
        self.assertIn("Clone saved at " + clone, p.stderr)
        self.assertIn("**Clone saved:**", read(os.path.join(out, "report.md")))
        self.assertEqual(data["reproduce"]["setup"][0]["cmd"], "cd " + clone)
        gh = [f for f in data["findings"] if f["rule"] == "github-token"][0]
        out_by_title = {}
        for s in gh["reproduce"]:
            if "cmd" in s:
                self.assertFalse(s["cmd"].startswith("git fetch"))        # the commit is already in the saved clone
                out_by_title[s["title"].split(":")[0].split(" (")[0]] = subprocess.run(["bash", "-c", s["cmd"]], cwd=clone, capture_output=True, text=True).stdout
        self.assertEqual(out_by_title["Check that the saved clone holds the commit"].strip(), "commit")
        self.assertIn(self.s.gh_lost, out_by_title["Show the line where it was found"])
        self.assertEqual(out_by_title["Confirm that no branch or tag contains it"], "")
        p2 = run_tool(self.url, "--out", os.path.join(self.tmp, "o5"), "--no-recover", "--fail-on", "never", "--save-clone", keep)
        self.assertEqual(p2.returncode, 0, p2.stderr)
        self.assertEqual(len(os.listdir(keep)), 2)                         # the first clone is never overwritten
        self.assertIn(f"refs/batman-lost/{self.lost}", sh(clone, "git", "for-each-ref", "--format=%(refname)").stdout)

    def test_unfetchable_sha_is_reported_not_fatal(self):
        out = os.path.join(self.tmp, "o3")
        p = run_tool(self.url, "--out", out, "--lost-sha", "f" * 40)
        self.assertIn(p.returncode, (0, 1))
        data = jload(os.path.join(out, "findings.json"))
        self.assertTrue(any("could not be fetched" in u for u in data["unverified"]))


class HostileNamesTest(unittest.TestCase):
    """File names with quotes, tabs, backslashes and non-ASCII must be reported by their real name (git C-quotes them)."""

    def test_quoted_paths_are_unquoted(self):
        d = tempfile.mkdtemp()
        try:
            repo = os.path.join(d, "repo")
            os.makedirs(repo)
            sh(repo, "git", "init", "-q", "-b", "main")
            s = Secrets()
            names = ['dir "q"/<svg onload=1>.env', "back\\slash/tab\tname.env", "caf\u00e9/\u0434.env"]
            for i, n in enumerate(names, 1):
                write(repo, n, f"AWS_ACCESS_KEY_ID={s.aws_id}\nTOKEN={s.gh}\n")
                commit(repo, f"add {i}", i)
            out = os.path.join(d, "out")
            p = run_tool(repo, "--out", out, "--no-recover", "--fail-on", "never", "--authorized-by", "test")
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(os.path.join(out, "findings.json"), encoding="utf-8") as fh:
                data = json.load(fh)
            paths = {o["path"] for f in data["findings"] for o in f["occurrences"]}
            for n in names:
                self.assertIn(n, paths)
            self.assertFalse([x for x in paths if x.startswith('"') or x.startswith("b/")], paths)
        finally:
            shutil.rmtree(d)


class DeletedCommitsAndDomainsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="batman-dom-")
        repo = os.path.join(cls.tmp, "repo")
        os.makedirs(repo)
        cls.s = build_fixture_repo(repo)
        cls.dns = os.path.join(cls.tmp, "dns.json")
        write_demo_dns(cls.dns)
        cls.out = os.path.join(cls.tmp, "out")
        p = run_tool(repo, "--out", cls.out, "--no-recover", "--fail-on", "never", "--resolve-domains", "--dns-fixture", cls.dns, "--authorized-by", "test")
        assert p.returncode == 0, p.stderr
        with open(os.path.join(cls.out, "findings.json")) as fh:
            cls.d = json.load(fh)
        with open(os.path.join(cls.out, "report.md")) as fh:
            cls.md = fh.read()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_deleted_commits_have_full_details(self):
        dc = {c["subject"]: c for c in self.d["deleted_commits"]}
        self.assertEqual(set(dc), {"temp billing", "temp db config"})
        b = dc["temp billing"]
        self.assertRegex(b["sha"], r"^[0-9a-f]{40}$")
        self.assertEqual(b["sources"], ["reflog"])
        self.assertEqual(b["author"], "Fixture Dev")
        self.assertEqual(b["body"], "")   # body excludes the subject line
        self.assertEqual(b["author_email"], "dev@fixture.invalid")
        self.assertEqual([f["path"] for f in b["files"]], ["billing.py"])
        self.assertEqual(b["files"][0]["status"], "A")
        self.assertEqual(len(b["parents"]), 1)
        self.assertTrue(b["reflog"])
        self.assertIn("Stripe live API key", [x["type"] for x in b["findings"]])
        self.assertTrue(b["restore"].startswith("git branch recovered-"))
        self.assertEqual(dc["temp db config"]["sources"], ["dangling"])
        self.assertEqual(self.d["summary"]["deleted_commits"], 2)

    def test_full_hashes_in_markdown_report_and_no_secret_leak(self):
        for c in self.d["deleted_commits"]:
            self.assertIn(c["sha"], self.md)
        blob = json.dumps(self.d) + self.md
        for secret in (self.s.stripe, self.s.db_pw, self.s.aws_secret, self.s.gh):
            self.assertNotIn(secret, blob)

    def test_domain_verdicts(self):
        v = {r["domain"]: r for r in self.d["domains"]}
        self.assertEqual(v["legacy-api.acme-demo-corp.com"]["verdict"], "dead-subdomain")
        self.assertEqual(v["legacy-api.acme-demo-corp.com"]["status"], "current tree")
        self.assertEqual(v["status.acme-demo-corp.com"]["verdict"], "takeover-candidate")
        self.assertEqual(v["status.acme-demo-corp.com"]["provider"], "Heroku")
        self.assertEqual(v["status.acme-demo-corp.com"]["status"], "history only")
        self.assertEqual(v["acme-demo-retired.net"]["verdict"], "dead-domain")
        for alive in ("api.acme-demo-corp.com", "www.acme-demo-corp.com", "cdn.acme-demo-corp.com"):
            self.assertEqual(v[alive]["verdict"], "alive", alive)
        self.assertEqual(v["wiki.acme-demo-corp.local"]["verdict"], "internal")
        self.assertEqual(self.d["summary"]["domains"]["dead"], 3)
        self.assertEqual(self.d["summary"]["domains"]["takeover_candidates"], 1)
        self.assertEqual(self.d["domains_meta"]["resolver"], "fixture")

    def test_domain_noise_is_not_extracted(self):
        names = {r["domain"] for r in self.d["domains"]}
        for bad in ("www.w3.org", "example.com", "logger.info", "acme-demo-corp.com.", "${REGION}.acme-demo-corp.com", "billing.py"):
            self.assertNotIn(bad, names)
        self.assertFalse([n for n in names if "$" in n or "{" in n])
        self.assertGreaterEqual(self.d["domains_meta"]["skipped"].get("well-known public domain", 0), 1)

    def test_unchecked_when_dns_not_enabled(self):
        out = os.path.join(self.tmp, "out-nodns")
        p = run_tool(os.path.join(self.tmp, "repo"), "--out", out, "--no-recover", "--fail-on", "never", "--authorized-by", "test")
        self.assertEqual(p.returncode, 0, p.stderr)
        with open(os.path.join(out, "findings.json")) as fh:
            d = json.load(fh)
        pub = [r for r in d["domains"] if r["scope"] == "public"]
        self.assertTrue(pub)
        self.assertTrue(all(r["verdict"] == "unchecked" for r in pub))
        self.assertTrue(any("not checked in DNS" in u for u in d["unverified"]))

    def test_judge_unit(self):
        import github_batman as g
        self.assertEqual(g.judge("a.example-x.com", {"rcode": "ERROR", "via": "system"}, None)["verdict"], "unknown")
        self.assertEqual(g.judge("a.example-x.com", {"rcode": "SERVFAIL", "via": "dig"}, None)["verdict"], "unknown")
        r = g.judge("a.example-x.com", {"rcode": "NXDOMAIN", "via": "dig", "cname": "x.s3.amazonaws.com"}, {"rcode": "NOERROR"})
        self.assertEqual(r["verdict"], "takeover-candidate")
        self.assertEqual(g.judge("a.b.co.uk", {"rcode": "NOERROR", "ips": ["1.2.3.4"], "via": "dig"}, None)["verdict"], "alive")
        # A name that exists without address records is not dead (and a registered apex cannot be claimed).
        r = g.judge("test-x.com", {"rcode": "NOERROR", "ips": [], "via": "dig"}, None)
        self.assertEqual(r["verdict"], "no-address")
        self.assertIn("registered", r["detail"])
        self.assertEqual(g.judge("a.test-x.com", {"rcode": "NOERROR", "ips": [], "via": "dig"}, {"rcode": "NOERROR"})["verdict"], "no-address")
        self.assertEqual(g.judge("a.test-x.com", {"rcode": "NOERROR", "ips": [], "cname": "gone.test-y.net", "via": "dig"}, None)["verdict"], "dead-subdomain")
        self.assertEqual(g.registrable("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(g.registrable("a.b.example.com"), "example.com")

    def test_bare_and_url_extraction_unit(self):
        import github_batman as g
        self.assertEqual([m.group(1) for m in g.URL_HOST_RX.finditer("x = 'https://user:p@Api.Foo-Bar.io:8443/path?q=1'")], ["Api.Foo-Bar.io"])
        self.assertEqual([m.group(1) for m in g.BARE_HOST_RX.finditer("see assets.foo.com and a@b.com and src/app.io and self.x.com()")], ["assets.foo.com"])


class RankingAndMergeTest(unittest.TestCase):
    """Seen on a real repository: one token reported three times under three rules, a write-capable OAuth token ranked
    lowest because it sat in .env.test, `author:` read as an auth secret, and story UUIDs reported as secrets."""

    @classmethod
    def setUpClass(cls):
        import random
        import string
        rnd = random.Random(11)
        pick = lambda n: "".join(rnd.choice(string.ascii_letters + string.digits) for _ in range(n))  # noqa: E731
        cls.access, cls.oauth = pick(22) + "tt", pick(45) + "-" + pick(5)
        cls.d = tempfile.mkdtemp()
        repo = os.path.join(cls.d, "repo")
        os.makedirs(repo)
        sh(repo, "git", "init", "-q", "-b", "main")
        write(repo, ".github/workflows/build.yml", f"env:\n  VITE_ACCESS_TOKEN: {cls.access}\n  VITE_OAUTH_TOKEN: {cls.oauth}\n")
        write(repo, ".env.test", f"VITE_ACCESS_TOKEN={cls.access}\nVITE_OAUTH_TOKEN={cls.oauth}\n")
        write(repo, "tests/api.test.js", f"const c = new Client({{ accessToken: '{cls.access}' }});\n")
        write(repo, "src/relations.js", "export const story = {\n"
                                        f"  author: '{pick(16)}',\n"
                                        "  token_id: 'e1015b2c-7d3a-4f19-9c4e-2b8a51d0f286',\n"
                                        "  api_token: '3f2a9c41-8b7e-4d05-a6c2-91e0d4b7f538',\n};\n")
        commit(repo, "c1", 1)
        cls.out = os.path.join(cls.d, "out")
        cls.p = run_tool(repo, "--out", cls.out, "--no-recover", "--fail-on", "never", "--authorized-by", "test")
        cls.data = jload(os.path.join(cls.out, "findings.json")) if cls.p.returncode == 0 else {}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d, ignore_errors=True)

    def at(self, path, line=None):
        return [f for f in self.data["findings"] for o in f["occurrences"] if o["path"] == path and (line is None or o["line"] == line)]

    def test_scan_ran(self):
        self.assertEqual(self.p.returncode, 0, self.p.stderr)

    def test_author_is_not_a_secret_keyword(self):
        self.assertEqual(self.at("src/relations.js", 2), [])

    def test_uuid_named_as_id_is_filtered_and_other_uuids_are_low(self):
        self.assertEqual(self.at("src/relations.js", 3), [])
        hits = self.at("src/relations.js", 4)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["confidence"], "low")
        self.assertIn("UUID-shaped", hits[0]["confidence_reason"])

    def test_same_value_under_three_rules_is_one_finding(self):
        hits = {f["fingerprint"]: f for p in (".github/workflows/build.yml", ".env.test", "tests/api.test.js") for f in self.at(p)
                if f["rule"].startswith("generic-") and "OAUTH" not in f["evidence"]}
        self.assertEqual(len(hits), 1, [(f["rule"], f["evidence"]) for f in hits.values()])
        f = next(iter(hits.values()))
        self.assertEqual({o["path"] for o in f["occurrences"]}, {".github/workflows/build.yml", ".env.test", "tests/api.test.js"})
        self.assertEqual(len(f["also_fingerprints"]), 2)
        self.assertEqual(f["severity"], "medium")
        self.assertIn(f"Fingerprint: `{f['fingerprint']}` (also", read(os.path.join(self.out, "report.md")))

    def test_privileged_token_name_is_raised_and_env_test_not_downgraded(self):
        oauth = [f for f in self.data["findings"] if "OAUTH" in f["evidence"]]
        self.assertEqual(len(oauth), 1, oauth)
        self.assertEqual(oauth[0]["severity"], "high")
        self.assertIn("privileged", oauth[0]["confidence_reason"])
        envfile = [f for f in self.data["findings"] if f["rule"] == "file-env"]
        self.assertEqual(len(envfile), 1)
        self.assertEqual(envfile[0]["confidence"], "high")
        self.assertIn("env file used by tests", envfile[0]["confidence_reason"])

    def test_suppressing_a_merged_fingerprint_still_works(self):
        import github_batman as g
        f = g.Finding("generic-yaml-assignment", "t", "secret", "medium", "medium", "r", "aaaaaaaaaa", "e", "fix")
        f.aliases = [{"rule": "generic-env-assignment", "fingerprint": "bbbbbbbbbb"}]
        g.apply_suppressions([f], {"ignore": [{"fingerprint": "bbbbbbbbbb", "rule": "generic-env-assignment", "reason": "rotated"}]})
        self.assertEqual(f.suppressed, "rotated")

    def test_keyword_pattern(self):
        import github_batman as g
        rx = g.RULE_BY_ID["generic-secret-assignment"].rx
        val = ": 'Zq9xK2mP7vR4tY8w'"
        for name in ("author", "authority", "AUTHOR", "passage", "compass", "bypass", "authenticated"):
            self.assertIsNone(rx.search(name + val), name)
        for name in ("authToken", "AUTH_TOKEN", "auth", "db_pass", "password", "passphrase", "authorization", "authorToken", "oauthToken"):
            self.assertIsNotNone(rx.search(name + val), name)


class ReproduceTest(unittest.TestCase):
    """reproduce.md / findings.json "reproduce": every generated command is run against the scanned repo and must show
    what it promises: the secret on the "show" step, its absence from HEAD after removal, the commits that hold it."""

    @classmethod
    def setUpClass(cls):
        import random
        import string
        rnd = random.Random(5)
        pick = lambda n: "".join(rnd.choice(string.ascii_letters + string.digits) for _ in range(n))  # noqa: E731
        cls.tok_a, cls.tok_b, cls.pw, cls.sk = pick(32), pick(28), pick(16), pick(24)
        cls.hostile = "dir \"q\"/it's a file.py"
        cls.d = tempfile.mkdtemp()
        cls.repo = repo = os.path.join(cls.d, "repo")
        os.makedirs(repo)
        sh(repo, "git", "init", "-q", "-b", "main")
        write(repo, "src/config.py", f'import os\nAPI_TOKEN = "{cls.tok_a}"\n')
        write(repo, ".env", f"DB_PASSWORD={cls.pw}\nSECRET_KEY={cls.sk}\n")
        write(repo, cls.hostile, f'api_key = "{cls.tok_b}"\n')
        cls.c1 = commit(repo, "add config", 1)
        write(repo, "src/config.py", 'import os\nAPI_TOKEN = os.environ["API_TOKEN"]\n')
        os.remove(os.path.join(repo, ".env"))
        cls.c2 = commit(repo, "move secrets out", 2)
        cls.out = os.path.join(cls.d, "out")
        cls.p = run_tool(repo, "--out", cls.out, "--no-recover", "--fail-on", "never", "--authorized-by", "test")
        cls.data = jload(os.path.join(cls.out, "findings.json")) if cls.p.returncode == 0 else {"findings": []}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d, ignore_errors=True)

    def finding(self, path, rule_prefix):
        hits = [f for f in self.data["findings"] if f["rule"].startswith(rule_prefix) and any(o["path"] == path for o in f["occurrences"])]
        self.assertEqual(len(hits), 1, [(f["rule"], [o["path"] for o in f["occurrences"]]) for f in self.data["findings"]])
        return hits[0]

    def run_steps(self, f):
        """{title-prefix: stdout} for every command step (fetch steps need a network remote and are skipped)."""
        out = {}
        for s in f["reproduce"]:
            if "cmd" in s and not s["cmd"].startswith("git fetch"):
                r = subprocess.run(["bash", "-c", s["cmd"]], cwd=self.repo, capture_output=True, text=True)
                out[s["title"].split(" (")[0].split(":")[0]] = r.stdout
        return out

    def test_files_written(self):
        self.assertEqual(self.p.returncode, 0, self.p.stderr)
        md = read(os.path.join(self.out, "reproduce.md"))
        self.assertIn("## 1. Get the repository", md)
        self.assertIn("git show", md)
        for secret in (self.tok_a, self.tok_b, self.pw, self.sk):     # commands locate secrets; they never contain them
            self.assertNotIn(secret, md)
            self.assertNotIn(secret, json.dumps(self.data))

    def test_history_only_secret(self):
        out = self.run_steps(self.finding("src/config.py", "generic-"))
        self.assertIn(self.tok_a, out["Show the line where it was found"])
        self.assertEqual(out["Check that it is gone from the current code"], "")
        self.assertIn(self.c1, out["List every commit that added or removed it"])
        self.assertNotIn(self.tok_a, out["List every commit that added or removed it"] + out["Check that it is gone from the current code"])

    def test_current_secret_in_hostile_path(self):
        out = self.run_steps(self.finding(self.hostile, "generic-"))
        self.assertIn(self.tok_b, out["Show the line where it was found"])
        self.assertIn("HEAD:", out["Check that it is still in the current code"])
        self.assertIn("refs/heads/main", out["List the branches, tags and pull-request refs that contain the commit"])

    def test_deleted_env_file(self):
        out = self.run_steps(self.finding(".env", "file-env"))
        self.assertIn("DB_PASSWORD=" + self.pw, out["Show the file as it was just before it was deleted"])
        self.assertEqual(out["Check the current code"], "")
        self.assertIn(self.c2, out["List every commit that added, changed or deleted the file"])

    def test_shape_regex_escapes_metacharacters(self):
        import github_batman as g
        rx = g.shape_regex({"prefix": "a+b.", "suffix": "x|y", "length": 20})
        r = subprocess.run(["grep", "-c", "-E", "-e", rx], input="za+b.0123456789abcx|yz\nzaab.0123456789abcxxyz\n", capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), "1")


class OtherScannersReportTest(unittest.TestCase):
    def test_new_tool_findings_come_first_and_duplicates_are_summarised(self):
        from fixture_repo import write_demo_tools
        d = tempfile.mkdtemp()
        try:
            repo = os.path.join(d, "repo")
            os.makedirs(repo)
            build_fixture_repo(repo)
            fx = os.path.join(d, "tools.json")
            write_demo_tools(fx, repo)
            out = os.path.join(d, "out")
            p = run_tool(repo, "--out", out, "--no-recover", "--fail-on", "never", "--authorized-by", "test",
                         "--tools", "gitleaks,trufflehog,semgrep,trivy", "--tools-fixture", fx)
            self.assertEqual(p.returncode, 0, p.stderr)
            md = read(os.path.join(out, "report.md"))
            sect = md.split("## Other scanners", 1)[1].split("## Summary", 1)[0]
            self.assertIn("**Not reported by github-batman", sect)
            self.assertIn("**Also reported by github-batman", sect)
            self.assertLess(sect.index("Not reported by"), sect.index("Also reported by"))
            new = sect.split("**Also reported by", 1)[0]
            self.assertIn("[semgrep]", new)
            self.assertIn("[trivy]", new)
            self.assertNotIn("also found by github-batman", sect)   # duplicates are counted, not listed one by one
        finally:
            shutil.rmtree(d, ignore_errors=True)


class SaveCloneTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.repo = os.path.join(self.d, "repo")
        os.makedirs(self.repo)
        build_fixture_repo(self.repo)

    def test_failed_clone_leaves_no_folder(self):
        keep = os.path.join(self.d, "kept")
        p = run_tool("file://" + os.path.join(self.d, "missing.git"), "--out", os.path.join(self.d, "o"), "--save-clone", keep)
        self.assertEqual(p.returncode, 2)
        self.assertEqual(os.listdir(keep), [])

    def test_folder_inside_a_local_target_is_refused(self):
        before = tree_digest(self.repo)
        p = run_tool(self.repo, "--out", os.path.join(self.d, "o"), "--no-recover", "--save-clone", os.path.join(self.repo, "clones"))
        self.assertEqual(p.returncode, 2)
        self.assertIn("inside the scanned repository", p.stderr)
        self.assertEqual(tree_digest(self.repo), before)

    def test_local_target_without_recovery_saves_nothing(self):
        keep = os.path.join(self.d, "kept")
        p = run_tool(self.repo, "--out", os.path.join(self.d, "o"), "--no-recover", "--fail-on", "never", "--save-clone", keep)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("nothing was saved", p.stderr)
        self.assertEqual(os.listdir(keep), [])
        self.assertEqual(jload(os.path.join(self.d, "o", "findings.json"))["saved_clones"], [])


class CliTest(unittest.TestCase):
    def test_list_rules(self):
        p = run_tool("--list-rules")
        self.assertEqual(p.returncode, 0)
        self.assertIn("github-token", p.stdout)
        self.assertIn("file-private-key", p.stdout)

    def test_bad_target_exit_code_2(self):
        p = run_tool("/definitely/not/here-xyz")
        self.assertEqual(p.returncode, 2)

    def test_non_repo_is_error(self):
        d = tempfile.mkdtemp()
        try:
            p = run_tool(d, "--out", os.path.join(d, "o"))
            self.assertEqual(p.returncode, 2)
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()
