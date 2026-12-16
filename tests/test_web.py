"""API and security tests for batman_web.py. Starts the real server on a random loopback port."""
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import batman_web  # noqa: E402
from fixture_repo import Secrets, build_fixture_repo, commit, sh, write  # noqa: E402

TOKEN = "t" * 43


class WebBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="batman-web-test-")
        cls.srv, cls.app = batman_web.make_server("127.0.0.1", 0, os.path.join(cls.tmp, "data"), TOKEN, max_jobs=2)
        cls.port = cls.srv.server_address[1]
        cls.host = f"127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.app.shutdown()
        cls.srv.shutdown()
        cls.srv.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def req(self, method, path, body=None, headers=None, auth=True, origin=True, host=None, raw=None):
        h = {"Host": host or self.host}
        if auth:
            h["X-Batman-Token"] = TOKEN
        if method in ("POST", "DELETE") and origin:
            h["Origin"] = "http://" + self.host
        if body is not None:
            h["Content-Type"] = "application/json"
        h.update(headers or {})
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        c.putrequest(method, path, skip_host=True)
        for k, v in h.items():
            c.putheader(k, v)
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else (b"{}" if method == "POST" else None))
        if data is not None:
            c.putheader("Content-Length", str(len(data)))
        c.endheaders(data)
        r = c.getresponse()
        payload = r.read()
        hdrs = dict(r.getheaders())
        c.close()
        try:
            js = json.loads(payload)
        except ValueError:
            js = None
        return r.status, js, payload, hdrs

    def wait(self, jid, timeout=120):
        end = time.time() + timeout
        while time.time() < end:
            st, js, _, _ = self.req("GET", f"/api/jobs/{jid}")
            if js and js["job"]["status"] not in ("queued", "running"):
                return js["job"]
            time.sleep(0.3)
        self.fail("job did not finish")


class SecurityTest(WebBase):
    def test_unauthenticated(self):
        self.assertEqual(self.req("GET", "/api/doctor", auth=False)[0], 401)
        self.assertEqual(self.req("GET", "/", auth=False)[0], 401)
        self.assertEqual(self.req("GET", "/app.js", auth=False)[0], 401)

    def test_wrong_token(self):
        st, *_ = self.req("GET", "/api/doctor", auth=False, headers={"X-Batman-Token": "x" * 43})
        self.assertEqual(st, 401)

    def test_token_link_sets_cookie_and_redirects(self):
        st, _, _, h = self.req("GET", f"/?token={TOKEN}", auth=False)
        self.assertEqual(st, 302)
        self.assertEqual(h["Location"], "/")
        self.assertIn("HttpOnly", h["Set-Cookie"])
        self.assertIn("SameSite=Strict", h["Set-Cookie"])
        st, *_ = self.req("GET", "/api/doctor", auth=False, headers={"Cookie": "batman_session=" + TOKEN})
        self.assertEqual(st, 200)

    def test_host_header_allowlist(self):
        for bad in ("evil.example", "evil.example:%d" % self.port, "127.0.0.1", "127.0.0.1:1"):
            self.assertEqual(self.req("GET", "/api/doctor", host=bad)[0], 403, bad)
        self.assertEqual(self.req("GET", "/api/doctor", host="localhost:%d" % self.port)[0], 200)

    def test_origin_required_on_mutations(self):
        self.assertEqual(self.req("POST", "/api/token", {"token": None}, origin=False)[0], 403)
        self.assertEqual(self.req("POST", "/api/token", {"token": None}, headers={"Origin": "http://evil.example"})[0], 403)
        self.assertEqual(self.req("DELETE", "/api/jobs/aaaaaaaaaaaa", origin=False)[0], 403)

    def test_json_content_type_required(self):
        st, *_ = self.req("POST", "/api/token", headers={"Content-Type": "text/plain"}, raw=b"{}")
        self.assertEqual(st, 415)

    def test_security_headers(self):
        _, _, _, h = self.req("GET", "/")
        csp = h["Content-Security-Policy"]
        self.assertIn("default-src 'none'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertEqual(h["X-Frame-Options"], "DENY")
        self.assertEqual(h["X-Content-Type-Options"], "nosniff")

    def test_static_files_have_no_inline_script_or_handlers(self):
        _, _, body, _ = self.req("GET", "/")
        html = body.decode()
        self.assertNotIn("onclick=", html)
        self.assertEqual(html.count("<script"), 1)
        self.assertIn('src="/app.js"', html)

    def test_path_traversal_and_unknown_routes(self):
        self.assertEqual(self.req("GET", "/../batman_web.py")[0], 404)
        self.assertEqual(self.req("GET", "/%2e%2e/batman_web.py")[0], 404)
        self.assertEqual(self.req("GET", "/api/jobs/..%2f..%2fetc")[0], 404)
        self.assertEqual(self.req("GET", "/api/jobs/not-a-job-id")[0], 404)
        self.assertEqual(self.req("GET", "/api/nope")[0], 404)

    def test_bad_token_format_rejected(self):
        self.assertEqual(self.req("POST", "/api/token", {"token": "not a token; rm -rf"})[0], 400)


class ScanRequestValidationTest(WebBase):
    good = {"target": "owner/name", "authorized": True, "authorized_by": "unit test", "options": {}}

    def post(self, **over):
        b = dict(self.good)
        b.update(over)
        return self.req("POST", "/api/jobs", b)

    def test_authorization_required(self):
        st, js, *_ = self.post(authorized=False)
        self.assertEqual(st, 400)
        self.assertIn("permission", js["error"].lower())
        self.assertEqual(self.post(authorized_by="")[0], 400)
        self.assertEqual(self.post(authorized="yes")[0], 400)

    def test_option_injection_rejected(self):
        for t in ("--upload-pack=touch /tmp/pwn", "-oProxyCommand=x", "--help", " -x"):
            self.assertEqual(self.post(target=t)[0], 400, t)
        self.assertEqual(self.post(options={"github_repo": "--bad"})[0], 400)

    def test_option_values_validated(self):
        self.assertEqual(self.post(options={"fail_on": "whatever"})[0], 400)
        self.assertEqual(self.post(options={"min_severity": "x"})[0], 400)
        self.assertEqual(self.post(options={"max_commits": -5})[0], 400)
        self.assertEqual(self.post(options={"max_domains": 0.5 and 99999})[0], 400)
        self.assertEqual(self.post(options={"max_domains": "abc"})[0], 400)
        self.assertEqual(self.post(options={"lost_shas": ["zzz"]})[0], 400)

    def test_tool_options_validated(self):
        for bad in ({"tools": ["rm -rf /"]}, {"tools": "gitleaks"}, {"tools": ["nope"]}, {"tools": ["ggshield"]},
                    {"tools": ["semgrep"], "semgrep_config": "https://evil.example/r.yml"}, {"tools": ["semgrep"], "semgrep_config": "/etc/passwd"},
                    {"tools": ["semgrep"], "semgrep_config": "p/a --config=x"}, {"tools": ["trivy"], "tool_timeout": 5}, {"tools": ["trivy"], "tool_timeout": "x"}):
            self.assertEqual(self.post(options=bad)[0], 400, bad)

    def test_tool_options_become_safe_flags(self):
        cmd, shown = batman_web.build_scan_command({"target": "owner/name", "authorized": True, "authorized_by": "t", "options": {
            "tools": ["gitleaks", "semgrep", "gitleaks", "ggshield"], "allow_third_party_upload": True, "semgrep_config": "p/python, p/owasp-top-ten",
            "tool_timeout": 120, "no_gate_tools": True}}, "/tmp/x")
        self.assertIn("--tools=gitleaks,semgrep,ggshield", cmd)
        self.assertIn("--allow-third-party-upload", cmd)
        self.assertIn("--semgrep-config=p/python,p/owasp-top-ten", cmd)
        self.assertIn("--tool-timeout=120", cmd)
        self.assertIn("--no-gate-tools", cmd)
        cmd, _ = batman_web.build_scan_command({"target": "owner/name", "authorized": True, "authorized_by": "t", "options": {"with_gitleaks": True}}, "/tmp/x")
        self.assertIn("--tools=gitleaks", cmd)          # old option name still works
        self.assertNotIn("--allow-third-party-upload", cmd)
        cmd, _ = batman_web.build_scan_command({"target": "owner/name", "authorized": True, "authorized_by": "t", "options": {}}, "/tmp/x")
        self.assertFalse([c for c in cmd if c.startswith("--tools")])

    def test_save_clone_option(self):
        for bad in ("relative/dir", "/tmp/a\nb", 5, "/x" * 300, os.path.abspath(__file__)):
            self.assertEqual(self.post(options={"save_clone": bad})[0], 400, bad)
        cmd, shown = batman_web.build_scan_command({"target": "owner/name", "authorized": True, "authorized_by": "t",
                                                    "options": {"save_clone": "~/clones/../batman-clones"}}, "/tmp/x")
        want = os.path.join(os.path.expanduser("~"), "batman-clones")
        self.assertIn("--save-clone=" + want, cmd)       # one argv item: the path can never become another flag
        self.assertEqual(shown["save_clone"], want)
        cmd, _ = batman_web.build_scan_command({"target": "owner/name", "authorized": True, "authorized_by": "t", "options": {"save_clone": ""}}, "/tmp/x")
        self.assertFalse([c for c in cmd if c.startswith("--save-clone")])

    def test_target_rejected_when_empty_or_weird(self):
        self.assertEqual(self.post(target="")[0], 400)
        self.assertEqual(self.post(target="a b; rm -rf /")[0], 400)

    def test_no_job_created_by_rejected_request(self):
        before = len(self.req("GET", "/api/jobs")[1]["jobs"])
        self.post(authorized=False)
        self.post(target="--x")
        self.assertEqual(len(self.req("GET", "/api/jobs")[1]["jobs"]), before)


class FunctionalTest(WebBase):
    def test_info_endpoints(self):
        st, d, *_ = self.req("GET", "/api/doctor")
        self.assertEqual(st, 200)
        self.assertTrue(d["git"])
        self.assertEqual(set(d["tools"]), {"gitleaks", "trufflehog", "ggshield", "semgrep", "codeql", "trivy"})
        self.assertTrue(all({"installed", "version", "install", "scope", "gated"} <= set(t) for t in d["tools"].values()))
        self.assertIsInstance(d["gitguardian_key"], bool)
        self.assertNotIn("token", json.dumps({k: v for k, v in d.items() if k not in ("session_token", "env_token")}).lower().replace("session_token", ""))
        st, r, *_ = self.req("GET", "/api/rules")
        self.assertGreater(len(r["rules"]), 20)
        self.assertTrue(all({"id", "severity", "confidence", "type"} <= set(x) for x in r["rules"]))
        st, m, *_ = self.req("GET", "/api/manual")
        self.assertIn("User Manual", m["markdown"])

    def test_demo_job_end_to_end(self):
        st, js, *_ = self.req("POST", "/api/demo", {})
        self.assertEqual(st, 202)
        job = self.wait(js["id"])
        self.assertEqual(job["status"], "done", job)
        st, res, *_ = self.req("GET", f"/api/jobs/{js['id']}/result")
        self.assertEqual(st, 200)
        self.assertGreaterEqual(res["summary"]["total"], 6)
        rules = {f["rule"] for f in res["findings"]}
        self.assertIn("aws-access-key-id", rules)
        self.assertEqual({c["subject"] for c in res["deleted_commits"]}, {"temp billing", "temp db config"})
        verdicts = {r["domain"]: r["verdict"] for r in res["domains"]}
        self.assertEqual(verdicts["status.acme-demo-corp.com"], "takeover-candidate")
        self.assertEqual(verdicts["legacy-api.acme-demo-corp.com"], "dead-subdomain")
        self.assertEqual(res["domains_meta"]["resolver"], "fixture")
        self.assertEqual({r["name"]: r["status"] for r in res["tools"]}, {"gitleaks": "ok", "trufflehog": "ok", "semgrep": "ok", "trivy": "ok"})
        self.assertTrue(all(r["version"] == "fixture" for r in res["tools"]))
        self.assertEqual(res["summary"]["tool_findings"]["total"], 8)
        self.assertEqual(res["summary"]["tool_findings"]["only_found_by_tool"], 1)
        self.assertTrue([f for f in res["findings"] if f["also_found_by"]])
        for name in ("report.md", "reproduce.md", "findings.json", "findings.sarif", "run.log"):
            st, _, body, h = self.req("GET", f"/api/jobs/{js['id']}/download/{name}")
            self.assertEqual(st, 200, name)
            self.assertIn("attachment", h["Content-Disposition"])
            self.assertTrue(body)
        self.assertEqual(self.req("GET", f"/api/jobs/{js['id']}/download/..%2fjob.json")[0], 404)
        self.assertEqual(self.req("GET", f"/api/jobs/{js['id']}/download/job.json")[0], 404)
        # full secrets never reach the API output
        s = Secrets()
        blob = json.dumps(res) + self.req("GET", f"/api/jobs/{js['id']}/download/report.md")[2].decode() \
            + self.req("GET", f"/api/jobs/{js['id']}/download/reproduce.md")[2].decode()
        for secret in (s.aws_secret, s.gh, s.stripe, s.db_pw, s.api_token):
            self.assertNotIn(secret, blob)
        # status endpoint pages the log by offset
        st, a, *_ = self.req("GET", f"/api/jobs/{js['id']}?offset=0")
        st, b, *_ = self.req("GET", f"/api/jobs/{js['id']}?offset={a['offset']}")
        self.assertEqual(b["log"], "")
        # delete
        self.assertEqual(self.req("DELETE", f"/api/jobs/{js['id']}")[0], 200)
        self.assertEqual(self.req("GET", f"/api/jobs/{js['id']}")[0], 404)

    def test_local_scan_and_token_never_leaks(self):
        repo = os.path.join(self.tmp, "r1")
        os.makedirs(repo)
        sh(repo, "git", "init", "-q", "-b", "main")
        s = Secrets()
        write(repo, "a.py", f"KEY = '{s.aws_id}'\n")
        commit(repo, "add", 3)
        fake_token = "ghp_" + "Z9" * 18
        st, js, *_ = self.req("POST", "/api/jobs", {"target": repo, "authorized": True, "authorized_by": "unit test", "token": fake_token,
                                                    "options": {"recover": False, "fail_on": "never"}})
        self.assertEqual(st, 202, js)
        job = self.wait(js["id"])
        self.assertEqual(job["status"], "done", job)
        # token must not appear in any file on disk, nor any API response
        jobdir = os.path.join(self.app.data_dir, "jobs", js["id"])
        for dp, _, fns in os.walk(jobdir):
            for fn in fns:
                with open(os.path.join(dp, fn), "rb") as fh:
                    self.assertNotIn(fake_token.encode(), fh.read(), fn)
        for path in ("/api/jobs", f"/api/jobs/{js['id']}", f"/api/jobs/{js['id']}/result", "/api/doctor"):
            self.assertNotIn(fake_token.encode(), self.req("GET", path)[2], path)
        self.assertIsNone(self.app.session_github_token)

    def test_remember_token_is_memory_only(self):
        t = "ghp_" + "Q7" * 18
        st, *_ = self.req("POST", "/api/token", {"token": t})
        self.assertEqual(st, 200)
        self.assertTrue(self.req("GET", "/api/doctor")[1]["session_token"])
        for dp, _, fns in os.walk(self.app.data_dir):
            for fn in fns:
                with open(os.path.join(dp, fn), "rb") as fh:
                    self.assertNotIn(t.encode(), fh.read())
        self.req("POST", "/api/token", {"token": None})
        self.assertFalse(self.req("GET", "/api/doctor")[1]["session_token"])

    def test_bad_target_fails_cleanly(self):
        st, js, *_ = self.req("POST", "/api/jobs", {"target": "/nonexistent/dir", "authorized": True, "authorized_by": "t", "options": {}})
        if st == 202:
            job = self.wait(js["id"])
            self.assertEqual(job["status"], "failed")
            self.assertEqual(job["exit_code"], 2)
        else:
            self.assertEqual(st, 400)

    def test_cancel_running_job(self):
        repo = os.path.join(self.tmp, "r2")
        os.makedirs(repo)
        build_fixture_repo(repo)
        # a slow job: queue more jobs than max_jobs so one stays queued, then cancel it
        ids = []
        for _ in range(4):
            st, js, *_ = self.req("POST", "/api/jobs", {"target": repo, "authorized": True, "authorized_by": "t", "options": {"recover": False}})
            self.assertEqual(st, 202)
            ids.append(js["id"])
        st, c, *_ = self.req("POST", f"/api/jobs/{ids[-1]}/cancel", {})
        self.assertEqual(st, 200)
        for i in ids:
            self.wait(i)
        status = {i: self.req("GET", f"/api/jobs/{i}")[1]["job"]["status"] for i in ids}
        self.assertIn(status[ids[-1]], ("cancelled", "done", "failed"))
        # delete of a finished job works, delete of an unknown one is 404
        self.assertEqual(self.req("DELETE", f"/api/jobs/{ids[0]}")[0], 200)
        self.assertEqual(self.req("DELETE", "/api/jobs/ffffffffffff")[0], 404)

    def test_selftest_job_passes(self):
        st, js, *_ = self.req("POST", "/api/selftest", {})
        self.assertEqual(st, 202)
        job = self.wait(js["id"], timeout=300)
        log = self.req("GET", f"/api/jobs/{js['id']}")[1]["log"]
        self.assertEqual(job["status"], "done", log[-2000:])


class CleanupTest(WebBase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="batman-cleanup-test-")
        self.addCleanup(batman_web.tools_module().remove_tree, self.root)   # handles the read-only fake objects plain rmtree leaves behind
        self.app.tmp_root = os.path.join(self.root, "tmp")
        self.app.tool_cache = os.path.join(self.root, "toolhome")
        os.makedirs(self.app.tmp_root)
        os.makedirs(self.app.tool_cache)
        self.addCleanup(setattr, self.app, "tmp_root", None)
        self.addCleanup(setattr, self.app, "tool_cache", None)

    def stray(self, name, pid=None, age=0, mode="dir"):
        p = os.path.join(self.app.tmp_root, name)
        if mode == "dir":
            os.makedirs(os.path.join(p, "repo.git", "objects", "ab"))
            with open(os.path.join(p, "repo.git", "objects", "ab", "cd"), "w") as fh:
                fh.write("x" * 100)
            os.chmod(os.path.join(p, "repo.git", "objects", "ab", "cd"), 0o444)      # git object files are read-only
            os.chmod(os.path.join(p, "repo.git", "objects", "ab"), 0o555)
            if pid is not None:
                with open(os.path.join(p, ".github-batman-owner"), "w") as fh:
                    fh.write(str(pid))
            if age:
                t = time.time() - age
                os.utime(p, (t, t))
        return p

    def dead_pid(self):
        import subprocess as sp
        pr = sp.Popen([sys.executable, "-c", "pass"])
        pr.wait()
        return pr.pid

    def test_stray_temp_only_removes_leftovers_of_ours(self):
        dead = self.stray("batman-abcd1234", pid=self.dead_pid())
        live = self.stray("batman-live1234", pid=os.getpid())
        young = self.stray("batman-young123")                       # no marker, just created: might be a running old-version scan
        old = self.stray("batman-oldold12", age=7200)               # no marker but old
        report = self.stray("batman-report-keepme", pid=self.dead_pid())      # a report folder, not a temp clone
        other = self.stray("something-else", pid=self.dead_pid())
        target = os.path.join(self.root, "real-repo")
        os.makedirs(target)
        link = os.path.join(self.app.tmp_root, "batman-link1234")
        os.symlink(target, link)
        st = self.req("GET", "/api/storage")[1]
        self.assertEqual(sorted(i["name"] for i in st["stray"]["items"]), ["batman-abcd1234", "batman-oldold12"])
        self.assertGreater(st["stray"]["bytes"], 0)
        code, r, *_ = self.req("POST", "/api/cleanup", {"what": ["stray_temp"]})
        self.assertEqual(code, 200)
        self.assertGreaterEqual(r["freed"]["stray_temp"], 200)
        self.assertFalse(os.path.exists(dead) or os.path.exists(old))
        for keep in (live, young, report, other, target):
            self.assertTrue(os.path.exists(keep), keep)
        self.assertTrue(os.path.islink(link))                       # symlinks are never followed or removed
        self.assertTrue(os.path.isdir(target))

    def test_tool_cache_cleared_and_refused_while_job_runs(self):
        with open(os.path.join(self.app.tool_cache, "rules.bin"), "w") as fh:
            fh.write("x" * 500)
        os.makedirs(os.path.join(self.app.tool_cache, "sub"))
        with open(os.path.join(self.app.tool_cache, "sub", "db"), "w") as fh:
            fh.write("y" * 500)
        self.assertEqual(self.req("GET", "/api/storage")[1]["tool_cache_bytes"], 1000)
        job = self.app.new_job("scan", "x", {})
        job.status = "running"
        try:
            self.assertEqual(self.req("POST", "/api/cleanup", {"what": ["tool_cache"]})[0], 409)
            self.assertTrue(os.path.exists(os.path.join(self.app.tool_cache, "rules.bin")))
        finally:
            job.status = "done"
        r = self.req("POST", "/api/cleanup", {"what": ["tool_cache"]})[1]
        self.assertEqual(r["freed"]["tool_cache"], 1000)
        self.assertTrue(os.path.isdir(self.app.tool_cache))
        self.assertEqual(os.listdir(self.app.tool_cache), [])
        self.req("DELETE", f"/api/jobs/{job.id}")

    def test_demo_job_work_files_cleanup_keeps_reports(self):
        js = self.req("POST", "/api/demo", {})[1]
        self.wait(js["id"])
        jid = js["id"]
        st = self.req("GET", "/api/storage")[1]["jobs"][jid]
        self.assertGreater(st["work_bytes"], 10_000)
        job_dir = os.path.join(self.app.jobs_dir, jid)
        self.assertTrue(os.path.isdir(os.path.join(job_dir, "demo-repo")))
        r = self.req("POST", "/api/cleanup", {"what": ["job_files"], "job_id": jid})[1]
        self.assertGreater(r["freed_total"], 10_000)
        self.assertFalse(os.path.exists(os.path.join(job_dir, "demo-repo")))
        self.assertEqual(self.req("GET", "/api/storage")[1]["jobs"][jid]["work_bytes"], 0)
        # reports and log survive; the result still opens
        self.assertEqual(self.req("GET", f"/api/jobs/{jid}/result")[0], 200)
        self.assertEqual(self.req("GET", f"/api/jobs/{jid}/download/report.md")[0], 200)
        self.assertEqual(self.req("GET", f"/api/jobs/{jid}/download/run.log")[0], 200)
        self.req("DELETE", f"/api/jobs/{jid}")

    def test_local_scan_target_is_never_deleted(self):
        repo = os.path.join(self.root, "my-repo")
        os.makedirs(repo)
        build_fixture_repo(repo)
        js = self.req("POST", "/api/jobs", {"target": repo, "authorized": True, "authorized_by": "unit test", "options": {"recover": False}})[1]
        self.wait(js["id"])
        self.req("POST", "/api/cleanup", {"what": ["job_files", "stray_temp", "finished_jobs"]})
        self.assertTrue(os.path.isdir(os.path.join(repo, ".git")))
        self.assertEqual(self.req("GET", f"/api/jobs/{js['id']}")[0], 404)       # finished_jobs removed the job itself

    def test_cleanup_validation(self):
        for bad in ({}, {"what": []}, {"what": "stray_temp"}, {"what": ["rm -rf /"]}, {"what": ["finished_jobs"], "job_id": "aaaaaaaaaaaa"},
                    {"what": ["job_files"], "job_id": "../../etc"}):
            self.assertEqual(self.req("POST", "/api/cleanup", bad)[0], 400, bad)
        self.assertEqual(self.req("POST", "/api/cleanup", {"what": ["job_files"], "job_id": "aaaaaaaaaaaa"})[0], 404)
        self.assertEqual(self.req("POST", "/api/cleanup", {"what": ["stray_temp"]}, auth=False)[0], 401)
        self.assertEqual(self.req("POST", "/api/cleanup", {"what": ["stray_temp"]}, origin=False)[0], 403)

    def test_running_job_cannot_be_cleaned(self):
        job = self.app.new_job("scan", "x", {})
        job.status = "running"
        try:
            self.assertEqual(self.req("POST", "/api/cleanup", {"what": ["job_files"], "job_id": job.id})[0], 409)
            self.req("POST", "/api/cleanup", {"what": ["finished_jobs"]})
            self.assertIn(job.id, self.app.jobs)                    # active jobs survive "delete all finished jobs"
        finally:
            job.status = "done"
        self.req("DELETE", f"/api/jobs/{job.id}")


class XssFixtureTest(WebBase):
    """Repo-controlled strings travel through the JSON API verbatim and are never HTML-escaped away;
    the safety property lives in the client (textContent only), asserted statically here."""

    def test_client_never_uses_html_sinks(self):
        with open(os.path.join(ROOT, "web", "app.js"), encoding="utf-8") as fh:
            js = fh.read()
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(sink, js, sink)


if __name__ == "__main__":
    unittest.main()
