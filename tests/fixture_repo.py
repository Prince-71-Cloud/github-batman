"""Shared fixture: builds a throwaway git repo full of FAKE secrets (generated at runtime).

Used by the test-suite and by the web UI's "Demo scan". No credential-shaped string is stored in
this file: everything is derived from a seeded RNG when the fixture is built.
"""
import base64
import os
import random
import string
import subprocess
import zlib

ALNUM = string.ascii_letters + string.digits
B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def b62(n):
    s = ""
    while n:
        n, r = divmod(n, 62)
        s = B62[r] + s
    return s or "0"


class Secrets:
    def __init__(self, seed=7):
        r = random.Random(seed)
        self.r = r
        self.aws_id = "AKIA" + "".join(r.choice(string.ascii_uppercase + "234567") for _ in range(16))
        self.aws_secret = "".join(r.choice(ALNUM + "/+") for _ in range(40))
        self.gh = self.gh_token()
        self.gh_b64 = self.gh_token()      # hidden inside base64 in a k8s-style secret
        self.gh_lost = self.gh_token()     # only in a force-pushed-over commit
        self.stripe = "sk_live_" + "".join(r.choice(ALNUM) for _ in range(24))
        self.db_pw = "".join(r.choice(ALNUM) for _ in range(14))
        self.api_token = "".join(r.choice(ALNUM) for _ in range(26))
        self.pem_lines = ["".join(r.choice(ALNUM + "+/") for _ in range(64)) for _ in range(4)]
        hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
        pl = base64.urlsafe_b64encode(b'{"sub":"1234567890","name":"fixture user"}').decode().rstrip("=")
        self.jwt = f"{hdr}.{pl}." + "".join(r.choice(ALNUM + "-_") for _ in range(43))
        digits = [4] + [r.randrange(10) for _ in range(14)]
        for chk in range(10):      # find the Luhn check digit
            d = digits + [chk]
            tot = sum((sum(divmod(v * 2, 10)) if i % 2 == 1 else v) for i, v in enumerate(reversed(d)))
            if tot % 10 == 0:
                break
        raw = "".join(map(str, d))
        self.card = " ".join(raw[i:i + 4] for i in range(0, 16, 4))

    def gh_token(self):
        rand = "".join(self.r.choice(ALNUM) for _ in range(30))
        return "ghp_" + rand + b62(zlib.crc32(rand.encode())).rjust(6, "0")

    @property
    def pem(self):
        return "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(self.pem_lines) + "\n-----END RSA PRIVATE KEY-----\n"

    def every(self):
        return [self.aws_id, self.aws_secret, self.gh, self.gh_b64, self.gh_lost, self.stripe, self.db_pw, self.api_token,
                self.jwt, self.pem_lines[0], self.pem_lines[1], self.card]


# Simulated DNS answers for the fake domains planted by build_fixture_repo (used by the demo and the tests; no real lookups).
DEMO_DNS = {
    "acme-demo-corp.com": {"rcode": "NOERROR", "ips": ["203.0.113.5"]},
    "www.acme-demo-corp.com": {"rcode": "NOERROR", "ips": ["203.0.113.5"]},
    "api.acme-demo-corp.com": {"rcode": "NOERROR", "ips": ["203.0.113.6"]},
    "cdn.acme-demo-corp.com": {"rcode": "NOERROR", "ips": ["203.0.113.7"]},
    "legacy-api.acme-demo-corp.com": {"rcode": "NXDOMAIN"},
    "status.acme-demo-corp.com": {"rcode": "NXDOMAIN", "cname": "acme-demo-status.herokuapp.com"},
    "herokuapp.com": {"rcode": "NOERROR", "ips": ["203.0.113.9"]},
    "acme-demo-retired.net": {"rcode": "NXDOMAIN"},
}


def write_demo_dns(path):
    import json
    with open(path, "w") as fh:
        json.dump(DEMO_DNS, fh)


def sh(cwd, *cmd, env=None, check=True):
    e = dict(os.environ, GIT_AUTHOR_NAME="Fixture Dev", GIT_AUTHOR_EMAIL="dev@fixture.invalid",
             GIT_COMMITTER_NAME="Fixture Dev", GIT_COMMITTER_EMAIL="dev@fixture.invalid", **(env or {}))
    return subprocess.run(cmd, cwd=cwd, env=e, capture_output=True, text=True, check=check)


def write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(text)


def commit(root, msg, day):
    d = f"2026-03-{day:02d}T10:00:00+00:00"
    sh(root, "git", "add", "-A")
    sh(root, "git", "commit", "-q", "-m", msg, env={"GIT_AUTHOR_DATE": d, "GIT_COMMITTER_DATE": d})
    return sh(root, "git", "rev-parse", "HEAD").stdout.strip()



def build_fixture_repo(repo):
    """Create the demo repository at `repo` (must exist and be empty). Returns the Secrets used."""
    s = Secrets()
    sh(repo, "git", "init", "-q", "-b", "main")
    # c1: secrets that will later be deleted
    write(repo, ".env", f"AWS_ACCESS_KEY_ID={s.aws_id}\nAWS_SECRET_ACCESS_KEY={s.aws_secret}\nDEBUG=true\n")
    write(repo, "deploy/id_rsa", s.pem)
    c1 = commit(repo, "initial deploy config", 1)
    sh(repo, "git", "tag", "v1.0")
    # c2: a live token that stays in the tree + placeholders that must be filtered
    write(repo, "src/app.py", f'import os\nGITHUB_TOKEN = "{s.gh}"\nTIMEOUT = 30\n')
    write(repo, ".env.example", "API_KEY=your_api_key_here\nDB_PASSWORD=changeme\n")
    write(repo, "README.md", "Docs example key: AKIAIOSFODNN7EXAMPLE\n\npassword = \"changeme\"\n")
    write(repo, "src/settings.py", 'token = "${TOKEN}"\nSECRET_KEY = "xxxxxxxxxxxxxxxxxxxxxxxx"\nname = "api_key_here"\n')
    write(repo, "src/endpoints.py", ('"""Endpoints."""\n'
                                     'API = "https://api.acme-demo-corp.com/v2"\n'
                                     'LEGACY = "https://legacy-api.acme-demo-corp.com/v1"   # decommissioned\n'
                                     '# static assets are served from cdn.acme-demo-corp.com\n'
                                     'SITE = "https://www.acme-demo-corp.com"\n'
                                     'SVG_NS = "http://www.w3.org/2000/svg"\nDOCS = "https://example.com/docs"\n'
                                     'TEMPLATED = "https://${REGION}.acme-demo-corp.com"\nlogger.info("started")\n'))
    write(repo, "deploy/hosts.txt", "status https://status.acme-demo-corp.com/health\nbrand https://acme-demo-retired.net/\nintranet http://wiki.acme-demo-corp.local/\n")
    write(repo, "src/alphabet.py", 'B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"\nDSN = f"postgres://app:{db_password}@db.example.net/app"\n')
    write(repo, "certs/ca.pem", "-----BEGIN CERTIFICATE-----\n" + "\n".join(s.pem_lines[:2]) + "\n-----END CERTIFICATE-----\n")
    commit(repo, "app code", 2)
    # c3: delete the secrets from HEAD (they stay in history)
    sh(repo, "git", "rm", "-q", ".env", "deploy/id_rsa", "deploy/hosts.txt")
    commit(repo, "remove secrets (oops, still in history)", 3)
    # c4: assorted data
    emails = "\n".join(f"user{i},person{i}@customers-corp.test.org,Name {i}" for i in range(7))
    write(repo, "data/customers.csv", "id,email,name\n" + emails.replace("test.org", "acme.io") + f"\ncard,{s.card},x\n")
    write(repo, "src/config.py", f'API_TOKEN = "{s.api_token}"\nJWT = "{s.jwt}"\nHOST = "http://billing.internal:8080/v1"\n')
    enc = base64.b64encode(f"token={s.gh_b64}".encode()).decode()
    write(repo, "k8s/secret.yaml", f"apiVersion: v1\nkind: Secret\ndata:\n  creds: {enc}\n")
    commit(repo, "more config", 4)
    # dangling commit (reflog expired) holding a DB URL
    sh(repo, "git", "checkout", "-q", "-b", "tmp2")
    write(repo, "db.conf", f"url = postgres://app:{s.db_pw}@db.internal:5432/app\n")
    commit(repo, "temp db config", 5)
    sh(repo, "git", "checkout", "-q", "main")
    sh(repo, "git", "branch", "-q", "-D", "tmp2")
    sh(repo, "git", "reflog", "expire", "--expire=now", "--all")
    # reflog-only commit holding a Stripe key
    sh(repo, "git", "checkout", "-q", "-b", "tmp")
    write(repo, "billing.py", f'STRIPE = "{s.stripe}"\n')
    commit(repo, "temp billing", 6)
    sh(repo, "git", "checkout", "-q", "main")
    sh(repo, "git", "branch", "-q", "-D", "tmp")
    return s


def write_demo_tools(path, repo):
    """Simulated output of external scanners for the demo (nothing is executed). Locations are looked up in `repo`."""
    import json
    sec = Secrets()
    first = sh(repo, "git", "rev-list", "--max-parents=0", "HEAD").stdout.strip().splitlines()[-1]
    app_c = sh(repo, "git", "log", "--format=%H", "--diff-filter=A", "-1", "--", "src/app.py").stdout.strip()
    gl = [{"RuleID": "aws-access-token", "Description": "AWS Access Key", "File": ".env", "StartLine": 1, "Commit": first, "Secret": "REDACTED", "Author": "Fixture Dev", "Message": "initial deploy config"},
          {"RuleID": "generic-api-key", "Description": "Generic API Key", "File": "src/endpoints.py", "StartLine": 2, "Commit": app_c, "Secret": "REDACTED", "Author": "Fixture Dev", "Message": "app code"}]
    th = [{"SourceMetadata": {"Data": {"Git": {"commit": app_c, "file": "src/app.py", "line": 2}}}, "DetectorName": "Github", "DecoderName": "PLAIN", "Verified": False, "Raw": sec.gh},
          {"SourceMetadata": {"Data": {"Git": {"commit": first, "file": "deploy/id_rsa", "line": 1}}}, "DetectorName": "PrivateKey", "DecoderName": "PLAIN", "Verified": False, "Raw": sec.pem_lines[0]}]
    sg = {"results": [
        {"check_id": "python.lang.security.audit.dangerous-subprocess-use", "path": "src/app.py", "start": {"line": 3}, "extra": {"severity": "ERROR", "message": "Detected subprocess call with user-controlled input: command injection (simulated demo finding).", "metadata": {"cwe": ["CWE-78: OS Command Injection"]}}},
        {"check_id": "python.lang.security.audit.insecure-hash-algorithm-md5", "path": "src/config.py", "start": {"line": 4}, "extra": {"severity": "WARNING", "message": "MD5 is a weak hash (simulated demo finding).", "metadata": {"cwe": ["CWE-327: Use of a Broken or Risky Cryptographic Algorithm"]}}}]}
    tv = {"Results": [{"Target": "requirements.txt", "Vulnerabilities": [{"VulnerabilityID": "CVE-2099-0001", "PkgName": "examplelib", "InstalledVersion": "1.2.0", "FixedVersion": "1.2.5", "Severity": "HIGH", "Title": "Simulated demo vulnerability"}]},
                         {"Target": "Dockerfile", "Misconfigurations": [{"ID": "DS002", "Title": "Image user should not be 'root'", "Severity": "HIGH", "Message": "Specify at least 1 USER command (simulated demo finding)", "CauseMetadata": {"StartLine": 1}}]}]}
    with open(path, "w") as fh:
        json.dump({"gitleaks": json.dumps(gl), "trufflehog": "\n".join(json.dumps(x) for x in th) + "\n", "semgrep": json.dumps(sg), "trivy": json.dumps(tv)}, fh)
