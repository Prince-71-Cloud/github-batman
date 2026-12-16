#!/usr/bin/env python3
"""github-batman: version-control forensics and secret scanner.

Scans a Git repository across its FULL history (all branches, tags, PR refs,
stashes, reflog, unreachable/dangling objects and - for GitHub repos - commits
that were force-pushed over or sat on deleted branches) and reports leaked
secrets, sensitive data and recoverable history.

Design rules
  * Read-only on the target. Local repos are never modified (no --lost-found,
    no fetches into them). Remote targets are mirror-cloned into a temp dir
    that is deleted afterwards, unless --save-clone names a folder to keep the
    clone in (it holds the secrets in plain text).
  * Offline validation only. Discovered credentials are NEVER used against any
    live system. Confidence comes from provider prefixes, lengths, checksums
    and entropy.
  * Full secret values are never printed or written. Evidence is redacted to a
    short prefix/suffix. Findings are tracked by a truncated hash fingerprint.
  * Suppressions come only from a config file OUTSIDE the scanned repository
    and are pinned to a content fingerprint plus a mandatory reason.

Only authorised use: repositories you own or have written permission to audit.

Usage:
  github_batman.py TARGET [options]
  TARGET = GitHub URL | owner/name | git URL | local path to a clone
"""
from __future__ import annotations

import argparse
import base64
import binascii
import collections
import datetime as dt
import fnmatch
import hashlib
import importlib.util
import json
import math
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
import concurrent.futures
from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator, Optional

VERSION = "1.0.0"
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEV_NAMES = ["critical", "high", "medium", "low"]
CONF_ORDER = {"high": 0, "medium": 1, "low": 2}
MAX_LINE = 20000          # lines longer than this are truncated before scanning
GENERIC_MAX_LINE = 2000   # heuristic (generic/entropy) rules skip longer lines
MAX_OCC = 50              # occurrences stored per finding
COMMIT_MARK = "@@BATMAN-COMMIT@@"
LOST_NS = "refs/batman-lost"

SCRUB: list[str] = []
VERBOSE = False


def scrub(s: str) -> str:
    for t in SCRUB:
        if t:
            s = s.replace(t, "***")
    return s


def log(msg: str, verbose_only: bool = False) -> None:
    if verbose_only and not VERBOSE:
        return
    print(scrub(msg), file=sys.stderr, flush=True)


def set_verbose(on: bool) -> None:
    global VERBOSE
    VERBOSE = on


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def shannon(s: str) -> float:
    if not s:
        return 0.0
    c = collections.Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def fingerprint(rule_id: str, value: str) -> str:
    return hashlib.sha256((rule_id + "\0" + value).encode("utf-8", "replace")).hexdigest()[:10]


def redact(v: str) -> str:
    """Short prefix/suffix only. Short values reveal nothing."""
    n = len(v)
    if n < 12:
        return f"[{n} chars redacted]"
    if n < 20:
        return f"{v[:2]}…{v[-2:]} ({n} chars)"
    return f"{v[:4]}…{v[-3:]} ({n} chars)"


def redact_for(rule_id: str, v: str) -> str:
    """Rule-aware redaction: still hides the value, but keeps non-secret evidence useful."""
    if rule_id == "internal-url":
        m = re.match(r"(https?://)([^/:]+)(.*)", v)
        if m:
            host = m.group(2)
            dom = host[host.find("."):] if "." in host else ""
            return f"{m.group(1)}{host[:1]}***{dom}{'/…' if m.group(3) not in ('', '/') else ''}"
    if rule_id == "private-ip":
        o = v.split(".")
        if len(o) == 4:
            return f"{o[0]}.*.*.{o[3]}"
    return redact(v)


def value_shape(rule_id: str, v: str) -> dict:
    """The parts of a value that redact() already shows (prefix, suffix, length): enough to find that exact line again
    with a regular expression, nothing more. Empty when the evidence shows nothing of the value."""
    if rule_id in ("internal-url", "private-ip") or len(v) < 12:
        return {}
    k, j = (2, 2) if len(v) < 20 else (4, 3)
    return {"prefix": v[:k], "suffix": v[-j:], "length": len(v)}


def shape_regex(shape: dict) -> str:
    """POSIX ERE (grep -E, git grep -E, git log -G) matching exactly that value: known prefix, N unknown chars, known suffix."""
    esc = lambda s: re.sub(r"([.\[\]{}()\\*+?^$|])", r"\\\1", s)  # noqa: E731
    mid = shape["length"] - len(shape["prefix"]) - len(shape["suffix"])
    return f"{esc(shape['prefix'])}.{{{mid}}}{esc(shape['suffix'])}"


def parse_ts(s: str) -> float:
    try:
        return dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


def downgrade(c: str) -> str:
    return {"high": "medium", "medium": "low", "low": "low"}[c]


def sev_down(s: str) -> str:
    i = min(SEV_ORDER[s] + 1, 3)
    return SEV_NAMES[i]


def sev_up(s: str, cap: str = "high") -> str:
    """One level more severe, never beyond `cap` (heuristic evidence alone does not make a finding critical)."""
    return SEV_NAMES[SEV_ORDER[s] - 1] if SEV_ORDER[s] > SEV_ORDER[cap] else s


B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def b62(n: int) -> str:
    out = ""
    while n:
        n, r = divmod(n, 62)
        out = B62[r] + out
    return out or "0"


def gh_checksum_ok(token: str) -> tuple[Optional[bool], str]:
    body = token.split("_", 1)[1]
    rand, chk = body[:30], body[30:]
    ok = b62(zlib.crc32(rand.encode())).rjust(6, "0") == chk
    return ok, "checksum verified offline" if ok else "checksum mismatch (likely fake/example)"


def jwt_ok(tok: str) -> tuple[Optional[bool], str]:
    try:
        h = tok.split(".")[0]
        h += "=" * (-len(h) % 4)
        hdr = json.loads(base64.urlsafe_b64decode(h))
        if isinstance(hdr, dict) and "alg" in hdr:
            return True, f"valid JWT header (alg={hdr.get('alg')})"
    except Exception:
        pass
    return False, "not a decodable JWT"


def slack_ok(tok: str) -> tuple[Optional[bool], str]:
    ok = any(ch.isdigit() for ch in tok)
    return ok, "" if ok else "no digits: not a real Slack token"


def luhn(d: str) -> bool:
    s, alt = 0, False
    for ch in reversed(d):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        s += n
        alt = not alt
    return s % 10 == 0


CARD_IIN = re.compile(
    r"^(?:4\d{12}(?:\d{3}(?:\d{3})?)?|5[1-5]\d{14}|2(?:2[2-9][1-9]|2[3-9]\d|[3-6]\d\d|7[01]\d|720)\d{12}"
    r"|3[47]\d{13}|6(?:011|5\d\d)\d{12}|3(?:0[0-5]|[68]\d)\d{11})$")


KNOWN_TEST_CARDS = {"4111111111111111", "4242424242424242", "5555555555554444", "378282246310005", "6011111111111117",
                    "4012888888881881", "5105105105105100", "4000056655665556", "5200828282828210", "371449635398431"}


def card_ok(raw: str) -> tuple[Optional[bool], str]:
    d = re.sub(r"\D", "", raw)
    if d in KNOWN_TEST_CARDS:
        return False, "known public test card number"
    if not (13 <= len(d) <= 19) or len(set(d)) <= 3:
        return False, "not card-like (too few distinct digits)"
    if not CARD_IIN.match(d) or not luhn(d):
        return False, "fails IIN/Luhn"
    return True, "passes IIN prefix and Luhn check"


def ip_ok(v: str) -> tuple[Optional[bool], str]:
    return all(0 <= int(p) <= 255 for p in v.split(".")), ""


# --------------------------------------------------------------------------
# placeholder / false-positive filters
# --------------------------------------------------------------------------

KNOWN_EXAMPLES = {
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "AKIAI44QH8DHBEXAMPLE",
    "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY",
}
PLACEHOLDER_RX = re.compile(
    r"(?i)(your[_\-. ]?\w*[_\-. ]?(key|token|secret|password|pass)|(api|secret|access)[_\-. ]?(key|token)[_\-. ]?here"
    r"|goes[_\-. ]?here|changeme|change[_\-. ]?me|placeholder|replace[_\-. ]?me|insert[_\-. ]?\w*[_\-. ]?here"
    r"|redacted|dummy|fake|sample|example|lorem|todo|fixme|<[^>]{1,40}>|\$\{[^}]*\}|\$\([^)]*\)|\{\{[^}]*\}\}|\{[A-Za-z_][\w.\[\]'\"]*\}"
    r"|%\([^)]*\)s|^\*{3,}$|^x{4,}$|^\.{3,}$)")
TRIVIAL_RX = re.compile(r"(?i)^(test|testing|demo|secret|password|passwd|pass|admin|root|user|username|token|apikey|api_key|key|value|string|default|none|null|nil|undefined|true|false|empty|foo|bar|baz|12345678?9?0?|qwerty\w*|abcdefgh\w*)\d{0,3}$")
CODE_REF_RX = re.compile(r"(?i)(process\.env|os\.environ|getenv|environ\[|ENV\[|System\.getenv|config\.|settings\.|secrets\.|vault|\w\(|\)|self\.|this\.|args\.|params\.)")
SNAKE_RX = re.compile(r"^[A-Za-z]+(?:[_\-.][A-Za-z]+)+$")
SEQ_RX = re.compile(r"(?i)(0123456789|1234567890|abcdefghij|qwertyuiop)")


def placeholder_reason(value: str) -> Optional[str]:
    if value in KNOWN_EXAMPLES:
        return "known public example credential (e.g. from provider docs)"
    if PLACEHOLDER_RX.search(value):
        return "placeholder / template value"
    if TRIVIAL_RX.match(value):
        return "trivial dictionary value"
    if len(set(value)) <= 3 or re.fullmatch(r"(.)\1{5,}", value):
        return "low character diversity"
    if SEQ_RX.search(value) and len(value) < 24:
        return "sequential pattern"
    return None


def path_tag(path: str) -> Optional[str]:
    p = path.lower()
    parts = p.split("/")
    base = parts[-1]
    if any(x in parts[:-1] for x in ("test", "tests", "__tests__", "spec", "specs", "fixtures", "fixture", "testdata", "mocks", "mock", "__mocks__", "e2e")):
        return "test"
    if re.search(r"(^|[._-])(test|spec|mock|fixture)s?([._-]|$)", base):
        return "test"
    if any(x in parts[:-1] for x in ("docs", "doc", "documentation", "examples", "example", "samples", "sample", "demo", "demos")) or base.endswith((".md", ".rst", ".adoc", ".mdx")):
        return "docs"
    if any(w in base for w in ("example", "sample", "template", "demo")) or base.endswith((".dist", ".tpl", ".tmpl")):
        return "example"
    return None


LOCK_RX = re.compile(r"(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|go\.sum|Cargo\.lock|composer\.lock|poetry\.lock|Pipfile\.lock|Gemfile\.lock|bun\.lockb?|.*\.min\.(js|css)|.*\.map|.*\.svg|.*\.ipynb_checkpoints.*)$", re.I)
HASH_CTX_RX = re.compile(r"(?i)(sha\d*|md5|integrity|checksum|digest|hash|commit|etag|nonce|uuid|guid|resolved)")
UUID_RX = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
ID_NAME_RX = re.compile(r"(?i:(?:^|[_\-.])ids?$|uuid|guid)|[a-z]Ids?$")   # token_id, TOKEN_ID, secretId, author_uuid
# Names that suggest a credential with write/admin power rather than a read-only key (raises a heuristic finding one level).
PRIV_NAME_RX = re.compile(r"(?i)(oauth|management|mgmt|admin|root|master|service[_\-]?role|superuser|sudo|deploy|write|owner|personal[_\-]?access|(?:^|[_\-.])pat(?:[_\-.]|$))")


def is_env_file(path: str) -> bool:
    """A real env file (.env, .env.test, prod.env), not a template such as .env.example."""
    base = path.lower().rsplit("/", 1)[-1]
    return (base.startswith(".env") or base.endswith(".env")) and not base.endswith(TEMPLATE_SUFFIX) and not any(
        w in base for w in ("example", "sample", "template"))


# --------------------------------------------------------------------------
# rules
# --------------------------------------------------------------------------

@dataclass
class Rule:
    id: str
    type: str
    rx: re.Pattern
    severity: str
    confidence: str
    group: int = 0
    needles: tuple = ()
    validator: Optional[Callable[[str], tuple]] = None
    min_entropy: float = 0.0
    generic: bool = False          # heuristic rule: skipped on very long lines
    category: str = "secret"       # secret | sensitive-data
    kind: str = "regular"          # regular | pem | entropy | generic
    fix: str = ""
    exts: Optional[tuple] = None   # restrict to file extensions


RULES: list[Rule] = []


def R(id: str, type: str, pattern: str, sev: str, conf: str, **kw) -> None:
    RULES.append(Rule(id, type, re.compile(pattern), sev, conf, **kw))


FIX_GENERIC = "Revoke/rotate the credential at the issuer, then purge it from history (git-filter-repo --replace-text or BFG) and force-push; assume it is compromised."
R("aws-access-key-id", "AWS access key ID", r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b", "high", "medium", group=1,
  needles=("akia", "asia", "abia", "acca"),
  fix="Deactivate and delete the key in IAM, review CloudTrail for use since the exposure date, issue a new key via a secrets manager/role.")
R("aws-secret-access-key", "AWS secret access key", r"(?i)aws_?secret_?(?:access_?)?key\W{1,6}([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])", "critical", "high",
  group=1, needles=("aws",), min_entropy=3.7,
  fix="Delete the access key pair in IAM immediately and review CloudTrail; prefer IAM roles/OIDC over static keys.")
R("github-token", "GitHub token", r"\b(gh[pousr]_[A-Za-z0-9]{36})\b", "critical", "high", group=1, needles=("gh",),
  validator=gh_checksum_ok, fix="Revoke the token at github.com/settings/tokens (or the app/installation), review the security log, then purge history.")
R("github-fine-grained-pat", "GitHub fine-grained PAT", r"\b(github_pat_[A-Za-z0-9_]{82})\b", "critical", "high", group=1, needles=("github_pat_",),
  fix="Revoke the fine-grained token in GitHub settings, review audit log, purge history.")
R("gitlab-pat", "GitLab personal access token", r"\b(glpat-[A-Za-z0-9_\-]{20})\b", "critical", "high", group=1, needles=("glpat-",))
R("slack-token", "Slack token", r"\b(xox[abprs]-[A-Za-z0-9\-]{10,80})\b", "high", "medium", group=1, needles=("xox",), validator=slack_ok,
  fix="Revoke the token in the Slack app admin console and reinstall the app to issue a new one.")
R("slack-webhook", "Slack incoming webhook URL", r"(https://hooks\.slack\.com/services/T[A-Za-z0-9]{8,12}/B[A-Za-z0-9]{8,12}/[A-Za-z0-9]{20,28})", "medium", "high",
  group=1, needles=("hooks.slack.com",), fix="Regenerate/revoke the webhook in Slack app settings.")
R("discord-webhook", "Discord webhook URL", r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_\-]{60,80})", "medium", "high",
  group=1, needles=("discord",), fix="Delete and recreate the webhook in the Discord channel settings.")
R("stripe-live-key", "Stripe live API key", r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,99})\b", "critical", "high", group=1, needles=("_live_",),
  fix="Roll the key in the Stripe dashboard (Developers > API keys) and review recent API logs.")
R("google-api-key", "Google API key", r"\b(AIza[0-9A-Za-z_\-]{35})\b", "medium", "medium", group=1, needles=("aiza",), min_entropy=3.5,
  fix="Delete/regenerate the key in Google Cloud Console and add API/referrer restrictions.")
R("gcp-sa-key-id", "GCP service-account key (private_key_id)", r'"private_key_id"\s*:\s*"([a-f0-9]{40})"', "high", "medium", group=1, needles=("private_key_id",),
  fix="Delete the service-account key in IAM and issue a new one (or move to workload identity).")
R("private-key", "Private key", r"(-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP)\s)?PRIVATE KEY(?: BLOCK)?-----)", "critical", "medium", group=1,
  needles=("private key",), kind="pem",
  fix="Treat the key as compromised: generate a new key pair, replace the public key everywhere it is trusted (servers, CI, certificates), revoke the old one.")
R("jwt", "JSON Web Token", r"\b(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})\b", "medium", "medium", group=1, needles=("eyj",),
  validator=jwt_ok, fix="Invalidate the token/session and rotate the signing secret if it is long-lived or privileged.")
R("sendgrid-key", "SendGrid API key", r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b", "high", "high", group=1, needles=("sg.",))
R("npm-token", "npm access token", r"\b(npm_[A-Za-z0-9]{36})\b", "high", "high", group=1, needles=("npm_",), min_entropy=3.5)
R("pypi-token", "PyPI API token", r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})", "high", "high", group=1, needles=("pypi-",))
R("anthropic-key", "Anthropic API key", r"\b(sk-ant-[A-Za-z0-9_\-]{32,})\b", "high", "high", group=1, needles=("sk-ant-",), min_entropy=3.5)
R("openai-key", "OpenAI API key", r"\b(sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{40,})\b", "high", "medium", group=1, needles=("sk-",), min_entropy=4.0)
R("twilio-key", "Twilio API key SID", r"\b(SK[0-9a-fA-F]{32})\b", "medium", "medium", group=1, needles=("sk",), min_entropy=3.2)
R("mailgun-key", "Mailgun API key", r"\b(key-[0-9a-f]{32})\b", "medium", "medium", group=1, needles=("key-",), min_entropy=3.2)
R("telegram-bot-token", "Telegram bot token", r"\b(\d{8,10}:[A-Za-z0-9_\-]{35})\b", "medium", "medium", group=1, needles=(":",), min_entropy=3.8)
R("digitalocean-token", "DigitalOcean token", r"\b(dop_v1_[a-f0-9]{64})\b", "high", "high", group=1, needles=("dop_v1_",))
R("shopify-token", "Shopify token", r"\b(shp(?:at|ca|pa|ss)_[a-f0-9]{32})\b", "high", "high", group=1, needles=("shp",))
R("vault-token", "HashiCorp Vault token", r"\b(hvs\.[A-Za-z0-9_\-]{24,})\b", "high", "medium", group=1, needles=("hvs.",), min_entropy=3.5)
R("dockerhub-pat", "Docker Hub PAT", r"\b(dckr_pat_[A-Za-z0-9_\-]{27})\b", "high", "high", group=1, needles=("dckr_pat_",))
R("huggingface-token", "Hugging Face token", r"\b(hf_[A-Za-z0-9]{34,})\b", "high", "medium", group=1, needles=("hf_",), min_entropy=3.8)
R("azure-storage-key", "Azure storage account key", r"AccountKey=([A-Za-z0-9+/]{86}==)", "critical", "high", group=1, needles=("accountkey=",))
R("db-url-credentials", "Database/queue URL with embedded password",
  r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver)://[^\s:/@'\"]+:([^\s@'\"]{3,})@[^\s'\"]+",
  "high", "high", group=1, needles=("://",), fix="Change the database/broker password, restrict network access, and move the DSN to a secrets manager.")
R("basic-auth-url", "URL with embedded credentials", r"\bhttps?://[^\s:/@'\"]{1,64}:([^\s@'\"/]{3,})@[A-Za-z0-9.\-]+", "medium", "medium", group=1, needles=("://",))
R("npm-authtoken-line", "npm _authToken in .npmrc", r"//[^\s]+/:_authToken=([^\s'\"]+)", "high", "medium", group=1, needles=("_authtoken",), min_entropy=3.0)
R("basic-auth-header", "HTTP Basic auth header", r"(?i)authorization[\"']?\s*[:=]\s*[\"']?basic\s+([A-Za-z0-9+/]{12,}={0,2})", "high", "medium", group=1, needles=("basic",))

# heuristic rules
# Bare "pass"/"auth" must end the word (camelCase, _ - . or a non-letter follows): `author`, `authority`, `passage`, `compass`,
# `bypass` are names, not secrets. `authorization`, `passphrase`, `authToken`, `db_pass`, `AUTH_KEY` still match.
_WORD_END = r"(?!(?-i:[a-z]|[A-Z]{2}))"
KW = (r"(?:(?<!by)(?<!com)(?<!sur)pass(?:word|wd|phrase|" + _WORD_END + r")|pwd|secret|token|api[_\-]?key|apikey|access[_\-]?key"
      r"|auth(?:[_\-]?key|[_\-]?token|orization|" + _WORD_END + r")|private[_\-]?key|client[_\-]?secret|credential)s?")
R("generic-secret-assignment", "Hard-coded secret assignment",
  r"""(?i)\b([A-Za-z0-9_.\-]*""" + KW + r"""[A-Za-z0-9_.\-]*)["']?\s*(?::|=>|:=|=)\s*["']([^"'\s]{8,128})["']""", "medium", "low", group=2,
  needles=("pass", "pwd", "secret", "token", "key", "auth", "credential"), generic=True, kind="generic", min_entropy=3.0,
  fix=FIX_GENERIC + " Load it from an environment variable or secrets manager instead.")
R("generic-env-assignment", "Secret in env-style assignment",
  r"""^\s*(?:export\s+)?([A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|AUTH_?KEY|PRIVATE_?KEY|CLIENT_?SECRET|CREDENTIALS?)[A-Z0-9_]*)\s*=\s*([^\s#"'`$][^\s#"'`]{7,127})\s*(?:#.*)?$""",
  "medium", "low", group=2, needles=("=",), generic=True, kind="generic", min_entropy=3.0, fix=FIX_GENERIC)
R("generic-yaml-assignment", "Secret in config assignment",
  r"""(?i)^\s*([A-Za-z0-9_.\-]*""" + KW + r"""[A-Za-z0-9_.\-]*)\s*[:=]\s*([^\s#"'`$\[\{][^\s#"'`]{7,127})\s*(?:#.*)?$""",
  "medium", "low", group=2, needles=("pass", "pwd", "secret", "token", "key", "auth", "credential"), generic=True, kind="generic", min_entropy=3.2,
  exts=(".yml", ".yaml", ".ini", ".cfg", ".conf", ".properties", ".toml", ".env", ".json5"), fix=FIX_GENERIC)
R("high-entropy-string", "High-entropy string literal", r"""["']([A-Za-z0-9+/_=\-]{24,200})["']""", "low", "low", group=1,
  needles=('"', "'"), generic=True, kind="entropy", fix="Verify whether this is a credential; if so rotate it and move it out of source.")

# sensitive data (non-credential)
R("internal-url", "Internal hostname/URL",
  r"\bhttps?://[A-Za-z0-9._\-]+\.(?:internal|corp|intranet|lan|localdomain|priv|private)(?::\d+)?(?:/[^\s\"'<>)]*)?", "low", "medium",
  group=0, needles=("://",), category="sensitive-data", fix="Confirm the host is not meant to be public; remove internal topology from source/history if sensitive.")
R("private-ip", "Internal IP address", r"(?<![\d.])((?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3})(?![\d]|\.\d)", "low", "low", group=1,
  needles=("10.", "192.168", "172."), validator=ip_ok, category="sensitive-data", fix="Remove infrastructure addressing from source if it is sensitive.")
R("payment-card", "Payment card number (PAN)", r"(?<![\w.\-])((?:\d[ \-]?){12,18}\d)(?![\d])", "high", "low", group=1, validator=card_ok,
  category="sensitive-data", needles=(), generic=True, fix="Remove the data, purge history, and assess PCI-DSS/GDPR breach-notification duties.")

RULE_BY_ID = {r.id: r for r in RULES}
KIND_PRIO = {"regular": 0, "pem": 0, "generic": 1, "entropy": 2}   # provider-specific beats keyword-heuristic beats entropy

EMAIL_RX = re.compile(r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}\.[A-Za-z]{2,}\b")
EMAIL_SKIP = re.compile(r"(?i)(@(example\.|test\.|localhost|users\.noreply\.github\.com)|noreply|no-reply|@.*\.(png|jpg|svg|gif|webp)$)")
EMAIL_SKIP_FILES = re.compile(r"(?i)(^|/)(authors?|contributors?|codeowners|maintainers|package\.json|pyproject\.toml|setup\.py|setup\.cfg|composer\.json|cargo\.toml|license.*|copying.*|notice.*|changelog.*|.*\.lock|.*\.pom|pom\.xml|.*\.gemspec)$")
PRIVATE_IP_COMMON = {"192.168.0.1", "192.168.1.1", "10.0.0.1", "192.168.1.100", "192.168.0.100", "10.0.2.2", "10.0.2.15", "192.168.0.0", "192.168.1.0"}
DATA_EXTS = (".csv", ".tsv", ".sql", ".json", ".log", ".txt", ".xml", ".ldif", ".dump", ".yml", ".yaml")

# sensitive files by name
FILE_RULES = [
    # id, type, severity, confidence, basename-globs, path-substrings, content-check
    ("file-private-key", "Private key file", "critical", "medium",
     ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "*.pem", "*.key", "*.ppk", "*.p12", "*.pfx", "*.jks", "*.keystore", "*.p8"], [], "pem"),
    ("file-env", "Environment file (.env)", "high", "medium", [".env", ".env.*", "*.env"], [], "env"),
    ("file-credentials", "Credential/config file", "high", "medium",
     [".htpasswd", ".netrc", "_netrc", ".pgpass", ".git-credentials", ".dockercfg", ".s3cfg", "kubeconfig", "*.ovpn", "terraform.tfvars",
      "*.auto.tfvars", "wp-config.php", ".vault_pass", ".vault-pass", "vault-password*", "service-account*.json", "*-adminsdk-*.json",
      "secrets.yml", "secrets.yaml", "secrets.json", "secrets.toml", "credentials.json", "client_secret*.json"], [], None),
    ("file-cloud-credentials", "Cloud credential file", "high", "medium", ["credentials", "config.json"], [".aws/", ".docker/", ".kube/", ".config/gcloud/"], None),
    ("file-state", "State/secret store file", "high", "medium", ["*.tfstate", "*.tfstate.backup", "*.kdbx", "*.kdb"], [], None),
    ("file-dump", "Database dump/backup", "medium", "low", ["*.dump", "*.bak", "*.sqlite", "*.sqlite3", "*.db", "*.mdb", "*backup*.sql", "*dump*.sql"], [], None),
]
TEMPLATE_SUFFIX = (".example", ".sample", ".template", ".dist", ".tpl", ".tmpl", ".default", ".skel")


@dataclass
class Commit:
    sha: str
    author: str = ""
    date: str = ""
    subject: str = ""


@dataclass
class Occurrence:
    sha: str
    path: str
    line: int
    author: str
    date: str
    source: str          # reachable | reflog | unreachable | github-lost | dangling-blob
    subject: str = ""
    op: str = ""         # added | deleted | modified (file rules)
    note: str = ""


@dataclass
class Finding:
    rule_id: str
    type: str
    category: str
    severity: str
    confidence: str
    conf_reason: str
    fp: str
    evidence: str
    fix: str
    probe: str = ""
    occs: list = field(default_factory=list)
    total_occs: int = 0
    status: str = ""
    status_detail: str = ""
    refs: list = field(default_factory=list)
    suppressed: str = ""
    notes: list = field(default_factory=list)
    corroborated: list = field(default_factory=list)   # names of external scanners that independently found the same secret
    aliases: list = field(default_factory=list)        # [{"rule", "fingerprint"}] of other rules' findings merged into this one (same value)
    shape: dict = field(default_factory=dict)          # what the redacted evidence already shows (prefix, suffix, length): used to find it again

    def primary(self) -> Occurrence:
        return max(self.occs, key=lambda o: parse_ts(o.date))


# --------------------------------------------------------------------------
# git wrapper
# --------------------------------------------------------------------------

def git_env(token: Optional[str]) -> dict:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    if token:
        b = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        SCRUB.extend([token, b])
        env.update({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
                    "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {b}"})
    return env


class GitError(RuntimeError):
    pass


class Git:
    BASE = ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never",
            "-c", "core.quotepath=false", "-c", "core.pager=cat", "-c", "diff.external=", "-c", "log.showSignature=false"]

    def __init__(self, repo: Optional[str], env: dict):
        self.repo = repo
        self.env = env

    def _cmd(self, args: list[str]) -> list[str]:
        return self.BASE + (["-C", self.repo] if self.repo else []) + args

    def run(self, *args: str, check: bool = True, input_bytes: Optional[bytes] = None) -> str:
        p = subprocess.run(self._cmd(list(args)), capture_output=True, env=self.env, input=input_bytes)
        if p.returncode != 0 and check:
            raise GitError(scrub(f"git {' '.join(args[:3])} failed: {p.stderr.decode('utf-8', 'replace')[:300]}"))
        return p.stdout.decode("utf-8", "replace")

    def run_bytes(self, *args: str, check: bool = True) -> bytes:
        p = subprocess.run(self._cmd(list(args)), capture_output=True, env=self.env)
        if p.returncode != 0 and check:
            raise GitError(scrub(f"git {' '.join(args[:3])} failed: {p.stderr.decode('utf-8', 'replace')[:300]}"))
        return p.stdout

    def ok(self, *args: str) -> bool:
        return subprocess.run(self._cmd(list(args)), capture_output=True, env=self.env).returncode == 0

    def stream(self, args: list[str], stdin_file: Optional[str] = None) -> Iterator[str]:
        stdin = open(stdin_file, "rb") if stdin_file else subprocess.DEVNULL
        p = subprocess.Popen(self._cmd(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=stdin, env=self.env)
        try:
            assert p.stdout is not None
            for raw in p.stdout:
                yield raw.decode("utf-8", "replace").rstrip("\n")
        finally:
            p.stdout.close()
            err = p.stderr.read().decode("utf-8", "replace") if p.stderr else ""
            p.wait()
            if stdin_file:
                stdin.close()  # type: ignore[union-attr]
            if p.returncode not in (0, None):
                log(f"[warn] git {' '.join(args[:2])} exited {p.returncode}: {err[:200]}")


# --------------------------------------------------------------------------
# scanner
# --------------------------------------------------------------------------

_C_ESC = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


def unquote_git_path(p: str) -> str:
    """Undo git's C-style quoting ("a/we\\"ird\\tname"), which appears for names with quotes, backslashes or control chars."""
    if len(p) < 2 or not (p.startswith('"') and p.endswith('"')):
        return p
    body, out, i = p[1:-1], bytearray(), 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            nx = body[i + 1]
            if nx in "01234567":
                m = re.match(r"[0-7]{1,3}", body[i + 1:])
                out.append(int(m.group(0), 8) & 0xFF)
                i += 1 + len(m.group(0))
                continue
            if nx in _C_ESC:
                out.append(_C_ESC[nx])
                i += 2
                continue
        out.extend(ch.encode("utf-8"))
        i += 1
    return out.decode("utf-8", "replace")


def diff_side(p: str, prefix: str) -> str | None:
    """Path from a ---/+++ line value; None for /dev/null."""
    p = unquote_git_path(p.split("\t")[0])
    if p == "/dev/null":
        return None
    return p[2:] if p.startswith(prefix) else p


def diff_git_path(line: str) -> str | None:
    """Path from 'diff --git a/X b/X' (quoted or not); None when it cannot be determined (renames are off)."""
    rest = line[len("diff --git "):]
    if rest.startswith('"'):
        m = re.match(r'("(?:[^"\\]|\\.)*")\s+(.*)$', rest)
        if m:
            return diff_side(m.group(1), "a/")
    hm = re.match(r"a/(.+) b/\1$", rest)
    if hm:
        return hm.group(1)
    m = re.match(r'a/(.+) ("b/(?:[^"\\]|\\.)*")$', rest)
    return diff_side(m.group(2), "b/") if m else None



# --------------------------------------------------------------------------
# domains referenced in source
# --------------------------------------------------------------------------

URL_HOST_RX = re.compile(
    r"(?i)\b(?:https?|wss?|ftps?|sftp|ssh|git|ldaps?|mongodb(?:\+srv)?|postgres(?:ql)?|mysql|rediss?|amqps?|smtps?|imaps?)://"
    r"(?:[^\s/@'\"<>()\[\]{}]*@)?"
    r"((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])")
BARE_TLDS = "com|net|org|edu|gov|biz|io|co|cloud|xyz|tech|online|site|store"
BARE_HOST_RX = re.compile(r"(?i)(?<![\w@./:+\\-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,6}(?:" + BARE_TLDS + r"))(?![\w(@-])")
DOMAIN_QUICK_RX = re.compile(r"(?i)://|\.(?:" + BARE_TLDS + r")\b")
CODE_WORDS = {"self", "this", "window", "document", "console", "process", "module", "exports", "req", "res", "request", "response", "config",
              "settings", "app", "os", "sys", "np", "pd", "args", "kwargs", "env", "json", "data", "user", "item", "obj", "state", "props", "ctx",
              "context", "options", "opts", "params", "result", "results", "value", "values", "node", "element", "event", "target", "store"}
DOMAIN_SKIP_PATH = re.compile(r"(^|/)(node_modules|vendor|third_party|site-packages|bower_components)/|\.min\.")
RESERVED_TLDS = {"example", "test", "invalid", "localhost"}
INTERNAL_TLDS = {"local", "internal", "lan", "corp", "home", "intranet", "localdomain", "private", "svc", "cluster", "arpa", "lab", "intra"}
RESERVED_APEX = {"example.com", "example.org", "example.net"}
KNOWN_PUBLIC = {
    "w3.org", "github.com", "githubusercontent.com", "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "apache.org",
    "mozilla.org", "microsoft.com", "npmjs.org", "npmjs.com", "pypi.org", "python.org", "nodejs.org", "golang.org", "go.dev", "readthedocs.io",
    "creativecommons.org", "gnu.org", "opensource.org", "wikipedia.org", "stackoverflow.com", "twitter.com", "x.com", "facebook.com",
    "linkedin.com", "youtube.com", "cloudflare.com", "jsdelivr.net", "unpkg.com", "cdnjs.com", "bootstrapcdn.com", "fontawesome.com",
    "gravatar.com", "docker.com", "docker.io", "kubernetes.io", "k8s.io", "eclipse.org", "jquery.com", "maven.org", "rubygems.org", "crates.io",
    "packagist.org", "gitlab.com", "bitbucket.org", "shields.io", "schema.org", "json-schema.org", "xml.org", "ietf.org", "rfc-editor.org",
    "sourceforge.net", "apple.com", "oracle.com", "ubuntu.com", "debian.org", "redhat.com", "fedoraproject.org", "archive.org", "medium.com",
    "slack.com", "discord.com", "mongodb.com", "yarnpkg.com", "gnome.org", "kernel.org", "openssl.org", "swagger.io", "stripe.com", "twilio.com",
    "sentry.io", "datadoghq.com", "gitbook.io", "mit.edu", "amazon.com", "aws.amazon.com", "azure.com", "windows.net", "office.com"}
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac", "or", "ne", "go", "gob", "nom"}
PROVIDERS = [
    (".github.io", "GitHub Pages"), (".herokuapp.com", "Heroku"), (".herokudns.com", "Heroku"), (".s3.amazonaws.com", "AWS S3"),
    (".amazonaws.com", "AWS"), (".cloudfront.net", "AWS CloudFront"), (".elasticbeanstalk.com", "AWS Elastic Beanstalk"),
    (".azurewebsites.net", "Azure App Service"), (".trafficmanager.net", "Azure Traffic Manager"), (".blob.core.windows.net", "Azure Blob Storage"),
    (".cloudapp.azure.com", "Azure"), (".azureedge.net", "Azure CDN"), (".netlify.app", "Netlify"), (".netlify.com", "Netlify"),
    (".vercel.app", "Vercel"), (".surge.sh", "Surge"), (".fastly.net", "Fastly"), (".pantheonsite.io", "Pantheon"), (".readme.io", "Readme"),
    (".zendesk.com", "Zendesk"), (".ghost.io", "Ghost"), (".bitbucket.io", "Bitbucket"), (".wordpress.com", "WordPress.com"),
    (".myshopify.com", "Shopify"), (".statuspage.io", "Statuspage"), (".unbouncepages.com", "Unbounce"), (".helpjuice.com", "Helpjuice"),
    (".helpscoutdocs.com", "Help Scout"), (".cargocollective.com", "Cargo"), (".webflow.io", "Webflow"), (".pages.dev", "Cloudflare Pages"),
    (".workers.dev", "Cloudflare Workers"), (".firebaseapp.com", "Firebase"), (".web.app", "Firebase"), (".appspot.com", "Google App Engine"),
    (".onrender.com", "Render"), (".fly.dev", "Fly.io"), (".railway.app", "Railway"), (".gitbook.io", "GitBook"), (".intercom.help", "Intercom"),
    (".freshdesk.com", "Freshdesk"), (".uservoice.com", "UserVoice"), (".tumblr.com", "Tumblr"), (".squarespace.com", "Squarespace")]
_EAI_DEAD = {getattr(socket, "EAI_NONAME", -2), getattr(socket, "EAI_NODATA", -5)}


def registrable(host: str) -> str:
    """Best-effort registrable domain (no public-suffix list: handles the common co.uk / com.au style)."""
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def provider_of(name: str) -> Optional[str]:
    n = "." + name.lower().rstrip(".")
    for suf, label in PROVIDERS:
        if n.endswith(suf):
            return label
    return None


def classify_host(host: str, bare: bool) -> tuple[str, str]:
    """-> (scope, reason) where scope is public | internal | skip."""
    h = host.lower().rstrip(".")
    tld = h.rsplit(".", 1)[-1]
    if tld in RESERVED_TLDS or h in RESERVED_APEX or h.endswith((".example.com", ".example.org", ".example.net")):
        return "skip", "reserved/example domain"
    if tld in INTERNAL_TLDS:
        return "internal", "private/internal suffix"
    if registrable(h) in KNOWN_PUBLIC:
        return "skip", "well-known public domain"
    if bare and h.split(".")[0] in CODE_WORDS:
        return "skip", "looks like a code identifier"
    if len(h) > 253 or any(len(x) > 63 for x in h.split(".")):
        return "skip", "invalid hostname"
    return "public", ""


def _dig_query(name: str, rtype: str, timeout: int) -> Optional[dict]:
    try:
        r = subprocess.run(["dig", f"+time={timeout}", "+tries=1", "+noall", "+comments", "+answer", "-t", rtype, name],
                           capture_output=True, text=True, timeout=timeout * 2 + 4)
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = r.stdout
    m = re.search(r"status:\s*([A-Z]+)", out)
    if not m:
        return None
    ips, cname = [], None
    for ln in out.splitlines():
        if ln.startswith(";"):
            continue
        parts = ln.split()
        if len(parts) >= 5 and parts[3] == "CNAME":
            cname = cname or parts[4].rstrip(".").lower()
        elif len(parts) >= 5 and parts[3] in ("A", "AAAA"):
            ips.append(parts[4])
    return {"rcode": m.group(1), "ips": ips, "cname": cname}


def raw_lookup(name: str, timeout: int = 3) -> dict:
    """One DNS lookup. -> {rcode, ips, cname, via}. rcode: NOERROR | NXDOMAIN | NODATA (system only) | ERROR."""
    if shutil.which("dig"):
        a = _dig_query(name, "A", timeout)
        if a is not None:
            if a["rcode"] == "NOERROR" and not a["ips"]:
                b = _dig_query(name, "AAAA", timeout)
                if b and b["rcode"] == "NOERROR":
                    a["ips"] = b["ips"]
                    a["cname"] = a["cname"] or b["cname"]
            a["via"] = "dig"
            return a
    try:
        infos = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
        return {"rcode": "NOERROR", "ips": sorted({i[4][0] for i in infos})[:6], "cname": None, "via": "system"}
    except socket.gaierror as e:
        if e.errno in _EAI_DEAD:
            return {"rcode": "NXDOMAIN", "ips": [], "cname": None, "via": "system"}
        return {"rcode": "ERROR", "ips": [], "cname": None, "via": "system", "error": str(e)}
    except (OSError, UnicodeError) as e:
        return {"rcode": "ERROR", "ips": [], "cname": None, "via": "system", "error": str(e)}


def judge(name: str, raw: dict, apex_raw: Optional[dict]) -> dict:
    """Turn raw DNS answers into a verdict for the UI/report."""
    rc, ips, cname, via = raw.get("rcode"), raw.get("ips") or [], raw.get("cname"), raw.get("via", "")
    strong = via in ("dig", "fixture")
    res = {"verdict": "unknown", "detail": "", "ips": ips[:6], "cname": cname, "provider": provider_of(cname) if cname else None,
           "dns_confidence": "high" if strong else "medium"}
    if rc == "ERROR":
        res["detail"] = "lookup failed or timed out (resolver problem, not a verdict)"
        res["dns_confidence"] = "low"
    elif rc in ("SERVFAIL", "REFUSED", "FORMERR", "NOTIMP"):
        res["detail"] = f"resolver answered {rc}: could not tell (broken delegation or resolver policy)"
        res["dns_confidence"] = "low"
    elif rc == "NXDOMAIN":
        if cname:
            res["verdict"] = "takeover-candidate" if res["provider"] else "dead-subdomain"
            res["detail"] = f"CNAME to {cname} which does not exist (dangling CNAME)" + (f"; target is on {res['provider']}: check whether the resource can be claimed by someone else" if res["provider"] else "")
        elif apex_raw and apex_raw.get("rcode") == "NXDOMAIN" and registrable(name) != name:
            res["verdict"] = "dead-domain"
            res["detail"] = "the whole domain does not exist in DNS: it may have expired or never been registered (verify with a registrar/WHOIS)"
        elif registrable(name) == name:
            res["verdict"] = "dead-domain"
            res["detail"] = "domain does not exist in DNS: it may have expired or never been registered (verify with a registrar/WHOIS)"
        else:
            res["verdict"] = "dead-subdomain"
            res["detail"] = "name does not exist in DNS" + (" (the parent domain still resolves)" if apex_raw and apex_raw.get("rcode") == "NOERROR" else "")
        if not strong:
            res["detail"] += "; system resolver cannot separate NXDOMAIN from 'no address records'"
    elif rc == "NOERROR":
        if ips:
            res["verdict"] = "alive"
            res["detail"] = "resolves to " + ", ".join(ips[:3]) + (f" via CNAME {cname}" if cname else "")
        elif cname and registrable(name) != name:
            res["verdict"] = "dead-subdomain"
            res["detail"] = f"CNAME {cname} leads to a name with no A/AAAA records"
        else:
            # The name exists (NOERROR), so it is not dead: an apex domain answering NOERROR is registered and cannot be claimed.
            res["verdict"] = "no-address"
            res["detail"] = "the name exists in DNS but has no A/AAAA records (it may only carry mail or TXT records)" + (
                "; the domain is registered, so nobody else can register it" if registrable(name) == name else "")
    return res


def resolve_many(names: list[str], fixture: Optional[dict], budget_s: float, workers: int = 16) -> dict[str, dict]:
    """Resolve names concurrently within an overall time budget; names not finished are simply absent."""
    out: dict[str, dict] = {}
    if fixture is not None:
        for n in names:
            raw = dict(fixture.get(n) or {"rcode": "NOERROR", "ips": ["203.0.113.10"], "cname": None})
            raw.setdefault("ips", [])
            raw.setdefault("cname", None)
            raw["via"] = "fixture"
            out[n] = raw
        return out
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
    futs = {ex.submit(raw_lookup, n): n for n in names}
    try:
        for f in concurrent.futures.as_completed(futs, timeout=budget_s):
            try:
                out[futs[f]] = f.result()
            except Exception:  # noqa: BLE001
                out[futs[f]] = {"rcode": "ERROR", "ips": [], "cname": None, "via": "system"}
    except concurrent.futures.TimeoutError:
        pass
    ex.shutdown(wait=False, cancel_futures=True)
    return out


class Scanner:
    def __init__(self, git: Git, opts: argparse.Namespace):
        self.git = git
        self.opts = opts
        self.findings: dict[tuple, Finding] = {}
        self.filtered: dict[str, dict] = collections.defaultdict(lambda: {"count": 0, "examples": []})
        self.stats: collections.Counter = collections.Counter()
        self.pair: dict[tuple, set] = collections.defaultdict(set)
        self.inventory: dict = {}
        self.unreachable_commits: list[Commit] = []
        self.history_events: list[dict] = []
        self.notes_unverified: list[str] = []
        self._head_cache: dict[str, Optional[str]] = {}
        self._contains_cache: dict[str, list] = {}
        self.commit_hits: dict[str, set] = collections.defaultdict(set)   # commit sha -> finding keys that occur in it
        self.deleted_details: dict[str, dict] = {}                      # sha -> body, files, parents, ...
        self.reflog_info: dict[str, list] = collections.defaultdict(list)
        self.domains: dict[str, dict] = {}
        self.domain_info: dict = {}
        self.domain_rows: list[dict] = []

    # ---------------- bookkeeping ----------------
    def _filter(self, reason: str, path: str, line: int) -> None:
        f = self.filtered[reason]
        f["count"] += 1
        if len(f["examples"]) < 4:
            f["examples"].append(f"{path}:{line}")
        self.stats["filtered"] += 1

    def _add(self, rule_id: str, type_: str, category: str, severity: str, confidence: str, reason: str, probe: str, fp: str,
             evidence: str, fix: str, occ: Occurrence, notes: Iterable[str] = ()) -> Finding:
        key = (rule_id, fp)
        f = self.findings.get(key)
        if f is None:
            f = Finding(rule_id, type_, category, severity, confidence, reason, fp, evidence, fix, probe=probe)
            f.notes = list(notes)
            self.findings[key] = f
        else:
            if CONF_ORDER[confidence] < CONF_ORDER[f.confidence]:
                f.confidence, f.conf_reason = confidence, reason
            if SEV_ORDER[severity] < SEV_ORDER[f.severity]:   # e.g. first seen in a test file, later in real code
                f.severity = severity
        f.total_occs += 1
        self.commit_hits[occ.sha].add(key)
        if len(f.occs) < MAX_OCC:
            f.occs.append(occ)
        return f

    # ---------------- diff stream ----------------
    def scan_stream(self, lines: Iterable[str], source_for: Callable[[str], str]) -> None:
        commit: Optional[Commit] = None
        cur: dict = {}
        in_hunk = False
        lineno = 0

        def finish() -> None:
            nonlocal cur
            if commit and cur.get("path"):
                self._finish_file(commit, cur, source_for(commit.sha))
            cur = {}

        for line in lines:
            if line.startswith(COMMIT_MARK):
                finish()
                parts = line.split("\x1f")
                commit = Commit(parts[1], parts[2] if len(parts) > 2 else "", parts[3] if len(parts) > 3 else "", parts[4] if len(parts) > 4 else "")
                in_hunk = False
                self.stats["commits_scanned"] += 1
                continue
            if line.startswith("diff --git "):
                finish()
                cur = {"path": diff_git_path(line), "old": None, "status": "modified", "buf": [],
                       "blob_new": None, "blob_old": None}
                in_hunk = False
                continue
            if not cur:
                continue
            if not in_hunk:
                if line.startswith("new file mode"):
                    cur["status"] = "added"
                elif line.startswith("deleted file mode"):
                    cur["status"] = "deleted"
                elif line.startswith("index "):
                    m = re.match(r"index ([0-9a-f]+)\.\.([0-9a-f]+)", line)
                    if m:
                        cur["blob_old"], cur["blob_new"] = m.group(1), m.group(2)
                elif line.startswith("--- "):
                    cur["old"] = diff_side(line[4:], "a/")
                elif line.startswith("+++ "):
                    newp = diff_side(line[4:], "b/")
                    cur["path"] = cur["old"] if newp is None else newp
                elif line.startswith("Binary files") or line.startswith("GIT binary patch"):
                    self.stats["binary_diffs"] += 1
                    if not cur.get("path"):
                        m = re.match(r"Binary files (?:a/(.*)|/dev/null) and (?:b/(.*)|/dev/null) differ", line)
                        if m:
                            cur["path"] = m.group(2) or m.group(1)
                elif line.startswith("@@"):
                    in_hunk = True
                    m = re.match(r"@@ -\S+ \+(\d+)", line)
                    lineno = int(m.group(1)) if m else 1
                continue
            if line.startswith("@@"):
                m = re.match(r"@@ -\S+ \+(\d+)", line)
                lineno = int(m.group(1)) if m else lineno
            elif line.startswith("+"):
                cur["buf"].append((lineno, line[1:]))
                lineno += 1
        finish()

    def _finish_file(self, commit: Commit, cur: dict, source: str) -> None:
        path = cur["path"]
        self.stats["files_scanned"] += 1
        self.note_path(commit, cur, source)
        if cur["buf"]:
            self.scan_lines(commit, path, cur["buf"], source)

    # ---------------- sensitive file names ----------------
    def note_path(self, commit: Commit, cur: dict, source: str) -> None:
        path = cur["path"]
        low = path.lower()
        base = low.rsplit("/", 1)[-1]
        for rid, type_, sev, conf, globs, subs, check in FILE_RULES:
            name_match = any(fnmatch.fnmatch(base, g.lower()) for g in globs)
            if not name_match or (subs and not any(s in low for s in subs)):
                continue
            if base.endswith(".pub") or base.endswith(TEMPLATE_SUFFIX):
                self._filter("template/public filename (.example/.sample/.pub)", path, 0)
                return
            blob = cur["blob_old"] if cur["status"] == "deleted" else cur["blob_new"]
            notes: list[str] = []
            c = conf
            if check and blob and not set(blob) <= {"0"}:
                head = self.git.run_bytes("cat-file", "-p", blob, check=False)[:200000]
                text = head.decode("utf-8", "replace")
                if check == "pem":
                    if "PRIVATE KEY" in text:
                        c = "high"
                        notes.append("content contains a PRIVATE KEY block")
                    elif "BEGIN CERTIFICATE" in text or "PUBLIC KEY" in text:
                        self._filter("public certificate / public key only (no private key)", path, 0)
                        return
                    elif b"\x00" in head:
                        notes.append("binary keystore: content not inspected")
                elif check == "env":
                    assigns = [m for m in re.finditer(r"(?m)^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*(\S+)", text)]
                    vals = [m.group(1).strip("'\"") for m in assigns]
                    real = [v for v in vals if v and not placeholder_reason(v) and v.lower() not in ("true", "false", "0", "1", "localhost", "development", "production", "debug")]
                    if not real:
                        self._filter("env file holds only empty/placeholder/non-secret values", path, 0)
                        return
                    c = "high" if len(real) >= 2 else conf
                    notes.append(f"{len(real)} non-placeholder assignment(s) (values not shown)")
            tag = path_tag(path)
            reason = "sensitive filename" + (f"; {notes[0]}" if notes else "")
            if tag == "test" and check == "env" and is_env_file(path):
                reason += "; env file used by tests (not downgraded: such files usually hold real credentials)"
            elif tag in ("test", "docs", "example"):
                c = downgrade(c)
                reason += f"; located in a {tag} path"
            sev = sev_down(sev) if c == "low" else sev
            fp = fingerprint(rid, path)
            op = cur["status"]
            occ = Occurrence(commit.sha, path, 0, commit.author, commit.date, source, commit.subject, op=op)
            self._add(rid, type_, "sensitive-data" if rid == "file-dump" else "secret", sev, c, reason, path, fp,
                      f"{path} (file name match; contents not displayed)", FIX_GENERIC if rid != "file-dump" else
                      "Remove the dump from the repo and history; check it for personal data and rotate any credentials inside it.",
                      occ, notes)
            return

    # ---------------- line scanning ----------------
    def scan_lines(self, commit: Commit, path: str, lines: list, source: str, decoded: bool = False,
                   probe_override: Optional[str] = None) -> None:
        low_path = path.lower()
        if self.opts.skip_paths and any(fnmatch.fnmatch(path, g) for g in self.opts.skip_paths):
            return
        lock = bool(LOCK_RX.search(path))
        ptag = path_tag(path)
        if not decoded and not lock and not DOMAIN_SKIP_PATH.search(path):
            self._collect_domains(commit, path, lines, source, ptag)
        emails: set[str] = set()
        ext = os.path.splitext(low_path)[1]
        base = low_path.rsplit("/", 1)[-1]
        is_env_file = base.startswith(".env") or base.endswith(".env")
        for idx, (lineno, text) in enumerate(lines):
            if len(text) > MAX_LINE:
                text = text[:MAX_LINE]
                self.stats["truncated_lines"] += 1
            low = text.lower()
            cands: list[tuple[Rule, str, tuple, str]] = []  # rule, value, span, extra
            for rule in RULES:
                if rule.generic and len(text) > GENERIC_MAX_LINE:
                    continue
                if rule.kind == "entropy" and (lock or self.opts.no_entropy):
                    continue
                if rule.exts and ext not in rule.exts and not is_env_file:
                    continue
                if rule.needles and not any(n in low for n in rule.needles):
                    continue
                for m in rule.rx.finditer(text):
                    value = m.group(rule.group)
                    name = m.group(1) if rule.kind == "generic" and rule.group != 1 else ""   # the variable/key name
                    cands.append((rule, value, m.span(rule.group), name or ""))
            if not decoded:
                for m in re.finditer(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9+/=])", text):
                    d = self._try_b64(m.group(1))
                    if d:
                        self.scan_lines(commit, path, [(lineno, ln) for ln in d.split("\n")], source, decoded=True, probe_override=m.group(1))
            if EMAIL_RX.search(text) and not decoded and not EMAIL_SKIP_FILES.search(path):
                for m in EMAIL_RX.finditer(text):
                    if not EMAIL_SKIP.search(m.group(0)):
                        emails.add(m.group(0).lower())
            if not cands:
                continue
            accepted = []
            for rule, value, span, extra in cands:
                r = self._evaluate(rule, value, commit, path, lineno, text, lines, idx, ptag, decoded, name=extra)
                if r:
                    accepted.append((rule, value, span, r))
            if not accepted:
                continue
            # one secret, one finding: provider-specific rules beat generic ones, generic beat entropy
            prio = {"regular": 0, "pem": 0, "generic": 1, "entropy": 2}
            accepted.sort(key=lambda a: prio[a[0].kind])
            kept: list = []
            for a in accepted:
                a0, a1 = a[2]
                if any(k[2][0] < a1 and a0 < k[2][1] for k in kept):
                    continue
                kept.append(a)
            items = sorted({(sp[0], sp[1], rule.id) for rule, _, sp, _ in kept})
            for rule, value, span, r in kept:
                snippet = self._snippet(text, items)
                if decoded:
                    snippet = "[inside base64-decoded content] " + snippet
                evidence = snippet
                occ = Occurrence(commit.sha, path, lineno, commit.author, commit.date, source, commit.subject,
                                 note="found inside base64-encoded content" if decoded else "")
                sev, conf, reason, probe, fpval = r
                fp = fingerprint(rule.id, fpval)
                f = self._add(rule.id, rule.type, rule.category, sev, conf, reason, probe_override or probe, fp, evidence, rule.fix or FIX_GENERIC, occ)
                self.pair[(commit.sha, path)].add(rule.id)
        if len(emails) >= 5 and not decoded:
            self._email_finding(commit, path, sorted(emails), ext, source, ptag)

    def _try_b64(self, s: str) -> Optional[str]:
        try:
            pad = s + "=" * (-len(s) % 4)
            raw = base64.b64decode(pad, validate=True)
        except (binascii.Error, ValueError):
            return None
        if len(raw) < 12 or b"\x00" in raw:
            return None
        try:
            t = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
        printable = sum(ch.isprintable() or ch in "\n\t" for ch in t) / len(t)
        if printable < 0.95 or not re.search(r"[A-Za-z]{4}", t):
            return None
        if not any(k in t.lower() for k in ("key", "secret", "token", "pass", "://", "-----begin", "akia", "ghp_", "bearer")):
            return None
        return t[:4000]

    def _snippet(self, text: str, items: list) -> str:
        out, last = [], 0
        for a, b, rid in items:
            if a < last:
                continue
            out.append(text[last:a])
            seg = text[a:b]
            out.append(seg + " [key body redacted]" if seg.startswith("-----BEGIN") else redact_for(rid, seg))
            last = b
        out.append(text[last:])
        s = "".join(out).strip()
        if len(s) > 170:
            first = items[0][0]
            s = s[max(0, first - 60): first + 110]
        return s.replace("`", "'")

    def _evaluate(self, rule: Rule, value: str, commit: Commit, path: str, lineno: int, text: str, lines: list, idx: int,
                  ptag: Optional[str], decoded: bool, name: str = ""):
        """Return (severity, confidence, reason, probe, fingerprint_value) or None if filtered."""
        reason_bits = []
        conf = rule.confidence
        sev = rule.severity
        probe = value
        fpval = value
        # validator
        if rule.validator:
            ok, note = rule.validator(value)
            if ok is False:
                self._filter(f"{rule.type}: {note or 'failed format validation'}", path, lineno)
                return None
            if note:
                reason_bits.append(note)
            if ok and rule.id in ("github-token",):
                conf = "high"
        if rule.kind == "pem":
            body = []
            for _, t in lines[idx + 1: idx + 5]:
                t = t.strip()
                if re.fullmatch(r"[A-Za-z0-9+/=]{30,}", t):
                    body.append(t)
                elif t.startswith("Proc-Type") or t.startswith("DEK-Info") or t == "":
                    continue
                else:
                    break
            encrypted = "ENCRYPTED" in value or any("Proc-Type: 4,ENCRYPTED" in t for _, t in lines[idx + 1: idx + 4])
            if len(body) >= 2:
                conf = "high"
                reason_bits.append("PEM header followed by base64 key body")
                probe = body[0]
                fpval = "".join(body[:2])
            else:
                conf = "low"
                reason_bits.append("PEM header only; no key body in the same hunk (docs/regex/test string?)")
                fpval = value + "|" + path
            if encrypted:
                sev = "high"
                reason_bits.append("key is passphrase-protected")
            elif "PGP" in value:
                sev = "high"
        else:
            reason = None if rule.id == "payment-card" else placeholder_reason(value)
            if reason:
                self._filter(reason, path, lineno)
                return None
            if rule.min_entropy and shannon(value) < rule.min_entropy:
                self._filter(f"low entropy for {rule.type}", path, lineno)
                return None
            if rule.kind in ("generic", "entropy"):
                if CODE_REF_RX.search(value) or value.startswith(("$", "/", "./", "~", "%", "{")):
                    self._filter("code/variable reference rather than literal", path, lineno)
                    return None
                if SEQ_RX.search(value):
                    self._filter("charset/alphabet constant", path, lineno)
                    return None
                if SNAKE_RX.match(value) or re.fullmatch(r"[a-z]+(?:[A-Z][a-z0-9]+){2,}", value):
                    self._filter("identifier-like word string", path, lineno)
                    return None
                if re.fullmatch(r"https?://[^@]+", value):
                    self._filter("URL without credentials", path, lineno)
                    return None
                mixed = (any(c.isdigit() for c in value) and any(c.isalpha() for c in value)) or any(not c.isalnum() for c in value)
                if rule.kind == "generic" and not (mixed or shannon(value) >= 4.0):
                    self._filter("low-complexity value", path, lineno)
                    return None
                if rule.kind == "entropy":
                    if HASH_CTX_RX.search(text) or re.fullmatch(r"[0-9a-fA-F\-]+", value) or not (any(c.isdigit() for c in value) and any(c.isalpha() for c in value)):
                        self._filter("hash/checksum/UUID-like or single-class string", path, lineno)
                        return None
                    if shannon(value) < (4.3 if len(value) < 40 else 4.5):
                        self._filter("entropy below threshold for random token", path, lineno)
                        return None
                    reason_bits.append(f"entropy {shannon(value):.2f} bits/char, no provider pattern")
                elif rule.kind == "generic":
                    e = shannon(value)
                    conf = "medium" if (e >= 3.5 and len(value) >= 12) else "low"
                    reason_bits.append(f"keyword-named assignment, entropy {e:.2f}")
                    if UUID_RX.fullmatch(value):
                        # Usually a record ID, but some providers (Heroku, Postmark, ...) issue UUID keys: keep it, at low confidence.
                        if name and ID_NAME_RX.search(name):
                            self._filter("UUID identifier (the name says it is an ID)", path, lineno)
                            return None
                        conf = "low"
                        reason_bits.append("UUID-shaped value: usually an ID, though some providers issue UUID keys")
            if rule.id == "private-ip" and value in PRIVATE_IP_COMMON:
                self._filter("common default/example private address", path, lineno)
                return None
            if rule.id == "basic-auth-header":
                try:
                    dec = base64.b64decode(value + "=" * (-len(value) % 4)).decode("utf-8")
                except Exception:
                    self._filter("Basic header not decodable", path, lineno)
                    return None
                if ":" not in dec or placeholder_reason(dec.split(":", 1)[1] or "x") or len(dec.split(":", 1)[1]) < 4:
                    self._filter("Basic header with empty/placeholder password", path, lineno)
                    return None
                reason_bits.append("decodes to user:password")
            if rule.kind == "regular" and not reason_bits:
                reason_bits.append("known provider pattern with expected length")
        if ptag == "test" and is_env_file(path):
            # .env.test / tests/.env feed real test runs (CI, e2e) and usually hold live credentials: no test-path discount.
            reason_bits.append("in an env file used by tests (not downgraded: such files usually hold real credentials)")
        elif ptag in ("test", "docs", "example") and rule.kind != "pem":
            conf = downgrade(conf)
            reason_bits.append(f"located in a {ptag} path")
        elif ptag in ("test", "docs", "example") and rule.kind == "pem" and conf != "low":
            conf = downgrade(conf)
            reason_bits.append(f"located in a {ptag} path")
        if conf == "low":
            sev = sev_down(sev)
        if rule.kind == "generic" and name:
            pm = PRIV_NAME_RX.search(name)
            if pm:
                sev = sev_up(sev)
                reason_bits.append(f"name suggests a privileged credential ('{pm.group(1).strip('_-.')}'): severity raised one level")
        return sev, conf, "; ".join(reason_bits) or "pattern match", probe, fpval

    def _email_finding(self, commit: Commit, path: str, emails: list, ext: str, source: str, ptag: Optional[str]) -> None:
        def mask(e: str) -> str:
            u, d = e.split("@", 1)
            host, _, tld = d.rpartition(".")
            return f"{u[:1]}***@{host[:1]}***.{tld}"
        conf = "medium" if ext in DATA_EXTS else "low"
        if ptag in ("test", "docs", "example"):
            conf = downgrade(conf)
        fp = fingerprint("pii-email-list", "|".join(emails))
        occ = Occurrence(commit.sha, path, 0, commit.author, commit.date, source, commit.subject)
        self._add("pii-email-list", "PII: list of e-mail addresses", "sensitive-data", "medium" if conf == "medium" else "low", conf,
                  f"{len(emails)} distinct addresses in one file" + ("; data-like file type" if ext in DATA_EXTS else ""), emails[0], fp,
                  f"{len(emails)} distinct addresses, e.g. " + ", ".join(mask(e) for e in emails[:3]),
                  "If this is customer/employee data, remove it from the repo and history and assess data-protection breach duties.", occ)

    # ---------------- passes ----------------
    def inventory_scan(self) -> None:
        g = self.git
        inv = self.inventory
        inv["head"] = g.run("symbolic-ref", "-q", "HEAD", check=False).strip() or "(detached or unborn)"
        refs = [r for r in g.run("for-each-ref", "--format=%(refname)").splitlines() if r and not r.startswith(LOST_NS)]
        inv["refs_total"] = len(refs)
        inv["branches"] = sum(r.startswith(("refs/heads/", "refs/remotes/")) for r in refs)
        inv["tags"] = sum(r.startswith("refs/tags/") for r in refs)
        inv["pull_refs"] = sum(r.startswith("refs/pull/") for r in refs)
        inv["stash"] = int("refs/stash" in refs)
        inv["other_refs"] = inv["refs_total"] - inv["branches"] - inv["tags"] - inv["pull_refs"] - inv["stash"]
        cnt = g.run("rev-list", f"--exclude={LOST_NS}/*", "--all", "--count", check=False).strip()
        inv["reachable_commits"] = int(cnt) if cnt.isdigit() else 0
        inv["shallow"] = g.run("rev-parse", "--is-shallow-repository", check=False).strip() == "true"
        inv["bare"] = g.run("rev-parse", "--is-bare-repository", check=False).strip() == "true"
        rl = []
        for ln in g.run("reflog", "--all", "--format=%H%x1f%gd%x1f%gs", check=False).splitlines():
            parts = ln.split("\x1f")
            if len(parts) == 3 and re.fullmatch(r"[0-9a-f]{40}", parts[0]):
                rl.append(parts[0])
                if len(self.reflog_info[parts[0]]) < 3:
                    self.reflog_info[parts[0]].append(f"{parts[1]}: {parts[2]}"[:200])
        self.reflog_shas = set(rl)
        inv["reflog_entries"] = len(rl)
        inv["has_submodules"] = bool(g.run("show", "HEAD:.gitmodules", check=False).strip())
        inv["has_lfs"] = "filter=lfs" in g.run("show", "HEAD:.gitattributes", check=False)
        self.head_paths: set[str] = set()
        if g.ok("rev-parse", "--verify", "-q", "HEAD"):
            # -z: without it git C-quotes unusual names ("dir \"q\"/x.py"), which then never match and mark a current secret "history only"
            self.head_paths = {p for p in g.run("ls-tree", "-r", "-z", "--name-only", "HEAD", check=False).split("\0") if p}

    def scan_reachable(self) -> None:
        fmt = COMMIT_MARK + "%x1f%H%x1f%an%x1f%aI%x1f%s"
        args = ["log", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--abbrev=40", "--format=" + fmt,
                f"--exclude={LOST_NS}/*", "--all"]
        if self.opts.max_commits:
            args += ["-n", str(self.opts.max_commits)]
            self.notes_unverified.append(f"History limited to the newest {self.opts.max_commits} commits (--max-commits); older history was not scanned.")
        log("[1/4] scanning reachable history (all refs)...", True)
        self.scan_stream(self.git.stream(args), lambda sha: "reachable")

    def scan_unreachable(self) -> None:
        if self.opts.no_fsck:
            self.notes_unverified.append("Unreachable/dangling objects not checked (--no-fsck).")
            return
        log("[2/4] enumerating unreachable objects (git fsck --unreachable --no-reflogs)...", True)
        out = self.git.run("fsck", "--unreachable", "--no-reflogs", "--no-progress", check=False)
        commits, blobs, trees = [], [], 0
        for ln in out.splitlines():
            parts = ln.split()
            if len(parts) == 3 and parts[0] in ("unreachable", "dangling"):
                kind, sha = parts[1], parts[2]
                if kind == "commit":
                    commits.append(sha)
                elif kind == "blob":
                    blobs.append(sha)
                elif kind == "tree":
                    trees += 1
        commits = list(dict.fromkeys(commits))
        blobs = list(dict.fromkeys(blobs))
        self.inventory.update(unreachable_commits=len(commits), unreachable_blobs=len(blobs), unreachable_trees=trees)
        if commits:
            with tempfile.NamedTemporaryFile("w", delete=False) as tf:
                tf.write("\n".join(commits) + "\n")
                name = tf.name
            try:
                fmt = COMMIT_MARK + "%x1f%H%x1f%an%x1f%aI%x1f%s"
                args = ["log", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--abbrev=40",
                        "--format=" + fmt, "--no-walk=unsorted", "--stdin"]
                seen_meta: dict[str, Commit] = {}

                def src(sha: str) -> str:
                    return "reflog" if sha in self.reflog_shas else "unreachable"
                n_before = self.stats["commits_scanned"]
                self.scan_stream(self._record_meta(self.git.stream(args, stdin_file=name), seen_meta), src)
                self.unreachable_commits = list(seen_meta.values())
                self.describe_commits(list(seen_meta))
            finally:
                os.unlink(name)
        # dangling blobs (content never committed or orphaned)
        if blobs:
            self._scan_blobs(blobs[:5000])
            if len(blobs) > 5000:
                self.notes_unverified.append(f"{len(blobs)-5000} unreachable blobs beyond the first 5000 were not scanned.")

    def _record_meta(self, lines: Iterator[str], store: dict) -> Iterator[str]:
        for ln in lines:
            if ln.startswith(COMMIT_MARK):
                p = ln.split("\x1f")
                store[p[1]] = Commit(p[1], p[2], p[3], p[4])
            yield ln

    def _scan_blobs(self, blobs: list[str]) -> None:
        log(f"[3/4] scanning {len(blobs)} unreachable blobs...", True)
        p = subprocess.Popen(self.git._cmd(["cat-file", "--batch"]), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=self.git.env)
        assert p.stdin and p.stdout
        for sha in blobs:
            p.stdin.write((sha + "\n").encode())
            p.stdin.flush()
            hdr = p.stdout.readline().decode().split()
            if len(hdr) < 3 or hdr[1] == "missing":
                continue
            size = int(hdr[2])
            data = p.stdout.read(size)
            p.stdout.read(1)
            if size > 1_000_000 or b"\x00" in data[:8000]:
                continue
            text = data.decode("utf-8", "replace")
            c = Commit(sha, "(unknown)", "", "unreachable blob (never committed or orphaned)")
            self.scan_lines(c, f"(unreachable blob {sha[:10]})", list(enumerate(text.split("\n"), 1)), "dangling-blob")
            self.stats["blobs_scanned"] += 1
        p.stdin.close()
        p.wait()

    def scan_lost(self, shas: list[str], events: dict[str, dict]) -> None:
        """Scan commits that exist only as lost GitHub history (refs/batman-lost/*)."""
        if not shas:
            return
        fmt = COMMIT_MARK + "%x1f%H%x1f%an%x1f%aI%x1f%s"
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write("\n".join(shas) + "\n")
            name = tf.name
        try:
            args = ["log", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--abbrev=40",
                    "--format=" + fmt, "--no-walk=unsorted", "--stdin"]
            meta: dict[str, Commit] = {}
            self.scan_stream(self._record_meta(self.git.stream(args, stdin_file=name), meta), lambda s: "github-lost")
            for sha, c in meta.items():
                ev = events.get(sha, {})
                self.history_events.append({"sha": sha, "author": c.author, "date": c.date, "subject": c.subject,
                                            "event": ev.get("kind", "lost"), "ref": ev.get("ref", ""), "when": ev.get("ts", ""), "actor": ev.get("actor", "")})
            self.describe_commits(list(meta))
        finally:
            os.unlink(name)

    # ---------------- deleted-commit details ----------------
    def describe_commits(self, shas: list[str]) -> None:
        """Full metadata (message body, parents, files changed) for commits that no ref reaches. Read-only."""
        shas = [x for x in shas if re.fullmatch(r"[0-9a-f]{40}", x) and x not in self.deleted_details]
        if not shas:
            return
        nonce = os.urandom(6).hex()
        h, b, e = f"@@{nonce}H@@", f"@@{nonce}B@@", f"@@{nonce}E@@"
        fmt = f"{h}%x1f%H%x1f%an%x1f%ae%x1f%cn%x1f%cI%x1f%P%x1f%s%n{b}%n%b%n{e}"
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write("\n".join(shas) + "\n")
            name = tf.name
        try:
            args = ["log", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--name-status", "--format=" + fmt, "--no-walk=unsorted", "--stdin"]
            cur: Optional[dict] = None
            mode = ""
            body: list[str] = []
            for ln in self.git.stream(args, stdin_file=name):
                ln = ln.rstrip("\n")
                if ln.startswith(h):
                    p = ln[len(h):].split("\x1f")
                    if len(p) >= 8:
                        cur = {"author_email": p[3], "committer": p[4], "commit_date": p[5], "parents": p[6].split(), "files": [], "files_total": 0, "body": ""}
                        self.deleted_details[p[1]] = cur
                        mode, body = "", []
                    continue
                if cur is None:
                    continue
                if ln == b:
                    mode = "body"
                elif ln == e:
                    cur["body"] = "\n".join(body).strip()[:4000]
                    mode = "files"
                elif mode == "body":
                    body.append(ln)
                elif mode == "files" and re.match(r"^[A-Z]\t", ln):
                    st, _, path = ln.partition("\t")
                    cur["files_total"] += 1
                    if len(cur["files"]) < 60:
                        cur["files"].append({"status": st, "path": unquote_git_path(path.split("\t")[0])})
        finally:
            os.unlink(name)

    # ---------------- domains ----------------
    def _collect_domains(self, commit: Commit, path: str, lines: list, source: str, ptag: Optional[str]) -> None:
        for lineno, text in lines:
            if len(text) > GENERIC_MAX_LINE * 5 or not DOMAIN_QUICK_RX.search(text):
                continue
            seen_here: set[str] = set()
            for rx, bare in ((URL_HOST_RX, False), (BARE_HOST_RX, True)):
                for m in rx.finditer(text):
                    host = m.group(1).lower().rstrip(".")
                    if host in seen_here:
                        continue
                    seen_here.add(host)
                    scope, why = classify_host(host, bare)
                    if scope == "skip":
                        self.domain_info.setdefault("skipped", collections.Counter())[why] += 1
                        continue
                    d = self.domains.get(host)
                    if d is None:
                        if len(self.domains) >= 20000:
                            self.domain_info["truncated"] = True
                            continue
                        d = {"scope": scope, "total": 0, "code_hits": 0, "paths": {}, "sources": set(), "sample": [], "first": None, "last": None, "url_form": False}
                        self.domains[host] = d
                    d["total"] += 1
                    d["url_form"] = d["url_form"] or not bare
                    if ptag is None:
                        d["code_hits"] += 1
                    d["sources"].add(source)
                    if len(d["paths"]) < 30:
                        d["paths"][path] = source if path not in d["paths"] else d["paths"][path]
                    occ = {"path": path, "line": lineno, "commit": commit.sha, "date": commit.date, "author": commit.author, "source": source}
                    if len(d["sample"]) < 5:
                        d["sample"].append(occ)
                    if d["first"] is None or (commit.date and commit.date < d["first"]["date"]):
                        d["first"] = occ
                    if d["last"] is None or (commit.date and commit.date > d["last"]["date"]):
                        d["last"] = occ

    def finalize_domains(self) -> None:
        """Decide current-tree presence, optionally resolve public names, and build the output rows."""
        opts = self.opts
        rows: list[dict] = []
        public = [n for n, d in self.domains.items() if d["scope"] == "public"]
        results: dict[str, dict] = {}
        want = bool(getattr(opts, "resolve_domains", False)) and public
        fixture = None
        if getattr(opts, "dns_fixture", None):
            with open(opts.dns_fixture, encoding="utf-8") as fh:
                fixture = json.load(fh)
        limit = max(1, int(getattr(opts, "max_domains", 300)))
        order = sorted(public, key=lambda n: (-(self.domains[n]["code_hits"] > 0), -self.domains[n]["total"], n))
        todo = order[:limit]
        apex_of = {n: registrable(n) for n in todo}
        names = list(dict.fromkeys(todo + list(apex_of.values())))
        raws: dict[str, dict] = {}
        if want:
            t0 = time.time()
            log(f"[dns] resolving {len(todo)} domain(s) (+ parent domains) via DNS; limit {limit}, budget 90s...", True)
            if fixture is None and not any(raw_lookup(c).get("ips") for c in ("example.com", "www.cloudflare.com", "a.root-servers.net")):
                # offline / blocked DNS makes every name look dead: refuse to judge instead of reporting false 'dead' domains
                self.domain_info["dns_down"] = True
                self.notes_unverified.append("DNS did not answer for well-known control names (offline, blocked or no resolver): no domain was judged. Re-run from a machine with working DNS.")
                raws = {}
            else:
                raws = resolve_many(names, fixture, 90.0)
            self.domain_info["resolver"] = "unavailable" if self.domain_info.get("dns_down") else next((r.get("via") for r in raws.values() if r.get("via")), "none")
            self.domain_info["checked"] = len([n for n in todo if n in raws])
            self.domain_info["seconds"] = round(time.time() - t0, 1)
            if len(order) > limit:
                self.domain_info["over_limit"] = len(order) - limit
                self.notes_unverified.append(f"{len(order) - limit} public domain(s) beyond the --max-domains limit ({limit}) were listed but not resolved.")
            if not self.domain_info.get("dns_down") and len([n for n in todo if n in raws]) < len(todo):
                self.notes_unverified.append("The DNS time budget ran out: some domains were not resolved (status 'unchecked').")
            if self.domain_info["resolver"] == "system" and not self.domain_info.get("dns_down"):
                self.notes_unverified.append("DNS was checked with the system resolver (dig not installed), which cannot separate NXDOMAIN from 'no address records' or detect CNAMEs: install dig (bind-utils/dnsutils) for dangling-CNAME detection.")
        for host, d in self.domains.items():
            in_head = False
            for pth, src in d["paths"].items():
                if src == "reachable":
                    t = self._head_text(pth)
                    if t and host in t.lower():
                        in_head = True
                        break
            srcs = d["sources"]
            status = "current tree" if in_head else ("history only" if "reachable" in srcs else "unreachable/deleted commit only")
            row = {"domain": host, "registrable": registrable(host), "kind": "domain" if registrable(host) == host else "subdomain",
                   "scope": d["scope"], "status": status, "occurrences": d["total"], "url_form": d["url_form"],
                   "in_code": d["code_hits"] > 0, "sources": sorted(srcs), "paths": list(d["paths"])[:8], "first_seen": d["first"], "last_seen": d["last"],
                   "sample": d["sample"]}
            if d["scope"] == "internal":
                row.update(verdict="internal", detail="private/internal suffix: not resolvable from the public internet, so not checked", ips=[], cname=None, provider=None, dns_confidence="")
            elif host in raws:
                row.update(judge(host, raws[host], raws.get(apex_of.get(host, ""))))
            else:
                if self.domain_info.get("dns_down"):
                    row.update(verdict="unknown", detail="DNS is not reachable from this machine, so this name was not judged", ips=[], cname=None, provider=None, dns_confidence="low")
                else:
                    row.update(verdict="unchecked", detail="DNS check not enabled (--resolve-domains)" if not want else "not resolved (limit or time budget reached)",
                               ips=[], cname=None, provider=None, dns_confidence="")
            rows.append(row)
        rank = {"takeover-candidate": 0, "dead-domain": 1, "dead-subdomain": 2, "no-address": 3, "unknown": 4, "unchecked": 5, "internal": 6, "alive": 7}
        rows.sort(key=lambda r: (rank.get(r["verdict"], 9), 0 if r["status"] != "current tree" else 1, -r["occurrences"], r["domain"]))
        self.domain_rows = rows

    # ---------------- finalize ----------------
    def _head_text(self, path: str) -> Optional[str]:
        if path not in self._head_cache:
            if path in self.head_paths:
                b = self.git.run_bytes("show", f"HEAD:{path}", check=False)
                self._head_cache[path] = b.decode("utf-8", "replace") if len(b) < 5_000_000 else None
            else:
                self._head_cache[path] = None
        return self._head_cache[path]

    def _refs_containing(self, sha: str) -> list[str]:
        if sha not in self._contains_cache:
            out = self.git.run("for-each-ref", "--contains", sha, "--format=%(refname)", check=False).split()
            out = [r for r in out if not r.startswith(LOST_NS)]
            def short(r: str) -> str:
                for pre in ("refs/heads/", "refs/tags/", "refs/remotes/"):
                    if r.startswith(pre):
                        return r[len(pre):] if pre != "refs/tags/" else "tag:" + r[len(pre):]
                return r
            out.sort(key=lambda r: (r.startswith("refs/pull/"), r.startswith("refs/remotes/"), r))
            self._contains_cache[sha] = [short(r) for r in out[:6]] + ([f"(+{len(out)-6} more)"] if len(out) > 6 else [])
        return self._contains_cache[sha]

    def _merge_same_secret(self) -> None:
        """One secret, one finding: the same value matched by different rules in different places becomes one finding.

        The most specific rule leads (provider pattern > keyword heuristic > entropy, then severity). The merged
        finding keeps the most severe level and best confidence seen, all occurrences, and the other fingerprints
        as aliases, so an existing suppression of any of them still applies.
        """
        groups: dict[str, list] = collections.defaultdict(list)
        for key, f in self.findings.items():
            r = RULE_BY_ID.get(f.rule_id)
            if r is None or r.kind == "pem" or f.category != "secret" or f.rule_id.startswith("file-") or not f.probe:
                continue
            groups[f.probe].append(key)
        remap = {}
        for keys in groups.values():
            if len(keys) < 2:
                continue
            keys.sort(key=lambda k: (KIND_PRIO[RULE_BY_ID[k[0]].kind], SEV_ORDER[self.findings[k].severity], CONF_ORDER[self.findings[k].confidence]))
            lead = self.findings[keys[0]]
            for k in keys[1:]:
                f = self.findings.pop(k)
                if SEV_ORDER[f.severity] < SEV_ORDER[lead.severity]:
                    lead.severity = f.severity
                if CONF_ORDER[f.confidence] < CONF_ORDER[lead.confidence]:
                    lead.confidence, lead.conf_reason = f.confidence, f.conf_reason
                lead.occs.extend(f.occs[:max(0, MAX_OCC - len(lead.occs))])
                lead.total_occs += f.total_occs
                lead.aliases.append({"rule": f.rule_id, "fingerprint": f.fp})
                lead.aliases.extend(f.aliases)
                remap[k] = keys[0]
            lead.notes.append("same value also matched by " + ", ".join(sorted({a["rule"] for a in lead.aliases}))
                              + "; reported once, with every place it appears")
        if remap:
            for sha in list(self.commit_hits):
                self.commit_hits[sha] = {remap.get(k, k) for k in self.commit_hits[sha]}

    def finalize(self) -> None:
        self._merge_same_secret()
        for f in self.findings.values():
            # AWS key + secret pairing
            if f.rule_id == "aws-access-key-id" and any("aws-secret-access-key" in self.pair.get((o.sha, o.path), ()) for o in f.occs):
                f.confidence, f.conf_reason = "high", f.conf_reason + "; paired with an AWS secret access key in the same file/commit"
                f.severity = "critical"
            in_head = False
            if f.rule_id.startswith("file-"):
                in_head = f.occs[0].path in self.head_paths
            else:
                for o in f.occs:
                    if o.source != "reachable" or not o.path or o.path.startswith("("):
                        continue
                    t = self._head_text(o.path)
                    if t and f.probe and f.probe in t:
                        in_head = True
                        break
            sources = {o.source for o in f.occs}
            if in_head:
                f.status = "current tree"
                hist = sum(1 for o in f.occs if o.source == "reachable")
                f.status_detail = f"present at HEAD; also introduced in {f.total_occs} commit occurrence(s) in history"
            elif "reachable" in sources:
                f.status = "history only"
                f.status_detail = "not in the current tree; recoverable from reachable commits (anyone with a clone/fork can read it)"
                if f.rule_id.startswith("file-") and any(o.op == "deleted" for o in f.occs):
                    d = next(o for o in f.occs if o.op == "deleted")
                    f.status_detail = f"file deleted from HEAD (removed in commit {d.sha[:12]}); contents still recoverable from history"
            elif "github-lost" in sources:
                f.status = "unreachable/deleted commit only"
                f.status_detail = "only in a commit that was force-pushed over or sat on a deleted branch (still fetchable from GitHub by SHA until garbage-collected)"
            elif "reflog" in sources:
                f.status = "unreachable/deleted commit only"
                f.status_detail = "only in commits reachable solely via the reflog (git reflog / git checkout <sha> recovers them)"
            else:
                f.status = "unreachable/deleted commit only"
                f.status_detail = "only in dangling/unreachable objects (recoverable until git gc prunes them)"
            p = f.primary()
            f.refs = self._refs_containing(p.sha) if p.source == "reachable" else []
            r = RULE_BY_ID.get(f.rule_id)
            if f.probe and r is not None and r.kind != "pem" and not f.evidence.startswith("[inside base64"):
                f.shape = value_shape(f.rule_id, f.probe)
            f.probe = ""  # drop any secret material from memory

    def secrets_count(self) -> int:
        return len(self.findings)


# --------------------------------------------------------------------------
# external scanners (gitleaks, trufflehog, ggshield, semgrep, trivy, codeql): see batman_tools.py
# --------------------------------------------------------------------------

def load_tools():
    """Load the sibling module by path: the scanner is often run with `python3 -I`, which removes the script directory from sys.path."""
    mod = sys.modules.get("batman_tools")
    if mod:
        return mod
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "batman_tools.py")
    spec = importlib.util.spec_from_file_location("batman_tools", path)
    if spec is None or spec.loader is None or not os.path.isfile(path):
        die("batman_tools.py was not found next to github_batman.py; it is required for --tools")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["batman_tools"] = mod
    spec.loader.exec_module(mod)
    return mod


def human_bytes(n: int) -> str:
    f = float(n)
    for u in ("B", "KB", "MB", "GB"):
        if f < 1024 or u == "GB":
            return f"{f:.0f} {u}" if u == "B" else f"{f:.1f} {u}"
        f /= 1024
    return f"{n} B"


def run_cleanup(dry: bool, tool_cache: bool) -> int:
    bt = load_tools()
    strays = bt.stray_temp_dirs()
    total, errors = 0, 0
    for d in strays:
        line = f"{d['path']}  ({human_bytes(d['bytes'])}, {d['age'] // 60} min old)"
        if dry:
            print("would delete " + line)
            continue
        try:
            total += bt.remove_tree(d["path"])
            print("deleted " + line)
        except OSError as e:
            errors += 1
            print(f"could not delete {line}: {e}", file=sys.stderr)
    if not strays:
        print("no leftover temporary clones found")
    if tool_cache:
        cd = bt.tool_cache_dir()
        size = bt.dir_size(cd) if os.path.isdir(cd) else 0
        if dry:
            print(f"would empty {cd}  ({human_bytes(size)})")
        else:
            total += bt.clear_dir_contents(cd)
            print(f"emptied {cd}  ({human_bytes(size)})")
    print(("dry run: nothing deleted" if dry else f"freed {human_bytes(total)}"))
    return 2 if errors else 0


def print_tools_list() -> None:
    bt = load_tools()
    print(f"{'tool':<11} {'status':<14} {'scope':<8} what")
    for name, a in bt.availability().items():
        st = ("installed " + a["version"]).strip() if a["installed"] else "not installed"
        gate = {"upload": "  [opt-in: uploads content to a third party]", "explicit": "  [opt-in: name it explicitly; licence terms apply]"}.get(a["gated"], "")
        print(f"{name:<11} {st:<14} {a['scope']:<8} {a['what']}{gate}")
        if not a["installed"]:
            print(f"{'':<11} install: {a['install']}")


# --------------------------------------------------------------------------
# GitHub recovery of rewritten history
# --------------------------------------------------------------------------

class GitHubAPI:
    def __init__(self, token: Optional[str]):
        self.token = token

    def get(self, path: str, accept: str = "application/vnd.github+json"):
        base = os.environ.get("BATMAN_GITHUB_API", "https://api.github.com").rstrip("/")   # override for GitHub Enterprise / tests
        req = urllib.request.Request(base + path, headers={
            "Accept": accept, "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "github-batman",
            **({"Authorization": f"Bearer {self.token}"} if self.token else {})})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                body = r.read()
                return body.decode("utf-8", "replace") if "diff" in accept else json.loads(body)
        except urllib.error.HTTPError as e:
            if e.code in (404, 409, 422):
                return None
            msg = e.read().decode("utf-8", "replace")[:200]
            raise RuntimeError(scrub(f"GitHub API {e.code} on {path.split('?')[0]}: {msg}"))

    def paged(self, path: str, pages: int = 5):
        sep = "&" if "?" in path else "?"
        for p in range(1, pages + 1):
            items = self.get(f"{path}{sep}per_page=100&page={p}") or []
            yield from items
            if len(items) < 100:
                break


def recover_github_history(sc: Scanner, repo_dir: str, owner: Optional[str], name: Optional[str], token: Optional[str],
                           remote: str, extra_shas: list[str], git_env_: dict) -> None:
    g = Git(repo_dir, git_env_)
    events: dict[str, dict] = {}
    cand: list[tuple[str, dict]] = []
    status_msgs: list[str] = []
    if owner and name:
        api = GitHubAPI(token)
        try:
            for kind in ("force_push", "branch_deletion"):
                for a in api.paged(f"/repos/{owner}/{name}/activity?activity_type={kind}", 5):
                    b = a.get("before")
                    if b and set(b) != {"0"}:
                        cand.append((b, {"kind": kind, "ref": a.get("ref", ""), "ts": a.get("timestamp", ""), "actor": (a.get("actor") or {}).get("login", "")}))
            status_msgs.append(f"Repository Activity API: {len(cand)} force-push/branch-deletion event(s)")
            seen = {c for c, _ in cand}
            for ev in api.paged(f"/repos/{owner}/{name}/events", 3):
                p = ev.get("payload", {})
                b = p.get("before")
                if ev.get("type") == "PushEvent" and b and set(b) != {"0"} and b not in seen:
                    cand.append((b, {"kind": "push-before", "ref": p.get("ref", ""), "ts": ev.get("created_at", ""), "actor": (ev.get("actor") or {}).get("login", "")}))
                    seen.add(b)
        except RuntimeError as e:
            status_msgs.append(f"GitHub API unavailable ({e}); rewritten-history discovery by API incomplete")
    else:
        status_msgs.append("Remote is not github.com: API-based discovery of force-pushes/deleted branches skipped")
    for s in extra_shas:
        cand.append((s, {"kind": "user-supplied SHA", "ref": "", "ts": "", "actor": ""}))
    lost_all: list[str] = []
    fetch_fail = 0
    for sha, ev in cand:
        if not re.fullmatch(r"[0-9a-f]{40}", sha):
            continue
        if not g.ok("cat-file", "-e", sha + "^{commit}"):
            r = subprocess.run(g._cmd(["fetch", "--quiet", "--no-tags", remote, f"+{sha}:{LOST_NS}/{sha}"]), capture_output=True, env=g.env)
            if r.returncode != 0:
                fetch_fail += 1
                sc.history_events.append({"sha": sha, "author": "", "date": "", "subject": "(object not fetchable: garbage-collected, never pushed, or access denied)",
                                          "event": ev["kind"], "ref": ev["ref"], "when": ev["ts"], "actor": ev["actor"]})
                continue
        else:
            g.run("update-ref", f"{LOST_NS}/{sha}", sha, check=False)
        lost = g.run("rev-list", sha, "--not", f"--exclude={LOST_NS}/*", "--all", check=False).split()
        for l in lost:
            if l not in events:
                events[l] = ev
                lost_all.append(l)
    sc.git = g
    # lost commits are scanned from the mirror (they are not reachable from normal refs)
    sc.scan_lost(lost_all, events)
    status_msgs.append(f"{len(lost_all)} commit(s) recovered that are not reachable from any current ref")
    if fetch_fail:
        status_msgs.append(f"{fetch_fail} candidate SHA(s) could not be fetched (likely garbage-collected or inaccessible)")
        sc.notes_unverified.append(f"{fetch_fail} force-pushed/deleted-branch SHA(s) could not be fetched; their contents are unverified.")
    sc.inventory["recovery"] = status_msgs


# --------------------------------------------------------------------------
# config (suppressions) - must live OUTSIDE the scanned repository
# --------------------------------------------------------------------------

def load_config(path: Optional[str], repo_path: Optional[str]) -> dict:
    cfg = {"min_severity": "low", "fail_on": "high", "ignore": [], "ignore_paths": []}
    if not path:
        return cfg
    ap = os.path.realpath(path)
    if repo_path:
        rp = os.path.realpath(repo_path)
        if ap == rp or ap.startswith(rp + os.sep):
            die("Refusing config inside the scanned repository: suppressions must come from outside the target.")
    with open(ap) as fh:
        user = json.load(fh)
    for it in user.get("ignore", []) + user.get("ignore_paths", []):
        if not it.get("reason"):
            die("Every ignore entry needs a non-empty 'reason'.")
    cfg.update(user)
    return cfg


def apply_suppressions(findings: list[Finding], cfg: dict) -> None:
    today = dt.date.today().isoformat()
    for f in findings:
        ids = [(f.rule_id, f.fp)] + [(a["rule"], a["fingerprint"]) for a in f.aliases]   # merged findings answer to every fingerprint
        for ig in cfg.get("ignore", []):
            if any(ig.get("fingerprint") == fp and (not ig.get("rule") or ig["rule"] == rid) for rid, fp in ids):
                if ig.get("expires") and ig["expires"] < today:
                    continue
                f.suppressed = ig["reason"]
        for ip in cfg.get("ignore_paths", []):
            if f.occs and all(fnmatch.fnmatch(o.path, ip["glob"]) for o in f.occs):
                f.suppressed = ip["reason"]


# --------------------------------------------------------------------------
# reports
# --------------------------------------------------------------------------

def sev_label(s: str) -> str:
    return s.upper()


def report_order(active: list[Finding]) -> list[Finding]:
    """Severity, then newest first: the numbering shared by report.md and reproduce.md."""
    return sorted(active, key=lambda f: (SEV_ORDER[f.severity], -parse_ts(f.primary().date), CONF_ORDER[f.confidence]))


def build_report(sc: Scanner, findings: list[Finding], meta: dict) -> str:
    L: list[str] = []
    active = [f for f in findings if not f.suppressed]
    supp = [f for f in findings if f.suppressed]
    inv = sc.inventory
    L.append(f"# GitHub-Batman report: {meta['target_display']}")
    L.append("")
    L.append(f"- **Scan time:** {meta['when']}  ·  **Tool:** github-batman {VERSION}  ·  git {meta.get('git_version', '?')}")
    L.append(f"- **Authorization:** {meta['authorization']}")
    for c in meta.get("saved_clones", []):
        L.append(f"- **Clone saved:** {_md_code(c['path'])} ({'the clone that was scanned' if c['role'] == 'scanned' else 'GitHub mirror used to recover deleted commits'}"
                 + (", with the recovered commits under `refs/batman-lost/`" if c["lost_commits"] else "")
                 + "). It holds the leaked secrets in plain text: keep it private and delete it when you are done.")
    L.append("- **Safety:** discovered credentials were NOT tested against any live system; confidence is derived offline. Secret values are redacted everywhere.")
    L.append("")
    L.append("## Scope covered")
    L.append("")
    L.append(f"- Refs scanned: {inv.get('refs_total', 0)} ({inv.get('branches', 0)} branches, {inv.get('tags', 0)} tags, {inv.get('pull_refs', 0)} PR refs, {inv.get('stash', 0)} stash, {inv.get('other_refs', 0)} other); HEAD → `{inv.get('head')}`")
    L.append(f"- Reachable commits: {inv.get('reachable_commits', 0)}; commits diff-scanned in total: {sc.stats['commits_scanned']}; files scanned: {sc.stats['files_scanned']}")
    L.append(f"- Reflog entries: {inv.get('reflog_entries', 0)}; unreachable commits: {inv.get('unreachable_commits', 'n/a')}; unreachable blobs: {inv.get('unreachable_blobs', 'n/a')} ({sc.stats['blobs_scanned']} scanned)")
    for m in inv.get("recovery", []):
        L.append(f"- GitHub history recovery: {m}")
    for m in meta.get("extra_notes", []):
        L.append(f"- {m}")
    L.append("")
    sev_counts = collections.Counter(f.severity for f in active)
    L.append("## Findings")
    L.append("")
    L.append("_Ordered by severity, then recency. Fingerprints are truncated content hashes (not reversible to the secret) for tracking and external ignore rules._")
    L.append("")
    if not active:
        L.append("_No findings above the filtering thresholds._")
        L.append("")
    order = report_order(active)
    for i, f in enumerate(order, 1):
        p = f.primary()
        loc = f"`{p.path}" + (f":{p.line}`" if p.line else "`")
        refs = ", ".join(f"`{r}`" for r in f.refs) if f.refs else ("none (unreachable)" if p.source != "reachable" else "n/a")
        L.append(f"### {i}. [{sev_label(f.severity)}] {f.type}")
        L.append(f"- **Type:** {f.type} (`{f.rule_id}`, {f.category})")
        L.append(f"- **Location:** {loc} · commit `{p.sha[:12] if len(p.sha) > 12 else p.sha}` · branch/tag: {refs} · author: {p.author or 'n/a'} · date: {p.date or 'n/a'}")
        L.append(f"- **Status:** {f.status}: {f.status_detail}")
        L.append(f"- **Evidence:** `{f.evidence}`")
        L.append(f"- **Confidence:** {f.confidence.capitalize()}: {f.conf_reason}")
        L.append(f"- **Remediation:** {f.fix}")
        if f.total_occs > 1:
            others = [o for o in f.occs if o is not p][:4]
            L.append(f"- **Other occurrences ({f.total_occs - 1}):** " + "; ".join(f"`{o.path}` @ `{o.sha[:10]}` ({o.source})" for o in others) + (" …" if f.total_occs > 5 else ""))
        for n in f.notes:
            if n not in f.conf_reason:
                L.append(f"- Note: {n}")
        if p.note:
            L.append(f"- Note: {p.note}")
        if f.corroborated:
            L.append(f"- **Also found by:** {', '.join(f.corroborated)}")
        L.append(f"- Fingerprint: `{f.fp}`" + (" (also " + ", ".join(f"`{a['fingerprint']}`" for a in f.aliases) + "; suppressing any of them suppresses this finding)" if f.aliases else ""))
        L.append("")
    # recoverable history
    L.append("## Recoverable history")
    L.append("")
    gone = [f for f in active if f.rule_id.startswith("file-") and f.status == "history only"]
    if gone:
        L.append("**Sensitive files removed from HEAD but still in history:**")
        for f in gone:
            d = next((o for o in f.occs if o.op == "deleted"), f.primary())
            L.append(f"- `{f.occs[0].path}`: deleted in `{d.sha[:12]}` ({d.date}) by {d.author}")
        L.append("")
    if sc.unreachable_commits:
        L.append(f"**Unreachable commits ({len(sc.unreachable_commits)}):**")
        for c in sc.unreachable_commits[:25]:
            tag = "reflog" if c.sha in getattr(sc, "reflog_shas", set()) else "dangling"
            L.append(f"- `{c.sha}` {c.date} {c.author}: {c.subject[:80]} ({tag})")
        if len(sc.unreachable_commits) > 25:
            L.append(f"- … {len(sc.unreachable_commits) - 25} more")
        L.append("")
    if sc.history_events:
        L.append(f"**Force-pushed-over / deleted-branch commits recovered from GitHub ({len(sc.history_events)}):**")
        for e in sc.history_events[:40]:
            L.append(f"- `{e['sha']}` {e['date']} {e['author']}: {e['subject'][:80]} ({e['event']} {e['ref']} {e['when']} {('by ' + e['actor']) if e['actor'] else ''})")
        L.append("")
    if not gone and not sc.unreachable_commits and not sc.history_events:
        L.append("_No deleted sensitive files, unreachable commits or recovered rewritten history were found in what was checked._")
        L.append("")
    # domains
    rows = sc.domain_rows
    L.append("## Domains referenced in source")
    L.append("")
    if not rows:
        L.append("_No domains or subdomains were found in the scanned history._")
        L.append("")
    else:
        cnt = collections.Counter(r["verdict"] for r in rows)
        L.append(f"{len(rows)} domain(s) found across all history: " + ", ".join(f"{n} {k}" for k, n in cnt.most_common()) + ".")
        L.append("")
        if sc.domain_info.get("checked") is None:
            L.append("_DNS was not checked (use `--resolve-domains` to flag dead and dangling domains)._")
            L.append("")
        flagged = [r for r in rows if r["verdict"] in ("takeover-candidate", "dead-domain", "dead-subdomain")]
        if flagged:
            L.append("| Domain | Verdict | Detail | Where | Status |")
            L.append("|---|---|---|---|---|")
            for r in flagged[:60]:
                fs = r["first_seen"] or {}
                L.append(f"| `{r['domain']}` | {r['verdict']} | {r['detail']} | `{fs.get('path', '')}` @ `{(fs.get('commit') or '')[:12]}` | {r['status']} |")
            if len(flagged) > 60:
                L.append(f"| … {len(flagged) - 60} more (see findings.json) | | | | |")
            L.append("")
    # filtered
    L.append("## False positives filtered")
    L.append("")
    if sc.filtered:
        L.append("| Reason | Count | Example locations |")
        L.append("|---|---|---|")
        for reason, d in sorted(sc.filtered.items(), key=lambda kv: -kv[1]["count"]):
            L.append(f"| {reason} | {d['count']} | {', '.join('`' + e + '`' for e in d['examples'])} |")
    else:
        L.append("_Nothing was filtered._")
    L.append("")
    if supp:
        L.append("## Suppressed by external config")
        L.append("")
        for f in supp:
            L.append(f"- `{f.fp}` {f.type} in `{f.primary().path}`: **{f.suppressed}**")
        L.append("")
    if meta.get("tools"):
        rows, tfs = meta["tools"]
        L.append("## Other scanners")
        L.append("")
        L.append("| Scanner | Status | Scope | Findings | Only found by this scanner | Time | Note |")
        L.append("|---|---|---|---|---|---|---|")
        for r in rows:
            L.append(f"| {r['label']} {r['version']} | {r['status']} | {r['scope']} | {r['count']} | {r['new']} | {r['seconds']}s | {r['note'].replace('|', '/')[:200]} |")
        L.append("")
        # Findings github-batman did not report (code flaws, vulnerable dependencies, secrets only another tool saw) are the
        # new information: list them first and in full. Duplicates of github-batman findings are summarised, not repeated.
        own = sorted((t for t in tfs if not t["batman"]), key=lambda t: (SEV_ORDER.get(t["severity"], 9), t["tool"], t["file"], t["line"] or 0))
        dup = [t for t in tfs if t["batman"]]
        if own:
            L.append(f"**Not reported by github-batman ({len(own)}):** code flaws, vulnerable dependencies and secrets only another scanner found.")
            L.append("")
            shown = own[:80]
            for t in shown:
                where = f"{t['file']}:{t['line']}" if t["line"] else t["file"]
                tag = " · **not found by github-batman**" if t["category"] == "secret" else ""
                L.append(f"- **{t['severity'].upper()}** [{t['tool']}] {t['title']} — `{where}`" + (f" @ `{t['commit'][:10]}`" if t["commit"] else "") + tag)
                if t["evidence"]:
                    L.append(f"  - Evidence (redacted): `{t['evidence']}`")
                first = t["message"].splitlines()[0].strip() if t["message"] else ""
                if first and t["category"] != "secret" and not first.startswith(t["title"].strip()):   # title is often this line, cut
                    L.append(f"  - {first[:220]}")
                if t["cwe"]:
                    L.append(f"  - {', '.join(t['cwe'])}")
            if len(own) > len(shown):
                L.append(f"- … and {len(own) - len(shown)} more in findings.json")
            L.append("")
        if dup:
            L.append(f"**Also reported by github-batman ({len(dup)}):** the same secrets as the findings above, confirmed independently (see \"Also found by\" on each finding).")
            L.append("")
            for tool in sorted({t["tool"] for t in dup}):
                per = collections.Counter(t["batman"] for t in dup if t["tool"] == tool)
                L.append(f"- {tool}: {sum(per.values())} match(es) on {len(per)} finding(s): " + ", ".join(f"`{fp}` ×{n}" for fp, n in per.most_common()))
            L.append("")
    # summary
    L.append("## Summary")
    L.append("")
    L.append("| Severity | Count |")
    L.append("|---|---|")
    for s in SEV_NAMES:
        L.append(f"| {s.capitalize()} | {sev_counts.get(s, 0)} |")
    L.append(f"| **Total** | **{len(active)}** |")
    L.append("")
    L.append("**Top three actions:**")
    for i, a in enumerate(top_actions(active), 1):
        L.append(f"{i}. {a}")
    L.append("")
    L.append("**Not fully verified:**")
    for n in unverified(sc, meta):
        L.append(f"- {n}")
    L.append("")
    return "\n".join(L)


def top_actions(active: list[Finding]) -> list[str]:
    secrets = [f for f in active if f.category == "secret"]
    types = collections.Counter(f.type for f in secrets)
    acts: list[str] = []
    if secrets:
        ts = ", ".join(f"{t} ×{n}" for t, n in types.most_common(5))
        acts.append(f"**Rotate/revoke every credential found now** ({ts}). Treat all as compromised regardless of status: history-only and unreachable secrets stay readable in clones, forks and GitHub's object store. Then review provider audit logs since the exposure date.")
    else:
        acts.append("No credentials were confirmed. Review the lower-confidence findings and filtered items to make sure nothing real was dismissed.")
    cur = [f for f in secrets if f.status == "current tree"]
    hist = [f for f in secrets if f.status != "current tree"]
    if cur or hist:
        parts = []
        if cur:
            parts.append(f"remove the {len(cur)} secret(s) still in the current tree and load them from env/secrets manager")
        if hist:
            parts.append(f"purge the {len(hist)} history/unreachable secret(s) with `git filter-repo --replace-text` (or BFG), force-push all refs, have collaborators re-clone, and ask GitHub Support to purge cached views, PR refs and orphaned commits")
        acts.append("**Clean the repository:** " + "; ".join(parts) + ".")
    else:
        acts.append("**Keep history clean:** nothing needs purging based on this scan; re-scan after any history rewrite.")
    acts.append("**Prevent recurrence:** enable GitHub secret scanning + push protection, add a pre-commit/CI secret scan (gitleaks or this tool with `--fail-on high`), and add `.env`, `*.pem`, `*.key`, `*.tfstate` to `.gitignore`.")
    return acts


def unverified(sc: Scanner, meta: dict) -> list[str]:
    n = [
        "Credential liveness: by design nothing was tested against live services, so a finding may already be revoked, or a 'low' one may be real.",
        "Detection is pattern + entropy based; custom or obfuscated secret formats, secrets split across lines, and encrypted/compressed archives can be missed.",
        "Out of scope for a git scan: GitHub issues/PR comments, wikis (`.wiki.git`), Actions logs, release assets, forks and third-party clones or caches.",
    ]
    inv = sc.inventory
    if inv.get("shallow"):
        n.append("The repository is a SHALLOW clone: older history is missing, so deeper exposures cannot be seen.")
    if inv.get("has_submodules"):
        n.append("Submodules exist and were not scanned (each is its own repository).")
    if inv.get("has_lfs"):
        n.append("Git LFS is in use; LFS object contents were not scanned.")
    if sc.stats["binary_diffs"]:
        n.append(f"{sc.stats['binary_diffs']} binary file change(s) were skipped (secrets inside binaries/archives are not detected).")
    if sc.stats["truncated_lines"]:
        n.append(f"{sc.stats['truncated_lines']} very long line(s) (minified/bundled) were truncated at {MAX_LINE} characters.")
    if not meta.get("recovery_ran"):
        n.append("Force-pushed-over and deleted-branch commits on GitHub were NOT checked (no GitHub remote, recovery disabled, or no token/network). Re-run with a token to cover them.")
    else:
        n.append("GitHub rewrite history is limited to what the Activity/Events APIs recorded (Events ≈ 90 days); garbage-collected commits and never-pushed local commits are unrecoverable.")
    if meta.get("remote_clone"):
        n.append("Because the target was cloned from a remote, local-only unreachable objects (reflog, dangling blobs) of the owner's machine could not be inspected; run against a local clone for that.")
    if sc.domain_rows:
        if sc.domain_info.get("checked") is None:
            n.append(f"{len(sc.domain_rows)} domain(s) were extracted from the source but not checked in DNS (enable --resolve-domains).")
        else:
            n.append("Domain status comes from DNS only: a name that resolves may still serve nothing, a 'dead' result can be a temporary resolver problem or split-horizon (internal-only) DNS, and registration/ownership was not checked.")
    if meta.get("tools"):
        for r in meta["tools"][0]:
            if r["status"] != "ok":
                n.append(f"Scanner {r['label']}: {r['status']} - {r['note']}")
            elif r["scope"] == "tree":
                n.append(f"{r['label']} analysed only the CURRENT tree (HEAD), not history; vulnerabilities present only in older commits are not covered by it.")
        if any(r["name"] == "trufflehog" and r["status"] == "ok" for r in meta["tools"][0]):
            n.append("TruffleHog ran with verification disabled (no live credential checks), so none of its findings is confirmed valid or revoked.")
    n.extend(sc.notes_unverified)
    return n


def build_deleted_commits(sc: Scanner, findings: list[Finding]) -> list[dict]:
    """One row per commit that no ref reaches: reflog-only, dangling, force-pushed-over, deleted-branch, or an unfetchable SHA."""
    by_key = {(f.rule_id, f.fp): f for f in findings}
    rows: dict[str, dict] = {}
    event_label = {"force_push": "force-push", "branch_deletion": "deleted branch", "push-before": "overwritten push", "user-supplied SHA": "supplied SHA", "lost": "lost"}

    def row(sha: str, author: str, date: str, subject: str) -> dict:
        r = rows.get(sha)
        if r is None:
            d = sc.deleted_details.get(sha, {})
            hits = [{"fingerprint": by_key[k].fp, "rule": by_key[k].rule_id, "type": by_key[k].type, "severity": by_key[k].severity}
                    for k in sorted(sc.commit_hits.get(sha, ())) if k in by_key and not by_key[k].suppressed]
            r = rows[sha] = {"sha": sha, "short": sha[:12], "sources": [], "author": author, "author_email": d.get("author_email", ""), "date": date,
                             "committer": d.get("committer", ""), "commit_date": d.get("commit_date", ""), "parents": d.get("parents", []),
                             "subject": subject, "body": d.get("body", ""), "files": d.get("files", []), "files_total": d.get("files_total", 0),
                             "event": "", "ref": "", "when": "", "actor": "", "reflog": sc.reflog_info.get(sha, []), "findings": hits, "restore": ""}
        return r

    for c in sc.unreachable_commits:
        r = row(c.sha, c.author, c.date, c.subject)
        r["sources"].append("reflog" if c.sha in getattr(sc, "reflog_shas", set()) else "dangling")
        r["restore"] = f"git branch recovered-{c.sha[:8]} {c.sha}"
    for e in sc.history_events:
        r = row(e["sha"], e["author"], e["date"], e["subject"])
        unfetch = e["subject"].startswith("(object not fetchable")
        lab = "unfetchable" if unfetch else event_label.get(e["event"], e["event"])
        if lab not in r["sources"]:
            r["sources"].append(lab)
        r["event"], r["ref"], r["when"], r["actor"] = e["event"], e["ref"], e["when"], e["actor"]
        if not unfetch and not r["restore"]:
            r["restore"] = f"git fetch origin {e['sha']} && git branch recovered-{e['sha'][:8]} FETCH_HEAD"
    ok = sorted((r for r in rows.values() if "unfetchable" not in r["sources"]), key=lambda r: r["date"] or "", reverse=True)
    return ok + [r for r in rows.values() if "unfetchable" in r["sources"]]


# --------------------------------------------------------------------------
# steps to reproduce (reproduce.md and findings.json "reproduce")
# --------------------------------------------------------------------------
# Commands only read the repository and quote every value taken from it (paths, hashes, names). Only the "show" step
# prints a secret; the checks print hashes, file names and counts. Secrets are located again by the prefix, suffix and
# length that the redacted evidence already shows, never by the value itself.

def _md_code(s: str) -> str:
    """Inline Markdown code that survives backticks in untrusted text (paths, evidence, subjects)."""
    s = str(s).replace("\n", " ")
    tick = "`" * (max((len(m) for m in re.findall(r"`+", s)), default=0) + 1)
    pad = " " if s.startswith("`") or s.endswith("`") else ""
    return f"{tick}{pad}{s}{pad}{tick}"


def _md_block(cmd: str) -> list[str]:
    fence = "`" * max(3, max((len(m) for m in re.findall(r"`+", cmd)), default=0) + 1)
    return [fence + "sh", *cmd.split("\n"), fence]


def _gh_url(gh: str, *parts: str) -> str:
    owner, name = gh.split("/", 1)
    return "https://github.com/" + "/".join(urllib.parse.quote(x, safe="") for x in (owner, name)) + "".join(parts)


def finding_steps(f: Finding, gh: str, have_lost: bool = False) -> list[dict]:
    """Manual steps that show a finding exists and why it has its status: [{title, cmd?, url?, expect?}].
    have_lost: the steps run in a saved clone that already holds the commits recovered from GitHub."""
    q = shlex.quote
    p = f.primary()
    sha, path, line = p.sha, p.path, p.line
    blob = path.startswith("(")            # unreachable blob: no path, `sha` is the blob id
    rx = shape_regex(f.shape) if f.shape else ""
    paths = sorted({o.path for o in f.occs if o.path and not o.path.startswith("(")})[:10]
    val = (f"a {f.shape['length']}-character value starting \"{f.shape['prefix']}\" and ending \"{f.shape['suffix']}\""
           if f.shape else "the value shown (redacted) under Evidence in the report")
    S: list[dict] = []

    def add(title: str, cmd: str = "", expect: str = "", url: str = "") -> None:
        S.append({k: v for k, v in (("title", title), ("cmd", cmd), ("url", url), ("expect", expect)) if v})

    if p.source == "github-lost" and have_lost:
        add("Check that the saved clone holds the commit: the scan fetched it from GitHub, where no branch or tag points to it any more",
            f"git cat-file -t {sha}", f"commit (the scan stored it as {LOST_NS}/{sha})")
    elif p.source == "github-lost":
        add("Fetch the commit from GitHub: no branch or tag points to it any more", f"git fetch origin {sha}",
            "the fetch succeeds. If it fails ('not our ref', 'unadvertised object'), GitHub has garbage-collected the commit")
    deleted = None
    if f.rule_id.startswith("file-"):
        deleted = next((o for o in f.occs if o.op == "deleted"), None) if f.status == "history only" else None
        what = f.notes[0] if f.notes else "the file's contents"
        if deleted:
            add("Show the file as it was just before it was deleted (prints its contents)", f"git show {q(deleted.sha + '^:' + deleted.path)}", what)
        else:
            add("Show the file (prints its contents)", f"git show {q(sha + ':' + path)}", what)
        add("List every commit that added, changed or deleted the file", f"git log --all --reflog --format='%H %ad %an  %s' --date=iso -- {q(path)}",
            "the commits in the report, including the one that " + ("deleted it" if deleted else "added it"))
        add("Check the current code", f"git ls-tree HEAD -- {q(path)}",
            "one line: the file is in the current code" if f.status == "current tree" else
            "no output: the file is gone from the current code, but the commits above still hold it")
    else:
        src = f"git cat-file -p {sha}" if blob else f"git show {q(sha + ':' + path)}"
        if rx:
            add("Show the line where it was found (prints the secret)", f"{src} | grep -n -o -E -e {q('.{0,40}' + rx + '.{0,20}')}",
                (f"line {line} shows " if line else "a line shows ") + val)
        elif line:
            add("Show the line where it was found (prints the secret)", f"{src} | sed -n {int(line)}p | cut -c1-400",
                f"line {line} matches the redacted evidence in the report")
        else:   # file-wide findings such as a list of e-mail addresses
            add("Show the file (prints what was found)", f"{src} | head -n 200", "the content described under Evidence in the report")
        if not blob:
            add("Show the commit: author, date, message and changed files", f"git show --stat --format=fuller {sha}",
                "the author, date and commit message given in the report")
        if rx and paths:
            chk = f"git grep -c -E -e {q(rx)} HEAD -- " + " ".join(q(x) for x in paths)
            if f.status == "current tree":
                add("Check that it is still in the current code (prints file names and counts, not the secret)", chk,
                    "at least one line such as HEAD:<file>:1")
            else:
                add("Check that it is gone from the current code (prints file names and counts, not the secret)", chk,
                    "no output: it was removed from the current code, but history still holds it")
            hidden = {o.source for o in f.occs} & ({"unreachable", "dangling-blob"} | (set() if have_lost else {"github-lost"}))
            add("List every commit that added or removed it (prints hashes, not the secret)",
                f"git log --all --reflog --format='%H %ad %an  %s' --date=iso {q('-G' + rx)} -- " + " ".join(q(x) for x in paths),
                "the commits under Location and Other occurrences in the report" + (
                    " that a branch, tag or reflog still reaches; commits kept only by GitHub or as dangling objects cannot be listed this way" if hidden else ""))
        elif f.status == "current tree" and line and not blob:
            add("Look at the same place in the current code (the line may have moved)", f"git show {q('HEAD:' + path)} | sed -n {int(line)}p | cut -c1-400",
                "the same value as in the commit above")
    ref_sha = deleted.sha if deleted else sha
    if p.source == "reachable":
        add("List the branches, tags and pull-request refs that contain the commit", f"git for-each-ref --contains {ref_sha} --format='%(refname)' | head -n 50",
            "the refs listed under Location in the report")
    elif p.source == "reflog":
        add("Show the reflog entry that still points to it", f"git reflog --all --format='%H %gd %gs' | grep -F -e {sha}", "at least one reflog entry")
        add("Confirm that no branch or tag contains it", f"git for-each-ref --contains {sha}", "no output: only the reflog keeps it")
    elif p.source == "unreachable":
        add("Confirm that no branch or tag contains it", f"git for-each-ref --contains {sha}", "no output: it can only be reached by its hash")
    elif p.source == "github-lost":
        add("Confirm that no branch or tag contains it", f"git for-each-ref --contains {sha} --format='%(refname)' | grep -v '^{LOST_NS}/'",
            f"no output: it can only be reached by its hash ({LOST_NS}/ holds only what the scan fetched)")
    elif p.source == "dangling-blob":
        add("Confirm that git sees it as an unreachable object", f"git fsck --unreachable --no-reflogs 2>/dev/null | grep -F -e {sha}", f"unreachable blob {sha}")
    if gh and not blob and p.source in ("reachable", "github-lost"):
        add("Open the commit on GitHub (force-pushed commits stay visible there until GitHub garbage-collects them)", url=_gh_url(gh, "/commit/", sha))
        if not deleted:
            add("Open the file at that commit on GitHub", url=_gh_url(gh, "/blob/", sha, "/", urllib.parse.quote(path)) + (f"#L{int(line)}" if line else ""))
    return S


def saved_scanned_clone(meta: dict) -> Optional[dict]:
    """The --save-clone copy of a remote target, if the scan kept one."""
    return next((c for c in meta.get("saved_clones", []) if c["role"] == "scanned"), None) if meta.get("remote_clone") else None


def repro_setup(meta: dict) -> list[dict]:
    q = shlex.quote
    kept = saved_scanned_clone(meta)
    if kept:
        d = (meta.get("label") or "repo") + ".git"
        return [{"title": "Go to the mirror clone the scan saved (--save-clone): it has every ref the scan saw"
                          + (f", plus the force-pushed commits it fetched from GitHub under {LOST_NS}/" if kept["lost_commits"] else "")
                          + ". A mirror has no working tree, so nothing from the repository runs. If you have deleted it, make a new one instead: "
                          + _md_code(f"git clone --mirror {q(meta['target_display'])} {q(d)}"),
                 "cmd": f"cd {q(kept['path'])}"}]
    if meta.get("remote_clone"):
        d = (meta.get("label") or "repo") + ".git"
        return [{"title": "Make a mirror clone: every branch, tag and pull-request ref, as the scan saw them. A mirror has no working tree, "
                          "so nothing from the repository runs. For a private repository let git authenticate as usual "
                          "(for example `gh auth setup-git`); never put a token in the URL.",
                 "cmd": f"git clone --mirror {q(meta['target_display'])} {q(d)}\ncd {q(d)}"}]
    rec = next((c["path"] for c in meta.get("saved_clones", []) if c["lost_commits"]), "")
    return [{"title": "Work in the clone that was scanned: reflog entries and dangling objects exist only there. Every command only reads."
                      + (f" The force-pushed commits the scan fetched from GitHub are in the saved mirror {_md_code(rec)} under {LOST_NS}/." if rec else ""),
             "cmd": f"cd {q(os.path.abspath(meta['target_display']))}"}]


DNS_EXPECT = {
    "takeover-candidate": "status: NXDOMAIN, with a CNAME in the answer: the name points to a hosting resource that no longer exists",
    "dead-domain": "status: NXDOMAIN: the domain does not exist. Check its registration with a registrar or whois before acting",
    "dead-subdomain": "status: NXDOMAIN for this name (or a CNAME to a name with no address), while the parent domain answers NOERROR",
    "no-address": "status: NOERROR and an empty answer for both A and AAAA",
}


def build_repro(sc: Scanner, findings: list[Finding], meta: dict) -> tuple[str, dict, list]:
    """-> (reproduce.md text, {fingerprint: steps} for every finding, setup steps)."""
    q = shlex.quote
    gh = meta.get("github", "")
    kept = saved_scanned_clone(meta)
    have_lost = bool(kept and kept["lost_commits"])
    steps = {f.fp: finding_steps(f, gh, have_lost) for f in findings}
    setup = repro_setup(meta)
    active = report_order([f for f in findings if not f.suppressed])
    L = [f"# Steps to reproduce: {meta['target_display']}", "",
         f"- **Scan:** {meta['when']} · github-batman {VERSION} · numbers and fingerprints match `report.md` and `findings.json`.",
         "- **The \"show\" commands print secrets in full.** Run them on your own machine, not on a shared screen, and do not paste their "
         "output into tickets or chats: quote the redacted evidence from `report.md` instead. Every other command prints hashes, names and counts.",
         "- **Never test a credential** (logging in, calling an API) to confirm it: that is an access to someone else's system. Rotate it, or report it to its owner.",
         "- Every command only reads the repository. *Expected* says what you see when the finding is real.", "",
         "## 1. Get the repository", ""]
    for s in setup:
        L += [s["title"], "", *_md_block(s["cmd"]), ""]
    L += ["## 2. Findings", ""]
    if not active:
        L += ["_No active findings._", ""]
    for i, f in enumerate(active, 1):
        p = f.primary()
        L += [f"### {i}. [{sev_label(f.severity)}] {f.type} · {_md_code(f.fp)}", "",
              f"{_md_code(p.path + (':' + str(p.line) if p.line else ''))} @ {_md_code(p.sha[:12])} · {f.status} · evidence {_md_code(f.evidence)}", ""]
        for n, s in enumerate(steps[f.fp], 1):
            L += [f"**{n}. {s['title']}**", ""]
            if s.get("cmd"):
                L += [*_md_block(s["cmd"]), ""]
            if s.get("url"):
                L += [f"<{s['url']}>", ""]
            if s.get("expect"):
                L += [f"*Expected:* {s['expect']}", ""]
    flagged = [r for r in sc.domain_rows if r["verdict"] in DNS_EXPECT]
    if flagged:
        L += ["## 3. Domains", "", "These ask your DNS resolver, as the scan did. Nothing is sent to the hosts themselves. Without `dig`, use `host <name>`.", ""]
        for r in flagged[:40]:
            name, v = r["domain"], r["verdict"]
            cmd = f"dig +noall +comments +answer {q(name)} A"
            if v == "no-address":
                cmd += f"\ndig +noall +comments +answer {q(name)} AAAA"
            if v == "dead-subdomain":
                cmd += f"\ndig +noall +comments {q(registrable(name))} SOA"
            exp = DNS_EXPECT[v] + (f" (CNAME target: {_md_code(r['cname'])})" if v == "takeover-candidate" and r.get("cname") else "")
            L += [f"### {_md_code(name)}: {v}", "", "**1. Ask DNS for the name**", "", *_md_block(cmd), "", f"*Expected:* {exp}", ""]
            fs = r.get("first_seen") or {}
            if fs.get("commit") and fs.get("path") and not str(fs["path"]).startswith("("):
                L += ["**2. Show where the code mentions it**", "",
                      *_md_block(f"git show {q(fs['commit'] + ':' + fs['path'])} | grep -n -F -e {q(name)} | cut -c1-300"), ""]
        if len(flagged) > 40:
            L += [f"_{len(flagged) - 40} more in findings.json (domains)._", ""]
    rows = sorted(build_deleted_commits(sc, findings), key=lambda r: not r["findings"])
    if rows:
        L += [f"## 4. Deleted commits ({len(rows)})", "", "Commits that no branch or tag reaches. Those with findings come first.", ""]
        for r in rows[:60]:
            L += [f"{_md_code(r['sha'])} · {', '.join(r['sources'])} · {r['date'] or 'n/a'} · {_md_code((r['subject'] or '')[:80])}"
                  + (f" · **{len(r['findings'])} finding(s)**" if r["findings"] else ""), ""]
            if "unfetchable" in r["sources"]:
                L += ["GitHub reported this commit but it can no longer be fetched.", ""]
                continue
            local = have_lost or any(s in ("reflog", "dangling") for s in r["sources"])
            L += [*_md_block(f"git show --stat --format=fuller {r['sha']}" if local else
                             f"git fetch origin {r['sha']}\ngit show --stat --format=fuller FETCH_HEAD"), ""]
        if len(rows) > 60:
            L += [f"_{len(rows) - 60} more in findings.json (deleted_commits)._", ""]
    tools = meta.get("tools")
    own = [t for t in (tools[1] if tools else []) if not t["batman"]]
    if own:
        L += [f"## 5. Other scanners' findings ({len(own)})", "",
              "Read each flagged line yourself. Semgrep, Trivy and CodeQL read the current code (HEAD); history scanners name the commit.", ""]
        for t in sorted(own, key=lambda t: (SEV_ORDER.get(t["severity"], 9), t["tool"], t["file"]))[:100]:
            ln = int(t["line"]) if str(t.get("line") or "").isdigit() else 0
            spec = (t["commit"] or "HEAD") + ":" + t["file"]
            L += [f"**[{t['severity'].upper()}] {t['tool']}:** {_md_code(t['title'][:140])} in {_md_code(t['file'] + (f':{ln}' if ln else ''))}", ""]
            if ln and t["file"]:
                L += [*_md_block(f"git show {q(spec)} | sed -n {max(1, ln - 2)},{ln + 2}p | cut -c1-300"), ""]
        if len(own) > 100:
            L += [f"_{len(own) - 100} more in findings.json (tool_findings)._", ""]
    return "\n".join(L), steps, setup


def to_json(sc: Scanner, findings: list[Finding], meta: dict) -> dict:
    deleted = build_deleted_commits(sc, findings)
    dom_rows = sc.domain_rows
    dom_counts = collections.Counter(r["verdict"] for r in dom_rows)
    return {
        "tool": f"github-batman {VERSION}", "target": meta["target_display"], "when": meta["when"], "authorization": meta["authorization"],
        "saved_clones": meta.get("saved_clones", []),
        "inventory": {k: v for k, v in sc.inventory.items()},
        "stats": dict(sc.stats),
        "findings": [{
            "fingerprint": f.fp, "rule": f.rule_id, "type": f.type, "category": f.category, "severity": f.severity, "confidence": f.confidence,
            "confidence_reason": f.conf_reason, "status": f.status, "status_detail": f.status_detail, "evidence": f.evidence, "remediation": f.fix, "also_found_by": f.corroborated,
            "refs": f.refs, "suppressed": f.suppressed, "occurrence_count": f.total_occs, "also_fingerprints": f.aliases,
            "reproduce": (meta.get("repro") or {}).get(f.fp, []),
            "occurrences": [{"path": o.path, "line": o.line, "commit": o.sha, "author": o.author, "date": o.date, "source": o.source, "op": o.op} for o in f.occs],
        } for f in findings],
        "filtered": {k: v for k, v in sc.filtered.items()},
        "unreachable_commits": [vars(c) for c in sc.unreachable_commits],
        "recovered_rewritten_history": sc.history_events,
        "deleted_commits": deleted,
        "domains": dom_rows,
        "domains_meta": {"checked": sc.domain_info.get("checked") is not None, "resolver": sc.domain_info.get("resolver", ""),
                         "checked_count": sc.domain_info.get("checked", 0), "seconds": sc.domain_info.get("seconds", 0),
                         "skipped": dict(sc.domain_info.get("skipped", {})), "truncated": bool(sc.domain_info.get("truncated")),
                         "over_limit": sc.domain_info.get("over_limit", 0)},
        "unverified": unverified(sc, meta),
        "summary": {"total": sum(1 for f in findings if not f.suppressed),
                    "by_severity": dict(collections.Counter(f.severity for f in findings if not f.suppressed)),
                    "by_status": dict(collections.Counter(f.status for f in findings if not f.suppressed)),
                    "deleted_commits": len(deleted),
                    "tool_findings": {"total": len(meta["tools"][1]) if meta.get("tools") else 0,
                                      "by_severity": dict(collections.Counter(t["severity"] for t in meta["tools"][1])) if meta.get("tools") else {},
                                      "only_found_by_tool": sum(1 for t in meta["tools"][1] if t["new"]) if meta.get("tools") else 0},
                    "domains": {"total": len(dom_rows), "dead": sum(dom_counts[k] for k in ("dead-domain", "dead-subdomain", "takeover-candidate")),
                                "takeover_candidates": dom_counts["takeover-candidate"], "alive": dom_counts["alive"],
                                "unknown": dom_counts["unknown"], "unchecked": dom_counts["unchecked"], "internal": dom_counts["internal"]}},
        "top_actions": top_actions([f for f in findings if not f.suppressed]),
        "recovery_ran": bool(meta.get("recovery_ran")),
        "tools": meta["tools"][0] if meta.get("tools") else [],
        "tool_findings": meta["tools"][1] if meta.get("tools") else [],
        "reproduce": {"setup": meta.get("repro_setup") or [], "file": "reproduce.md"},
    }


def to_sarif(findings: list[Finding], tool_findings: Optional[list] = None) -> dict:
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules = {}
    results = []
    for f in findings:
        if f.suppressed:
            continue
        rules[f.rule_id] = {"id": f.rule_id, "name": f.type, "shortDescription": {"text": f.type}, "help": {"text": f.fix}}
        p = f.primary()
        results.append({
            "ruleId": f.rule_id, "level": level[f.severity],
            "message": {"text": f"{f.type} ({f.status}); evidence: {f.evidence}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": p.path}, "region": {"startLine": max(p.line, 1)}}}],
            "partialFingerprints": {"batmanFingerprint/v1": f.fp},
            "properties": {"confidence": f.confidence, "status": f.status, "commit": p.sha},
        })
    runs = [{"tool": {"driver": {"name": "github-batman", "version": VERSION, "rules": list(rules.values())}}, "results": results}]
    by_tool: dict[str, list] = {}
    for t in tool_findings or []:
        by_tool.setdefault(t["tool"], []).append(t)
    for name, items in by_tool.items():
        trules, tres = {}, []
        for t in items:
            trules[t["rule"]] = {"id": t["rule"], "name": t["title"][:100], "shortDescription": {"text": t["title"][:200]}}
            tres.append({"ruleId": t["rule"], "level": level[t["severity"]],
                         "message": {"text": (t["message"] or t["title"]) + (f"; evidence: {t['evidence']}" if t["evidence"] else "")},
                         "locations": [{"physicalLocation": {"artifactLocation": {"uri": t["file"] or "unknown"}, "region": {"startLine": max(t["line"], 1)}}}],
                         "partialFingerprints": {"batmanToolFinding/v1": t["id"]},
                         "properties": {"scope": t["scope"], "commit": t["commit"], "category": t["category"], "alsoFoundByBatman": bool(t["batman"])}})
        runs.append({"tool": {"driver": {"name": name, "rules": list(trules.values())}}, "results": tres,
                     "properties": {"importedByGithubBatman": True}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": runs}


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def die(msg: str) -> "NoReturn":  # type: ignore[name-defined]
    print(scrub(msg), file=sys.stderr)
    raise SystemExit(2)


def prepare_save_dir(path: str, local_repo: Optional[str]) -> str:
    """Check and create the --save-clone folder. It may not lie inside a scanned local repository, which is never modified."""
    d = os.path.abspath(os.path.expanduser(path))
    if local_repo:
        repo = os.path.realpath(local_repo)
        if os.path.commonpath([os.path.realpath(d), repo]) == repo:
            die(f"--save-clone: {d} is inside the scanned repository, which is never modified. Choose a folder outside it")
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
    except OSError as e:
        die(f"--save-clone: cannot create {d}: {e.strerror}")
    if not os.path.isdir(d) or not os.access(d, os.W_OK | os.X_OK):
        die(f"--save-clone: {d} is not a folder you can write to")
    return d


def new_clone_dir(save_dir: str, stem: str) -> str:
    """Create an empty private folder <stem>.git in save_dir for a clone; never reuses an existing one (a timestamp is added instead)."""
    stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", stem).strip("._-") or "repo"
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    for n in [stem, f"{stem}-{stamp}"] + [f"{stem}-{stamp}-{i}" for i in range(2, 100)]:
        p = os.path.join(save_dir, n + ".git")
        try:
            os.mkdir(p, 0o700)
            return p
        except FileExistsError:
            continue
    die(f"--save-clone: could not find a free folder name for {stem}.git in {save_dir}")


def parse_target(t: str):
    if os.path.isdir(t):
        return "local", os.path.abspath(t), None
    m = re.search(r"github\.com[/:]([^/\s]+)/([^/\s#?]+)", t)
    if m:
        o, r = m.group(1), re.sub(r"\.git$", "", m.group(2))
        return "remote", f"https://github.com/{o}/{r}.git", (o, r)
    m = re.fullmatch(r"([A-Za-z0-9_.\-]+)/([A-Za-z0-9_.\-]+)", t)
    if m and not os.path.exists(t):
        return "remote", f"https://github.com/{m.group(1)}/{m.group(2)}.git", (m.group(1), m.group(2))
    if "://" in t or t.startswith("git@"):
        return "remote", t, None
    die(f"Cannot interpret target: {t}")


def strip_userinfo(url: str) -> str:
    try:
        u = urllib.parse.urlsplit(url)
        if u.username or u.password:
            return urllib.parse.urlunsplit((u.scheme, u.hostname + (f":{u.port}" if u.port else ""), u.path, u.query, u.fragment))
    except Exception:
        pass
    return url


def list_rules() -> None:
    print(f"{'ID':28} {'SEV':9} {'CONF':7} TYPE")
    for r in RULES:
        print(f"{r.id:28} {r.severity:9} {r.confidence:7} {r.type}")
    for rid, type_, sev, conf, *_ in FILE_RULES:
        print(f"{rid:28} {sev:9} {conf:7} {type_} (by file name)")
    print(f"{'pii-email-list':28} {'medium':9} {'low':7} PII: list of e-mail addresses (aggregate)")


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Scan a Git repository's full history for leaked secrets, sensitive data and recoverable history.",
                                 epilog="Authorised use only: repositories you own or have written permission to audit.")
    ap.add_argument("target", nargs="?", help="GitHub URL | owner/name | git URL | local clone path")
    ap.add_argument("--authorized-by", help="Short statement of ownership/permission recorded at the top of the report")
    ap.add_argument("--out", help="Output directory (default ./batman-report-<name>-<timestamp>)")
    ap.add_argument("--format", default="md,json,repro",
                    help="Comma list of md,json,sarif,repro (default md,json,repro). repro = reproduce.md, manual steps to verify each finding")
    ap.add_argument("--stdout", action="store_true", help="Also print the Markdown report to stdout")
    ap.add_argument("--config", help="JSON config with suppressions/thresholds; must be OUTSIDE the scanned repo")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "never"], help="Exit 1 if an active finding reaches this severity (default high)")
    ap.add_argument("--min-severity", choices=SEV_NAMES, help="Hide findings below this severity")
    ap.add_argument("--no-recover", action="store_true", help="Do not query GitHub for force-pushed/deleted-branch commits")
    ap.add_argument("--recover-remote", help="Remote URL to fetch lost commits from (default: the GitHub origin)")
    ap.add_argument("--github-repo", help="owner/name to query the GitHub API for (when the remote is a mirror/enterprise host)")
    ap.add_argument("--lost-sha", action="append", default=[], help="Extra commit SHA to recover and scan (e.g. from GH Archive). Repeatable")
    ap.add_argument("--use-gh-auth", action="store_true", help="Use `gh auth token` if GITHUB_TOKEN/GH_TOKEN are unset")
    ap.add_argument("--no-fsck", action="store_true", help="Skip unreachable-object enumeration")
    ap.add_argument("--no-entropy", action="store_true", help="Disable the generic high-entropy-string rule")
    ap.add_argument("--max-commits", type=int, help="Limit history depth (not recommended)")
    ap.add_argument("--skip-path", dest="skip_paths", action="append", default=[], help="fnmatch glob of paths to skip entirely (reported as a gap)")
    ap.add_argument("--resolve-domains", action="store_true",
                    help="Resolve the public domains/subdomains found in source via DNS to flag dead and dangling ones (sends DNS queries only; no HTTP, nothing is contacted at those hosts)")
    ap.add_argument("--max-domains", type=int, default=300, help="Resolve at most N domains (default 300)")
    ap.add_argument("--dns-fixture", help=argparse.SUPPRESS)
    ap.add_argument("--tools", help="Run external scanners and merge their findings: comma list of gitleaks,trufflehog,semgrep,trivy,codeql,ggshield, or `all` "
                                    "(= gitleaks,trufflehog,semgrep,trivy; codeql and ggshield only when named). Not-installed tools are reported, never fatal")
    ap.add_argument("--with-gitleaks", action="store_true", help="Alias for --tools gitleaks")
    ap.add_argument("--tools-list", action="store_true", help="Show which external scanners are installed and exit")
    ap.add_argument("--allow-third-party-upload", action="store_true",
                    help="Allow ggshield: it uploads scanned content to GitGuardian's API, which also validates secrets server-side (needs GITGUARDIAN_API_KEY)")
    ap.add_argument("--tool-timeout", type=int, default=900, help="Seconds each external scanner may run (default 900)")
    ap.add_argument("--semgrep-config", help="Comma list of Semgrep registry rulesets (default p/security-audit,p/owasp-top-ten,p/secrets)")
    ap.add_argument("--import-sarif", action="append", default=[], metavar="FILE", help="Merge findings from a SARIF file produced elsewhere (e.g. a CodeQL or GitGuardian run). Repeatable")
    ap.add_argument("--no-gate-tools", action="store_true", help="Do not let external-scanner findings affect the --fail-on exit code")
    ap.add_argument("--tools-fixture", help=argparse.SUPPRESS)
    ap.add_argument("--save-clone", metavar="FOLDER",
                    help="Keep the mirror clone in FOLDER (created if missing) as FOLDER/<repo>.git, with the force-pushed commits the scan fetched "
                         "(refs/batman-lost/*). An existing clone is never overwritten: a timestamp is added. It holds the secrets in plain text")
    ap.add_argument("--keep-clone", action="store_true", help="Keep the temporary folder with the mirror clone (it contains the secrets!); see --save-clone to choose where")
    ap.add_argument("--clean-temp", action="store_true", help="Delete leftover temporary clones from scans that were killed or run with --keep-clone, then exit. Never touches your repositories or report folders")
    ap.add_argument("--clean-tool-cache", action="store_true", help="Also empty the external scanners' private cache (~/.github-batman/tool-home); they will re-download rules on next use. Implies --clean-temp")
    ap.add_argument("--dry-run", action="store_true", help="With --clean-temp: only list what would be deleted")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args(argv)
    if args.list_rules:
        list_rules()
        return 0
    if args.tools_list:
        print_tools_list()
        return 0
    if args.clean_temp or args.clean_tool_cache:
        return run_cleanup(args.dry_run, args.clean_tool_cache)
    if not args.target:
        ap.error("target required")
    set_verbose(args.verbose)
    tool_names: list[str] = []
    if args.tools or args.with_gitleaks or args.import_sarif:
        bt = load_tools()
        try:
            tool_names = bt.parse_tool_list(args.tools)
            if args.with_gitleaks and "gitleaks" not in tool_names:
                tool_names.insert(0, "gitleaks")
            if "semgrep" in tool_names:
                bt.semgrep_configs({"semgrep_config": args.semgrep_config})
        except ValueError as e:
            die(str(e))
        for sp in args.import_sarif:
            if not os.path.isfile(sp):
                die(f"--import-sarif: no such file: {sp}")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(130))   # lets the finally-block delete the temp clone
    kind, loc, gh = parse_target(args.target)
    cfg = load_config(args.config, loc if kind == "local" else None)
    save_dir = prepare_save_dir(args.save_clone, loc if kind == "local" else None) if args.save_clone else None
    fail_on = args.fail_on or cfg.get("fail_on", "high")
    min_sev = args.min_severity or cfg.get("min_severity", "low")

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if not token and args.use_gh_auth and shutil.which("gh"):
        r = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True)
        token = r.stdout.strip() or None
    env = git_env(token)
    tmp = tempfile.mkdtemp(prefix="batman-")
    try:
        with open(os.path.join(tmp, ".github-batman-owner"), "w") as fh:      # lets --clean-temp / the UI tell a live scan from a leftover
            fh.write(str(os.getpid()))
    except OSError:
        pass
    rc = 0
    saved: list[dict] = []      # clones kept by --save-clone: {"path", "role", "lost_commits"}
    partial: list[str] = []     # a --save-clone folder whose clone has not finished: removed if the scan stops

    def mirror_clone(url: str, tmp_name: str, stem: str, role: str) -> tuple[str, subprocess.CompletedProcess]:
        dest = new_clone_dir(save_dir, stem) if save_dir else os.path.join(tmp, tmp_name)
        partial.append(dest)
        r = subprocess.run(Git.BASE + ["clone", "--mirror", "--quiet", url, dest], capture_output=True, env=env)
        partial.remove(dest)
        if save_dir:
            if r.returncode == 0:
                if strip_userinfo(url) != url:      # a password typed into the URL must not stay in the kept clone's config
                    Git(dest, env).run("config", "remote.origin.url", strip_userinfo(url), check=False)
                saved.append({"path": dest, "role": role, "lost_commits": False})
            else:
                shutil.rmtree(dest, ignore_errors=True)
        return dest, r

    try:
        remote_clone = False
        if kind == "remote":
            log(f"Cloning {strip_userinfo(loc)} (mirror, full history)" + (f" into {save_dir}" if save_dir else "") + "...")
            repo_dir, r = mirror_clone(loc, "repo.git", gh[1] if gh else re.sub(r"\.git$", "", os.path.basename(loc.rstrip("/"))), "scanned")
            if r.returncode != 0:
                log(scrub("Clone failed: " + r.stderr.decode("utf-8", "replace")[:300]))
                return 2
            remote_clone = True
            display = strip_userinfo(loc)
        else:
            repo_dir = loc
            display = loc
        git = Git(repo_dir, env)
        if not git.ok("rev-parse", "--git-dir"):
            log("Not a git repository: " + repo_dir)
            return 2
        sc = Scanner(git, args)
        sc.inventory_scan()
        sc.scan_reachable()
        if not remote_clone:
            sc.scan_unreachable()   # mirror clones of remotes hold no unreachable objects, so only local repos need this
        # GitHub-side recovery
        recovery_ran = False
        rem = args.recover_remote
        owner = name = None
        if not rem:
            if kind == "remote":
                rem = loc
                owner, name = gh if gh else (None, None)
            else:
                url = Git(repo_dir, env).run("config", "--get", "remote.origin.url", check=False).strip()
                m = re.search(r"github\.com[/:]([^/\s]+)/([^/\s#?]+)", url)
                if m:
                    owner, name = m.group(1), re.sub(r"\.git$", "", m.group(2))
                    rem = f"https://github.com/{owner}/{name}.git"
        else:
            m = re.search(r"github\.com[/:]([^/\s]+)/([^/\s#?]+)", rem)
            if m:
                owner, name = m.group(1), re.sub(r"\.git$", "", m.group(2))
        if args.github_repo:
            owner, name = args.github_repo.split("/", 1)
        if not args.no_recover and rem and (owner or args.lost_sha):
            mirror = repo_dir
            if not remote_clone or args.recover_remote:
                stem = name or re.sub(r"\.git$", "", os.path.basename(rem.rstrip("/")))
                mirror, r = mirror_clone(rem, "mirror.git", stem + ("-recovery" if remote_clone else ""), "recovery")
                if r.returncode != 0:
                    sc.notes_unverified.append("Could not mirror-clone the GitHub remote for history recovery: " + scrub(r.stderr.decode("utf-8", "replace")[:160]))
                    mirror = ""
            if mirror:
                if not token:
                    sc.notes_unverified.append("No GITHUB_TOKEN/GH_TOKEN: GitHub API limited to 60 requests/hour and cannot reach private repos.")
                recover_github_history(sc, mirror, owner, name, token, rem, args.lost_sha, env)
                recovery_ran = True
                for c in saved:
                    c["lost_commits"] = c["lost_commits"] or c["path"] == mirror
        sc.finalize()
        sc.finalize_domains()
        findings = list(sc.findings.values())
        apply_suppressions(findings, cfg)
        findings = [f for f in findings if SEV_ORDER[f.severity] <= SEV_ORDER[min_sev]]
        tools = None
        if tool_names or args.import_sarif:
            fx = None
            if args.tools_fixture:
                with open(args.tools_fixture, encoding="utf-8") as fh:
                    fx = json.load(fh)
            tools = load_tools().run_tools(
                tool_names, git, repo_dir, os.path.join(tmp, "tools"), list(sc.findings.values()), redact, lambda m: log(scrub(m)),
                {"allow_upload": args.allow_third_party_upload, "semgrep_config": args.semgrep_config}, args.tool_timeout, fx,
                [os.path.abspath(x) for x in args.import_sarif], lambda f, t: f.corroborated.append(t) if t not in f.corroborated else None)
        if args.skip_paths:
            sc.notes_unverified.append("Paths skipped by --skip-path: " + ", ".join(args.skip_paths))
        gv = subprocess.run(["git", "--version"], capture_output=True, text=True).stdout.strip().replace("git version ", "")
        meta = {
            "target_display": display, "when": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ"), "git_version": gv,
            "authorization": args.authorized_by or "UNCONFIRMED: no --authorized-by given. Assumption: you own this repository or have written permission to audit it. Confirm before acting on or sharing these findings.",
            "recovery_ran": recovery_ran, "remote_clone": remote_clone, "tools": tools, "extra_notes": [], "saved_clones": saved,
        }
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        label = re.sub(r"[^A-Za-z0-9_.-]+", "_", (name or os.path.basename(display.rstrip('/')) or "repo").replace(".git", ""))
        out = args.out or f"batman-report-{label}-{stamp}"
        os.makedirs(out, exist_ok=True)
        fmts = {x.strip() for x in args.format.split(",")}
        meta["label"] = label
        meta["github"] = f"{owner}/{name}" if owner and name else ""
        repro_md, meta["repro"], meta["repro_setup"] = build_repro(sc, findings, meta)
        md = build_report(sc, findings, meta)
        if "md" in fmts:
            open(os.path.join(out, "report.md"), "w").write(md)
        if "repro" in fmts:
            open(os.path.join(out, "reproduce.md"), "w").write(repro_md)
        if "json" in fmts:
            json.dump(to_json(sc, findings, meta), open(os.path.join(out, "findings.json"), "w"), indent=2)
        if "sarif" in fmts:
            json.dump(to_sarif(findings, tools[1] if tools else None), open(os.path.join(out, "findings.sarif"), "w"), indent=2)
        if args.stdout:
            print(md)
        active = [f for f in findings if not f.suppressed]
        counts = collections.Counter(f.severity for f in active)
        print(f"github-batman: {len(active)} finding(s) " + ", ".join(f"{counts.get(s, 0)} {s}" for s in SEV_NAMES) + f" · reports in {out}/")
        gate_items = [f.severity for f in active]
        if tools:
            tc = collections.Counter(t["severity"] for t in tools[1])
            ran = ", ".join(f"{r['name']} {r['count']}" if r["status"] == "ok" else f"{r['name']} {r['status']}" for r in tools[0])
            print(f"github-batman: other scanners: {ran} ({sum(tc.values())} finding(s), {sum(1 for t in tools[1] if t['new'])} only found by them)")
            if not args.no_gate_tools:
                gate_items += [t["severity"] for t in tools[1]]
        if fail_on != "never" and any(SEV_ORDER[sv] <= SEV_ORDER[fail_on] for sv in gate_items):
            rc = 1
    finally:
        for d in partial:
            shutil.rmtree(d, ignore_errors=True)
        for c in saved:
            log(f"Clone saved at {c['path']} ({'the clone that was scanned' if c['role'] == 'scanned' else 'GitHub mirror used to recover deleted commits'}). "
                "It holds the leaked secrets in plain text: keep it private and delete it when you are done")
        if save_dir and not saved and kind == "local":
            log(f"--save-clone: nothing was saved. {loc} is a local repository, scanned in place; only a GitHub mirror "
                "made to recover deleted commits is saved for a local target, and none was made")
        if args.keep_clone:
            log(f"Temporary clone kept at {tmp} (contains the leaked material: delete it when done)")
        else:
            shutil.rmtree(tmp, ignore_errors=True)
    return rc


if __name__ == "__main__":
    sys.exit(main())
