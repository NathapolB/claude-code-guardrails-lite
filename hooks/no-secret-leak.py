#!/usr/bin/env python3
"""PreToolUse(Bash): stop commands that print secrets into the chat log, and commits that contain secrets."""
import re
import subprocess
from _common import read_event, bash_command, segments, deny, enabled, allowed_now, run_safely, project_dir

NAME = "no-secret-leak"
READERS = r"(?:cat|less|more|head|tail|bat|nl|strings|xxd|od|base64|grep|rg|awk|sed|cp|scp|curl|type)"
SECRET_FILE = re.compile(
    r"(?:^|[\s/=])(?:\.env(?:\.[\w-]+)?|\.npmrc|\.pypirc|\.netrc|id_rsa|id_ed25519|id_ecdsa|"
    r"credentials(?:\.json)?|\.aws/credentials|service[-_]?account[\w-]*\.json|[\w-]*\.pem|[\w-]*\.p12|[\w-]*\.key)(?=\s|$)")
SAFE_ENV = re.compile(r"\.env\.(?:example|sample|template|dist)$")
ENV_DUMP = re.compile(r"^(?:printenv|env|export\s+-p|set)\s*$")
ECHO_SECRET = re.compile(r"^(?:echo|printf)\b.*\$\{?\w*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PWD|CREDENTIAL)\w*", re.I)
PATTERNS = [
    ("AWS access key", r"AKIA[0-9A-Z]{16}"),
    ("private key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY"),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{30,}"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("Stripe live key", r"\b[sr]k_live_[A-Za-z0-9]{16,}"),
    ("OpenAI/Anthropic-style key", r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{24,}"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}"),
    ("generic secret assignment", r"(?i)\b(?:api[_-]?key|secret|token|password)\s*[:=]\s*['\"][^'\"\s]{16,}['\"]"),
]


def staged_secrets(cwd):
    try:
        names = subprocess.run(["git", "diff", "--cached", "--name-only"], cwd=cwd, capture_output=True,
                               text=True, timeout=5).stdout.split()
        diff = subprocess.run(["git", "diff", "--cached", "-U0", "--no-color"], cwd=cwd, capture_output=True,
                              text=True, timeout=10).stdout
    except Exception:
        return []
    hits = [f"file `{n}`" for n in names
            if re.search(r"(?:^|/)\.env(?:\.[\w-]+)?$", n) and not SAFE_ENV.search(n)]
    added = "\n".join(l[1:] for l in diff.splitlines() if l.startswith("+") and not l.startswith("+++"))
    for label, pat in PATTERNS:
        if re.search(pat, added):
            hits.append(label)
    return hits


def main():
    ev = read_event()
    cmd = bash_command(ev)
    if not cmd or not enabled(NAME, ev) or allowed_now(NAME, ev):
        return
    for seg in segments(cmd):
        if ENV_DUMP.match(seg):
            deny(NAME, f"`{seg}` prints every environment variable, including keys, into the session log. "
                       "Check one variable without printing it: [ -n \"$MY_VAR\" ] && echo set.")
        if ECHO_SECRET.match(cmd.strip()) or ECHO_SECRET.match(seg):
            deny(NAME, "This prints a secret value. Check that it is set without printing it: "
                       "[ -n \"$MY_VAR\" ] && echo set.")
        if re.match(r"^" + READERS + r"\b", seg):
            m = SECRET_FILE.search(seg)
            if m and not SAFE_ENV.search(m.group(0).strip()):
                deny(NAME, f"`{seg}` reads a secrets file ({m.group(0).strip()}) into the session log. "
                           "Read the variable names only, for example: grep -o '^[A-Z_]*=' .env")
    s = re.sub(r"\s+", " ", cmd)
    if re.search(r"\bgit (?:-C \S+ )?commit\b", s):
        hits = staged_secrets(project_dir(ev))
        if hits:
            deny(NAME, "The staged changes contain " + ", ".join(sorted(set(hits))) +
                 ". Unstage it (git restore --staged <file>), move the value to an ignored .env, then commit.")
    if re.search(r"\bgit add\b.*(?:^|\s)\.env(?:\.[\w-]+)?(?:\s|$)", s) and not re.search(r"\.env\.(?:example|sample|template)", s):
        deny(NAME, "`git add .env` puts your secrets into git history. Add `.env` to .gitignore instead.")


if __name__ == "__main__":
    run_safely(main)
