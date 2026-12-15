#!/usr/bin/env python3
"""PreToolUse(Bash): stop force-pushes and history rewrites on main/master (or branches listed in protected_branches)."""
import re
import subprocess
from _common import read_event, bash_command, segments, deny, enabled, allowed_now, run_safely, config, project_dir

NAME = "no-force-push-main"


def current_branch(cwd):
    try:
        return subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=cwd, capture_output=True,
                              text=True, timeout=3).stdout.strip()
    except Exception:
        return ""


def main():
    ev = read_event()
    cmd = bash_command(ev)
    if not cmd or not enabled(NAME, ev) or allowed_now(NAME, ev):
        return
    protected = set(config(ev).get("protected_branches") or ["main", "master", "production", "prod"])
    for seg in segments(cmd):
        if not re.match(r"^git\b", seg) or not re.search(r"\bpush\b", seg):
            continue
        force = re.search(r"(?:^|\s)(?:-f|--force|--force-with-lease(?:=\S+)?|--mirror)(?:\s|$)", seg) or \
            re.search(r"\s\+\S+", seg)
        if not force:
            continue
        named = re.findall(r"(?:^|[\s:+])(" + "|".join(map(re.escape, protected)) + r")(?=\s|$)", seg)
        if named or (current_branch(project_dir(ev)) in protected and not re.search(r"\spush\s+\S+\s+\S+", seg)):
            deny(NAME, f"`{seg}` force-pushes a protected branch ({', '.join(sorted(protected))}). "
                       "Push to a new branch and open a pull request instead.")


if __name__ == "__main__":
    run_safely(main)
