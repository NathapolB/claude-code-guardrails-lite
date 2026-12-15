"""Shared helpers for Claude Code Guardrails hooks. Python 3.8+, standard library only."""
import json
import os
import re
import sys
import time

KIT = "Claude Code Guardrails"


def read_event():
    try:
        return json.load(sys.stdin)
    except Exception:
        return {}


def project_dir(event=None):
    return os.environ.get("CLAUDE_PROJECT_DIR") or (event or {}).get("cwd") or os.getcwd()


def config(event=None):
    """Merge defaults with ~/.claude/guardrails.json and <project>/.claude/guardrails.json (project wins)."""
    cfg = {"disabled": [], "protected_paths": [], "prod_commands": [], "allow_window_minutes": 15}
    for base in (os.path.expanduser("~"), project_dir(event)):
        path = os.path.join(base, ".claude", "guardrails.json")
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            continue
        for k, v in data.items():
            if isinstance(v, list) and isinstance(cfg.get(k), list):
                cfg[k] = cfg[k] + [x for x in v if x not in cfg[k]]
            else:
                cfg[k] = v
    return cfg


def enabled(name, event=None):
    return name not in config(event).get("disabled", [])


def allowed_now(name, event=None):
    """The owner can open a short window for one guard: touch .claude/guardrails/allow-<name>."""
    path = os.path.join(project_dir(event), ".claude", "guardrails", "allow-" + name)
    try:
        age = time.time() - os.path.getmtime(path)
    except OSError:
        return False
    return age < 60 * float(config(event).get("allow_window_minutes", 15))


def deny(name, reason, how_to_allow=True):
    """Block a tool call. Exit code 2 sends the reason to Claude and cancels the call."""
    msg = f"[{KIT} · {name}] {reason}"
    if how_to_allow:
        msg += (f"\nIf the owner really wants this, they run: "
                f"mkdir -p .claude/guardrails && touch .claude/guardrails/allow-{name}  (valid for a few minutes)."
                " Ask them. Do not create that file yourself.")
    sys.stderr.write(msg + "\n")
    sys.exit(2)


def bash_command(event):
    if event.get("tool_name") != "Bash":
        return ""
    return str((event.get("tool_input") or {}).get("command") or "")


def strip_quotes(cmd):
    """Remove quoted strings so a commit message or echo text does not trigger a guard."""
    return re.sub(r"'[^']*'|\"(?:\\.|[^\"\\])*\"", "''", cmd)


def segments(cmd):
    """Split a shell line into simple commands on ; && || | and newlines."""
    return [s.strip() for s in re.split(r"\|\||&&|;|\||\n", strip_quotes(cmd)) if s.strip()]


def run_safely(main):
    """Hooks must never break the session: any bug fails open."""
    try:
        main()
    except SystemExit:
        raise
    except Exception:
        sys.exit(0)
