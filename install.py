#!/usr/bin/env python3
"""Claude Code Guardrails installer. Python 3.8+, no dependencies.

  python3 install.py                 install into this project   (./.claude/)
  python3 install.py --global        install for every project   (~/.claude/)
  python3 install.py --only no-fake-done,no-secret-leak    install just some guards
  python3 install.py --uninstall [--global]                remove the guards, keep everything else
  python3 install.py --dry-run       show what would change, change nothing

It copies the hooks into <target>/.claude/hooks/guardrails/ and adds them to <target>/.claude/settings.json.
Your existing settings and hooks are kept. A backup of settings.json is written first.
"""
import argparse
import datetime
import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "hooks")
TAG = "hooks/guardrails/"
GUARDS = {
    # name: (event, matcher)
    "no-destructive-rm": ("PreToolUse", "Bash"),
    "no-force-push-main": ("PreToolUse", "Bash"),
    "no-prod-deploy": ("PreToolUse", "Bash"),
    "no-secret-leak": ("PreToolUse", "Bash"),
    "no-pipe-to-shell": ("PreToolUse", "Bash"),
    "no-db-wipe": ("PreToolUse", "Bash|.*[Ss][Qq][Ll].*|.*execute.*|.*query.*"),
    "no-verify-bypass": ("PreToolUse", "Bash"),
    "protect-files": ("PreToolUse", "Bash|Write|Edit|MultiEdit|NotebookEdit"),
    "no-test-cheating": ("PreToolUse", "Write|Edit|MultiEdit"),
    "audit-log": ("PostToolUse", "Bash|Write|Edit|MultiEdit|NotebookEdit"),
    "no-fake-done": ("Stop", None),
    "real-clock": ("UserPromptSubmit", None),
}
# A smaller edition (Lite) ships only some hook files: offer only the guards that are present.
GUARDS = {k: v for k, v in GUARDS.items() if os.path.exists(os.path.join(SRC, k + ".py"))}


def python_cmd():
    return "python3" if shutil.which("python3") else ("python" if shutil.which("python") else sys.executable)


def hook_cmd(scope, name):
    base = '"$CLAUDE_PROJECT_DIR"/.claude/' if scope == "project" else "~/.claude/"
    return f"{python_cmd()} {base}{TAG}{name}.py"


def is_ours(h):
    return TAG in str(h.get("command", ""))


def strip_ours(settings):
    hooks = settings.get("hooks") or {}
    for event in list(hooks):
        groups = []
        for g in hooks[event] or []:
            kept = [h for h in g.get("hooks", []) if not is_ours(h)]
            if kept:
                g = dict(g, hooks=kept)
                groups.append(g)
        if groups:
            hooks[event] = groups
        else:
            del hooks[event]
    if hooks:
        settings["hooks"] = hooks
    else:
        settings.pop("hooks", None)
    return settings


def add_ours(settings, scope, names):
    hooks = settings.setdefault("hooks", {})
    for name in names:
        event, matcher = GUARDS[name]
        group = {"hooks": [{"type": "command", "command": hook_cmd(scope, name), "timeout": 15}]}
        if matcher:
            group = {"matcher": matcher, **group}
        hooks.setdefault(event, []).append(group)
    return settings


def main():
    ap = argparse.ArgumentParser(description="Install Claude Code Guardrails")
    ap.add_argument("--global", dest="glob", action="store_true", help="install into ~/.claude for every project")
    ap.add_argument("--only", help="comma-separated guard names")
    ap.add_argument("--uninstall", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--target", help=argparse.SUPPRESS)
    a = ap.parse_args()

    scope = "global" if a.glob else "project"
    root = a.target or (os.path.expanduser("~") if a.glob else os.getcwd())
    claude = os.path.join(root, ".claude") if not (a.glob and not a.target) else os.path.join(root, ".claude")
    names = list(GUARDS)
    if a.only:
        names = [n.strip() for n in a.only.split(",") if n.strip()]
        bad = [n for n in names if n not in GUARDS]
        if bad:
            sys.exit(f"Unknown guard(s): {', '.join(bad)}. Choose from: {', '.join(GUARDS)}")

    settings_path = os.path.join(claude, "settings.json")
    settings = {}
    if os.path.exists(settings_path):
        try:
            with open(settings_path, encoding="utf-8") as f:
                settings = json.load(f)
        except json.JSONDecodeError as e:
            sys.exit(f"{settings_path} is not valid JSON ({e}). Fix it first; nothing was changed.")

    new = strip_ours(json.loads(json.dumps(settings)))
    if not a.uninstall:
        new = add_ours(new, scope, names)

    action = "Uninstall" if a.uninstall else "Install"
    print(f"{action} Claude Code Guardrails ({scope}) -> {claude}")
    if not a.uninstall:
        for n in names:
            print(f"  + {n:<20} {GUARDS[n][0]}" + (f"  [{GUARDS[n][1]}]" if GUARDS[n][1] else ""))
    if a.dry_run:
        print("\n--dry-run: settings.json would become:\n" + json.dumps(new, indent=2))
        return

    os.makedirs(claude, exist_ok=True)
    if os.path.exists(settings_path):
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        shutil.copy2(settings_path, f"{settings_path}.bak-{stamp}")
        print(f"  backup: settings.json.bak-{stamp}")
    dest = os.path.join(claude, "hooks", "guardrails")
    if a.uninstall:
        shutil.rmtree(dest, ignore_errors=True)
    else:
        os.makedirs(dest, exist_ok=True)
        for f in os.listdir(SRC):
            if f.endswith(".py"):
                shutil.copy2(os.path.join(SRC, f), os.path.join(dest, f))
                os.chmod(os.path.join(dest, f), 0o755)
        example = os.path.join(claude, "guardrails.json")
        if not os.path.exists(example):
            shutil.copy2(os.path.join(HERE, "guardrails.example.json"), example)
            print("  config: .claude/guardrails.json (edit to add protected paths or turn guards off)")
    tmp = settings_path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(new, f, indent=2)
        f.write("\n")
    os.replace(tmp, settings_path)
    print("Done. Restart Claude Code (or run /hooks) so it loads the new hooks."
          if not a.uninstall else "Done. Guardrails removed; your other settings are unchanged.")


if __name__ == "__main__":
    main()
