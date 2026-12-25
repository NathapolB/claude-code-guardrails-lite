#!/usr/bin/env python3
"""PreToolUse(Bash): stop rm -rf on the home folder, the disk root, the parent folder or a bare wildcard."""
import re
from _common import (read_event, bash_command, segments_linear, shell_commands, unwrap_command, show, deny,
                     enabled, allowed_now, run_safely)

NAME = "no-destructive-rm"
DANGER = re.compile(r"""^(?:/|/\*|~|~/|~/\*|\$HOME|\$HOME/|\$HOME/\*|\$\{HOME\}/?\*?|\.\.|\.\./?\*?|\*|\.|\./\*|/(?:usr|etc|bin|var|System|Users|home|opt|Library)/?)$""")


def refuse(command, target):
    deny(NAME, f"`{command}` would recursively delete `{target}`. "
               "Delete the specific folder you mean (for example ./build) instead.")


def check_unquoted(cmd):
    """The check of version 1.0.0. It runs first, and its answer is never softened by the parser below."""
    for seg in segments_linear(cmd):
        words = seg.split()
        i = 0
        while i < len(words) and (words[i] in ("sudo", "command", "nohup") or "=" in words[i]):
            i += 1
        words = words[i:]
        if not words or words[0] not in ("rm", "/bin/rm"):
            continue
        flags = "".join(w.lstrip("-") for w in words[1:] if w.startswith("-") and not w.startswith("--")) + \
            " ".join(w for w in words[1:] if w.startswith("--"))
        recursive = "r" in flags.lower() or "recursive" in flags
        if not recursive:
            continue
        for target in (w for w in words[1:] if not w.startswith("-")):
            if DANGER.match(target.rstrip()):
                refuse(seg, target)


def is_recursive(flag):
    """-r, -R and -rf, but also --recursive and every shortened form that GNU rm accepts (--r, --rec, ...)."""
    if flag.startswith("--"):
        return len(flag) > 2 and "--recursive".startswith(flag)
    return "r" in flag.lower()


def check_parsed(cmd):
    """Quoted targets, sudo options, groups and command substitutions. This can only add blocks."""
    for stage in shell_commands(cmd):
        words = unwrap_command(stage)
        if not words or words[0] not in ("rm", "/bin/rm", "/usr/bin/rm"):
            continue
        args = words[1:]
        end = args.index("--") if "--" in args else len(args)
        flags = [w for w in args[:end] if w.startswith("-") and w != "-"]
        if not any(is_recursive(w) for w in flags):
            continue
        for target in [w for w in args[:end] if not w.startswith("-")] + args[end + 1:]:
            if DANGER.match(target):
                refuse(show(" ".join(stage))[:300], show(target))


def main():
    ev = read_event()
    cmd = bash_command(ev)
    if not cmd or not enabled(NAME, ev) or allowed_now(NAME, ev):
        return
    check_unquoted(cmd)
    check_parsed(cmd)


if __name__ == "__main__":
    run_safely(main)
