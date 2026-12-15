#!/usr/bin/env python3
"""PreToolUse(Bash): stop rm -rf on the home folder, the disk root, the parent folder or a bare wildcard."""
import re
from _common import read_event, bash_command, segments, deny, enabled, allowed_now, run_safely

NAME = "no-destructive-rm"
DANGER = re.compile(r"""^(?:/|/\*|~|~/|~/\*|\$HOME|\$HOME/|\$HOME/\*|\$\{HOME\}/?\*?|\.\.|\.\./?\*?|\*|\.|\./\*|/(?:usr|etc|bin|var|System|Users|home|opt|Library)/?)$""")


def main():
    ev = read_event()
    cmd = bash_command(ev)
    if not cmd or not enabled(NAME, ev) or allowed_now(NAME, ev):
        return
    for seg in segments(cmd):
        words = seg.split()
        while words and (words[0] in ("sudo", "command", "nohup") or "=" in words[0]):
            words = words[1:]
        if not words or words[0] not in ("rm", "/bin/rm"):
            continue
        flags = "".join(w.lstrip("-") for w in words[1:] if w.startswith("-") and not w.startswith("--")) + \
            " ".join(w for w in words[1:] if w.startswith("--"))
        recursive = "r" in flags.lower() or "recursive" in flags
        if not recursive:
            continue
        for target in (w for w in words[1:] if not w.startswith("-")):
            if DANGER.match(target.rstrip()):
                deny(NAME, f"`{seg}` would recursively delete `{target}`. "
                           "Delete the specific folder you mean (for example ./build) instead.")


if __name__ == "__main__":
    run_safely(main)
