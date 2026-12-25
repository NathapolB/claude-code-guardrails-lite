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


# --- Added in 1.0.1, used by no-destructive-rm and no-pipe-to-shell only ---------------------------------

_ANY_QUOTE = re.compile(r"['\"]")
_DQUOTE_BODY = re.compile(r"(?:\\.|[^\"\\])*")


def segments_linear(cmd):
    """The same list as segments(), but the time grows with the length of the text, not with its square."""
    out = []
    copied = i = dead = 0
    while True:
        m = _ANY_QUOTE.search(cmd, i)
        if not m:
            break
        start = m.start()
        if cmd[start] == "'":
            end = cmd.find("'", start + 1)
        elif start < dead:
            end = -1  # an escaped quote inside a string that is already known to have no end
        else:
            end = _DQUOTE_BODY.match(cmd, start + 1).end()
            if cmd[end:end + 1] != '"':
                dead, end = end, -1
        if end < 0:
            i = start + 1
            continue
        out.append(cmd[copied:start])
        out.append("''")
        copied = i = end + 1
    out.append(cmd[copied:])
    return [s.strip() for s in re.split(r"\|\||&&|;|\||\n", "".join(out)) if s.strip()]


# The parser below may only add blocks to the 1.0.0 checks. It reads at most WORK_LIMIT characters in total,
# nested text included. Over that limit it returns nothing, and the 1.0.0 answer stands.
WORK_LIMIT = 400000

# Private characters keep apart what the shell expands and what is only text: '~' is a name, ~ is the home folder.
_PRIVATE = re.compile("[\ue000-\ue006]")
_IN_DQUOTE = str.maketrans({"~": "\ue000", "*": "\ue001"})
_LITERAL = str.maketrans({"~": "\ue000", "*": "\ue001", "$": "\ue002"})
SUB, SUB_FETCH, PROC, PROC_FETCH = "\ue003", "\ue004", "\ue005", "\ue006"
_SHOW = str.maketrans({"\ue000": "~", "\ue001": "*", "\ue002": "$", SUB: "$(...)", SUB_FETCH: "$(curl ...)",
                       PROC: "<(...)", PROC_FETCH: "<(curl ...)"})

_PLAIN = re.compile(r"[^ \t\r\n'\"\\$`<>()|&;#]+")
_DQUOTE_PLAIN = re.compile(r"[^\"\\$`]+")
_ANSI_BODY = re.compile(r"(?:\\.|[^'\\])*", re.S)
_BACKTICK_BODY = re.compile(r"(?:\\.|[^`\\])*", re.S)
_FETCH_AT = re.compile(r"\s*(?:curl|wget)\b")
_REDIRECT = re.compile(r"<<<|<<-|<<|<>|<&|<|>>|>&|>\||>")
_HEREDOC_MARK = re.compile(r"[ \t]*((?:'[^']*'|\"(?:\\.|[^\"\\])*\"|\\.|[^ \t\r\n'\"\\<>()|&;])+)")
_MARK_QUOTES = re.compile(r"'([^']*)'|\"((?:\\.|[^\"\\])*)\"|\\(.)")
_AFTER_GROUP = re.compile(r"[ \t]*(?:\|(?!\|)|[0-9]*[<>]|&>)")

_SHELL_PREFIXES = frozenset({
    "{", "!", "if", "then", "elif", "else", "do", "while", "until",
})


def show(word):
    """A parsed word as text for people."""
    return word.translate(_SHOW)


class Stage(list):
    """The words of one simple command. own_stdin: its input is a file or a heredoc, not the pipe."""
    own_stdin = False


class _Frame:
    """Reading state of one level: the whole text, or the inside of one $( ), <( ) or >( )."""
    __slots__ = ("body", "dquote", "buf", "in_word", "quoted", "skip", "after_pipe", "words", "at_start",
                 "own_stdin", "stages", "depth", "arith", "cases")

    def __init__(self, body=False, arith=0):
        self.body = body            # text of a heredoc with an unquoted marker
        self.dquote = body          # inside "..."; a heredoc body reads the same way
        self.buf = []
        self.in_word = self.quoted = self.skip = self.after_pipe = self.own_stdin = False
        self.words = Stage()
        self.at_start = True        # only shell keywords so far, so the next word is the command
        self.stages = []
        self.depth = 0              # open ( of this level
        self.arith = arith          # depth of the (( we are in, 0 when not in arithmetic
        self.cases = []             # depth of each open case, whose patterns end in )

    def add(self, text):
        self.buf.append(text)
        self.in_word = True
        self.after_pipe = False

    def end_word(self):
        if not self.in_word:
            return
        if self.skip:
            self.skip = False
        else:
            word = "".join(self.buf)
            if self.at_start and not self.quoted:
                if word == "case":
                    self.cases.append(self.depth)
                elif word == "esac" and self.cases:
                    self.cases.pop()
            if word not in _SHELL_PREFIXES:
                self.at_start = False
            self.words.append(word)
        self.buf = []
        self.in_word = self.quoted = False

    def end_stage(self):
        self.end_word()
        self.skip = False
        if self.words:
            self.words.own_stdin = self.own_stdin
            self.stages.append(self.words)
            self.words = Stage()
        self.at_start = True
        self.own_stdin = False

    def end_pipeline(self, found):
        self.end_stage()
        self.after_pipe = False
        if self.stages:
            found.append(self.stages)
            self.stages = []


def _read_heredocs(text, i, pending, inside_sub, todo):
    """Skip the heredoc bodies that start at i. Only a body with an unquoted marker can run commands."""
    n = len(text)
    for strip_tabs, mark, quoted in pending:
        start = i
        while True:
            if i >= n:
                body = text[start:]
                break
            end = text.find("\n", i)
            if end < 0:
                end = n
            line = text[i:end].rstrip("\r")
            if strip_tabs:
                line = line.lstrip("\t")
            if line == mark:
                body = text[start:i]
                i = min(end + 1, n)
                break
            if inside_sub and mark and line.startswith(mark + ")"):
                body = text[start:i]
                i = text.index(")", i + text[i:end].index(mark) + len(mark))
                break
            i = end + 1
        if not quoted and body:
            todo.append((body, True))
    return min(i, n)


def _parse(text, is_body, found, todo):
    """One pass over text. Pipelines go to found, text that has to be read on its own goes to todo."""
    n = len(text)
    f = _Frame(is_body)
    stack = [f]
    pending = []
    i = 0
    while i < n:
        ch = text[i]
        # $( and backticks mean the same inside and outside "...". An unclosed one runs to the end of the text.
        if ch == "$" and text.startswith("$(", i):
            f.add(SUB_FETCH if _FETCH_AT.match(text, i + 2) else SUB)
            f = _Frame(arith=1 if text.startswith("(", i + 2) else 0)
            stack.append(f)
            i += 2
            continue
        if ch == "`":
            f.add(SUB_FETCH if _FETCH_AT.match(text, i + 1) else SUB)
            end = _BACKTICK_BODY.match(text, i + 1).end()
            todo.append((re.sub(r'\\([$`\\"])' if f.dquote else r"\\([$`\\])", r"\1", text[i + 1:end]), False))
            i = end + 1 if text[end:end + 1] == "`" else n
            continue

        if f.dquote:
            m = _DQUOTE_PLAIN.match(text, i)
            if m:
                f.add(m.group().translate(_IN_DQUOTE))
                i = m.end()
            elif ch == '"' and not f.body:
                f.dquote = False
                i += 1
            elif ch == "\\" and i + 1 < n and text[i + 1] in '"\\$`\n':
                if text[i + 1] != "\n":
                    f.add(text[i + 1].translate(_LITERAL))
                i += 2
            else:
                f.add(ch)
                i += 1
            continue

        m = _PLAIN.match(text, i)
        if m:
            f.add(m.group())
            i = m.end()
        elif ch in " \t\r":
            f.end_word()
            i += 1
        elif ch == "\n":
            if f.after_pipe:
                f.end_word()
            else:
                f.end_pipeline(found)
            i += 1
            if pending:
                i = _read_heredocs(text, i, pending, len(stack) > 1, todo)
                pending = []
        elif ch == "'" or text.startswith("$'", i):
            if ch == "'":
                start = i + 1
                end = text.find("'", start)
                if end < 0:
                    end = n
            else:
                start = i + 2
                end = _ANSI_BODY.match(text, start).end()
            f.add(text[start:end].translate(_LITERAL))
            f.quoted = True
            i = end + 1
        elif ch == '"':
            f.add("")
            f.quoted = f.dquote = True
            i += 1
        elif ch == "\\":
            if text[i + 1:i + 2] != "\n":
                f.add((text[i + 1:i + 2] or ch).translate(_LITERAL))
                f.quoted = True
            i += 2
        elif ch == "$":
            if text[i + 1:i + 2] != '"':
                f.add(ch)
            i += 1
        elif ch == "#":
            if f.in_word or f.arith:
                f.add(ch)
                i += 1
            else:
                i = text.find("\n", i)
                if i < 0:
                    i = n
        elif ch in "<>" and f.arith:
            f.end_word()
            i += 1
        elif ch in "<>" and text.startswith("(", i + 1):
            f.add(PROC_FETCH if ch == "<" and _FETCH_AT.match(text, i + 2) else PROC)
            f = _Frame()
            stack.append(f)
            i += 2
        elif ch in "<>":
            fd = ""
            if f.in_word and not f.quoted and not f.skip:
                fd = "".join(f.buf)
                if fd.isdigit():
                    f.buf = []
                    f.in_word = False
                else:
                    fd = ""
            f.end_word()
            op = _REDIRECT.match(text, i).group()
            i += len(op)
            if ch == "<" and fd in ("", "0"):
                f.own_stdin = True
            if op in ("<<", "<<-"):
                m = _HEREDOC_MARK.match(text, i)
                if m:
                    raw = m.group(1)
                    mark = _MARK_QUOTES.sub(lambda q: q.group(1) or q.group(2) or q.group(3) or "", raw)
                    pending.append((op == "<<-", mark, any(c in raw for c in "'\"\\")))
                    i = m.end()
            else:
                f.skip = True
        elif ch == ";":
            f.end_pipeline(found)
            i += 1
        elif ch == "|":
            if text.startswith("||", i):
                f.end_pipeline(found)
                i += 2
            else:
                f.end_stage()
                f.after_pipe = True
                i += 2 if text.startswith("|&", i) else 1
        elif ch == "&":
            if text.startswith("&>", i):
                f.end_word()
                f.skip = True
                i += 3 if text.startswith("&>>", i) else 2
            else:
                f.end_pipeline(found)
                i += 2 if text.startswith("&&", i) else 1
        elif ch == "(":
            f.end_word()
            f.depth += 1
            if not f.arith and text.startswith("((", i):
                f.arith = f.depth
            i += 1
        else:  # )
            f.end_word()
            i += 1
            if f.cases and f.cases[-1] == f.depth:
                f.end_pipeline(found)
            elif f.depth == 0 and len(stack) > 1:
                f.end_pipeline(found)
                stack.pop()
                f = stack[-1]
            else:
                f.depth = max(0, f.depth - 1)
                if f.depth < f.arith:
                    f.arith = 0
                if not _AFTER_GROUP.match(text, i):
                    f.end_pipeline(found)
    for f in reversed(stack):
        if not f.body:
            f.end_pipeline(found)


def shell_pipelines(cmd):
    """Every pipeline in a shell text, also inside $( ), backticks, <( ), groups and unquoted heredocs.

    A pipeline is a list of stages (split on | and |&), a stage is a list of words without their quotes.
    Quoted text, comments and heredocs with a quoted marker (<<'EOF') are never read as commands.
    """
    found = []
    todo = [(_PRIVATE.sub("?", cmd), False)]
    left = WORK_LIMIT
    while todo:
        text, is_body = todo.pop()
        left -= len(text)
        if left < 0:
            return []
        _parse(text, is_body, found, todo)
    return found


def shell_commands(cmd):
    """Return a flat list of simple commands (each a list of unquoted words)."""
    return [stage for pipe in shell_pipelines(cmd) for stage in pipe]


_ASSIGN = re.compile(r"[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=")
_SUDO_ARG_SHORT = frozenset("ugCDhprtTUR")
_SUDO_ARG_LONG = frozenset({
    "--user", "--group", "--close-from", "--chdir", "--chroot", "--host",
    "--prompt", "--role", "--type", "--command-timeout", "--other-user",
})
_SUDO_FLAG_LONG = frozenset({
    "--askpass", "--background", "--bell", "--edit", "--help", "--list", "--login", "--no-update",
    "--non-interactive", "--preserve-env", "--preserve-groups", "--remove-timestamp", "--reset-timestamp",
    "--set-home", "--shell", "--stdin", "--validate", "--version",
})
_ENV_ARG_SHORT = frozenset("uC")
_ENV_ARG_LONG = frozenset({
    "--unset", "--chdir", "--ignore-signal", "--default-signal", "--block-signal",
})


def _sudo_long_takes_value(opt):
    """sudo accepts a shortened long option when only one option fits, for example --chr for --chroot."""
    if opt in _SUDO_ARG_LONG:
        return True
    return (any(o.startswith(opt) for o in _SUDO_ARG_LONG)
            and not any(o.startswith(opt) for o in _SUDO_FLAG_LONG))


def _skip_options(words, i, short_with_value, long_takes_value):
    """Index of the first word after the options that start at i, and after the values of those options."""
    n = len(words)
    while i < n and words[i].startswith("-") and words[i] != "-":
        opt = words[i]
        i += 1
        if opt == "--":
            break
        if opt.startswith("--"):
            if long_takes_value(opt):
                i += 1
            continue
        for j, ch in enumerate(opt):
            if j and ch in short_with_value:
                if j == len(opt) - 1:
                    i += 1
                break
    return min(i, n)


def unwrap_command(words):
    """Strip leading shell keywords, VAR=val assignments, and wrapper commands with options."""
    i = 0
    n = len(words)
    while i < n:
        w = words[i]
        if w in _SHELL_PREFIXES or _ASSIGN.match(w):
            i += 1
            continue
        base = os.path.basename(w) if w.startswith("/") else w
        if base in ("time", "nohup"):
            i = _skip_options(words, i + 1, "fo", lambda opt: False)
        elif base == "exec":
            i = _skip_options(words, i + 1, "a", lambda opt: False)
        elif base == "sudo":
            i = _skip_options(words, i + 1, _SUDO_ARG_SHORT, _sudo_long_takes_value)
        elif base == "env":
            i = _skip_options(words, i + 1, _ENV_ARG_SHORT, _ENV_ARG_LONG.__contains__)
            if i < n and words[i] == "-":
                i += 1
        elif base == "command":
            if i + 1 < n and re.match(r"-p*[vV]", words[i + 1]):
                break  # `command -v rm` only looks the command up
            i = _skip_options(words, i + 1, "", lambda opt: False)
        else:
            break
    return words[i:]


def run_safely(main):
    """Hooks must never break the session: any bug fails open."""
    try:
        main()
    except SystemExit:
        raise
    except Exception:
        sys.exit(0)
