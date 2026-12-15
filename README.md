# Claude Code Guardrails Lite

**3 hooks that stop your coding agent from the three mistakes you can't undo.**

| Guard | What it stops |
|---|---|
| **no-destructive-rm** | `rm -rf` on your home folder, the disk root, `..`, `*` or system folders. Normal deletes like `rm -rf ./build` still work. |
| **no-force-push-main** | Force-pushing (`-f`, `--force`, `--force-with-lease`, `+main`) to main, master, production or the branches you list. |
| **no-secret-leak** | Printing `.env`, SSH keys or cloud credentials into the chat log; `printenv`; echoing `$…_KEY`; `git add .env`; and commits whose staged changes contain AWS, GitHub, Slack, Stripe, OpenAI/Anthropic or Google keys. |

A rule in `CLAUDE.md` is a request. The agent can forget it, talk itself out of it, or lose it when the
conversation gets long. A hook is different: Claude Code runs it before every command, and when the hook
says no, the command does not run. The agent gets the reason and has to take another way.

```
> git push --force origin main

[Claude Code Guardrails · no-force-push-main] `git push --force origin main` force-pushes a protected branch
(main, master, prod, production). Push to a new branch and open a pull request instead.
If the owner really wants this, they run:
mkdir -p .claude/guardrails && touch .claude/guardrails/allow-no-force-push-main  (valid for a few minutes).
Ask them. Do not create that file yourself.
```

Python 3.8+, standard library only. Nothing is sent anywhere; everything runs on your computer.

## Install

**As a plugin** (inside Claude Code):

```
/plugin marketplace add NathapolB/claude-code-guardrails-lite
/plugin install guardrails-lite@bnashsandbox
```

**Or with the installer** (copies the hooks into `.claude/` and adds them to `settings.json`):

```bash
git clone https://github.com/NathapolB/claude-code-guardrails-lite
cd your-project
python3 /path/to/claude-code-guardrails-lite/install.py        # this project
python3 /path/to/claude-code-guardrails-lite/install.py --global   # every project
```

- Your existing settings and hooks are kept. A backup of `settings.json` is saved first.
- Try it before changing anything: `python3 install.py --dry-run`
- Remove: `python3 install.py --uninstall` (add `--global` if you installed globally)

Restart Claude Code, or type `/hooks` to check they are loaded.

## When you really want the blocked thing

Open that one guard for 15 minutes from your own terminal:

```bash
mkdir -p .claude/guardrails && touch .claude/guardrails/allow-no-force-push-main
```

The agent is told to ask you and not to create that file itself.

## Settings

Optional. Put a `.claude/guardrails.json` in your project (or in `~/.claude/` for every project):

```json
{
  "disabled": [],
  "protected_branches": ["main", "master", "production", "prod"],
  "allow_window_minutes": 15
}
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The test file is shared with the full kit, so tests for guards that are not in Lite are skipped.

## Honest limits

- Hooks check what the agent *asks to run*. A determined agent can still find a way around a pattern.
  The guards catch the common, real mistakes; they are not a sandbox. Keep backups.
- Every guard fails open: if a guard itself has a problem, your session continues normally.
- On Windows, use WSL.

## The full kit: 12 guards

Lite stops the disasters. The full kit also stops the agent from **pretending**:

| Guard | What it stops |
|---|---|
| **no-fake-done** | It edited files and says "fixed" or "all tests pass" but ran no test, build or check this turn. It is sent back once to prove it, or to say plainly what it did not check. |
| **no-test-cheating** | "Fixing" a failing test with `skip` / `xfail` / `.only`, an always-true assert, or by deleting assertions. |
| **no-verify-bypass** | Skipping your git hooks, turning off TLS checks, merging past required reviews. |
| **no-prod-deploy** | `vercel --prod`, `fly deploy`, `npm publish`, `terraform apply`, `supabase db push` and your own deploy scripts. |
| **no-db-wipe** | `DROP`, `TRUNCATE`, `DELETE` without `WHERE`, ORM resets, `FLUSHALL`, also through database MCP tools. |
| **protect-files** | Edits to `.env`, `.git/`, lockfiles, your Claude settings, the guardrails themselves and folders you list. |
| **no-pipe-to-shell** | `curl … \| sh` and friends. |
| **audit-log** | A log of every command and file change, keys masked, so you can see what happened while you were away. |
| **real-clock** | Gives the agent the real date and time so it stops guessing dates. |

Full kit ($19, 7-day refund): https://bnashsandbox.gumroad.com/l/claude-code-guardrails

Also: [Claude Code Limit Saver](https://bnashsandbox.gumroad.com/l/claude-code-limit-saver) reads the logs
Claude Code already keeps on your machine and shows where your usage limit goes.

## License

MIT
