# shellproof

Tells you what a bash command will do before you run it. Made for AI agents that have to decide whether a command is safe to run without asking.

```
pip install shellproof
```

```python
import shellproof

shellproof.check("git status && git diff").verdict   # 'read_only'

r = shellproof.check("x=rm; $x -rf build")
r.verdict               # 'has_effects'
r.commands              # (('rm', '-rf', 'build'),)
r.effects[0].kind       # 'delete'

r = shellproof.check("$(echo rm) -rf /")
r.verdict, r.reason     # ('ask', 'program name is computed at run time')
```

From JavaScript (the npm package isn't published yet):

```js
import { check } from "shellproof";
check("git status && git diff").verdict; // "read_only"
```

## The three answers

- **`read_only`**: every program is known, and with these options it only reads.
- **`has_effects`**: every program that can start is listed, and at least one may change something. `effects` says what kind: `write`, `delete`, `network`, `runs_code`, `privilege`, `process` or `unknown`.
- **`ask`**: the text alone doesn't settle what will run. `reason` says why.

The goal is that `commands` is never missing something bash would start, unless the answer is `ask`. When shellproof can't be sure, it doesn't guess.

## How it is checked

- **Which programs run:** `fuzz/commands.sh` writes random commands, runs them in real bash where every program is a recorder, and compares. No misses in about 47,000 commands during development.
- **What programs do:** `fuzz/effects.sh` takes commands shellproof calls read-only, runs them with random options under `strace`, and looks for any that write, delete, connect or start something else. This found real mistakes (`xxd -ps a b` writes to `b`), now fixed. The last run of about 12,500 commands was clean.
- **Real commands:** of 8,194 different commands a coding agent ran, shellproof gave a full answer for all but 2.

Random testing finds mistakes. It doesn't prove there are none.

shellproof is new. If it ever misses something, please open an issue with the command.

## Limits

- It is not a sandbox. `read_only` doesn't mean private: `cat ~/.ssh/id_rsa` only reads.
- It sees `python x.py`, not what `x.py` does. That is reported as `runs_code`.
- It assumes a normal starting environment: no `BASH_ENV`, no exported functions, a PATH you trust, and a git config you trust (git config can make `git diff` run programs).
- Git may refresh its own index file during `git status`. That isn't counted as a write.
- `sort` and `tac` may use temporary files for large input. Those aren't counted either.
- The program list was tested with GNU tools on Linux and bash 5.2. macOS programs can take different options.
- It reads bash. zsh and PowerShell are different languages.

How it works: [docs/DESIGN.md](https://github.com/aarav-agarwal331/shellproof/blob/main/docs/DESIGN.md). MIT licensed.
