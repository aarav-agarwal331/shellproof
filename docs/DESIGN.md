# How shellproof works

Read this with `crates/shellproof/src/parse.rs` open.

## The problem

An agent wants to run `r''m -rf x`. A check that searches the text for `rm` sees nothing wrong. Bash removes the empty quotes and runs `rm`. The check and bash read two different commands. shellproof closes that gap by reading text the way bash does, and by refusing whenever it can't.

## The rule

> If the answer isn't `ask`, every program bash starts matches an entry in `commands`.

Listing too much is allowed. In `if a; then b; fi` both `a` and `b` are listed, though `b` may never run. Listing too little is the one thing that must not happen. When you change the code, ask: "can this make a program run that I didn't list?" If you aren't sure, return an error with `no("...")`. That becomes `ask`.

## Step 1: reading the text

`P` walks through the bytes once with a position `i`. Each kind of bash structure has its own function: `list` handles `;` and newlines, `and_or` handles `&&` and `||`, `pipeline` handles `|`, and `command` picks between `if`, `for`, `case` and simple commands. This is called a recursive descent parser, because the functions call each other the way the structures nest.

`word` reads one word as a list of parts: plain text, quoted text, a variable, or something computed (`Dyn`). Quoted and plain text are kept apart because bash splits and expands only unquoted text.

`$(...)` inside a word is a whole program, so `dollar` calls `list` again. That is how the hidden command in `echo "$(rm x)"` gets listed. Here-documents need the same care: `$(...)` and backticks run inside one, unless its end marker is quoted.

## Step 2: working out the words

`expand` turns a word into arguments. An argument is `Known`, exactly `One` unknown word, or `Many` unknown words. `"$x"` is `One`. `$x` is `Many`, because bash splits it at spaces. If the first word isn't `Known`, nobody can say what runs, so the answer is `ask`.

## Step 3: following variables

`x=rm; $x file` runs `rm`. shellproof remembers simple values in `vars`. The danger is remembering something that is no longer true:

- `false && x=ls` never assigns, so values are forgotten around `&&` and `||`.
- `x=ls | true` assigns in a separate process, so values are forgotten after a pipe.
- A function can change any variable when it is called, so once one is defined, no value is trusted (`no_tracking`).

Two of the three planted test bugs were here.

## Step 4: commands that contain commands

`dispatch_one` handles `eval`, `bash -c`, `env`, `xargs`, `find -exec` and similar. It pulls out the inner command and checks it too.

Some ordinary-looking things can run code in bash. `[ -v 'a[$(id)]' ]` runs `id`, because bash evaluates array indexes. So does arithmetic on a variable that holds such text. That is what `arith_used`, `numeric` and `not_numeric` are for: arithmetic is accepted only if every value given to that variable is a number.

## Step 5: what each program does

`effects.rs` maps programs to effects. It lists the options known to be harmless, not the dangerous ones. With a list of dangerous options, one you forget is a hole. With a list of harmless options, one you forget is only an extra question. `Known` options must be on the list, and an unknown argument that could turn out to be an option isn't accepted.

## Staying safe against hostile input

The command may come from an attacker who wants to crash or stall the checker. `x=$x$x` repeated 100 times would need more memory than any computer has. `spend` charges for every step that copies text and refuses after about a million bytes. `depth` limits nesting. `tests/robust.rs` tries to break both.

## The tests

- `fuzz/commands.sh` is the important one. It makes random commands and runs them in real bash, in a folder where the only programs are recorders that write down how they were called.
- `fuzz/effects.sh` runs real programs under `strace`, which shows every request a program makes to the system.
- To check that a test works, break the code on purpose and see if it notices. Try deleting `self.sh.no_tracking = true` in `function`.

## Good first changes to make yourself

1. `uptime` isn't known, so it is reported as `unknown`. Add it in `effects.rs` and in `fuzz/effects.py`, then run `fuzz/effects.sh`.
2. `for ((i=0; i<3; i++))` is refused. Read `for_loop` and `arith`, and work out what would have to be checked to accept it.
3. `{a,b}` always counts as unknown words. Bash expands it to `a b`. Write that expansion, add it to the random generator, and see if the test finds a mistake.
