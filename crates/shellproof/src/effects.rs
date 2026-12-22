//! What each program does. A program only counts as read-only when every option
//! it was given is on its list; anything unlisted is reported as `Unknown`.
use crate::parse::{trusted_name, Analysis, Arg};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind { Read, Write, Delete, Network, RunsCode, Privilege, Process, Unknown }
impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Read => "read", Kind::Write => "write", Kind::Delete => "delete", Kind::Network => "network",
            Kind::RunsCode => "runs_code", Kind::Privilege => "privilege", Kind::Process => "process", Kind::Unknown => "unknown",
        }
    }
}
#[derive(Debug)]
pub struct Effect {
    pub kind: Kind,
    pub program: String,
    /// The non-option arguments, for programs that write or delete.
    pub targets: Vec<Arg>,
}

/// Every option of these only reads (checked by fuzz/effects.py).
const READERS: &[&str] = &[
    "ls", "cat", "head", "tail", "wc", "grep", "stat", "du", "df", "pwd", "whoami", "id", "uname", "echo", "printf",
    "true", "false", ":", "test", "[", "cmp", "cut", "tr", "basename", "dirname", "realpath", "readlink", "type", "ps", "jq",
    "md5sum", "sha1sum", "sha256sum", "cksum", "sleep", "seq", "nl", "tac", "od", "base64", "comm", "fold", "paste", "expand", "rev", "nproc", "arch", "groups", "printenv", "which",
];
/// Shell builtins that only touch the shell itself.
const SHELL: &[&str] = &["cd", "pushd", "popd", "dirs", "read", "exit", "return", "break", "continue", "shift", "export", "readonly", "declare", "typeset", "local", "set", "unset", "wait", "jobs", "umask", "times"];
/// Their argument is another command, which is listed separately.
const WRAPPERS: &[&str] = &["command", "builtin", "exec", "env", "timeout", "xargs", "eval", "bash", "sh", "dash", "zsh", "ksh", "time", "nice", "setsid", "stdbuf", "ionice"];

struct Opts { flags: &'static str, valued: &'static str, long: &'static [&'static str] }

/// An argument that can't turn out to be an option once its value is known.
fn plain_operand(a: &Arg) -> bool {
    match a {
        Arg::Known(s) => !s.starts_with('-') || s == "-",
        Arg::One(raw) => raw.trim_start_matches(['"', '\'']).starts_with(|c: char| c.is_ascii_alphanumeric() || "/._".contains(c)),
        Arg::Many(raw) => !raw.contains(['$', '`', '<']) && raw.starts_with(|c: char| c.is_ascii_alphanumeric() || "/._".contains(c)),
    }
}
/// Operands if every option is allowed, None otherwise.
fn allowed<'a>(args: &'a [Arg], o: &Opts) -> Option<Vec<&'a Arg>> {
    let mut operands = vec![];
    let mut k = 0;
    while k < args.len() {
        let a = &args[k];
        k += 1;
        if a.known() == Some("--") { operands.extend(&args[k..]); break }
        if plain_operand(a) { operands.push(a); continue }
        let s = a.known()?;
        if let Some(l) = s.strip_prefix("--") {
            if !o.long.contains(&l.split('=').next().unwrap()) { return None }
        } else {
            for (i, c) in s[1..].char_indices() {
                if o.valued.contains(c) {
                    if i + 2 == s.len() { if matches!(args.get(k), None | Some(Arg::Many(_))) { return None } k += 1 }
                    break;
                }
                if !o.flags.contains(c) { return None }
            }
        }
    }
    Some(operands)
}

fn git(a: &[Arg]) -> Vec<Kind> {
    let mut a = a;
    loop {
        match a.first().and_then(Arg::known) {
            Some("--no-pager") => a = &a[1..],
            Some("-C") if a.len() > 2 && !matches!(a[1], Arg::Many(_)) => a = &a[2..],
            _ => break,
        }
    }
    let Some(sub) = a.first().and_then(Arg::known) else { return vec![Kind::Unknown] };
    let a = &a[1..];
    const DIFF: Opts = Opts {
        flags: "pswbMCzaqiEFR0123456789", valued: "nUSG",
        long: &["oneline", "stat", "shortstat", "numstat", "name-only", "name-status", "graph", "all", "decorate", "cached", "staged", "since", "until", "after", "before", "author", "grep", "abbrev-commit", "reverse", "no-color", "color", "follow", "patch", "no-patch", "max-count", "no-merges", "merges", "first-parent", "word-diff", "summary", "date", "unified", "branches", "tags", "remotes", "find-renames", "diff-filter", "skip", "format", "pretty", "no-ext-diff", "ignore-all-space"],
    };
    let ok = |o: &Opts| allowed(a, o).is_some();
    let none = |o: &Opts| allowed(a, o).is_some_and(|v| v.is_empty());
    let safe = match sub {
        "status" => ok(&Opts { flags: "sbz", valued: "", long: &["short", "branch", "porcelain", "long", "untracked-files", "ignored", "verbose"] }),
        // %G in a format runs gpg.
        "log" | "show" | "diff" => ok(&DIFF) && !a.iter().any(|x| x.known().is_some_and(|s| s.contains("%G"))),
        "branch" => none(&Opts { flags: "arv", valued: "", long: &["all", "remotes", "verbose", "show-current", "list"] }),
        "tag" => none(&Opts { flags: "l", valued: "", long: &["list"] }),
        "remote" => none(&Opts { flags: "v", valued: "", long: &["verbose"] }),
        "rev-parse" => ok(&Opts { flags: "q", valued: "", long: &["abbrev-ref", "show-toplevel", "short", "verify", "git-dir", "is-inside-work-tree", "show-prefix"] }),
        "ls-files" => ok(&Opts { flags: "cdmosz", valued: "x", long: &["cached", "deleted", "modified", "others", "stage", "exclude-standard", "error-unmatch"] }),
        "blame" => ok(&Opts { flags: "lswe", valued: "L", long: &["porcelain", "date"] }),
        "stash" => a.len() == 1 && a[0].known() == Some("list"),
        "--version" => a.is_empty(),
        _ => false,
    };
    if safe { return vec![Kind::Read] }
    match sub {
        "push" | "fetch" | "pull" | "clone" => vec![Kind::Network, Kind::Write],
        "clean" => vec![Kind::Delete],
        "add" | "commit" | "checkout" | "switch" | "restore" | "reset" | "merge" | "rebase" | "stash" | "init" | "apply" | "cherry-pick" | "revert" | "mv" | "tag" | "branch" => vec![Kind::Write],
        "rm" => vec![Kind::Delete],
        _ => vec![Kind::Unknown],
    }
}
fn find(a: &[Arg]) -> Kind {
    const VALUE: &[&str] = &["-name", "-iname", "-path", "-ipath", "-wholename", "-regex", "-iregex", "-regextype", "-type", "-size", "-mtime", "-mmin", "-ctime", "-cmin", "-atime", "-amin", "-newer", "-maxdepth", "-mindepth", "-user", "-group", "-perm", "-links", "-inum", "-printf", "-samefile"];
    const FLAG: &[&str] = &["-print", "-print0", "-not", "-o", "-or", "-a", "-and", "-prune", "-empty", "-L", "-P", "-H", "-follow", "-xdev", "-mount", "-readable", "-writable", "-executable", "-true", "-false", "-ls", "-depth", "-quit"];
    if a.iter().any(|x| x.known() == Some("-delete")) { return Kind::Delete }
    if a.iter().any(|x| x.known().is_some_and(|s| s.starts_with("-fprint") || s == "-fls")) { return Kind::Write }
    let mut k = 0;
    while k < a.len() {
        match a[k].known() {
            Some(s) if VALUE.contains(&s) => { if matches!(a.get(k + 1), None | Some(Arg::Many(_))) { return Kind::Unknown } k += 2 }
            Some("-exec" | "-execdir") => { while k < a.len() && !matches!(a[k].known(), Some(";" | "+")) { k += 1 } k += 1 }
            Some(s) if FLAG.contains(&s) || !s.starts_with('-') => k += 1,
            _ if plain_operand(&a[k]) => k += 1,
            _ => return Kind::Unknown,
        }
    }
    Kind::Read
}
/// Only line selection (`1,50p`, `3d`, `$p`) and plain `s/a/b/g` scripts.
fn sed(a: &[Arg]) -> Kind {
    let writes = a.iter().any(|x| x.known().is_some_and(|s| s.starts_with("-i") || s.starts_with("--in-place") || s == "-ni" || s == "-Ei" || s == "-ri"));
    let o = Opts { flags: "nEr", valued: "", long: &["quiet", "silent", "regexp-extended"] };
    let good = allowed(a, &o).is_some_and(|ops| {
        ops.first().and_then(|x| x.known()).is_some_and(|s| {
            let lines = !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit() || b",;$pd ".contains(&c));
            let f: Vec<&str> = s.split('/').collect();
            let sub = f.len() == 4 && f[0] == "s" && f[3].bytes().all(|c| c.is_ascii_digit() || b"gIp".contains(&c)) && !s.contains(['\n', '\\']);
            lines || sub
        })
    });
    if good { Kind::Read } else if writes { Kind::Write } else { Kind::RunsCode }
}
fn awk(a: &[Arg]) -> Kind {
    let good = allowed(a, &Opts { flags: "", valued: "F", long: &[] }).is_some_and(|ops| {
        ops.first().and_then(|x| x.known()).is_some_and(|s| !s.contains(['|', '>', '<', '@', '\\']) && !["system", "getline"].iter().any(|w| s.contains(w)))
    });
    if good { Kind::Read } else { Kind::RunsCode }
}
fn kinds(n: &str, a: &[Arg]) -> Vec<Kind> {
    use Kind::*;
    let read_if = |b: bool| vec![if b { Read } else { Unknown }];
    if READERS.contains(&n) || SHELL.contains(&n) { return vec![Read] }
    if WRAPPERS.contains(&n) { return vec![] }
    let ok = |flags, valued, long| allowed(a, &Opts { flags, valued, long });
    match n {
        "egrep" | "fgrep" => vec![Read],
        "git" => git(a),
        "find" => vec![find(a)],
        "sed" => vec![sed(a)],
        "awk" | "gawk" | "mawk" => vec![awk(a)],
        "sort" => read_if(ok("nrhufgMVbdisz", "kt", &["reverse", "numeric-sort", "unique", "human-numeric-sort", "version-sort", "key", "field-separator", "ignore-case"]).is_some()),
        "uniq" => read_if(ok("cduiz", "", &["count", "repeated", "unique", "ignore-case"]).is_some_and(|v| v.is_empty() || v.len() == 1 && plain_operand(&a[a.len() - 1]) && !matches!(v[0], Arg::Many(_)))),
        "diff" => read_if(ok("uNrqbBwiycatpsed", "U", &["unified", "recursive", "brief", "ignore-all-space", "side-by-side", "color", "new-file", "ignore-case"]).is_some()),
        "date" => read_if(ok("uR", "dr", &["utc", "date", "iso-8601", "rfc-3339", "reference"]).is_some_and(|v| v.iter().all(|x| x.known().is_some_and(|s| s.starts_with('+'))))),
        "file" => read_if(ok("bikLhN0", "", &["brief", "mime", "mime-type", "dereference"]).is_some()),
        "rg" => read_if(ok("nilcwvFoNSsUHhLuP", "ABCgtTem", &["line-number", "ignore-case", "files", "files-with-matches", "count", "hidden", "no-ignore", "glob", "type", "context", "word-regexp", "fixed-strings", "no-heading", "max-count", "json", "color", "sort"]).is_some()),
        "tree" => read_if(ok("adfspuhDAiF", "LIP", &["dirsfirst", "noreport", "gitignore"]).is_some()),
        // A second operand is an output file.
        "xxd" => read_if(a.is_empty() || a.len() == 1 && plain_operand(&a[0]) && !matches!(a[0], Arg::Many(_))),
        "hostname" => read_if(ok("fsid", "", &[]).is_some_and(|v| v.is_empty())),
        "python" | "python3" | "node" | "npm" | "pip" | "pip3" | "cargo" | "rustc" | "go" | "ruby" | "perl" | "make" if a.len() == 1 && a[0].known() == Some("--version") => vec![Read],
        "sudo" | "su" | "doas" => vec![Privilege],
        "rm" | "rmdir" | "shred" | "unlink" => vec![Delete],
        "cp" | "mv" | "touch" | "mkdir" | "tee" | "dd" | "chmod" | "chown" | "ln" | "truncate" | "install" | "nohup" | "split" | "patch" | "unzip" | "zip" | "gzip" | "gunzip" => vec![Write],
        "curl" | "wget" | "scp" | "rsync" | "nc" | "ftp" => vec![Network, Write],
        "kill" | "pkill" | "killall" => vec![Process],
        "python" | "python3" | "node" | "perl" | "ruby" | "php" | "make" | "npm" | "npx" | "yarn" | "pnpm" | "pip" | "pip3" | "uv" | "pytest" | "tox" | "cargo" | "go" | "docker" | "ssh" | "tar" | "vim" | "vi" | "less" | "man" => vec![RunsCode],
        _ => vec![Unknown],
    }
}
pub fn effects(r: &Analysis) -> Vec<Effect> {
    let mut out: Vec<Effect> = vec![];
    for c in &r.commands {
        let full = c[0].known().unwrap_or("").to_string();
        for kind in trusted_name(&full).map_or(vec![Kind::Unknown], |n| kinds(n, &c[1..])) {
            let targets = if matches!(kind, Kind::Write | Kind::Delete) { c[1..].iter().filter(|a| !a.known().is_some_and(|s| s.starts_with('-'))).cloned().collect() } else { vec![] };
            out.push(Effect { kind, program: full.clone(), targets });
        }
    }
    let mut add = |kind, op: &str, t: Vec<Arg>| out.push(Effect { kind, program: op.into(), targets: t });
    for d in &r.redirects {
        let t = d.target.known();
        let fd = d.op.ends_with('&') && t.is_some_and(|t| t.trim_end_matches('-').bytes().all(|c| c.is_ascii_digit()));
        if fd || t == Some("/dev/null") { continue }
        if t.is_some_and(|t| t.starts_with("/dev/tcp/") || t.starts_with("/dev/udp/")) { add(Kind::Network, &d.op, vec![d.target.clone()]); }
        else if d.op.contains('>') { add(Kind::Write, &d.op, vec![d.target.clone()]); }
        // `< "$x"` opens a network connection when x is /dev/tcp/...
        else if !plain_operand(&d.target) || matches!(&d.target, Arg::One(r) if r.trim_start_matches('"').starts_with('/')) { add(Kind::Unknown, &d.op, vec![d.target.clone()]); }
    }
    if let Some(n) = &r.steering_env { add(Kind::Unknown, "environment", vec![Arg::Known(n.clone())]); }
    out
}
