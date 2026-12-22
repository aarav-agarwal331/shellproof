//! A bash reader built around one promise: if `refusal` is None, every program
//! bash starts for this text matches an entry in `commands`. Anything that
//! can't be decided from the text alone is refused, never guessed.
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, PartialEq)]
pub enum Arg {
    Known(String),
    /// Exactly one word whose text is only known at run time.
    One(String),
    /// Zero or more words (unquoted expansion, glob, braces).
    Many(String),
}
impl Arg {
    pub fn known(&self) -> Option<&str> {
        if let Arg::Known(s) = self { Some(s) } else { None }
    }
}
#[derive(Debug)]
pub struct Redirect { pub op: String, pub target: Arg }
#[derive(Debug, Default)]
pub struct Analysis {
    pub commands: Vec<Vec<Arg>>,
    pub redirects: Vec<Redirect>,
    pub refusal: Option<String>,
    /// A variable was set that can make otherwise harmless programs run code.
    pub steering_env: Option<String>,
}
/// The program's plain name when its location can be trusted: found through PATH, or in a system folder.
pub fn trusted_name(n: &str) -> Option<&str> {
    match n.rsplit_once('/') {
        None => Some(n),
        Some(("/bin" | "/usr/bin" | "/sbin" | "/usr/sbin", b)) => Some(b),
        _ => None,
    }
}
fn steers(n: &str) -> bool {
    n.starts_with("GIT_") || n.starts_with("PYTHON") || n.starts_with("NODE_") || n.starts_with("PERL") || n.starts_with("RUBY") || n.starts_with("LESS") || n.starts_with("AWK")
        || matches!(n, "PAGER" | "EDITOR" | "VISUAL" | "GCONV_PATH" | "LOCPATH" | "NLSPATH" | "GLIBC_TUNABLES" | "XDG_CONFIG_HOME" | "RIPGREP_CONFIG_PATH" | "MAGIC" | "TMPDIR")
}

const MAX_WORK: usize = 1 << 20;
/// Longest variable value worth tracking; stops `x=$x$x` from growing without end.
const MAX_VALUE: usize = 4096;

type R<T> = Result<T, String>;
fn no<T>(why: &str) -> R<T> { Err(why.to_string()) }

#[derive(Clone, Debug)]
enum Part { Lit(String), Quoted(String), Var(String, bool), Dyn(bool) }
#[derive(Clone, Debug, Default)]
struct Word { parts: Vec<Part>, raw: String }

#[derive(Default)]
struct Shared {
    out: Analysis,
    vars: HashMap<String, String>,
    /// Set once a function, trap or readonly exists: later values can't be tracked.
    no_tracking: bool,
    arith_used: HashSet<String>,
    numeric: HashSet<String>,
    not_numeric: HashSet<String>,
    /// Bytes read so far, counting text read again through eval and similar.
    work: usize,
}
impl Shared {
    /// Every step that can copy or re-read text is paid for here, so a short
    /// hostile command can't use much time or memory.
    fn spend(&mut self, bytes: usize) -> R<()> {
        self.work += bytes;
        if self.work > MAX_WORK { no("too long") } else { Ok(()) }
    }
    fn note_env(&mut self, name: &str) { if steers(name) { self.out.steering_env = Some(name.into()) } }
    fn wrote(&mut self, name: &str, value: Option<&str>) -> R<()> {
        guard_name(name)?;
        self.note_env(name);
        self.vars.remove(name);
        match value {
            Some(v) if is_num(v) => { self.numeric.insert(name.into()); }
            _ => { self.not_numeric.insert(name.into()); }
        }
        Ok(())
    }
}
fn is_num(s: &str) -> bool { !s.is_empty() && s.len() < 16 && s.bytes().all(|c| c.is_ascii_digit()) }
fn is_ident(s: &str) -> bool {
    !s.is_empty() && !s.as_bytes()[0].is_ascii_digit() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}
fn guard_name(n: &str) -> R<()> {
    const BAD: &[&str] = &["IFS", "PATH", "ENV", "PS4", "PROMPT_COMMAND", "SHELLOPTS", "POSIXLY_CORRECT", "GLOBIGNORE", "FUNCNEST", "EXECIGNORE", "HOME"];
    if BAD.contains(&n) || n.starts_with("BASH") || n.starts_with("LD_") || n.starts_with("DYLD_") {
        return no("changes a variable that alters how later commands run");
    }
    Ok(())
}
fn trackable(n: &str) -> bool {
    !matches!(n, "_" | "UID" | "EUID" | "PPID" | "RANDOM" | "SRANDOM" | "SECONDS" | "LINENO" | "HISTCMD" | "FUNCNAME" | "GROUPS" | "DIRSTACK" | "PIPESTATUS" | "PWD" | "OLDPWD" | "OPTIND" | "OPTARG" | "REPLY" | "HOSTNAME" | "EPOCHSECONDS" | "EPOCHREALTIME") && !n.starts_with("COMP") && !n.starts_with("LC_") && n != "LANG"
}

pub fn analyze(src: &str) -> Analysis {
    let mut sh = Shared::default();
    let r = run(src, &mut sh, 0);
    let bad_arith = sh.arith_used.iter().any(|n| !sh.numeric.contains(n) || sh.not_numeric.contains(n));
    let mut out = sh.out;
    out.refusal = match r {
        Err(e) => Some(e),
        Ok(()) if bad_arith => Some("arithmetic on a variable that may hold code".into()),
        Ok(()) => None,
    };
    out
}
fn run(src: &str, sh: &mut Shared, depth: usize) -> R<()> {
    sh.spend(src.len() + 1)?;
    if src.bytes().any(|c| (c < 32 && c != b'\n' && c != b'\t') || c == 127) { return no("control characters"); }
    let mut p = P { s: src.as_bytes(), i: 0, sh, depth, heredocs: vec![] };
    p.list(End::Eof)?;
    if p.i < p.s.len() { return no("syntax"); }
    if !p.heredocs.is_empty() { return no("unfinished here-document"); }
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
enum End { Eof, Paren, Words(&'static [&'static str]), Case }

struct P<'a, 'b> { s: &'a [u8], i: usize, sh: &'b mut Shared, depth: usize, heredocs: Vec<(String, bool, bool)> }

const RESERVED: &[&str] = &["if", "then", "elif", "else", "fi", "while", "until", "do", "done", "for", "case", "esac", "select", "function", "{", "}", "!", "time", "coproc", "[["];

impl<'a, 'b> P<'a, 'b> {
    fn at(&self, k: usize) -> u8 { *self.s.get(self.i + k).unwrap_or(&0) }
    fn c(&self) -> u8 { self.at(0) }
    fn eof(&self) -> bool { self.i >= self.s.len() }
    fn has(&self, t: &str) -> bool { self.s[self.i.min(self.s.len())..].starts_with(t.as_bytes()) }
    fn text(&self, a: usize, b: usize) -> String { String::from_utf8_lossy(&self.s[a..b]).into_owned() }
    fn blanks(&mut self) -> R<()> {
        loop {
            match self.c() {
                b' ' | b'\t' => self.i += 1,
                b'\\' if self.at(1) == b'\n' => {
                    if self.i == 0 || !matches!(self.s[self.i - 1], b' ' | b'\t') { return no("line continuation inside a token"); }
                    self.i += 2
                }
                b'#' if self.i == 0 || matches!(self.s[self.i - 1], b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'(' | b')') => {
                    while !self.eof() && self.c() != b'\n' { self.i += 1 }
                }
                _ => return Ok(()),
            }
        }
    }
    fn newlines(&mut self) -> R<()> {
        loop {
            self.blanks()?;
            if self.c() == b'\n' { self.i += 1; self.read_heredocs()?; } else { return Ok(()) }
        }
    }
    /// The next token if it is made only of plain characters (used for reserved words).
    fn plain(&self) -> &str {
        let mut j = self.i;
        while j < self.s.len() && !b" \t\n;&|()<>".contains(&self.s[j]) {
            if b"'\"\\$`".contains(&self.s[j]) { return ""; }
            j += 1;
        }
        std::str::from_utf8(&self.s[self.i..j]).unwrap_or("")
    }
    fn expect(&mut self, w: &str) -> R<()> {
        self.newlines()?;
        if self.plain() != w { return no("syntax"); }
        self.i += w.len();
        Ok(())
    }
    fn at_end(&self, end: End) -> bool {
        match end {
            End::Eof => self.eof(),
            End::Paren => self.c() == b')',
            End::Words(ws) => ws.contains(&self.plain()),
            End::Case => self.has(";;") || self.has(";&") || self.plain() == "esac",
        }
    }
    fn list(&mut self, end: End) -> R<()> {
        self.depth += 1;
        if self.depth > 60 { return no("nested too deeply"); }
        let mut n = 0;
        loop {
            self.newlines()?;
            if self.at_end(end) {
                if n == 0 && matches!(end, End::Words(_)) { return no("syntax"); }
                break;
            }
            if self.eof() { return no("syntax"); }
            self.and_or()?;
            n += 1;
            self.blanks()?;
            if self.at_end(end) { break; }
            match self.c() {
                b'\n' => {}
                b';' if self.at(1) != b';' && self.at(1) != b'&' => self.i += 1,
                b'&' if self.at(1) != b'&' && self.at(1) != b'>' => { self.i += 1; self.sh.vars.clear(); }
                _ => return no("syntax"),
            }
        }
        self.depth -= 1;
        Ok(())
    }
    fn and_or(&mut self) -> R<()> {
        self.pipeline()?;
        let mut chained = false;
        loop {
            self.blanks()?;
            if self.has("&&") || self.has("||") {
                self.i += 2;
                chained = true;
                self.sh.vars.clear();
                self.newlines()?;
                self.pipeline()?;
            } else { break }
        }
        if chained { self.sh.vars.clear(); }
        Ok(())
    }
    fn pipeline(&mut self) -> R<()> {
        while matches!(self.plain(), "!" | "time") {
            let t = self.plain().len();
            self.i += t;
            self.blanks()?;
            if self.c() == b'-' { return no("option to `time`"); }
        }
        self.command()?;
        loop {
            self.blanks()?;
            if self.c() == b'|' && self.at(1) != b'|' {
                self.i += if self.at(1) == b'&' { 2 } else { 1 };
                self.sh.vars.clear();
                self.newlines()?;
                self.command()?;
                self.sh.vars.clear();
            } else { return Ok(()) }
        }
    }
    fn body(&mut self, ends: &'static [&'static str]) -> R<String> {
        self.sh.vars.clear();
        self.list(End::Words(ends))?;
        self.sh.vars.clear();
        let w = self.plain().to_string();
        self.i += w.len();
        Ok(w)
    }
    fn subshell(&mut self) -> R<()> {
        // self.i is just past "("
        self.sh.spend(self.sh.vars.len() * 32)?;
        let saved = self.sh.vars.clone();
        let outer = std::mem::take(&mut self.heredocs);
        self.list(End::Paren)?;
        if !self.heredocs.is_empty() { return no("here-document crosses a parenthesis"); }
        self.heredocs = outer;
        self.i += 1;
        self.sh.vars = saved;
        Ok(())
    }
    fn command(&mut self) -> R<()> {
        let kw = self.plain().to_string();
        if self.has("((") {
            self.i += 2;
            self.arith()?;
        } else if self.c() == b'(' {
            self.i += 1;
            self.blanks()?;
            if self.c() == b')' { return no("syntax"); }
            self.subshell()?;
        } else if RESERVED.contains(&kw.as_str()) {
            self.i += kw.len();
            match kw.as_str() {
                "{" => { self.body(&["}"])?; }
                "if" => {
                    self.body(&["then"])?;
                    loop {
                        match self.body(&["elif", "else", "fi"])?.as_str() {
                            "elif" => { self.body(&["then"])?; }
                            "else" => { self.body(&["fi"])?; break }
                            _ => break,
                        }
                    }
                }
                "while" | "until" => { self.body(&["do"])?; self.body(&["done"])?; }
                "for" => self.for_loop()?,
                "case" => self.case()?,
                "[[" => self.cond()?,
                "function" => {
                    self.blanks()?;
                    let n = self.plain().to_string();
                    self.i += n.len();
                    self.blanks()?;
                    if self.c() == b'(' { self.i += 1; self.blanks()?; if self.c() != b')' { return no("syntax") } self.i += 1; }
                    self.function(&n)?;
                }
                _ => return no("syntax"),
            }
        } else {
            return self.simple();
        }
        loop {
            self.blanks()?;
            if !self.redirect()? { return Ok(()) }
        }
    }
    fn function(&mut self, name: &str) -> R<()> {
        if !is_ident(name) { return no("unusual function name"); }
        self.newlines()?;
        if self.c() != b'(' && self.plain() != "{" { return no("unusual function body"); }
        self.sh.no_tracking = true;
        self.sh.vars.clear();
        self.command()
    }
    fn for_loop(&mut self) -> R<()> {
        self.blanks()?;
        let n = self.plain().to_string();
        if !is_ident(&n) { return no("unusual for loop"); }
        self.i += n.len();
        self.newlines()?;
        let mut numeric = false;
        if self.plain() == "in" {
            self.i += 2;
            numeric = true;
            loop {
                self.blanks()?;
                if matches!(self.c(), b';' | b'\n') { break }
                let w = self.word(false)?;
                for a in self.expand(&w)? { numeric &= a.known().is_some_and(is_num); }
            }
        }
        self.sh.wrote(&n, if numeric { Some("0") } else { None })?;
        self.blanks()?;
        if self.c() == b';' { self.i += 1 }
        self.expect("do")?;
        self.body(&["done"])?;
        Ok(())
    }
    fn case(&mut self) -> R<()> {
        self.blanks()?;
        self.word(false)?;
        self.expect("in")?;
        loop {
            self.newlines()?;
            if self.plain() == "esac" { self.i += 4; break }
            if self.c() == b'(' { self.i += 1 }
            loop {
                self.blanks()?;
                self.word(false)?;
                self.blanks()?;
                match self.c() { b'|' => self.i += 1, b')' => { self.i += 1; break } _ => return no("syntax") }
            }
            self.sh.vars.clear();
            self.list(End::Case)?;
            self.sh.vars.clear();
            if self.has(";;&") { self.i += 3 } else if self.c() == b';' { self.i += 2 }
        }
        Ok(())
    }
    fn cond(&mut self) -> R<()> {
        if !matches!(self.c(), b' ' | b'\t' | b'\n') { return no("syntax"); }
        let mut n = 0;
        let mut prev = String::new();
        loop {
            self.newlines()?;
            if self.eof() { return no("syntax"); }
            if self.plain() == "]]" { if n == 0 { return no("syntax") } self.i += 2; return Ok(()) }
            n += 1;
            if self.has("&&") || self.has("||") { self.i += 2; prev.clear(); continue }
            if matches!(self.c(), b'(' | b')' | b'<' | b'>') { return no("grouping or ordering inside [[ ]]"); }
            let w = self.word(false)?;
            if matches!(prev.as_str(), "-v" | "-R" | "=~") { return no("[[ ]] operator that can run code"); }
            if matches!(w.raw.as_str(), "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge") {
                return no("arithmetic inside [[ ]]");
            }
            prev = w.raw;
        }
    }
    /// Contents of (( )) or $(( )); self.i is just past the opening "((".
    fn arith(&mut self) -> R<()> {
        let a = self.i;
        let mut d = 0;
        loop {
            match self.c() {
                b'(' => d += 1,
                b')' if d == 0 => break,
                b')' => d -= 1,
                c if c.is_ascii_alphanumeric() || b"_ \t+-*/%<>=!&|^~?:,".contains(&c) => {}
                _ => return no("arithmetic with nested expansion"),
            }
            self.i += 1;
        }
        let t = self.text(a, self.i);
        if self.at(1) != b')' || t.trim().is_empty() { return no("ambiguous (("); }
        self.i += 2;
        for tok in t.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').filter(|x| !x.is_empty()) {
            if is_ident(tok) { guard_name(tok)?; self.sh.arith_used.insert(tok.into()); }
            else if !is_num(tok) { return no("unusual number"); }
        }
        self.sh.vars.clear();
        Ok(())
    }

    // ---- words ----
    fn word(&mut self, assign: bool) -> R<Word> {
        let start = self.i;
        let mut w = Word::default();
        let mut lit = String::new();
        macro_rules! push { ($p:expr) => {{ if !lit.is_empty() { w.parts.push(Part::Lit(std::mem::take(&mut lit))) } w.parts.push($p) }} }
        loop {
            let c = self.c();
            if self.eof() { break }
            match c {
                b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b')' => break,
                b'<' | b'>' if self.at(1) == b'(' => { self.i += 2; self.subshell()?; push!(Part::Dyn(true)); }
                b'<' | b'>' => break,
                b'(' => return no("unexpected ("),
                b'\\' => {
                    if self.at(1) == b'\n' || self.i + 1 >= self.s.len() { return no("line continuation inside a token"); }
                    let n = self.char_len(1);
                    let t = self.text(self.i + 1, self.i + 1 + n);
                    push!(Part::Quoted(t));
                    self.i += 1 + n;
                }
                b'\'' => {
                    let a = self.i + 1;
                    self.i = a;
                    while !self.eof() && self.c() != b'\'' { self.i += 1 }
                    if self.eof() { return no("unclosed quote"); }
                    let t = self.text(a, self.i);
                    push!(Part::Quoted(t));
                    self.i += 1;
                }
                b'"' => { self.i += 1; push!(Part::Quoted(String::new())); let ps = self.dquote(Some(b'"'))?; w.parts.extend(ps); }
                b'$' if self.at(1) == b'\'' => { self.i += 2; let t = self.ansi()?; push!(Part::Quoted(t)); }
                b'$' if self.at(1) == b'"' => return no("translated string"),
                b'$' | b'`' => { let p = self.dollar(false)?; match p { Part::Lit(t) => lit.push_str(&t), p => push!(p) } }
                _ => { let n = self.char_len(0); lit.push_str(&self.text(self.i, self.i + n)); self.i += n; }
            }
        }
        if !lit.is_empty() { w.parts.push(Part::Lit(lit)); }
        if self.i == start { return no("syntax"); }
        w.raw = self.text(start, self.i);
        let _ = assign;
        Ok(w)
    }
    fn char_len(&self, k: usize) -> usize {
        let c = self.at(k);
        if c < 0x80 { 1 } else if c < 0xE0 { 2 } else if c < 0xF0 { 3 } else { 4 }
    }
    /// Double-quoted text (or a here-document body when `close` is None).
    fn dquote(&mut self, close: Option<u8>) -> R<Vec<Part>> {
        let mut parts = vec![];
        let mut t = String::new();
        loop {
            if self.eof() { if close.is_some() { return no("unclosed quote") } break }
            let c = self.c();
            if Some(c) == close { self.i += 1; break }
            match c {
                b'\\' => {
                    let n = self.at(1);
                    if n == b'\n' { return no("line continuation inside a token"); }
                    if b"$`\\".contains(&n) || (n == b'"' && close.is_some()) { t.push(n as char); self.i += 2; } else { t.push('\\'); self.i += 1; }
                }
                b'$' | b'`' => match self.dollar(true)? {
                    Part::Lit(x) => t.push_str(&x),
                    p => { parts.push(Part::Quoted(std::mem::take(&mut t))); parts.push(p); }
                },
                _ => { let n = self.char_len(0); t.push_str(&self.text(self.i, self.i + n)); self.i += n; }
            }
        }
        parts.push(Part::Quoted(t));
        Ok(parts)
    }
    fn ansi(&mut self) -> R<String> {
        let mut t = String::new();
        loop {
            if self.eof() { return no("unclosed quote"); }
            match self.c() {
                b'\'' => { self.i += 1; return Ok(t) }
                b'\\' => {
                    let hex = |b: u8| (b as char).to_digit(16);
                    match self.at(1) {
                        b'n' => t.push('\n'), b't' => t.push('\t'), b'\\' => t.push('\\'), b'\'' => t.push('\''), b'"' => t.push('"'),
                        b'x' => match (hex(self.at(2)), hex(self.at(3))) {
                            (Some(a), Some(b)) if (32..127).contains(&(a * 16 + b)) => { t.push((a * 16 + b) as u8 as char); self.i += 2; }
                            _ => return no("unusual escape in $'...'"),
                        },
                        _ => return no("unusual escape in $'...'"),
                    }
                    self.i += 2;
                }
                _ => { let n = self.char_len(0); t.push_str(&self.text(self.i, self.i + n)); self.i += n; }
            }
        }
    }
    fn dollar(&mut self, q: bool) -> R<Part> {
        if self.c() == b'`' {
            let mut t = Vec::new();
            self.i += 1;
            loop {
                if self.eof() { return no("unclosed `"); }
                match self.c() {
                    b'`' => { self.i += 1; break }
                    b'\\' if b"\\`$".contains(&self.at(1)) || (q && self.at(1) == b'"') => { t.push(self.at(1)); self.i += 2; }
                    c => { t.push(c); self.i += 1; }
                }
            }
            let src = String::from_utf8(t).map_err(|_| "encoding")?;
            self.sh.spend(self.sh.vars.len() * 32)?;
            let saved = self.sh.vars.clone();
            if self.depth > 20 { return no("nested too deeply"); }
            run(&src, self.sh, self.depth + 1)?;
            self.sh.vars = saved;
            return Ok(Part::Dyn(q));
        }
        self.i += 1;
        let c = self.c();
        if self.has("((") { self.i += 2; self.arith()?; return Ok(Part::Dyn(q)); }
        match c {
            b'(' => { self.i += 1; self.subshell()?; Ok(Part::Dyn(q)) }
            b'[' => no("old $[ ] arithmetic"),
            b'{' => { self.i += 1; self.param(q) }
            b'\\' if self.at(1) == b'\n' => no("line continuation inside a token"),
            _ if c.is_ascii_alphabetic() || c == b'_' => {
                let a = self.i;
                while self.c().is_ascii_alphanumeric() || self.c() == b'_' { self.i += 1 }
                Ok(Part::Var(self.text(a, self.i), q))
            }
            b'@' | b'*' => { self.i += 1; Ok(Part::Dyn(false)) }
            _ if c.is_ascii_digit() || b"#?$!-".contains(&c) && !self.eof() => { self.i += 1; Ok(Part::Dyn(q)) }
            _ => Ok(Part::Lit("$".into())),
        }
    }
    fn param(&mut self, q: bool) -> R<Part> {
        self.depth += 1;
        if self.depth > 60 { return no("nested too deeply"); }
        let r = self.param_body(q);
        self.depth -= 1;
        r
    }
    fn param_body(&mut self, q: bool) -> R<Part> {
        if self.c() == b'!' { return no("indirect expansion"); }
        let mut q = q;
        if self.c() == b'#' { self.i += 1; }
        let a = self.i;
        if self.c().is_ascii_alphabetic() || self.c() == b'_' { while self.c().is_ascii_alphanumeric() || self.c() == b'_' { self.i += 1 } }
        else if self.c().is_ascii_digit() { while self.c().is_ascii_digit() { self.i += 1 } }
        else if self.c() == b'@' || self.c() == b'*' { self.i += 1; q = false; }
        else { return no("unusual ${ } expansion"); }
        let name = self.text(a, self.i);
        let counted = self.s[a - 1] == b'#';
        if self.c() == b'}' { self.i += 1; return Ok(if counted || !is_ident(&name) { Part::Dyn(q) } else { Part::Var(name, q) }); }
        if self.c() == b'[' {
            self.i += 1;
            let b = self.i;
            while self.c().is_ascii_digit() || self.c() == b'@' || self.c() == b'*' { self.i += 1 }
            let ix = self.text(b, self.i);
            if self.c() != b']' || !(is_num(&ix) || ix == "@" || ix == "*") { return no("computed array index"); }
            self.i += 1;
            if !is_num(&ix) { q = false }
            if self.c() == b'}' { self.i += 1; return Ok(Part::Dyn(q)); }
        }
        if counted { return no("unusual ${ } expansion"); }
        match self.c() {
            b'@' => return no("${x@...} can run code"),
            b':' if !b"-+=?".contains(&self.at(1)) => {
                self.i += 1;
                while self.c().is_ascii_digit() || b": -".contains(&self.c()) { self.i += 1 }
                if self.c() != b'}' { return no("computed substring position"); }
            }
            b':' | b'-' | b'+' | b'=' | b'?' | b'#' | b'%' | b'/' | b'^' | b',' => {
                if self.c() == b'=' || self.has(":=") { self.sh.wrote(&name, None)?; }
                self.i += 1;
            }
            _ => return no("unusual ${ } expansion"),
        }
        loop {
            if self.eof() { return no("unclosed ${"); }
            match self.c() {
                b'}' => { self.i += 1; return Ok(Part::Dyn(q && self.s[self.i - 1] == b'}')) }
                b'\'' | b'"' | b'{' | b'<' | b'>' => return no("quotes inside ${ }"),
                b'\\' => { if self.at(1) == b'\n' { return no("line continuation inside a token") } self.i += 2 }
                b'$' | b'`' => { if self.at(1) == b'\'' || self.at(1) == b'"' { return no("quotes inside ${ }") } self.dollar(q)?; }
                _ => self.i += 1,
            }
        }
    }

    // ---- expansion ----
    fn value(&self, w: &Word, from: usize) -> Option<String> {
        // `from` = bytes of the leading literal to skip (NAME= prefix)
        let mut v = String::new();
        for (k, p) in w.parts.iter().enumerate() {
            match p {
                Part::Lit(t) => {
                    let t = if k == 0 { &t[from..] } else { t };
                    if t.starts_with('~') && v.is_empty() || t.contains(":~") || t.contains("=~") { return None }
                    v.push_str(t)
                }
                Part::Quoted(t) => v.push_str(t),
                Part::Var(n, _) => {
                    v.push_str(self.sh.vars.get(n)?);
                    if v.len() > MAX_VALUE { return None }
                }
                Part::Dyn(_) => return None,
            }
        }
        Some(v)
    }
    fn expand(&self, w: &Word) -> R<Vec<Arg>> {
        let mut single = true;
        let mut lits = String::new();
        for p in &w.parts {
            match p {
                Part::Lit(t) => lits.push_str(t),
                Part::Quoted(_) => lits.push('\u{1}'),
                Part::Var(_, q) | Part::Dyn(q) => { single &= *q; lits.push('\u{1}') }
            }
        }
        let magic = lits.contains(['*', '?']) || (lits.contains('[') && w.raw != "[") || (lits.contains('{') && w.raw != "{" && w.raw != "{}");
        if magic { return Ok(vec![Arg::Many(w.raw.clone())]) }
        if lits.starts_with('~') || lits.contains(":~") || lits.contains("=~") { return Ok(vec![Arg::One(w.raw.clone())]) }
        // Known pieces, applying the word splitting bash does with the default IFS.
        let mut done: Vec<String> = vec![];
        let mut cur: Option<String> = None;
        if w.raw == "$IFS" { return Ok(vec![]) }
        for p in &w.parts {
            match p {
                Part::Lit(t) | Part::Quoted(t) => cur.get_or_insert_with(String::new).push_str(t),
                Part::Dyn(_) => return Ok(vec![if single { Arg::One(w.raw.clone()) } else { Arg::Many(w.raw.clone()) }]),
                Part::Var(n, q) => {
                    let v = if n == "IFS" { " \t\n".to_string() } else {
                        match self.sh.vars.get(n) { Some(v) => v.clone(), None => return Ok(vec![if single { Arg::One(w.raw.clone()) } else { Arg::Many(w.raw.clone()) }]) }
                    };
                    if cur.as_ref().map_or(0, String::len) > MAX_WORK / 8 { return no("too long"); }
                    if *q { cur.get_or_insert_with(String::new).push_str(&v); continue }
                    if done.len() * 8 + v.len() > MAX_WORK / 8 { return no("too long"); }
                    if v.contains(['*', '?', '[', '\\']) { return Ok(vec![Arg::Many(w.raw.clone())]) }
                    for ch in v.chars() {
                        if matches!(ch, ' ' | '\t' | '\n') { if let Some(x) = cur.take() { done.push(x) } } else { cur.get_or_insert_with(String::new).push(ch) }
                    }
                }
            }
        }
        if let Some(x) = cur { done.push(x) }
        Ok(done.into_iter().map(Arg::Known).collect())
    }

    // ---- redirects, here-documents ----
    fn redirect(&mut self) -> R<bool> {
        let mut j = self.i;
        while j < self.s.len() && self.s[j].is_ascii_digit() { j += 1 }
        let start = self.i;
        self.i = j;
        let op = ["<<<", "<<-", "<<", "<>", "<&", "<", "&>>", "&>", ">>", ">|", ">&", ">"].iter().find(|o| self.has(o)).copied();
        let Some(op) = op else { self.i = start; return Ok(false) };
        if op.starts_with('&') && j != start { self.i = start; return Ok(false) }
        if (op == "<" || op == ">") && self.at(1) == b'(' { self.i = start; return Ok(false) }
        self.i += op.len();
        self.blanks()?;
        if op == "<<" || op == "<<-" {
            let raw = self.word(false)?.raw;
            let (d, quoted) = match raw.as_bytes()[0] {
                q @ (b'\'' | b'"') if raw.len() > 2 && raw.as_bytes()[raw.len() - 1] == q => (raw[1..raw.len() - 1].to_string(), true),
                _ => (raw.clone(), false),
            };
            if d.is_empty() || !d.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') { return no("unusual here-document delimiter"); }
            self.heredocs.push((d, quoted, op == "<<-"));
            return Ok(true);
        }
        let w = self.word(false)?;
        if op == "<<<" { return Ok(true) }
        let mut v = self.expand(&w)?;
        let target = if v.len() == 1 { v.remove(0) } else { Arg::One(w.raw) };
        self.sh.out.redirects.push(Redirect { op: op.into(), target });
        Ok(true)
    }
    fn read_heredocs(&mut self) -> R<()> {
        for (delim, quoted, dash) in std::mem::take(&mut self.heredocs) {
            let mut body = String::new();
            loop {
                if self.eof() { return no("unfinished here-document"); }
                let a = self.i;
                while !self.eof() && self.c() != b'\n' { self.i += 1 }
                let mut line = self.text(a, self.i);
                self.i = (self.i + 1).min(self.s.len());
                if dash { line = line.trim_start_matches('\t').to_string() }
                if line == delim { break }
                body.push_str(&line);
                body.push('\n');
            }
            if !quoted {
                let mut p = P { s: body.as_bytes(), i: 0, sh: self.sh, depth: self.depth + 1, heredocs: vec![] };
                p.dquote(None)?;
            }
        }
        Ok(())
    }

    // ---- simple commands ----
    fn simple(&mut self) -> R<()> {
        let mut assigns: Vec<(String, Word, usize, bool)> = vec![];
        let mut words: Vec<Word> = vec![];
        let mut redirected = false;
        loop {
            self.blanks()?;
            if self.redirect()? { redirected = true; continue }
            if self.eof() || (b"\n;&|()".contains(&self.c())) {
                if self.c() == b'(' && words.len() == 1 && assigns.is_empty() && !redirected {
                    self.i += 1;
                    self.blanks()?;
                    if self.c() != b')' { return no("syntax"); }
                    self.i += 1;
                    let n = words[0].raw.clone();
                    return self.function(&n);
                }
                break;
            }
            let start = self.i;
            if words.is_empty() {
                let mut j = start;
                while j < self.s.len() && (self.s[j].is_ascii_alphanumeric() || self.s[j] == b'_') { j += 1 }
                let name = self.text(start, j);
                if assigns.is_empty() && !redirected && is_ident(&name) && self.s.get(j) == Some(&b'(') {
                    self.i = j + 1;
                    self.blanks()?;
                    if self.c() != b')' { return no("syntax"); }
                    self.i += 1;
                    return self.function(&name);
                }
                if is_ident(&name) {
                    let plus = self.s.get(j) == Some(&b'+') && self.s.get(j + 1) == Some(&b'=');
                    if self.s.get(j) == Some(&b'[') { return no("assignment to an array element"); }
                    if plus || self.s.get(j) == Some(&b'=') {
                        let skip = name.len() + 1 + plus as usize;
                        guard_name(&name).or_else(|e| if name == "IFS" { Ok(()) } else { Err(e) })?;
                        self.sh.note_env(&name);
                        self.sh.vars.remove(&name);
                        if self.s.get(start + skip) == Some(&b'(') {
                            self.i = start + skip + 1;
                            loop {
                                self.newlines()?;
                                if self.c() == b')' { self.i += 1; break }
                                if self.c() == b'[' { return no("array with explicit indexes"); }
                                self.word(false)?;
                            }
                            if !matches!(self.c(), b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b')' | 0) { return no("syntax") }
                            self.sh.wrote(&name, None)?;
                            assigns.push((name, Word { parts: vec![Part::Dyn(true)], raw: String::new() }, 0, true));
                            continue;
                        }
                        let w = self.word(true)?;
                        assigns.push((name, w, skip, plus));
                        continue;
                    }
                }
            }
            words.push(self.word(false)?);
        }
        if words.is_empty() {
            if assigns.is_empty() && !redirected { return no("syntax"); }
            for (n, w, skip, plus) in assigns {
                let v = if plus { None } else { self.value(&w, skip) };
                let arith = w.parts.len() == 2 && w.raw[skip.min(w.raw.len())..].starts_with("$((") && matches!(w.parts[1], Part::Dyn(_));
                self.sh.wrote(&n, if arith { Some("0") } else { v.as_deref() })?;
                if let Some(v) = v { if v.len() <= MAX_VALUE && !self.sh.no_tracking && trackable(&n) { self.sh.vars.insert(n, v); } }
            }
            return Ok(());
        }
        let mut args = vec![];
        for w in &words {
            let v = self.expand(w)?;
            self.sh.spend(v.iter().map(|a| 8 + a.known().map_or(0, str::len)).sum())?;
            args.extend(v);
        }
        for (n, _, _, _) in &assigns {
            if n == "IFS" && args.first().and_then(Arg::known) != Some("read") { return no("changes how words are split"); }
        }
        if args.is_empty() { return no("program name is computed at run time"); }
        self.dispatch(args)
    }
    fn dispatch(&mut self, args: Vec<Arg>) -> R<()> {
        let Some(name) = args.first().and_then(Arg::known).map(str::to_string) else { return no("program name is computed at run time") };
        self.sh.spend(args.len() * 8)?;
        self.depth += 1;
        if self.depth > 60 { return no("nested too deeply"); }
        let r = self.dispatch_one(name, args);
        self.depth -= 1;
        r
    }
    fn dispatch_one(&mut self, name: String, args: Vec<Arg>) -> R<()> {
        self.sh.out.commands.push(args.clone());
        // A program at an odd path is its own thing, whatever it is called.
        let Some(base) = trusted_name(&name).map(str::to_string) else { return Ok(()) };
        let rest = &args[1..];
        let known: Vec<Option<&str>> = rest.iter().map(Arg::known).collect();
        let first = known.first().copied().flatten();
        let is_dash = |a: Option<&str>| a.is_some_and(|x| x.starts_with('-'));
        match base.as_str() {
            "command" | "builtin" | "exec" | "nohup" | "sudo" | "time" | "nice" | "setsid" | "stdbuf" | "ionice" => {
                if rest.is_empty() { return Ok(()) }
                if base == "command" && matches!(first, Some("-v" | "-V")) { return Ok(()) }
                if first.is_none() { return no("program name is computed at run time"); }
                if is_dash(first) { return no("wrapper with options"); }
                if base == "sudo" && first.unwrap().contains('=') { return no("wrapper with options"); }
                self.dispatch(rest.to_vec())
            }
            "env" => {
                let mut k = 0;
                while let Some(Some(a)) = known.get(k) {
                    if a.starts_with('-') { return no("wrapper with options"); }
                    let Some((n, _)) = a.split_once('=') else { break };
                    guard_name(n)?;
                    self.sh.note_env(n);
                    k += 1;
                }
                if k == rest.len() { return Ok(()) }
                self.dispatch(rest[k..].to_vec())
            }
            "timeout" => {
                if first.is_none() || is_dash(first) { return no("wrapper with options"); }
                if rest.len() < 2 { return Ok(()) }
                self.dispatch(rest[1..].to_vec())
            }
            "xargs" => {
                let mut k = 0;
                while k < known.len() {
                    match known[k] {
                        Some("-0" | "-r") => k += 1,
                        Some("-n" | "-P") if known.get(k + 1).copied().flatten().is_some_and(is_num) => k += 2,
                        Some(a) if !a.starts_with('-') => break,
                        _ => return no("wrapper with options"),
                    }
                }
                let mut v = rest[k..].to_vec();
                if v.is_empty() { return Ok(()) }
                v.push(Arg::Many("<input>".into()));
                self.dispatch(v)
            }
            "find" => {
                let mut k = 0;
                while k < rest.len() {
                    if matches!(rest[k], Arg::Many(_)) && k > 0 { return no("find options computed at run time"); }
                    if matches!(known[k], Some("-exec" | "-execdir" | "-ok" | "-okdir")) {
                        let mut v = vec![];
                        k += 1;
                        while k < rest.len() && known[k] != Some(";") && !(known[k] == Some("+") && v.last() == Some(&Arg::Many("{}".into()))) {
                            v.push(match known[k] { Some(a) if a.contains("{}") => Arg::Many("{}".into()), _ => rest[k].clone() });
                            k += 1;
                        }
                        if k == rest.len() || v.is_empty() { return no("unfinished -exec"); }
                        self.dispatch(v)?;
                    }
                    k += 1;
                }
                Ok(())
            }
            "bash" | "sh" | "dash" | "zsh" | "ksh" => {
                if matches!(first, Some("--version")) { return Ok(()) }
                let (Some("-c" | "-lc" | "-ec"), Some(Some(src))) = (first, known.get(1)) else { return no("runs a script this text does not contain") };
                if base != "bash" && !src.bytes().all(|c| c.is_ascii_alphanumeric() || b" _./=:;\n|'\"-,".contains(&c)) { return no("inner script for a different shell"); }
                let src = src.trim_end_matches('\n').to_string();
                if self.depth > 20 { return no("nested too deeply"); }
                let saved = std::mem::take(&mut self.sh.vars);
                run(&src, self.sh, self.depth + 1)?;
                self.sh.vars = saved;
                Ok(())
            }
            "eval" => {
                if known.iter().any(Option::is_none) { return no("eval of text computed at run time"); }
                let src = known.iter().map(|a| a.unwrap()).collect::<Vec<_>>().join(" ");
                if self.depth > 20 { return no("nested too deeply"); }
                run(&src, self.sh, self.depth + 1)
            }
            "[" | "test" => {
                let mut a = known.clone();
                if base == "[" { if a.pop() != Some(Some("]")) { return no("syntax") } }
                if a.contains(&Some("-v")) || a.contains(&Some("-R")) { return no("test -v can run code"); }
                if rest.iter().any(|x| matches!(x, Arg::Many(_))) { return no("unquoted expansion inside a test"); }
                let unknown = a.iter().any(Option::is_none);
                let ok = !unknown || a.len() == 1 || (a.len() == 2 && a[0].is_some()) || (a.len() == 3 && matches!(a[1], Some("=" | "==" | "!=" | "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge")));
                if ok { Ok(()) } else { no("test whose shape depends on run-time text") }
            }
            "printf" => if first.is_none() && !rest.is_empty() || is_dash(first) { no("printf with options") } else { Ok(()) },
            "read" => {
                let mut k = 0;
                while k < known.len() {
                    match known[k] {
                        Some("-r" | "-s" | "-rs") => k += 1,
                        Some("-p" | "-t" | "-n" | "-d") => k += 2,
                        Some(n) if is_ident(n) => { self.sh.wrote(n, None)?; k += 1 }
                        _ => return no("read into a computed name"),
                    }
                }
                self.sh.vars.clear();
                Ok(())
            }
            "export" | "readonly" | "declare" | "typeset" | "local" => {
                self.sh.vars.clear();
                if base != "export" { self.sh.no_tracking = true }
                for a in rest {
                    let t = match a { Arg::Known(t) | Arg::One(t) | Arg::Many(t) => t };
                    if matches!(a, Arg::Known(_)) && matches!(t.as_str(), "-x" | "-r" | "-g" | "-p") { continue }
                    let n = t.split('=').next().unwrap();
                    if !is_ident(n) { return no("declares a computed name"); }
                    self.sh.wrote(n, None)?;
                }
                Ok(())
            }
            "unset" => {
                for a in known { match a { Some(n) if is_ident(n) => self.sh.wrote(n, None)?, _ => return no("unset of a computed name") } }
                Ok(())
            }
            "set" => {
                let mut k = 0;
                while k < known.len() {
                    match known[k] {
                        Some("--") => break,
                        Some("-o") if known.get(k + 1) == Some(&Some("pipefail")) => k += 2,
                        Some("-euo") if known.get(k + 1) == Some(&Some("pipefail")) => k += 2,
                        Some(a) if a.len() > 1 && a.starts_with('-') && a[1..].bytes().all(|c| b"eux".contains(&c)) => k += 1,
                        _ => return no("changes shell options"),
                    }
                }
                Ok(())
            }
            "jobs" | "wait" if !rest.is_empty() => no("job control"),
            "source" | "." | "shopt" | "enable" | "alias" | "unalias" | "hash" | "mapfile" | "readarray" | "getopts" | "complete" | "compgen" | "compopt" | "bind" | "fc" | "history" | "trap" | "let" | "coproc" | "fg" | "bg" | "suspend" | "logout" | "disown" => no("builtin that can change or run code"),
            _ => Ok(()),
        }
    }
}
