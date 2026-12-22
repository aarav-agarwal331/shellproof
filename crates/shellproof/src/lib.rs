//! Tells you what a bash command will do before it runs.
//!
//! ```
//! let r = shellproof::check("git status && git diff");
//! assert_eq!(r.verdict, shellproof::Verdict::ReadOnly);
//! ```
#![forbid(unsafe_code)]
mod effects;
mod json;
mod parse;
pub use effects::{Effect, Kind};
pub use parse::{Arg, Redirect};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Every program is known and only reads.
    ReadOnly,
    /// Every program that will start is listed, and at least one may change something.
    HasEffects,
    /// The text alone doesn't settle what will run. `reason` says why.
    Ask,
}
#[derive(Debug)]
pub struct Report {
    pub verdict: Verdict,
    pub reason: Option<String>,
    /// Everything bash can start. Only complete when the verdict isn't `Ask`.
    pub commands: Vec<Vec<Arg>>,
    pub redirects: Vec<Redirect>,
    pub effects: Vec<Effect>,
}

pub fn check(command: &str) -> Report {
    let a = parse::analyze(command.trim_end_matches('\n'));
    let effects = effects::effects(&a);
    let verdict = if a.refusal.is_some() {
        Verdict::Ask
    } else if effects.iter().all(|e| e.kind == Kind::Read) {
        Verdict::ReadOnly
    } else {
        Verdict::HasEffects
    };
    Report { verdict, reason: a.refusal, commands: a.commands, redirects: a.redirects, effects }
}
impl Report {
    pub fn to_json(&self) -> String { json::report(self) }
}
