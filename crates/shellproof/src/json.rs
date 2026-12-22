use crate::{Arg, Report, Verdict};
fn string(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 32 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}
fn arg(a: &Arg) -> String {
    match a {
        Arg::Known(s) => string(s),
        Arg::One(s) => format!("{{\"one\":{}}}", string(s)),
        Arg::Many(s) => format!("{{\"many\":{}}}", string(s)),
    }
}
fn list<T>(v: &[T], f: impl Fn(&T) -> String) -> String { format!("[{}]", v.iter().map(f).collect::<Vec<_>>().join(",")) }
pub fn report(r: &Report) -> String {
    let verdict = match r.verdict { Verdict::ReadOnly => "read_only", Verdict::HasEffects => "has_effects", Verdict::Ask => "ask" };
    format!(
        "{{\"verdict\":\"{}\",\"reason\":{},\"effects\":{},\"commands\":{}}}",
        verdict,
        r.reason.as_deref().map_or("null".into(), string),
        list(&r.effects, |e| format!("{{\"kind\":\"{}\",\"program\":{},\"targets\":{}}}", e.kind.name(), string(&e.program), list(&e.targets, arg))),
        list(&r.commands, |c| list(c, arg)),
    )
}
