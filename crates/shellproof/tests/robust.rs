//! Commands can come from an attacker, so no input may crash or stall the reader.
use shellproof::{check, Verdict};
use std::time::Instant;

fn quick(name: &str, src: String) {
    let t = Instant::now();
    check(&src);
    assert!(t.elapsed().as_secs_f64() < 3.0, "{name} took {:?}", t.elapsed());
}
#[test]
fn bombs() {
    let n = 50_000;
    for (open, close) in [("$(", ")"), ("(", ")"), ("${x:-", "}"), ("\"$(", ")\""), ("{ ", "; }"), ("if ", "; then a; fi"), ("a() { ", "; }"), ("<(", ")"), ("! ", ""), ("`", "`"), ("$((", "))"), ("eval ", ""), ("command ", ""), ("env ", ""), ("find . -exec ", " \\;"), ("a | ", ""), ("a && ", ""), ("x=1; ", ""), ("a <<E\n", "E\n"), ("[[ ", " ]]")] {
        quick(open, format!("{}a{}", open.repeat(n), close.repeat(n)));
        quick(open, open.repeat(n));
    }
    quick("doubling", format!("x=aaaaaaaa; {} $x", "x=$x$x; ".repeat(100)));
    quick("eval doubling", format!("x=ls; {} eval \"$x\"", "x=\"eval '$x'; $x\"; ".repeat(40)));
    quick("many words", format!("x='{}'; a {}", "b ".repeat(2000), "$x ".repeat(20_000)));
    quick("many variables in subshells", (0..8000).map(|i| format!("v{i}=1; $(a); ")).collect());
    quick("long", "ls a; ".repeat(170_000));
}
#[test]
fn random_text_never_panics() {
    let pieces = ["a", "é", "\u{0}", "\r", " ", "\n", ";", "&", "|", "(", ")", "{", "}", "<", ">", "'", "\"", "\\", "$", "`", "#", "=", "x=", "$x", "${", "$((", "))", "[[", "]]", "[", "]", "-", "--", "<<E\n", "E\n", "if ", "for x in ", "do ", "case ", "in ", "eval ", "find ", "-exec ", "xargs ", "env ", "git ", "sed ", "s/a/b/", "~", "*", "1", "🙂", "$'", "\\x4"];
    let mut s = 0x9E3779B97F4A7C15u64;
    let mut next = |n: usize| { s ^= s << 13; s ^= s >> 7; s ^= s << 17; (s % n as u64) as usize };
    for _ in 0..300_000 {
        let k = next(14);
        let src: String = (0..k).map(|_| pieces[next(pieces.len())]).collect();
        check(&src).to_json();
    }
}
#[test]
fn control_characters_are_refused() {
    assert_eq!(check("ls \u{1}").verdict, Verdict::Ask);
}
