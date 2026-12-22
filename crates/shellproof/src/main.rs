//! `shellproof 'command'` prints the report as JSON.
//! `shellproof --batch` reads NUL-separated commands and prints one report per line.
//! Exit code: 0 read only, 1 has effects, 2 ask.
use std::io::{Read, Write};
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--batch"] {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf).expect("input must be UTF-8");
        let mut out = std::io::stdout().lock();
        for c in buf.strip_suffix('\0').unwrap_or(&buf).split('\0') {
            writeln!(out, "{}", shellproof::check(c).to_json()).unwrap();
        }
        return;
    }
    let [command] = args.as_slice() else {
        eprintln!("usage: shellproof 'command' | shellproof --batch");
        std::process::exit(64);
    };
    let r = shellproof::check(command);
    println!("{}", r.to_json());
    std::process::exit(match r.verdict { shellproof::Verdict::ReadOnly => 0, shellproof::Verdict::HasEffects => 1, shellproof::Verdict::Ask => 2 });
}
