// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
//! mcookie — generate magic cookies for xauth (util-linux port).

use sigmaos_mcookie as mc;
use std::ffi::OsString;
use std::io::Write;
use std::process::exit;
use std::sync::OnceLock;

static PROG: OnceLock<String> = OnceLock::new();
static ARGV0: OnceLock<String> = OnceLock::new();

fn prog() -> &'static str {
    PROG.get().map(String::as_str).unwrap_or("mcookie")
}
fn argv0() -> &'static str {
    ARGV0.get().map(String::as_str).unwrap_or("mcookie")
}

fn set_names(a0: &OsString) {
    let raw = a0.to_string_lossy().into_owned();
    ARGV0.get_or_init(|| raw.clone());
    let base = raw.rsplit('/').next().unwrap_or(&raw).to_string();
    PROG.get_or_init(|| base);
}

fn tryhelp() {
    eprintln!("Try '{} --help' for more information.", prog());
}
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    File,
    MaxSize,
    Verbose,
    Version,
    Help,
}

const LONGOPTS: &[(&str, bool, Kind)] = &[
    ("file", true, Kind::File),
    ("max-size", true, Kind::MaxSize),
    ("verbose", false, Kind::Verbose),
    ("version", false, Kind::Version),
    ("help", false, Kind::Help),
];

fn short_kind(c: char) -> Option<Kind> {
    Some(match c {
        'f' => Kind::File,
        'm' => Kind::MaxSize,
        'v' => Kind::Verbose,
        'V' => Kind::Version,
        'h' => Kind::Help,
        _ => return None,
    })
}
fn short_takes_arg(c: char) -> bool {
    matches!(c, 'f' | 'm')
}

struct Opts {
    files: Vec<String>,
    maxsz: u64,
    verbose: bool,
}

fn parse_args(args: &[OsString]) -> Opts {
    let mut o = Opts {
        files: Vec::new(),
        maxsz: 0,
        verbose: false,
    };
    let mut i = 1usize;
    let n = args.len();
    while i < n {
        let a = args[i].to_string_lossy().into_owned();
        if a == "--" {
            break; // remaining are operands; mcookie ignores them
        }
        if a.starts_with("--") && a.len() > 2 {
            let body = &a[2..];
            let (name, attached) = match body.find('=') {
                Some(p) => (&body[..p], Some(body[p + 1..].to_string())),
                None => (body, None),
            };
            let matches: Vec<&(&str, bool, Kind)> = LONGOPTS
                .iter()
                .filter(|(nm, _, _)| nm.starts_with(name))
                .collect();
            let lo = if let Some(e) = matches.iter().find(|(nm, _, _)| *nm == name) {
                Some(*e)
            } else if matches.len() == 1 {
                Some(matches[0])
            } else if matches.len() > 1 {
                let poss: Vec<String> = matches
                    .iter()
                    .map(|(nm, _, _)| format!("'--{}'", nm))
                    .collect();
                eprintln!(
                    "{}: option '--{}' is ambiguous; possibilities: {}",
                    argv0(),
                    name,
                    poss.join(" ")
                );
                tryhelp();
                exit(1);
            } else {
                None
            };
            match lo {
                Some(&(lname, has_arg, kind)) => {
                    if has_arg {
                        let val = match attached {
                            Some(v) => v,
                            None => {
                                i += 1;
                                if i >= n {
                                    eprintln!(
                                        "{}: option '--{}' requires an argument",
                                        argv0(),
                                        lname
                                    );
                                    tryhelp();
                                    exit(1);
                                }
                                args[i].to_string_lossy().into_owned()
                            }
                        };
                        apply_arg(&mut o, kind, val);
                    } else {
                        if attached.is_some() {
                            eprintln!(
                                "{}: option '--{}' doesn't allow an argument",
                                argv0(),
                                lname
                            );
                            tryhelp();
                            exit(1);
                        }
                        apply_flag(&mut o, kind);
                    }
                }
                None => {
                    eprintln!("{}: unrecognized option '--{}'", argv0(), name);
                    tryhelp();
                    exit(1);
                }
            }
        } else if a.starts_with('-') && a.len() > 1 {
            let chars: Vec<char> = a[1..].chars().collect();
            let mut j = 0usize;
            while j < chars.len() {
                let c = chars[j];
                match short_kind(c) {
                    Some(k) => {
                        if short_takes_arg(c) {
                            let rest: String = chars[j + 1..].iter().collect();
                            let val = if !rest.is_empty() {
                                rest
                            } else {
                                i += 1;
                                if i >= n {
                                    eprintln!(
                                        "{}: option requires an argument -- '{}'",
                                        argv0(),
                                        c
                                    );
                                    tryhelp();
                                    exit(1);
                                }
                                args[i].to_string_lossy().into_owned()
                            };
                            apply_arg(&mut o, k, val);
                            j = chars.len();
                        } else {
                            apply_flag(&mut o, k);
                            j += 1;
                        }
                    }
                    None => {
                        eprintln!("{}: invalid option -- '{}'", argv0(), c);
                        tryhelp();
                        exit(1);
                    }
                }
            }
        }
        i += 1;
    }
    o
}

fn apply_flag(o: &mut Opts, k: Kind) {
    match k {
        Kind::Verbose => o.verbose = true,
        Kind::Version => {
            println!("mcookie from util-linux 2.41.3");
            exit(0);
        }
        Kind::Help => usage(),
        _ => {}
    }
}

fn apply_arg(o: &mut Opts, k: Kind, val: String) {
    match k {
        Kind::File => o.files.push(val),
        Kind::MaxSize => {
            // strtosize_or_err("failed to parse length")
            match mc::parse_size(&val) {
                Ok(v) => o.maxsz = v,
                Err(e) => {
                    eprintln!(
                        "{}: failed to parse length: '{}': {}",
                        prog(),
                        val,
                        mc::errno_str(e)
                    );
                    exit(1);
                }
            }
        }
        _ => apply_flag(o, k),
    }
}

fn usage() -> ! {
    let s = "\nUsage:\n mcookie [options]\n\nGenerate magic cookies for xauth.\n\nOptions:\n -f, --file <file>     use file as a cookie seed\n -m, --max-size <num>  limit how much is read from seed files\n -v, --verbose         explain what is being done\n\n -h, --help            display this help\n -V, --version         display version\n\nArguments:\n Values for <num> may be followed by a suffix: KiB, MiB,\n GiB, TiB, PiB, EiB, ZiB, or YiB (where the \"iB\" is optional).\n\nFor more details see mcookie(1).\n";
    print!("{}", s);
    let _ = std::io::stdout().flush();
    exit(0);
}

fn main() {
    let args: Vec<OsString> = std::env::args_os().collect();
    if let Some(a0) = args.first() {
        set_names(a0);
    }
    let o = parse_args(&args);

    if o.maxsz != 0 && o.files.is_empty() {
        eprintln!("{}: --max-size ignored when used without --file", prog());
    }

    let res = mc::cookie_digest(&o.files, o.maxsz, o.verbose);
    for ev in &res.events {
        match ev {
            mc::FileEvent::Hashed(count, name) => {
                let word = if *count == 1 { "byte" } else { "bytes" };
                eprintln!("Got {} {} from {}", count, word, name);
            }
            mc::FileEvent::OpenFailed(name, e) => {
                eprintln!("{}: cannot open {}: {}", prog(), name, mc::errno_str(*e));
            }
        }
    }
    if let Some((name, e)) = &res.close_error {
        eprintln!("{}: closing {} failed: {}", prog(), name, mc::errno_str(*e));
        exit(1);
    }
    if let Some(digest) = res.digest {
        let mut line = String::with_capacity(33);
        for b in digest {
            line.push_str(&format!("{:02x}", b));
        }
        println!("{}", line);
    }
}
