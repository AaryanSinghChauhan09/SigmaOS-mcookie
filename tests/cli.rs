// SPDX-License-Identifier: GPL-3.0-or-later
//! CLI integration tests for sigmaos-mcookie.

use std::process::Command;

fn mcookie(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_sigmaos-mcookie"))
        .args(args)
        .output()
        .unwrap()
}

fn stderr(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}
fn stdout(o: &std::process::Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn version_string() {
    let o = mcookie(&["--version"]);
    assert!(o.status.success());
    assert_eq!(stdout(&o), "mcookie from util-linux 2.41.3\n");
}

#[test]
fn help_exits_zero() {
    let o = mcookie(&["--help"]);
    assert!(o.status.success());
    let out = stdout(&o);
    assert!(out.contains("Generate magic cookies for xauth."));
    assert!(out.contains("--max-size"));
    assert!(out.contains("mcookie(1)"));
}

#[test]
fn cookie_is_32_hex() {
    let o = mcookie(&[]);
    assert!(o.status.success());
    let line = stdout(&o);
    let line = line.trim();
    assert_eq!(line.len(), 32);
    assert!(line.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn verbose_reports_sources() {
    let o = mcookie(&["-v"]);
    assert!(o.status.success());
    let err = stderr(&o);
    assert!(err.contains("Got 128 bytes from getrandom() function"));
    // verbose lines carry no program prefix
    assert!(!err.contains("mcookie: Got"));
}

#[test]
fn verbose_file_bytes() {
    let o = mcookie(&["-v", "-f", "/etc/hostname"]);
    assert!(o.status.success());
    let err = stderr(&o);
    assert!(err.contains("Got "));
    assert!(err.contains("bytes from /etc/hostname"));
}

#[test]
fn missing_file_warns_and_continues() {
    let o = mcookie(&["-f", "/nonexistent-xyz"]);
    assert!(o.status.success());
    assert!(stderr(&o).contains("cannot open /nonexistent-xyz: No such file or directory"));
    assert!(!stderr(&o).contains("os error"));
    assert_eq!(stdout(&o).trim().len(), 32);
}

#[test]
fn max_size_without_file_warns() {
    let o = mcookie(&["-m", "10"]);
    assert!(o.status.success());
    assert!(stderr(&o).contains("--max-size ignored when used without --file"));
}

#[test]
fn invalid_length() {
    let o = mcookie(&["-m", "x"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("failed to parse length: 'x': Invalid argument"));
}

#[test]
fn length_out_of_range() {
    let o = mcookie(&["-m", "99999999999999999999999"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("Numerical result out of range"));
}

#[test]
fn unknown_option() {
    let o = mcookie(&["--bogus"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("unrecognized option '--bogus'"));
    assert!(stderr(&o).contains("Try 'sigmaos-mcookie --help'"));
}

#[test]
fn invalid_short() {
    let o = mcookie(&["-Z"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("invalid option -- 'Z'"));
}

#[test]
fn missing_arg_long() {
    let o = mcookie(&["--file"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("option '--file' requires an argument"));
}

#[test]
fn ambiguous_abbrev() {
    let o = mcookie(&["--f"]);
    // '--f' is unique prefix of --file -> treated as --file missing arg? no:
    // --f uniquely matches --file (only one f-option) -> requires arg
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("option '--file' requires an argument"));
}

#[test]
fn operand_ignored() {
    let o = mcookie(&["foo"]);
    assert!(o.status.success());
    assert_eq!(stdout(&o).trim().len(), 32);
}
