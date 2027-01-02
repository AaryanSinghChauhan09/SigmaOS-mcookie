# SigmaOS-mcookie

mcookie — generate magic cookies for xauth (util-linux port)

**Status:** beta · GPL-3.0-or-later

## Component Contract

- **Provides:** `mcookie`
- **Depends on:** none declared

## Overview

`mcookie` — generate magic cookies for xauth. Faithful Rust port of
util-linux `mcookie(1)` (util-linux 2.41.x).

## Features

- `-f/--file <file>` seed files (repeatable; `-` reads stdin), each
  contributing up to 4096 bytes (or `--max-size`) plus a NUL separator
  to an MD5 context
- `-m/--max-size <num>` `strtosize`/`ul_parse_size` semantics
  (K/M/G… KiB/MiB…, decimal fractions, base-0 strtoumax: octal/hex)
- `-v/--verbose` per-source byte counts on stderr
- 128 bytes from `getrandom(2)` mixed into the digest; output is 32
  lowercase hex chars
- Permuting `getopt_long` with unique-prefix abbreviation, ambiguity
  diagnostics, and util-linux-faithful error/warn formats

## Build & test

```sh
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Differential verification

vs `/usr/bin/mcookie` (util-linux 2.41.3): all deterministic paths
byte-identical (help, version, every error/warning, verbose byte
counts, getopt diagnostics); cookie stdout verified as 32-hex with
matching presence/absence.

## See Also

- [Repository](https://github.com/AaryanSinghChauhan09/SigmaOS-mcookie)
- [README](../README.md) · [AGENTS](../AGENTS.md) · [COMPONENT.toml](../COMPONENT.toml)
- [SigmaOS Fleet Registry](https://github.com/AaryanSinghChauhan09/SigmaOS)
- [SigmaOS Documentation](https://github.com/AaryanSinghChauhan09/SigmaOS/wiki)
