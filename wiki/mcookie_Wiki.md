# SigmaOS-mcookie Component Wiki

Generate magic cookies for xauth: MD5 over seed files (4096B/file default, --max-size), NUL separators, 128 getrandom bytes, -v byte counts, strtosize-faithful -m parsing (util-linux mcookie port)

## Overview

SigmaOS-mcookie is a SigmaOS component. **Language:** rust · **Tier:** ? · **Stability:** stable

**Provides:** `mcookie`

**Depends on:** (none)

**License:** GPL-3.0-or-later · **Maturity:** beta

**Test evidence:** cargo test

## Engineering principles

SigmaOS components follow fleet-wide rules: single responsibility,
fail-fast errors, secure defaults, SOLID/GRASP, DRY/KISS/YAGNI,
AAA + FIRST testing, SigmaOS identity only, GPL-3.0-or-later, and
`#![forbid(unsafe_code)]` outside kernel/driver modules.

## Development & verification

Run the build/test/lint gates before committing:

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

See `AGENTS.md` and `COMPONENT.toml` for the full contract and agent rules.

## Roadmap

**Next milestone:** Maintained

## See Also

- [Home](Home.md)
- [SigmaOS connector](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet registry and hub

---

*This page summarizes registry metadata; implementation details are established from the component repository's source, CI, and release evidence.*
