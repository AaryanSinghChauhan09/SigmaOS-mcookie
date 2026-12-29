# SigmaOS-mcookie

Generate magic cookies for xauth: MD5 over seed files (4096B/file default, --max-size), NUL separators, 128 getrandom bytes, -v byte counts, strtosize-faithful -m parsing (util-linux mcookie port)

## Overview

`SigmaOS-mcookie` — Generate magic cookies for xauth: MD5 over seed files (4096B/file default, --max-size), NUL separators, 128 getrandom bytes, -v byte counts, strtosize-faithful -m parsing (util-linux mcookie port). It follows the fleet-wide
engineering principles: single responsibility, fail-fast errors, secure
defaults, AAA-tested code, and SigmaOS identity only.

## Component Contract

See `COMPONENT.toml` for the machine-readable contract (`provides`,
`depends_on`, maturity). See `AGENTS.md` for agent/contributor rules.

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector and registry
