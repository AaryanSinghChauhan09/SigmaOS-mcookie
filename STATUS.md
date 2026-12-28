# SigmaOS-mcookie — Status

| Field | Value |
|-------|-------|
| Component | mcookie |
| Upstream reference | util-linux mcookie(1) (2.41.x) |
| Maturity | Beta |
| License | GPL-3.0-or-later |

## Implemented

- Full option surface: `-f/--file` (repeatable, `-` = stdin),
  `-m/--max-size`, `-v/--verbose`, `-V/--version`, `-h/--help`
- MD5 cookie: per-file contents (≤4096 B default or `--max-size`),
  NUL separator per opened file, 128 getrandom bytes
- `ul_parse_size` port with errno-faithful `strtosize_or_err`
  diagnostics (EINVAL "Invalid argument" / ERANGE "Numerical result
  out of range")
- Non-fatal `cannot open` warnings; fatal `closing ... failed`;
  `--max-size ignored` warning ordering

## Verification

- 5 lib + 14 CLI tests green
- clippy `-D warnings` + fmt clean
- ~65-invocation differential vs `/usr/bin/mcookie`: deterministic
  stderr/rc byte-identical; cookie outputs format-verified

## Known limits

- Cookie bytes are random by design (128-byte getrandom component);
  only format/stderr/rc are byte-compared
