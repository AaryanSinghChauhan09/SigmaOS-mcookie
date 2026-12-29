// SPDX-License-Identifier: GPL-3.0-or-later
//! mcookie — generate magic cookies for xauth.
//!
//! Faithful port of util-linux `mcookie(1)` semantics:
//!
//! - MD5 over: each `--file`'s contents (up to `--max-size` bytes,
//!   default 4096 per file), a NUL separator per successfully opened
//!   file, then 128 bytes from getrandom(2)
//! - `strtosize` (`ul_parse_size`) for `--max-size` with errno-faithful
//!   error reporting
//! - getopt_long `f:m:vVh`, permuting, util-linux diagnostics

pub const BUFFERSIZE: usize = 4096;
pub const RAND_BYTES: usize = 128;

// ------------------------------------------------------------------
// MD5 (RFC 1321) — same implementation as libuuid's ul_MD5
// ------------------------------------------------------------------

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

pub struct Md5 {
    state: [u32; 4],
    buf: [u8; 64],
    buflen: usize,
    total: u64,
}

impl Default for Md5 {
    fn default() -> Self {
        Self::new()
    }
}

impl Md5 {
    pub fn new() -> Self {
        Md5 {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            buf: [0u8; 64],
            buflen: 0,
            total: 0,
        }
    }

    fn compress(&mut self, block: &[u8]) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) =
            (self.state[0], self.state[1], self.state[2], self.state[3]);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(MD5_K[i])
                    .wrapping_add(m[g])
                    .rotate_left(MD5_S[i]),
            );
            a = tmp;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buflen > 0 {
            let need = 64 - self.buflen;
            let take = need.min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
            if self.buflen == 64 {
                let blk = self.buf;
                self.compress(&blk);
                self.buflen = 0;
            }
        }
        while data.len() >= 64 {
            self.compress(&data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buflen = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 16] {
        let bitlen = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buflen != 56 {
            self.update(&[0]);
        }
        self.update(&bitlen.to_le_bytes());
        // buflen is now 0 after the 64-byte block flush
        let mut out = [0u8; 16];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

// ------------------------------------------------------------------
// ul_parse_size port with errno reporting (strtosize_or_err)
// ------------------------------------------------------------------

const EINVAL: i32 = libc::EINVAL;
const ERANGE: i32 = libc::ERANGE;

fn digit_val(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some((c - b'0') as u32),
        b'a'..=b'f' => Some((c - b'a' + 10) as u32),
        b'A'..=b'F' => Some((c - b'A' + 10) as u32),
        _ => None,
    }
}

fn strtoumax_base0(s: &[u8], start: usize) -> Result<(u64, usize), i32> {
    // strtoumax(str, &end, 0): ws, optional sign, 0x hex / 0 octal /
    // decimal. Overflow -> UINT64_MAX(+sign) and ERANGE.
    let mut i = start;
    while i < s.len() && (s[i] as char).is_ascii_whitespace() {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    // base detection
    let (base, mut j): (u32, usize) = if i + 1 < s.len() && s[i] == b'0' {
        if matches!(s[i + 1], b'x' | b'X') {
            // hex only if a hex digit follows the prefix; else the
            // leading '0' is an octal digit and 'x' ends the number
            let mut k = i + 2;
            let mut any = false;
            while k < s.len() && digit_val(s[k]).is_some() {
                any = true;
                k += 1;
            }
            if any {
                (16, i + 2)
            } else {
                (8, i) // consume just the '0'
            }
        } else {
            (8, i) // leading 0 -> octal; '0' itself is a digit
        }
    } else {
        (10, i)
    };
    let mut val: u64 = 0;
    let mut any = false;
    let mut overflow = false;
    while j < s.len() {
        let d = match digit_val(s[j]) {
            Some(d) if d < base => d,
            _ => break,
        };
        any = true;
        match val
            .checked_mul(base as u64)
            .and_then(|v| v.checked_add(d as u64))
        {
            Some(v) => val = v,
            None => overflow = true,
        }
        j += 1;
    }
    if !any {
        return Ok((0, start)); // end == str
    }
    if overflow {
        return Err(ERANGE);
    }
    if neg {
        val = val.wrapping_neg();
    }
    Ok((val, j))
}

fn do_scale_by_power(x: &mut u64, base: u64, power: u32) -> Result<(), i32> {
    for _ in 0..power {
        if u64::MAX / base < *x {
            return Err(ERANGE);
        }
        *x *= base;
    }
    Ok(())
}

/// `ul_parse_size` — returns Ok(value) or Err(errno).
pub fn parse_size(s: &str) -> Result<u64, i32> {
    // leading '-' check: skip isspace + '\v' like C
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() && (b[i] as char).is_ascii_whitespace() || (i < b.len() && b[i] == 0x0b) {
        i += 1;
    }
    // C checks *(str) after skipping only isspace()? Re-check: fallocate
    // port skipped ascii whitespace + VT. ul_parse_size does:
    //   while (isspace(*str)) str++;  then if (*str == '-') EINVAL
    // isspace includes VT. Keep the same trim.
    let t = &s[i..];
    if t.starts_with('-') {
        return Err(EINVAL);
    }
    let s_bytes = s.as_bytes();
    let (mut x, mut p) = strtoumax_base0(s_bytes, 0)?;
    // end == str -> no conversion
    if p == 0 {
        return Err(EINVAL);
    }
    if p >= s_bytes.len() {
        return Ok(x);
    }

    let suf = b"KMGTPEZY";
    let suf2 = b"kmgtpezy";
    let mut frac: u64 = 0;
    let mut frac_zeros = 0usize;
    let mut base: u64 = 1024;
    let mut rc: i32 = 0;

    // check_suffix loop
    loop {
        // *(p+1)=='i' && (*(p+2)=='B'||'b') && !*(p+3)
        let p1 = s_bytes.get(p + 1).copied();
        let p2 = s_bytes.get(p + 2).copied();
        let p3 = s_bytes.get(p + 3).copied();
        if p1 == Some(b'i') && matches!(p2, Some(b'B') | Some(b'b')) && p3.is_none() {
            base = 1024;
        } else if matches!(p1, Some(b'B') | Some(b'b')) && p2.is_none() {
            base = 1000;
        } else if p1.is_some() {
            // decimal point check: localeconv()->decimal_point == "."
            if frac == 0 && s_bytes[p] == b'.' {
                let mut f = p + 1;
                while f < s_bytes.len() && s_bytes[f] == b'0' {
                    frac_zeros += 1;
                    f += 1;
                }
                if f < s_bytes.len() && s_bytes[f].is_ascii_digit() {
                    let (fv, fe) = strtoumax_base0(s_bytes, f)?;
                    frac = fv;
                    f = fe;
                    p = f;
                } else {
                    p = f;
                }
                if frac != 0 && (p >= s_bytes.len()) {
                    return Err(EINVAL); // frac without suffix
                }
                continue; // goto check_suffix
            }
            return Err(EINVAL); // unexpected suffix
        }
        // single suffix letter
        let c = s_bytes[p];
        let pwr = suf
            .iter()
            .position(|&k| k == c)
            .or_else(|| suf2.iter().position(|&k| k == c));
        match pwr {
            Some(pos) => {
                let pwr = pos as u32 + 1;
                if let Err(e) = do_scale_by_power(&mut x, base, pwr) {
                    rc = e;
                }
                if frac != 0 && pwr != 0 {
                    let mut frac_base: u64 = 1;
                    let _ = do_scale_by_power(&mut frac_base, base, pwr);
                    let mut frac_div: u64 = 10;
                    let mut frac_poz: u64 = 1;
                    while frac_div < frac {
                        if frac_div <= u64::MAX / 10 {
                            frac_div *= 10;
                        } else {
                            frac /= 10;
                        }
                    }
                    for _ in 0..frac_zeros {
                        if frac_div <= u64::MAX / 10 {
                            frac_div *= 10;
                        } else {
                            frac /= 10;
                        }
                    }
                    loop {
                        let seg = frac % 10;
                        let seg_div = frac_div / frac_poz;
                        frac /= 10;
                        frac_poz = frac_poz.wrapping_mul(10);
                        if seg != 0 && seg_div / seg != 0 {
                            x = x.wrapping_add(frac_base / (seg_div / seg));
                        }
                        if frac == 0 {
                            break;
                        }
                    }
                }
                if rc != 0 {
                    return Err(rc);
                }
                return Ok(x);
            }
            None => return Err(EINVAL),
        }
    }
}

// ------------------------------------------------------------------
// cookie generation
// ------------------------------------------------------------------

/// Bare strerror(3) text (no "(os error N)" suffix).
pub fn errno_str(e: i32) -> String {
    unsafe {
        let p = libc::strerror(e);
        if p.is_null() {
            return format!("Unknown error {}", e);
        }
        std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

/// read_all equivalent: read until `buf` full or EOF/error.
/// Returns bytes read (0 on immediate EOF/error).
fn read_all(fd: std::os::unix::io::RawFd, buf: &mut [u8]) -> usize {
    let mut off = 0usize;
    while off < buf.len() {
        let n = unsafe {
            libc::read(
                fd,
                buf[off..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - off,
            )
        };
        if n <= 0 {
            break;
        }
        off += n as usize;
    }
    off
}

/// hash_file: MD5-update with up to `wanted` bytes, then NUL sep.
/// Returns byte count hashed.
pub fn hash_file(md5: &mut Md5, fd: i32, maxsz: u64) -> u64 {
    let mut buf = [0u8; BUFFERSIZE];
    let wanted = if maxsz != 0 { maxsz } else { BUFFERSIZE as u64 };
    let mut count: u64 = 0;
    while count < wanted {
        let mut rdsz = BUFFERSIZE;
        if wanted - count < rdsz as u64 {
            rdsz = (wanted - count) as usize;
        }
        let r = read_all(fd, &mut buf[..rdsz]);
        if r == 0 {
            break;
        }
        md5.update(&buf[..r]);
        count += r as u64;
    }
    md5.update(&[0]);
    count
}

/// ul_random_get_bytes via getrandom(2) — fills buf, true on failure.
pub fn random_bytes(buf: &mut [u8]) -> bool {
    let mut off = 0;
    while off < buf.len() {
        let n = unsafe {
            libc::getrandom(
                buf[off..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - off,
                libc::GRND_NONBLOCK,
            )
        };
        if n > 0 {
            off += n as usize;
        } else {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if e == libc::EAGAIN || e == libc::EINTR {
                continue;
            }
            break;
        }
    }
    off < buf.len()
}

/// random_tell_source() on Linux+getrandom builds.
pub fn random_tell_source() -> &'static str {
    "getrandom() function"
}

/// Per-file outcome for diagnostics.
pub enum FileEvent {
    /// file hashed: (bytes, name)
    Hashed(u64, String),
    /// open failed: (name, errno)
    OpenFailed(String, i32),
}

pub struct CookieResult {
    pub digest: Option<[u8; 16]>, // None only on fatal close error
    pub events: Vec<FileEvent>,
    pub close_error: Option<(String, i32)>,
}

/// Generate the cookie digest: file contents + separators + 128 random.
/// Open failures are non-fatal (warn + continue), matching C.
pub fn cookie_digest(files: &[String], maxsz: u64, verbose: bool) -> CookieResult {
    let mut md5 = Md5::new();
    let mut events = Vec::new();
    let mut close_error = None;
    for fname in files {
        let fd = if fname == "-" {
            libc::STDIN_FILENO
        } else {
            let c = std::ffi::CString::new(fname.as_str()).unwrap_or_default();
            unsafe { libc::open(c.as_ptr(), libc::O_RDONLY) }
        };
        if fd < 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            events.push(FileEvent::OpenFailed(fname.clone(), e));
            continue;
        }
        let count = hash_file(&mut md5, fd, maxsz);
        if verbose {
            events.push(FileEvent::Hashed(count, fname.clone()));
        }
        if fname != "-" && unsafe { libc::close(fd) } != 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            close_error = Some((fname.clone(), e));
            break;
        }
    }
    if close_error.is_none() {
        let mut buf = [0u8; RAND_BYTES];
        let _ = random_bytes(&mut buf);
        md5.update(&buf);
        if verbose {
            events.push(FileEvent::Hashed(
                RAND_BYTES as u64,
                random_tell_source().to_string(),
            ));
        }
    }
    CookieResult {
        digest: if close_error.is_none() {
            Some(md5.finalize())
        } else {
            None
        },
        events,
        close_error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_known_vector() {
        let mut m = Md5::new();
        m.update(b"abc");
        let d = m.finalize();
        // RFC 1321 test suite: MD5("abc") = 900150983cd24fb0d6963f7d28e17f72
        let hex: String = d.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex, "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn md5_empty_and_long() {
        let m = Md5::new();
        let d = m.finalize();
        let hex: String = d.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex, "d41d8cd98f00b204e9800998ecf8427e");
        // >64 bytes exercises block loop + padding wrap
        let mut m = Md5::new();
        m.update(&[b'a'; 1000]);
        m.update(b"tail");
        let _ = m.finalize();
    }

    #[test]
    fn parse_size_basic() {
        assert_eq!(parse_size("0"), Ok(0));
        assert_eq!(parse_size("4096"), Ok(4096));
        assert_eq!(parse_size("010"), Ok(8)); // octal via strtoumax base 0
        assert_eq!(parse_size("0x2"), Ok(2)); // hex
                                              // "08": strtoumax gives 0 ending at '8'; '8' is not a suffix -> EINVAL
        assert_eq!(parse_size("08"), Err(EINVAL));
        assert_eq!(parse_size("1K"), Ok(1024));
        assert_eq!(parse_size("1KB"), Ok(1000));
        assert_eq!(parse_size("1KiB"), Ok(1024));
        assert_eq!(parse_size("1.5K"), Ok(1536));
        assert_eq!(parse_size("0.5K"), Ok(512));
        assert_eq!(parse_size("+5"), Ok(5));
    }

    #[test]
    fn parse_size_errors() {
        assert_eq!(parse_size("x"), Err(EINVAL));
        assert_eq!(parse_size(""), Err(EINVAL));
        assert_eq!(parse_size("-1"), Err(EINVAL));
        assert_eq!(parse_size("1.5"), Err(EINVAL)); // frac w/o suffix
        assert_eq!(parse_size("5x"), Err(EINVAL));
        assert_eq!(parse_size("99999999999999999999999"), Err(ERANGE));
    }

    #[test]
    fn errno_str_no_os_error() {
        assert_eq!(errno_str(libc::ENOENT), "No such file or directory");
        assert!(!errno_str(libc::EINVAL).contains("os error"));
    }
}
