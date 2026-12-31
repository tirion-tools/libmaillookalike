//! URL parsing for link deception checks: WHATWG-style host handling for special schemes
//! (backslash as slash, userinfo stripped, percent-decoded host, UTS #46 IDNA, IPv4 number forms)
//! and path handling (dot segments resolved, escapes of unreserved characters decoded).

use crate::idna;
use crate::text::{clip_utf8, nfkc_normalize, root_to_lowercase, utf16_units};

/// Why [`Url::parse`] refused an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Refusal {
    None,
    /// Over [`Url::MAX_INPUT`] UTF-16 code units after trimming: refused whole, never truncated.
    TooLong,
    /// Host refused by UTS #46 or containing forbidden domain code points.
    BadHost,
    /// Empty or scheme-less input.
    Other,
}

/// ASCII and Unicode forms of a parsed host.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct HostForms {
    pub ascii: String,
    pub unicode: String,
    pub idn: bool,
}

/// Parsed URL with canonical form and structural deception signals.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Url {
    pub scheme: String,
    pub host: String,
    pub unicode_host: String,
    pub userinfo_text: String,
    pub path: String,
    pub query: String,
    pub canonical: String,
    pub mailto_domain: String,
    pub userinfo: bool,
    pub ip: bool,
    pub encoded_host: bool,
    pub idn: bool,
    pub non_default_port: bool,
    pub bad_slashes: bool,
}

impl Url {
    /// Maximum UTF-16 code units accepted after trimming; longer input is refused whole.
    pub const MAX_INPUT: usize = 8192;
    /// Maximum bytes of [`Url::canonical`] (clipped on UTF-8 code-point boundaries).
    pub const MAX_CANONICAL: usize = 2048;

    /// Parse untrusted UTF-8 URL text; returns `Err(Refusal)` when refused.
    pub fn parse_with_refusal(raw: &str) -> Result<Self, Refusal> {
        if raw.len() > Self::MAX_INPUT * 2 * 3 {
            return Err(Refusal::TooLong);
        }
        // Trim space, NUL..BEL, BS and FF at both ends, then drop tab, LF and CR everywhere.
        let bytes = raw.as_bytes();
        let trimmed_byte = |b: u8| b == b' ' || b <= 0x08 || b == b'\x0C';
        let mut b = 0usize;
        let mut e = bytes.len();
        while b < e && trimmed_byte(bytes[b]) {
            b += 1;
        }
        while e > b && trimmed_byte(bytes[e - 1]) {
            e -= 1;
        }
        let mut s = String::with_capacity(e - b);
        for ch in raw[b..e].chars() {
            if !matches!(ch, '\t' | '\n' | '\r') {
                s.push(ch);
            }
        }
        if utf16_units(&s) > Self::MAX_INPUT {
            return Err(Refusal::TooLong);
        }
        if s.is_empty() {
            return Err(Refusal::Other);
        }
        if s.as_bytes()
            .get(..4)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"www."))
        {
            s.insert_str(0, "http://");
        }

        // Scheme: a letter, then up to 31 of [A-Za-z0-9+.-], then ':'.
        let sb = s.as_bytes();
        if !sb[0].is_ascii_alphabetic() {
            return Err(Refusal::Other);
        }
        let mut k = 1usize;
        while k < sb.len()
            && k <= 31
            && (sb[k].is_ascii_alphanumeric() || matches!(sb[k], b'+' | b'.' | b'-'))
        {
            k += 1;
        }
        if k >= sb.len() || sb[k] != b':' {
            return Err(Refusal::Other);
        }

        let scheme = s[..k].to_ascii_lowercase();
        let rest = &s[k + 1..];

        let mut u = Url {
            scheme: scheme.clone(),
            host: String::new(),
            unicode_host: String::new(),
            userinfo_text: String::new(),
            path: "/".to_string(),
            query: String::new(),
            canonical: String::new(),
            mailto_domain: String::new(),
            userinfo: false,
            ip: false,
            encoded_host: false,
            idn: false,
            non_default_port: false,
            bad_slashes: false,
        };

        if scheme == "mailto" {
            let before_q = rest.split('?').next().unwrap_or(rest);
            let first = before_q.split(',').next().unwrap_or(before_q);
            let addr = percent_decode(first);
            if let Some(at) = addr.rfind('@')
                && at > 0
                && let Some(h) = host_forms(&addr[at + 1..])
            {
                u.mailto_domain = h.ascii;
            }
            u.canonical = clip_utf8(&format!("mailto:{addr}"), Self::MAX_CANONICAL);
            return Ok(u);
        }

        if !matches!(
            scheme.as_str(),
            "http" | "https" | "ftp" | "ws" | "wss" | "file"
        ) {
            // First 200 UTF-16 code units of the rest.
            let mut end = 0usize;
            let mut units = 0usize;
            for (idx, ch) in rest.char_indices() {
                let w = ch.len_utf16();
                if units + w > 200 {
                    break;
                }
                units += w;
                end = idx + ch.len_utf8();
            }
            u.canonical = format!("{scheme}:{}", &rest[..end]);
            return Ok(u);
        }

        let mut slashes = 0usize;
        for b in rest.bytes() {
            if b == b'/' || b == b'\\' {
                slashes += 1;
            } else {
                break;
            }
        }
        if slashes != 2
            || rest.as_bytes().first() == Some(&b'\\')
            || rest.as_bytes().get(1) == Some(&b'\\')
        {
            u.bad_slashes = true;
        }
        let after_slashes = &rest[slashes..];
        let auth_end = after_slashes
            .find(['/', '\\', '?', '#'])
            .unwrap_or(after_slashes.len());
        let mut authority = &after_slashes[..auth_end];
        let mut tail = &after_slashes[auth_end..];

        if let Some(atp) = authority.rfind('@') {
            u.userinfo = true;
            u.userinfo_text = authority[..atp].to_string();
            authority = &authority[atp + 1..];
        }

        let mut port = "";
        if authority.starts_with('[') {
            let host_part = if let Some(rb) = authority.find(']')
                && rb > 0
            {
                if authority.as_bytes().get(rb + 1) == Some(&b':') {
                    port = &authority[rb + 2..];
                }
                &authority[..=rb]
            } else {
                authority
            };
            u.ip = true;
            u.host = host_part.to_ascii_lowercase();
            u.unicode_host = u.host.clone();
        } else {
            let mut host_part = if let Some(colon) = authority.rfind(':') {
                port = &authority[colon + 1..];
                authority[..colon].to_string()
            } else {
                authority.to_string()
            };
            if host_part.contains('%') {
                u.encoded_host = true;
                host_part = percent_decode(&host_part);
                if has_forbidden_domain_code_point(&host_part) {
                    return Err(Refusal::BadHost);
                }
            }
            host_part = host_part
                .replace('\u{3002}', ".")
                .replace('\u{FF0E}', ".")
                .replace('\u{FF61}', ".");
            if !host_part.is_ascii() {
                u.idn = true;
            }
            if let Some(v4) = parse_ipv4(&host_part) {
                u.ip = true;
                u.host = v4.clone();
                u.unicode_host = v4;
            } else {
                let h = host_forms(&host_part).ok_or(Refusal::BadHost)?;
                u.host = h.ascii;
                u.unicode_host = h.unicode;
                u.idn = u.idn || h.idn;
            }
        }

        if !port.is_empty() && port != if u.scheme == "https" { "443" } else { "80" } {
            u.non_default_port = true;
        }
        if let Some(hash) = tail.find('#') {
            tail = &tail[..hash];
        }
        let (raw_path, raw_query) = match tail.find('?') {
            Some(q) => (&tail[..q], Some(&tail[q + 1..])),
            None => (tail, None),
        };
        let path_slashes = if raw_path.is_empty() {
            "/".to_string()
        } else {
            raw_path.replace('\\', "/")
        };
        u.path = remove_dot_segments(&normalise_component(&path_slashes));
        u.query = raw_query.map(normalise_component).unwrap_or_default();

        let mut canonical = String::with_capacity(
            u.scheme.len() + 3 + u.host.len() + port.len() + 1 + u.path.len() + u.query.len() + 1,
        );
        canonical.push_str(&u.scheme);
        canonical.push_str("://");
        canonical.push_str(&u.host);
        if u.non_default_port {
            canonical.push(':');
            canonical.push_str(port);
        }
        canonical.push_str(&u.path);
        if !u.query.is_empty() {
            canonical.push('?');
            canonical.push_str(&u.query);
        }
        u.canonical = clip_utf8(&canonical, Self::MAX_CANONICAL);
        Ok(u)
    }

    /// Parse untrusted UTF-8 URL text; returns `None` when refused.
    pub fn parse(raw: &str) -> Option<Self> {
        Self::parse_with_refusal(raw).ok()
    }

    /// Decoded query parameters (`+` as space, keys lower-cased via root locale), split on `&` and
    /// `;`; at most 64 pairs.
    pub fn query_params(&self) -> Vec<(String, String)> {
        let mut r = Vec::new();
        if self.query.is_empty() {
            return r;
        }
        let mut rest = self.query.as_str();
        while r.len() < 64 {
            let (kv_raw, next) = match rest.find(['&', ';']) {
                Some(sep) => (&rest[..sep], Some(&rest[sep + 1..])),
                None => (rest, None),
            };
            let kv = kv_raw.replace('+', " ");
            let (key, val) = match kv.find('=') {
                Some(eq) => (&kv[..eq], &kv[eq + 1..]),
                None => (kv.as_str(), ""),
            };
            let key_lower = root_to_lowercase(&percent_decode(key));
            r.push((key_lower, percent_decode(val)));
            match next {
                Some(n) => rest = n,
                None => break,
            }
        }
        r
    }
}

/// Convert a host to its canonical ASCII and Unicode forms; `None` when UTS #46 refuses it or it
/// is empty or over 253 UTF-16 code units.
pub fn host_forms(raw: &str) -> Option<HostForms> {
    let mut h = raw.trim_start_matches(is_host_space);
    while let Some(last) = h.as_bytes().last().copied() {
        if last == b' ' || (0x09..=0x0D).contains(&last) {
            h = &h[..h.len() - 1];
        } else {
            break;
        }
    }
    h = h.trim_end_matches('.');
    let units = utf16_units(h);
    if units == 0 || units > 253 {
        return None;
    }
    let ascii = idna::to_ascii(h)?;
    let uni_raw = idna::to_unicode_strict(&ascii).unwrap_or_else(|| ascii.clone());
    let uni_nfkc = nfkc_normalize(&uni_raw);
    let unicode = root_to_lowercase(&uni_nfkc);
    let idn = ascii.split('.').any(|label| label.starts_with("xn--"));
    Some(HostForms {
        ascii,
        unicode,
        idn,
    })
}

/// WHATWG IPv4 parser (1–4 parts, decimal, `0x` hex, `0`-prefixed octal): dotted quad or `None`.
pub fn parse_ipv4(raw: &str) -> Option<String> {
    let host = raw.trim_end_matches('.');
    if host.is_empty() || host.len() > 64 {
        return None;
    }
    let mut nums: Vec<u64> = Vec::with_capacity(4);
    for part in host.split('.') {
        if part.is_empty() || nums.len() == 4 {
            return None;
        }
        let mut v: u64 = 0;
        if part.len() >= 2 && (part.starts_with("0x") || part.starts_with("0X")) {
            let digits = &part[2..];
            if digits.len() > 16 {
                return None;
            }
            for b in digits.bytes() {
                let d = hex_val(b)?;
                v = (v << 4) | (d as u64);
            }
        } else if part.len() > 1 && part.starts_with('0') {
            for b in part[1..].bytes() {
                if !(b'0'..=b'7').contains(&b) || v > (u64::MAX >> 3) {
                    return None;
                }
                v = (v << 3) | ((b - b'0') as u64);
            }
        } else {
            for b in part.bytes() {
                if !b.is_ascii_digit() {
                    return None;
                }
                let d = (b - b'0') as u64;
                if v > (u64::MAX - d) / 10 {
                    return None;
                }
                v = v * 10 + d;
            }
        }
        nums.push(v);
    }
    for &n in &nums[..nums.len() - 1] {
        if n > 255 {
            return None;
        }
    }
    let last = *nums.last()?;
    let shift = 8 * (5 - nums.len());
    if last >= (1u64 << shift) {
        return None;
    }
    let mut ip = last;
    for (i, &n) in nums[..nums.len() - 1].iter().enumerate() {
        ip += n << (8 * (3 - i));
    }
    Some(format!(
        "{}.{}.{}.{}",
        (ip >> 24) & 255,
        (ip >> 16) & 255,
        (ip >> 8) & 255,
        ip & 255
    ))
}

/// `%XX` decoding of UTF-8 (invalid escapes or invalid UTF-8 sequences stay escaped).
pub fn percent_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let sb = s.as_bytes();
    let is_escaped = |j: usize| -> bool {
        j + 2 < sb.len()
            && sb[j] == b'%'
            && hex_val(sb[j + 1]).is_some()
            && hex_val(sb[j + 2]).is_some()
    };
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < sb.len() {
        if !is_escaped(i) {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        // Decode a contiguous run of `%XX` escapes; emit valid UTF-8 and re-emit invalid bytes.
        let mut bytes: Vec<u8> = Vec::new();
        let mut starts: Vec<usize> = Vec::new();
        let mut j = i;
        while is_escaped(j) {
            starts.push(j);
            let hi = hex_val(sb[j + 1]).unwrap();
            let lo = hex_val(sb[j + 2]).unwrap();
            bytes.push((hi << 4) | lo);
            j += 3;
        }
        let mut k = 0usize;
        while k < bytes.len() {
            match std::str::from_utf8(&bytes[k..]) {
                Ok(valid) => {
                    out.push_str(valid);
                    break;
                }
                Err(err) => {
                    let valid_len = err.valid_up_to();
                    if valid_len > 0 {
                        out.push_str(std::str::from_utf8(&bytes[k..k + valid_len]).unwrap());
                        k += valid_len;
                    } else {
                        out.push_str(&s[starts[k]..starts[k] + 3]);
                        k += 1;
                    }
                }
            }
        }
        i = j;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_host_space(c: char) -> bool {
    let u = c as u32;
    c == ' '
        || (0x09..=0x0D).contains(&u)
        || matches!(
            u,
            0x85 | 0xA0 | 0x1680 | 0x2000..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000
        )
}

fn has_forbidden_domain_code_point(h: &str) -> bool {
    h.bytes().any(|c| {
        c <= 0x20
            || c == 0x7F
            || matches!(
                c,
                b'#' | b'%'
                    | b'/'
                    | b':'
                    | b'<'
                    | b'>'
                    | b'?'
                    | b'@'
                    | b'['
                    | b'\\'
                    | b']'
                    | b'^'
                    | b'|'
            )
    })
}

fn is_unreserved(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~')
}

fn normalise_component(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let sb = s.as_bytes();
    let mut out = String::with_capacity(sb.len());
    let push_esc = |out: &mut String, c: u8| {
        out.push('%');
        out.push(HEX[(c >> 4) as usize] as char);
        out.push(HEX[(c & 15) as usize] as char);
    };
    let mut i = 0usize;
    while i < sb.len() {
        let c = sb[i];
        if c == b'%'
            && i + 2 < sb.len()
            && let (Some(hi), Some(lo)) = (hex_val(sb[i + 1]), hex_val(sb[i + 2]))
        {
            let d = (hi << 4) | lo;
            if is_unreserved(d) {
                out.push(d as char);
            } else {
                push_esc(&mut out, d);
            }
            i += 3;
        } else if c <= 0x20
            || c >= 0x7F
            || matches!(
                c,
                b'"' | b'\'' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
            )
        {
            push_esc(&mut out, c);
            i += 1;
        } else {
            out.push(c as char);
            i += 1;
        }
    }
    out
}

fn remove_dot_segments(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let body = path.strip_prefix('/').unwrap_or(path);
    let mut rest = body;
    loop {
        let (seg, last, next) = match rest.find('/') {
            Some(slash) => (&rest[..slash], false, &rest[slash + 1..]),
            None => (rest, true, ""),
        };
        if seg == ".." {
            out.pop();
            if last {
                out.push("");
            }
        } else if seg == "." {
            if last {
                out.push("");
            }
        } else {
            out.push(seg);
        }
        if last {
            break;
        }
        rest = next;
    }
    if out.is_empty() {
        return "/".to_string();
    }
    let mut r = String::with_capacity(path.len());
    for seg in out {
        r.push('/');
        r.push_str(seg);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_multibyte_prefix_does_not_panic() {
        // C8 regression: multi-byte UTF-8 straddling byte offset 4 ("www.").
        assert!(Url::parse_with_refusal("€€€").is_err());
        assert!(Url::parse_with_refusal("a€€€").is_err());
        assert!(Url::parse_with_refusal("€€€.example.com").is_err());
    }
}
