//! The library's single UTS #46 configuration: every host it reads, in the URL parser and in
//! the lookalike engine, goes through these helpers so both layers accept or refuse the exact
//! same hosts.

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};

/// Convert a host name to canonical ASCII (A-labels, lower-case) under non-transitional UTS #46
/// with CheckBidi, CheckJoiners (ContextJ), and CheckFirstLast hyphens (ignoring `--` in
/// positions 3-4 on ToASCII, matching ICU `UIDNA_ERROR_HYPHEN_3_4` exemption in v0.1.7).
pub(crate) fn to_ascii(host: &str) -> Option<String> {
    // Non-transitional UTS #46 with CheckBidi + CheckJoiners; CheckFirstLast enforces leading/
    // trailing hyphens while permitting `--` at positions 3-4 (matching .NET IdnMapping / v0.1.7).
    let ascii = Uts46::new()
        .to_ascii(
            host.as_bytes(),
            AsciiDenyList::EMPTY,
            Hyphens::CheckFirstLast,
            DnsLength::VerifyAllowRootDot,
        )
        .ok()?;
    let trimmed = ascii.strip_suffix('.').unwrap_or(&ascii);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Convert a single ASCII label (typically `xn--...`) to Unicode strictly (all UTS #46 checks,
/// including CheckHyphens so `--` in positions 3-4 stays in A-label form, matching Chromium
/// `IDNToUnicode`).
#[allow(dead_code)]
pub(crate) fn label_to_unicode_strict(label: &str) -> Option<String> {
    let (uni, res) = Uts46::new().to_unicode(
        label.as_bytes(),
        AsciiDenyList::EMPTY,
        Hyphens::Check,
    );
    if res.is_err() {
        return None;
    }
    Some(uni.into_owned())
}

/// Convert an ASCII host name to Unicode under non-transitional UTS #46 (returns `None` if any
/// UTS #46 error occurs).
pub(crate) fn to_unicode_strict(ascii_host: &str) -> Option<String> {
    let (uni, res) = Uts46::new().to_unicode(
        ascii_host.as_bytes(),
        AsciiDenyList::EMPTY,
        Hyphens::Check,
    );
    if res.is_err() {
        return None;
    }
    Some(uni.into_owned())
}
