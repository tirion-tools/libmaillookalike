use icu_casemap::CaseMapper;
use icu_locale_core::LanguageIdentifier;
use icu_normalizer::ComposingNormalizer;
use icu_properties::CodePointSetData;
use icu_properties::props::{BidiControl, DefaultIgnorableCodePoint, WhiteSpace};

pub(crate) fn nfkc_normalize(s: &str) -> String {
    ComposingNormalizer::new_nfkc().normalize(s).into_owned()
}

pub(crate) fn is_unicode_whitespace(c: char) -> bool {
    CodePointSetData::new::<WhiteSpace>().contains(c)
}

#[allow(dead_code)]
pub(crate) fn is_default_ignorable(c: char) -> bool {
    CodePointSetData::new::<DefaultIgnorableCodePoint>().contains(c)
}

#[allow(dead_code)]
pub(crate) fn is_unicode_bidi_control(c: char) -> bool {
    CodePointSetData::new::<BidiControl>().contains(c)
}

pub(crate) fn is_bidi(c: char) -> bool {
    let u = c as u32;
    (0x202A..=0x202E).contains(&u)
        || (0x2066..=0x2069).contains(&u)
        || matches!(u, 0x200E | 0x200F | 0x061C)
}

pub(crate) fn is_invisible(c: char) -> bool {
    let u = c as u32;
    matches!(
        u,
        0x200B
            | 0x200C
            | 0x200D
            | 0x2060..=0x2064
            | 0xFEFF
            | 0x00AD
            | 0x034F
            | 0x180E
            | 0x115F
            | 0x1160
            | 0x3164
            | 0xFFA0
            | 0x17B4
            | 0x17B5
            | 0x206A..=0x206F
            | 0xFFF9..=0xFFFB
            | 0xE0000..=0xE007F
            | 0x1D173..=0x1D17A
    )
}

#[allow(dead_code)]
pub(crate) fn clean_text(s: &str, max_utf16: usize) -> String {
    let mut out = String::new();
    let mut units = 0usize;
    let mut space = false;
    for c in s.chars() {
        if is_bidi(c) || is_invisible(c) {
            continue;
        }
        let u = c as u32;
        if u < 0x20 || (0x7F..=0x9F).contains(&u) || is_unicode_whitespace(c) || u == 0xA0 {
            space = !out.is_empty();
            continue;
        }
        if units >= max_utf16 * 2 {
            continue;
        }
        if space {
            out.push(' ');
            units += 1;
            space = false;
        }
        out.push(c);
        units += c.len_utf16();
    }
    let normalized = nfkc_normalize(&out);
    let mut res = String::with_capacity(normalized.len());
    let mut u16_len = 0usize;
    for c in normalized.chars() {
        let w = c.len_utf16();
        if u16_len + w > max_utf16 {
            break;
        }
        res.push(c);
        u16_len += w;
    }
    res
}

pub(crate) fn clip_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

pub(crate) fn utf16_units(s: &str) -> usize {
    s.chars().map(char::len_utf16).sum()
}

pub(crate) fn root_to_lowercase(s: &str) -> String {
    CaseMapper::new()
        .lowercase_to_string(s, &LanguageIdentifier::UNKNOWN)
        .into_owned()
}
