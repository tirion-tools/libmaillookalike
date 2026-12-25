//! Lookalike engine for mail senders and link hosts: Chromium 156 IDN display decision,
//! registrable-domain lookalikes, and display-name impersonation.
//!
//! Pure Rust (`#![forbid(unsafe_code)]`), zero network/file I/O, immutable and `Send + Sync`
//! after [`Engine::set_profile`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use icu_casemap::CaseMapper;
use icu_normalizer::{ComposingNormalizer, DecomposingNormalizer};
use icu_properties::CodePointMapData;
use icu_properties::CodePointSetData;
use icu_properties::props::{
    BidiControl, CanonicalCombiningClass, DefaultIgnorableCodePoint, GeneralCategory,
    GeneralCategoryGroup,
};
use regex::Regex;
use unicode_script::{Script, ScriptExtension, UnicodeScript};
use unicode_security::{GeneralSecurityProfile, RestrictionLevel, skeleton};

use crate::idna;
use crate::psl::Psl;
use crate::text::{is_unicode_whitespace, nfkc_normalize, root_to_lowercase};

const MAX_HOST_BYTES: usize = 253;
const MAX_NAME_CODE_POINTS: usize = 256;
const HASH_BASE: u64 = 0x0000_0100_0000_01B3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Severity {
    None = 0,
    Caution = 1,
    Danger = 2,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::None => "none",
            Severity::Caution => "caution",
            Severity::Danger => "danger",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum MatchKind {
    Homoglyph = 0,
    VisualPair = 1,
    Typo = 2,
    TldSwap = 3,
    BrandToken = 4,
    SubdomainAbuse = 5,
    SubdomainLabel = 6,
}

impl MatchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MatchKind::Homoglyph => "homoglyph",
            MatchKind::VisualPair => "visual_pair",
            MatchKind::Typo => "typo",
            MatchKind::TldSwap => "tld_swap",
            MatchKind::BrandToken => "token",
            MatchKind::SubdomainAbuse => "subdomain_abuse",
            MatchKind::SubdomainLabel => "subdomain_label",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum TargetKind {
    Own,
    Contact,
    Brand,
}

impl TargetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TargetKind::Own => "own",
            TargetKind::Contact => "contact",
            TargetKind::Brand => "brand",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DomainMatch {
    pub kind: MatchKind,
    pub target: TargetKind,
    pub severity: Severity,
    pub matched_domain: String,
    pub brand: String,
}

/// Why a host is (not) shown in Unicode. Mirrors Chromium's `IDNSpoofCheckerResult` plus the
/// skeleton similarity check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum IdnReason {
    Ascii,
    Safe,
    InvalidIdna,
    IcuSpoofChecks,
    TldSpecificCharacters,
    UnsafeMiddleDot,
    WholeScriptConfusable,
    DigitLookalikes,
    NonAsciiLatinMixed,
    DangerousPattern,
    SimilarToProtected,
}

impl IdnReason {
    pub fn as_str(self) -> &'static str {
        match self {
            IdnReason::Ascii => "ascii",
            IdnReason::Safe => "safe",
            IdnReason::InvalidIdna => "invalid_idna",
            IdnReason::IcuSpoofChecks => "icu_spoof_checks",
            IdnReason::TldSpecificCharacters => "tld_specific_characters",
            IdnReason::UnsafeMiddleDot => "unsafe_middle_dot",
            IdnReason::WholeScriptConfusable => "whole_script_confusable",
            IdnReason::DigitLookalikes => "digit_lookalikes",
            IdnReason::NonAsciiLatinMixed => "non_ascii_latin_mixed",
            IdnReason::DangerousPattern => "dangerous_pattern",
            IdnReason::SimilarToProtected => "similar_to_protected",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct HostReport {
    pub valid: bool,
    pub ascii: String,
    pub unicode: String,
    pub display: String,
    pub registrable: String,
    pub registrable_display: String,
    pub show_unicode: bool,
    pub idn: IdnReason,
    pub similar_to: String,
    pub scripts: Vec<String>,
    pub mixed_script: bool,
    pub known_self: bool,
    pub popular: bool,
    pub matches: Vec<DomainMatch>,
}

impl Default for HostReport {
    fn default() -> Self {
        Self {
            valid: false,
            ascii: String::new(),
            unicode: String::new(),
            display: String::new(),
            registrable: String::new(),
            registrable_display: String::new(),
            show_unicode: false,
            idn: IdnReason::Ascii,
            similar_to: String::new(),
            scripts: Vec::new(),
            mixed_script: false,
            known_self: false,
            popular: false,
            matches: Vec::new(),
        }
    }
}

impl HostReport {
    pub fn severity(&self) -> Severity {
        self.matches
            .iter()
            .map(|m| m.severity)
            .max()
            .unwrap_or(Severity::None)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum NameMatchKind {
    ContactName,
    OwnName,
    OrgName,
    BrandName,
    EmbeddedAddress,
}

impl NameMatchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            NameMatchKind::ContactName => "contact_name",
            NameMatchKind::OwnName => "own_name",
            NameMatchKind::OrgName => "org_name",
            NameMatchKind::BrandName => "brand_name",
            NameMatchKind::EmbeddedAddress => "embedded_address",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NameMatch {
    pub kind: NameMatchKind,
    pub severity: Severity,
    pub matched: String,
    pub confusable: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NameReport {
    pub normalized: String,
    pub removed_invisible: bool,
    pub mixed_script: bool,
    pub matches: Vec<NameMatch>,
}

impl NameReport {
    pub fn severity(&self) -> Severity {
        self.matches
            .iter()
            .map(|m| m.severity)
            .max()
            .unwrap_or(Severity::None)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Contact {
    pub name: String,
    pub addresses: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Brand {
    pub id: String,
    pub names: Vec<String>,
    pub domains: Vec<String>,
    pub tokens: Vec<String>,
    pub generic_name: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Profile {
    pub own_names: Vec<String>,
    pub own_addresses: Vec<String>,
    pub org_names: Vec<String>,
    pub contacts: Vec<Contact>,
    pub brands: Vec<Brand>,
    pub shared_mailbox_domains: Vec<String>,
    pub top_domains: Vec<String>,
    pub popular_domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Options {
    pub typo_min_len: usize,
    pub typo_shorter_candidate: bool,
    pub swap_min_len: usize,
    pub typo_ignore_digit_edits: bool,
    pub typo_contact_danger_min_len: usize,
    pub token_typo_min_len: usize,
    pub token_typo_danger_min_len: usize,
    pub brand_token_needs_lure: bool,
    pub typo_same_suffix: bool,
    pub brand_token_min_len: usize,
    pub brand_token_anywhere_len: usize,
    pub contact_token_min_len: usize,
    pub brand_swap_tokens_only: bool,
    pub tld_swap_brand: Severity,
    pub tld_swap_contact: Severity,
    pub brand_token: Severity,
    pub contact_token: Severity,
    pub subdomain_label: Severity,
    pub embedded_domain: Severity,
    pub contact_name_min_tokens: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            typo_min_len: 5,
            typo_shorter_candidate: false,
            swap_min_len: 4,
            typo_ignore_digit_edits: true,
            typo_contact_danger_min_len: 7,
            token_typo_min_len: 6,
            token_typo_danger_min_len: 8,
            brand_token_needs_lure: true,
            typo_same_suffix: true,
            brand_token_min_len: 5,
            brand_token_anywhere_len: 8,
            contact_token_min_len: 0,
            brand_swap_tokens_only: true,
            tld_swap_brand: Severity::Caution,
            tld_swap_contact: Severity::Caution,
            brand_token: Severity::Danger,
            contact_token: Severity::Caution,
            subdomain_label: Severity::Caution,
            embedded_domain: Severity::Caution,
            contact_name_min_tokens: 2,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SenderInput<'a> {
    pub display_name: &'a str,
    pub address: &'a str,
    pub verified_domain: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SenderReport {
    pub from: HostReport,
    pub name: NameReport,
    pub severity: Severity,
}

// --- Internal helpers ---

fn case_fold(s: &str) -> String {
    CaseMapper::new().fold_string(s).into_owned()
}

fn nfkc_casefold(s: &str) -> String {
    let n = nfkc_normalize(s);
    let f = case_fold(&n);
    nfkc_normalize(&f)
}

fn uts39_skeleton(s: &str) -> String {
    skeleton(s).collect()
}

fn expand_m(k: &[char]) -> Vec<char> {
    let mut o = Vec::with_capacity(k.len() + 2);
    for &c in k {
        if c == 'm' {
            o.push('r');
            o.push('n');
        } else {
            o.push(c);
        }
    }
    o
}

fn fold_m(k: &[char]) -> Vec<char> {
    let mut o = Vec::with_capacity(k.len());
    let mut i = 0;
    while i < k.len() {
        if k[i] == 'r' && i + 1 < k.len() && k[i + 1] == 'n' {
            o.push('m');
            i += 2;
        } else {
            o.push(k[i]);
            i += 1;
        }
    }
    o
}

fn poly_hash(s: &[char]) -> u64 {
    let mut h = 0u64;
    for &c in s {
        h = h.wrapping_mul(HASH_BASE).wrapping_add((c as u64) + 1);
    }
    h
}

fn deletion_hashes(s: &[char], out: &mut Vec<u64>) {
    let n = s.len();
    if n > 95 {
        return;
    }
    let mut pw = [0u64; 96];
    let mut pre = [0u64; 97];
    let mut suf = [0u64; 97];
    pw[0] = 1;
    for i in 0..n {
        pw[i + 1] = pw[i].wrapping_mul(HASH_BASE);
    }
    pre[0] = 0;
    for i in 0..n {
        pre[i + 1] = pre[i]
            .wrapping_mul(HASH_BASE)
            .wrapping_add((s[i] as u64) + 1);
    }
    suf[n] = 0;
    for i in (0..n).rev() {
        suf[i] = ((s[i] as u64) + 1)
            .wrapping_mul(pw[n - 1 - i])
            .wrapping_add(suf[i + 1]);
    }
    out.push(pre[n]);
    for j in 0..n {
        out.push(pre[j].wrapping_mul(pw[n - 1 - j]).wrapping_add(suf[j + 1]));
    }
}

fn transposition_hashes(s: &[char], out: &mut Vec<u64>) {
    let n = s.len();
    if !(2..=95).contains(&n) {
        return;
    }
    let mut pw = [0u64; 96];
    pw[0] = 1;
    for i in 0..n {
        pw[i + 1] = pw[i].wrapping_mul(HASH_BASE);
    }
    let h = poly_hash(s);
    for j in 0..n - 1 {
        let a = (s[j] as u64) + 1;
        let b = (s[j + 1] as u64) + 1;
        let val = h
            .wrapping_add(b.wrapping_sub(a).wrapping_mul(pw[n - 1 - j]))
            .wrapping_add(a.wrapping_sub(b).wrapping_mul(pw[n - 2 - j]));
        out.push(val);
    }
}

#[derive(Debug, Default)]
struct HashIndex {
    v: Vec<(u64, u32)>,
}

impl HashIndex {
    fn add(&mut self, h: u64, x: u32) {
        self.v.push((h, x));
    }
    fn clear(&mut self) {
        self.v.clear();
    }
    fn finalize(&mut self) {
        self.v.sort_unstable();
        self.v.dedup();
        self.v.shrink_to_fit();
    }
    fn each(&self, h: u64, mut f: impl FnMut(u32)) {
        let mut idx = self.v.partition_point(|&(kh, _)| kh < h);
        while idx < self.v.len() && self.v[idx].0 == h {
            f(self.v[idx].1);
            idx += 1;
        }
    }
    fn bytes(&self) -> usize {
        self.v.capacity() * std::mem::size_of::<(u64, u32)>()
    }
}

fn osa_distance(a: &[char], b: &[char], bound: usize) -> usize {
    if a.len().abs_diff(b.len()) > bound {
        return bound + 1;
    }
    // For bound <= 1 (all callers), OSA and true Damerau-Levenshtein are identical.
    strsim::generic_damerau_levenshtein(a, b)
}

// Chromium's diacritic_remover_: "::NFD; ::[:Nonspacing Mark:] Remove; ::NFC; ł > l; ø > o; đ > d;"
fn remove_diacritics(s: &str) -> String {
    let nfd = DecomposingNormalizer::new_nfd().normalize(s);
    let gc = CodePointMapData::<GeneralCategory>::new();
    let mut stripped = String::with_capacity(nfd.len());
    for c in nfd.chars() {
        if gc.get(c) != GeneralCategory::NonspacingMark {
            stripped.push(c);
        }
    }
    let nfc = ComposingNormalizer::new_nfc().normalize(&stripped);
    let mut out = String::with_capacity(nfc.len());
    for c in nfc.chars() {
        match c {
            'ł' => out.push('l'),
            'ø' => out.push('o'),
            'đ' => out.push('d'),
            _ => out.push(c),
        }
    }
    out
}

// Chromium's extra_mapper_ supplemental confusable mapping.
fn extra_map(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            'æ' | 'ӕ' => out.push_str("ae"),
            'ϼ' | 'ҏ' => out.push('p'),
            'ħ' | 'н' | 'ћ' | 'ң' | 'ҥ' | 'ӈ' | 'ӊ' | 'ԋ' | 'ԧ' | 'ԩ' => out.push('h'),
            'ĸ' | 'κ' | 'к' | 'қ' | 'ҝ' | 'ҟ' | 'ҡ' | 'ӄ' | 'ԟ' => out.push('k'),
            'ŋ' | 'п' | 'ԥ' | 'ก' | 'ח' => out.push('n'),
            'ŧ' | 'т' | 'ҭ' | 'ԏ' | '七' | '丅' | '丆' | '丁' => out.push('t'),
            'ƅ' | 'ь' | 'ҍ' | 'в' | 'ß' => out.push('b'),
            'ω' | 'ш' | 'щ' | 'พ' | 'ฟ' | 'ພ' | 'ຟ' => out.push('w'),
            'м' | 'ӎ' => out.push('m'),
            'є' | 'ҽ' | 'ҿ' | 'ၔ' => out.push('e'),
            'ґ' => out.push('r'),
            'ғ' | 'ӻ' => out.push('f'),
            'ҫ' | 'င' => out.push('c'),
            'ұ' | '丫' => out.push('y'),
            'χ' | 'ҳ' | 'ӽ' | 'ӿ' | '乂' => out.push('x'),
            'ԃ' | 'ძ' => out.push('d'),
            'ԍ' | 'ဌ' => out.push('g'),
            'ട' | 'ร' | 'ຣ' | 'ຮ' => out.push('s'),
            '၂' => out.push('j'),
            '०' | '০' | '੦' | '૦' | 'ଠ' | '୦' | '೦' | 'စ' => out.push('o'),
            '৭' | '੧' | '૧' => out.push('q'),
            'บ' | 'ບ' => out.push('u'),
            'θ' => out.push('0'),
            '२' | '২' | '੨' | '૨' | '೩' | '೭' | 'շ' => out.push('2'),
            'з' | 'ҙ' | 'ӡ' | 'उ' | 'ও' | 'ਤ' | '੩' | '૩' | '౩' | 'ဒ' | 'ვ' | 'პ' | 'ੜ' | 'კ' => {
                out.push('3')
            }
            '੫' | '丩' | 'ㄐ' => out.push('4'),
            'ճ' => out.push('6'),
            '৪' | '੪' | '୫' => out.push('8'),
            '૭' | '୨' | '౨' => out.push('9'),
            '—' | '一' | '―' | '⸺' | '⸻' => out.push('-'),
            _ => out.push(c),
        }
    }
    out
}

fn multi_skeleton_alts(c: char) -> Option<&'static [&'static str]> {
    match c {
        'þ' => Some(&["b", "p"]),
        'œ' => Some(&["ce", "oe"]),
        'ł' => Some(&["l", "t"]),
        'ı' => Some(&["l", "i"]),
        _ => None,
    }
}

fn is_lgc_letter_or_ascii_domain(c: char) -> bool {
    let sc = c.script();
    matches!(sc, Script::Latin | Script::Greek | Script::Cyrillic)
        || c.is_ascii_digit()
        || matches!(c, '.' | '_' | '-')
        || ('\u{0300}'..='\u{0339}').contains(&c)
}

fn is_name_lgc(c: char) -> bool {
    matches!(
        c.script(),
        Script::Latin | Script::Greek | Script::Cyrillic | Script::Common | Script::Inherited
    )
}

fn is_non_ascii_latin(c: char) -> bool {
    !c.is_ascii() && c.script() == Script::Latin
}

fn is_kana_exc(c: char) -> bool {
    ('\u{3078}'..='\u{307A}').contains(&c)
        || ('\u{30D8}'..='\u{30DA}').contains(&c)
        || ('\u{30FB}'..='\u{30FE}').contains(&c)
}

fn is_comb_exc(c: char) -> bool {
    ('\u{0300}'..='\u{0339}').contains(&c)
}

fn is_digit_lookalike(c: char) -> bool {
    matches!(
        c,
        'θ' | '२'
            | '২'
            | '੨'
            | '૨'
            | '೩'
            | '೭'
            | 'շ'
            | 'з'
            | 'ҙ'
            | 'ӡ'
            | 'उ'
            | 'ও'
            | 'ਤ'
            | '੩'
            | '૩'
            | '౩'
            | 'ဒ'
            | 'ვ'
            | 'პ'
            | 'ੜ'
            | 'კ'
            | '੫'
            | '丩'
            | 'ㄐ'
            | 'ճ'
            | '৪'
            | '੪'
            | '୫'
            | '૭'
            | '୨'
            | '౨'
    )
}

/// Chromium's `uspoof` allowed character set: `Recommended ∪ Inclusion` minus Chromium's
/// explicitly removed code points and ranges.
fn is_chromium_allowed_char(c: char) -> bool {
    let u = c as u32;
    if matches!(
        u,
        0x0338 | 0x058A | 0x2010 | 0x2019 | 0x2027 | 0x30A0 | 0x02BB | 0x02BC | 0x02EC | 0x0138
    ) {
        return false;
    }
    if (0x01CD..=0x01DC).contains(&u)
        || (0x1C80..=0x1C8F).contains(&u)
        || (0x1E00..=0x1E9B).contains(&u)
        || (0x1F00..=0x1FFF).contains(&u)
        || (0xA640..=0xA69F).contains(&u)
        || (0xA720..=0xA7FF).contains(&u)
    {
        return false;
    }
    // UTS #39 Recommended ∪ Inclusion (plus ASCII domain characters '-'/'_'/'0-9'/'a-z'/'A-Z').
    c.identifier_allowed()
}

/// UTS #39 script restriction level WITHOUT failing on `CHAR_LIMIT` (mirrors ICU's
/// `USPOOF_RESTRICTION_LEVEL` independently of `USPOOF_CHAR_LIMIT`).
fn script_restriction_level(s: &str) -> RestrictionLevel {
    if s.is_ascii() {
        return RestrictionLevel::ASCIIOnly;
    }
    // Track intersection of Script_Extensions across all non-(Common|Inherited) characters.
    let mut resolved_all: Option<HashSet<Script>> = None;
    let mut resolved_no_latin: Option<HashSet<Script>> = None;

    for ch in s.chars() {
        let ext: ScriptExtension = ch.script_extension();
        // Common / Inherited characters (when they don't carry concrete Script_Extensions) are
        // neutral across all scripts.
        let scripts: Vec<Script> = ext
            .iter()
            .filter(|sc| !matches!(sc, Script::Common | Script::Inherited))
            .collect();
        if scripts.is_empty() {
            continue;
        }
        let sc_set: HashSet<Script> = scripts.into_iter().collect();
        resolved_all = Some(match resolved_all {
            None => sc_set.clone(),
            Some(prev) => prev.intersection(&sc_set).copied().collect(),
        });
        if !sc_set.contains(&Script::Latin) {
            resolved_no_latin = Some(match resolved_no_latin {
                None => sc_set,
                Some(prev) => prev.intersection(&sc_set).copied().collect(),
            });
        }
    }

    // Single-script if all non-Common/Inherited characters share at least one script.
    let all_set = resolved_all.unwrap_or_default();
    if !all_set.is_empty() || resolved_no_latin.is_none() {
        return RestrictionLevel::SingleScript;
    }

    // Check Highly Restrictive combinations:
    //   Latin + Han + Hiragana + Katakana (Japanese)
    //   Latin + Han + Hangul (Korean)
    //   Latin + Han + Bopomofo (Hanb)
    // Every character must belong to one of the allowed scripts of that bundle.
    let fits_bundle = |allowed: &[Script]| -> bool {
        s.chars().all(|ch| {
            let ext = ch.script_extension();
            let mut has_non_ci = false;
            for sc in ext.iter() {
                if matches!(sc, Script::Common | Script::Inherited) {
                    continue;
                }
                has_non_ci = true;
                if allowed.contains(&sc) {
                    return true;
                }
            }
            !has_non_ci
        })
    };

    if fits_bundle(&[
        Script::Latin,
        Script::Han,
        Script::Hiragana,
        Script::Katakana,
    ]) || fits_bundle(&[Script::Latin, Script::Han, Script::Hangul])
        || fits_bundle(&[Script::Latin, Script::Han, Script::Bopomofo])
    {
        return RestrictionLevel::HighlyRestrictive;
    }

    let no_lat = resolved_no_latin.unwrap_or_default();
    if no_lat.len() == 1 {
        let sc = *no_lat.iter().next().unwrap();
        if is_recommended_script(sc) && sc != Script::Cyrillic && sc != Script::Greek {
            return RestrictionLevel::ModeratelyRestrictive;
        }
    }
    RestrictionLevel::MinimallyRestrictive
}

fn is_recommended_script(sc: Script) -> bool {
    matches!(
        sc,
        Script::Arabic
            | Script::Armenian
            | Script::Bengali
            | Script::Bopomofo
            | Script::Cyrillic
            | Script::Devanagari
            | Script::Ethiopic
            | Script::Georgian
            | Script::Greek
            | Script::Gujarati
            | Script::Gurmukhi
            | Script::Han
            | Script::Hangul
            | Script::Hebrew
            | Script::Hiragana
            | Script::Kannada
            | Script::Katakana
            | Script::Khmer
            | Script::Lao
            | Script::Latin
            | Script::Malayalam
            | Script::Myanmar
            | Script::Oriya
            | Script::Sinhala
            | Script::Tamil
            | Script::Telugu
            | Script::Thaana
            | Script::Thai
            | Script::Tibetan
    )
}

/// ICU `USPOOF_MIXED_NUMBERS`: fails if decimal digits (`General_Category::DecimalNumber`) from
/// more than one numbering system appear in the same label.
fn has_mixed_numbers(s: &str) -> bool {
    let gc = CodePointMapData::<GeneralCategory>::new();
    let mut zero_digit: Option<u32> = None;
    for c in s.chars() {
        if gc.get(c) == GeneralCategory::DecimalNumber {
            // Every Unicode Nd block is a contiguous 10-codepoint range aligned with its zero digit.
            let val = decimal_digit_value(c);
            let base = (c as u32).saturating_sub(val);
            match zero_digit {
                None => zero_digit = Some(base),
                Some(prev) if prev != base => return true,
                _ => {}
            }
        }
    }
    false
}

fn decimal_digit_value(c: char) -> u32 {
    if let Some(d) = c.to_digit(10) {
        return d;
    }
    // Walk backwards while still in GeneralCategory::DecimalNumber (max 9 steps).
    let gc = CodePointMapData::<GeneralCategory>::new();
    let mut u = c as u32;
    let mut steps = 0u32;
    while steps < 9 && u > 0 {
        if let Some(prev) = char::from_u32(u - 1)
            && gc.get(prev) == GeneralCategory::DecimalNumber
        {
            u -= 1;
            steps += 1;
        } else {
            break;
        }
    }
    steps
}

/// ICU `USPOOF_INVISIBLE`: rejects duplicate nonspacing marks in the same combining sequence
/// (in NFD) and `USPOOF_HIDDEN_OVERLAY` (combining dot above U+0307 after dotted letters).
fn has_icu_invisible_or_hidden_overlay(s: &str) -> bool {
    let nfd = DecomposingNormalizer::new_nfd().normalize(s);
    let ccc = CodePointMapData::<CanonicalCombiningClass>::new();
    let gc = CodePointMapData::<GeneralCategory>::new();
    let mut marks_in_cluster: Vec<char> = Vec::new();
    let mut base_char: Option<char> = None;
    let mut saw_above_between = false;

    for c in nfd.chars() {
        let g = gc.get(c);
        let is_mark = matches!(
            g,
            GeneralCategory::NonspacingMark | GeneralCategory::EnclosingMark
        );
        if !is_mark {
            marks_in_cluster.clear();
            base_char = Some(c);
            saw_above_between = false;
            continue;
        }
        // Duplicate combining mark on the same base character (e.g. `e\u{0301}\u{0301}` or `é\u{0301}`)
        if marks_in_cluster.contains(&c) {
            return true;
        }
        // Hidden overlay: combining dot above (U+0307) after dotted letters (i, j, ĳ, į, ị, etc.)
        if c == '\u{0307}' && !saw_above_between {
            if let Some(b) = base_char
                && matches!(
                    b,
                    'i' | 'j' | 'ị' | 'į' | 'ɨ' | 'ᶖ' | 'ᵢ' | 'ʲ' | 'і' | 'ј' | 'ї' | 'ӏ'
                )
            {
                return true;
            }
        }
        if ccc.get(c) == CanonicalCombiningClass::Above {
            saw_above_between = true;
        }
        marks_in_cluster.push(c);
    }
    false
}

struct WholeScriptConfusable {
    script: Script,
    lookalikes: &'static str,
    allowed_tlds: &'static [&'static str],
}

const WSC_TABLE: &[WholeScriptConfusable] = &[
    WholeScriptConfusable {
        script: Script::Armenian,
        lookalikes: "ագզէլհյոսւօՙ",
        allowed_tlds: &["am"],
    },
    WholeScriptConfusable {
        script: Script::Cyrillic,
        lookalikes: "аысԁеԍһіюкјӏморԗԛѕтԝхуъьҽпгѵѡ",
        allowed_tlds: &["bg", "by", "kz", "pyc", "ru", "su", "ua", "uz"],
    },
    WholeScriptConfusable {
        script: Script::Ethiopic,
        lookalikes: "ሀሠሰስበነተከዐዕዘጠፐꬅ",
        allowed_tlds: &["er", "et"],
    },
    WholeScriptConfusable {
        script: Script::Georgian,
        lookalikes: "იოყძხჽჿ",
        allowed_tlds: &["ge"],
    },
    WholeScriptConfusable {
        script: Script::Greek,
        lookalikes: "αικνρυωηοτ",
        allowed_tlds: &["gr"],
    },
    WholeScriptConfusable {
        script: Script::Hebrew,
        lookalikes: "דוחיןסװײ׳ﬦ",
        allowed_tlds: &["il"],
    },
    WholeScriptConfusable {
        script: Script::Bengali,
        lookalikes: "০৭",
        allowed_tlds: &[],
    },
    WholeScriptConfusable {
        script: Script::Devanagari,
        lookalikes: "ऽ०ॱ",
        allowed_tlds: &[],
    },
    WholeScriptConfusable {
        script: Script::Gujarati,
        lookalikes: "ડટ૦૧",
        allowed_tlds: &[],
    },
    WholeScriptConfusable {
        script: Script::Gurmukhi,
        lookalikes: "੦੧",
        allowed_tlds: &[],
    },
    WholeScriptConfusable {
        script: Script::Kannada,
        lookalikes: "ಽ೦೧",
        allowed_tlds: &[],
    },
    WholeScriptConfusable {
        script: Script::Malayalam,
        lookalikes: "ടഠധനറ൦",
        allowed_tlds: &[],
    },
    WholeScriptConfusable {
        script: Script::Oriya,
        lookalikes: "ଠ୦୮",
        allowed_tlds: &[],
    },
    WholeScriptConfusable {
        script: Script::Tamil,
        lookalikes: "டப௦",
        allowed_tlds: &[],
    },
    WholeScriptConfusable {
        script: Script::Telugu,
        lookalikes: "౦౧",
        allowed_tlds: &[],
    },
    WholeScriptConfusable {
        script: Script::Myanmar,
        lookalikes: "ခဂငထပဝ၀၂ၔၜ\u{1090}\u{1091}\u{1095}\u{1096}\u{1097}",
        allowed_tlds: &["mm"],
    },
    WholeScriptConfusable {
        script: Script::Thai,
        lookalikes: "ทนบพรหเแ๐ดลปฟม",
        allowed_tlds: &["th"],
    },
];

fn dangerous_pattern_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            r"[^\p{scx=Katakana}\p{scx=Hiragana}\p{scx=Han}][\u{30CE}\u{30F3}\u{30BD}\u{30BE}\u{4E36}\u{4E40}\u{4E41}\u{4E3F}][^\p{scx=Katakana}\p{scx=Hiragana}\p{scx=Han}]|",
            r"[^\p{scx=Katakana}][\u{30FD}\u{30FE}]|^[\u{30FD}\u{30FE}]|",
            r"^[\p{scx=Katakana}]+[\u{3078}-\u{307A}][\p{scx=Katakana}]+$|",
            r"^[\p{scx=Hiragana}]+[\u{30D8}-\u{30DA}][\p{scx=Hiragana}]+$|",
            r"[^\p{scx=Katakana}\p{scx=Hiragana}]\u{30FC}|^\u{30FC}|",
            r"[^\p{scx=Katakana}\p{scx=Hiragana}\p{scx=Han}]\u{30FB}|",
            r"\u{30FB}[^\p{scx=Katakana}\p{scx=Hiragana}\p{scx=Han}]|",
            r"\u{30FB}$|",
            r"[^\p{scx=Katakana}\p{scx=Hiragana}\p{scx=Han}\p{scx=Bopomofo}][\u{4E00}\u{3127}\u{4E28}\u{4E5B}\u{4E03}\u{4E05}\u{5341}\u{3007}\u{3112}\u{311A}\u{311F}\u{3128}\u{3129}\u{3108}\u{31BA}\u{31B3}\u{5DE5}\u{31B2}\u{8BA0}\u{4E01}\u{4E36}\u{4E85}\u{4E8C}\u{4EA0}\u{5196}\u{5B80}\u{5DDB}]|",
            r"[\u{4E00}\u{3127}\u{4E28}\u{4E5B}\u{4E03}\u{4E05}\u{5341}\u{3007}\u{3112}\u{311A}\u{311F}\u{3128}\u{3129}\u{3108}\u{31BA}\u{31B3}\u{5DE5}\u{31B2}\u{8BA0}\u{4E01}\u{4E36}\u{4E85}\u{4E8C}\u{4EA0}\u{5196}\u{5B80}\u{5DDB}][^\p{scx=Katakana}\p{scx=Hiragana}\p{scx=Han}\p{scx=Bopomofo}]|",
            r"[^\p{scx=Latin}\p{scx=Greek}\p{scx=Cyrillic}][\u{0300}-\u{0339}]|",
            r"\u{0131}[\u{0300}-\u{0339}]|",
            r"\u{3099}|\u{309A}|",
            r"[ijl]\u{0307}"
        ))
        .expect("dangerous pattern regex must compile")
    })
}

fn domain_token_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,62}[\p{L}\p{N}])?\.)+[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,62}[\p{L}\p{N}])?")
            .expect("domain token regex must compile")
    })
}

fn service_words() -> &'static HashSet<Vec<char>> {
    static W: OnceLock<HashSet<Vec<char>>> = OnceLock::new();
    W.get_or_init(|| {
        [
            "support",
            "team",
            "billing",
            "security",
            "service",
            "services",
            "account",
            "accounts",
            "alert",
            "alerts",
            "notification",
            "notifications",
            "customer",
            "care",
            "no",
            "reply",
            "noreply",
            "no-reply",
            "online",
            "help",
            "helpdesk",
            "payments",
            "payment",
            "bank",
            "banking",
            "official",
            "center",
            "centre",
            "info",
            "mail",
            "admin",
            "verification",
            "the",
            "inc",
            "llc",
            "ltd",
            "via",
            "desk",
            "id",
            "pay",
            "store",
            "shop",
            "delivery",
        ]
        .into_iter()
        .map(|s| s.chars().collect())
        .collect()
    })
}

const LURE_WORDS: &[&str] = &[
    "secure",
    "security",
    "login",
    "logon",
    "signin",
    "sign",
    "verify",
    "verification",
    "validate",
    "account",
    "accounts",
    "acct",
    "support",
    "help",
    "helpdesk",
    "billing",
    "bill",
    "invoice",
    "invoices",
    "payment",
    "payments",
    "pay",
    "update",
    "updates",
    "service",
    "services",
    "online",
    "auth",
    "authentication",
    "wallet",
    "id",
    "mail",
    "email",
    "webmail",
    "alert",
    "alerts",
    "notice",
    "notification",
    "team",
    "customer",
    "care",
    "center",
    "centre",
    "portal",
    "web",
    "app",
    "my",
    "official",
    "confirm",
    "confirmation",
    "unlock",
    "locked",
    "recovery",
    "recover",
    "reset",
    "refund",
    "refunds",
    "claim",
    "prize",
    "gift",
    "bonus",
    "reward",
    "rewards",
    "access",
    "docs",
    "doc",
    "document",
    "documents",
    "file",
    "files",
    "share",
    "sharing",
    "drive",
    "delivery",
    "deliver",
    "track",
    "tracking",
    "parcel",
    "package",
    "shipping",
    "express",
    "office",
    "cloud",
    "storage",
    "connect",
    "member",
    "members",
    "client",
    "user",
    "users",
    "info",
    "inc",
    "corp",
    "group",
    "global",
    "us",
    "uk",
    "eu",
    "home",
    "net",
    "site",
    "page",
    "link",
    "go",
    "get",
    "now",
    "new",
    "safe",
    "check",
    "case",
    "dispute",
    "secured",
    "protect",
    "protection",
    "review",
    "status",
    "dept",
    "desk",
    "hr",
    "it",
    "admin",
    "log",
    "in",
    "on",
    "the",
    "and",
    "of",
    "to",
];

// --- Index structures ---

struct Entry {
    target: TargetKind,
    registrable: String,
    suffix: String,
    brand: String,
    swap_typo_ok: bool,
    label_keys: Vec<Vec<char>>,
    label_len: usize,
}

#[derive(Clone, Copy)]
struct TokenRef {
    entry: u32,
    contact: bool,
}

#[derive(Clone, Copy)]
struct PersonRef {
    kind: NameMatchKind,
    person: u32,
}

struct Person {
    name: String,
    addresses: HashSet<String>,
    registrables: HashSet<String>,
    tokens: Vec<Vec<Vec<char>>>,
}

struct BrandName {
    brand: u32,
    text: String,
    tokens: Vec<Vec<Vec<char>>>,
    concat: Vec<Vec<char>>,
    generic: bool,
}

#[derive(Default)]
struct NameIndex {
    first: HashMap<Vec<char>, Vec<u32>>,
    concat: HashMap<Vec<char>, Vec<u32>>,
    concat_lens: Vec<bool>,
}

impl NameIndex {
    fn build(&mut self, names: &[BrandName]) {
        self.first.clear();
        self.concat.clear();
        let mut max_len = 0usize;
        for (i, bn) in names.iter().enumerate() {
            let idx = i as u32;
            for vi in 0..bn.tokens.len() {
                if let Some(first_tok) = bn.tokens[vi].first() {
                    let v = self.first.entry(first_tok.clone()).or_default();
                    if v.last() != Some(&idx) {
                        v.push(idx);
                    }
                }
                let c = &bn.concat[vi];
                if !bn.generic && c.len() >= 5 {
                    let v = self.concat.entry(c.clone()).or_default();
                    if v.last() != Some(&idx) {
                        v.push(idx);
                    }
                    max_len = max_len.max(c.len());
                }
            }
        }
        self.concat_lens = vec![false; max_len + 1];
        for k in self.concat.keys() {
            self.concat_lens[k.len()] = true;
        }
    }
}

struct NameKeys {
    normalized: String,
    removed_invisible: bool,
    tokens: Vec<Vec<Vec<char>>>,
}

/// Lookalike & IDN spoof-check engine. Immutable and `Send + Sync` after [`Engine::set_profile`].
pub struct Engine {
    opt: Options,
    psl: Arc<Psl>,
    ascii_key: [Vec<char>; 128],
    ascii_name_v1: [Vec<char>; 128],
    lure: HashSet<Vec<char>>,
    max_lure_len: usize,

    // Profile indexes
    entries: Vec<Entry>,
    exact: HashMap<String, Vec<u32>>,
    full_key: HashMap<Vec<char>, Vec<u32>>,
    label_key: HashMap<Vec<char>, Vec<u32>>,
    deletes_idx: HashIndex,
    labelh: HashIndex,
    tokens: HashMap<Vec<char>, Vec<TokenRef>>,
    brand_tokens: Vec<(Vec<char>, u32)>,
    tokdel: HashIndex,
    brand_token_set: HashSet<Vec<char>>,
    top_key: HashMap<Vec<char>, Vec<String>>,
    max_token_len: usize,
    min_token_len: usize,
    token_lens: Vec<bool>,
    persons: Vec<Person>,
    person_key: HashMap<Vec<char>, Vec<PersonRef>>,
    person_first_token: HashMap<Vec<char>, Vec<PersonRef>>,
    brands: Vec<Brand>,
    brand_registrables: Vec<HashSet<String>>,
    brand_names: Vec<BrandName>,
    org_names: Vec<BrandName>,
    brand_name_index: NameIndex,
    org_name_index: NameIndex,
    own_registrables: HashSet<String>,
    shared: HashSet<String>,
    popular: HashSet<String>,
}

impl Engine {
    /// Construct a new lookalike engine backed by the caller's pinned [`Psl`].
    pub fn new(psl: Arc<Psl>, options: Options) -> Self {
        let ascii_key: [Vec<char>; 128] = std::array::from_fn(|c| {
            let s = (c as u8 as char).to_string();
            let k1 = uts39_skeleton(&s);
            let k2 = case_fold(&k1);
            uts39_skeleton(&k2).chars().collect()
        });
        let ascii_name_v1: [Vec<char>; 128] = std::array::from_fn(|c| {
            let s = (c as u8 as char).to_string();
            let f = case_fold(&s);
            uts39_skeleton(&f).chars().collect()
        });

        let mut eng = Self {
            opt: options,
            psl,
            ascii_key,
            ascii_name_v1,
            lure: HashSet::new(),
            max_lure_len: 0,
            entries: Vec::new(),
            exact: HashMap::new(),
            full_key: HashMap::new(),
            label_key: HashMap::new(),
            deletes_idx: HashIndex::default(),
            labelh: HashIndex::default(),
            tokens: HashMap::new(),
            brand_tokens: Vec::new(),
            tokdel: HashIndex::default(),
            brand_token_set: HashSet::new(),
            top_key: HashMap::new(),
            max_token_len: 0,
            min_token_len: 1,
            token_lens: Vec::new(),
            persons: Vec::new(),
            person_key: HashMap::new(),
            person_first_token: HashMap::new(),
            brands: Vec::new(),
            brand_registrables: Vec::new(),
            brand_names: Vec::new(),
            org_names: Vec::new(),
            brand_name_index: NameIndex::default(),
            org_name_index: NameIndex::default(),
            own_registrables: HashSet::new(),
            shared: HashSet::new(),
            popular: HashSet::new(),
        };

        for &w in LURE_WORDS {
            let k = eng.key_of(w);
            eng.max_lure_len = eng.max_lure_len.max(k.len());
            eng.lure.insert(k);
        }
        eng
    }

    pub fn registrable_domain(&self, ace_host: &str) -> String {
        self.psl.registrable(&ace_host.to_ascii_lowercase())
    }

    pub fn skeleton(&self, utf8: &str) -> String {
        uts39_skeleton(utf8)
    }

    pub fn domain_keys(&self, unicode: &str) -> Vec<String> {
        self.dkeys(unicode)
            .into_iter()
            .map(|v| v.into_iter().collect())
            .collect()
    }

    pub fn index_bytes(&self) -> usize {
        self.entries.capacity() * std::mem::size_of::<Entry>()
            + self.deletes_idx.bytes()
            + self.labelh.bytes()
            + self.tokdel.bytes()
            + self.popular.capacity() * std::mem::size_of::<String>()
    }

    fn key_of(&self, t: &str) -> Vec<char> {
        if t.is_ascii() {
            let mut k = Vec::with_capacity(t.len() + 2);
            for b in t.bytes() {
                k.extend_from_slice(&self.ascii_key[(b & 0x7F) as usize]);
            }
            let mut o = Vec::with_capacity(k.len());
            let mut i = 0;
            while i < k.len() {
                if i + 1 < k.len() && k[i] == 'v' && k[i + 1] == 'v' {
                    o.push('w');
                    i += 2;
                } else {
                    o.push(k[i]);
                    i += 1;
                }
            }
            return fold_m(&o);
        }
        let k1 = uts39_skeleton(t);
        let k2 = case_fold(&k1);
        let k3 = uts39_skeleton(&k2).replace("vv", "w").replace("rn", "m");
        k3.chars().collect()
    }

    fn chromium_variants(&self, s: &str) -> Vec<String> {
        let supplemental = |input: &str, out: &mut BTreeSet<String>| {
            let interesting = input
                .chars()
                .filter(|&c| multi_skeleton_alts(c).is_some())
                .count();
            if interesting > 5 {
                return;
            }
            let mut cur = vec![String::new()];
            for c in input.chars() {
                let mut next = Vec::with_capacity(cur.len());
                for p in &cur {
                    let mut p1 = p.clone();
                    p1.push(c);
                    next.push(p1);
                    if let Some(alts) = multi_skeleton_alts(c) {
                        for &alt in alts {
                            let mut pa = p.clone();
                            pa.push_str(alt);
                            next.push(pa);
                        }
                    }
                }
                if next.len() > 128 {
                    next.truncate(128);
                }
                cur = next;
            }
            for item in cur {
                out.insert(item);
            }
        };

        let mut all = BTreeSet::new();
        let base = if s.chars().all(is_lgc_letter_or_ascii_domain) {
            remove_diacritics(s)
        } else {
            s.to_string()
        };
        supplemental(&base, &mut all);
        // 'ł' changes under diacritic removal ('ł' -> 'l'), so run supplemental on `s` too when present.
        if s.contains('ł') {
            supplemental(s, &mut all);
        }
        all.into_iter().collect()
    }

    fn dkeys(&self, unicode: &str) -> Vec<Vec<char>> {
        if unicode.is_ascii() {
            return vec![self.key_of(&unicode.to_ascii_lowercase())];
        }
        let x = nfkc_casefold(unicode);
        let lower = root_to_lowercase(&nfkc_normalize(unicode));
        let mut keys: BTreeSet<Vec<char>> = BTreeSet::new();
        let inputs: Vec<&str> = if lower == x {
            vec![x.as_str()]
        } else {
            vec![x.as_str(), lower.as_str()]
        };
        for inp in inputs {
            for v in self.chromium_variants(inp) {
                let mapped = extra_map(&v);
                keys.insert(self.key_of(&mapped));
                if mapped.contains('\u{04CF}') {
                    let alt = mapped.replace('\u{04CF}', "l");
                    keys.insert(self.key_of(&alt));
                }
            }
        }
        keys.into_iter().collect()
    }

    fn to_ace(&self, host: &str) -> Option<String> {
        if host.is_empty() || host.len() > 1024 {
            return None;
        }
        let h = host.strip_suffix('.').unwrap_or(host);
        if h.is_empty() {
            return None;
        }
        // Fast path for clean ASCII LDH hosts (without hyphens at start/end/pos 3-4).
        if h.len() <= MAX_HOST_BYTES && h.is_ascii() {
            let mut fast = true;
            for label in h.split('.') {
                let lb = label.as_bytes();
                if lb.is_empty()
                    || lb.len() > 63
                    || lb[0] == b'-'
                    || lb[lb.len() - 1] == b'-'
                    || (lb.len() >= 4 && lb[2] == b'-' && lb[3] == b'-')
                    || !lb.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                {
                    fast = false;
                    break;
                }
            }
            if fast {
                return Some(h.to_ascii_lowercase());
            }
        }
        idna::to_ascii(h)
    }

    fn ace_to_unicode_name(&self, ace: &str) -> String {
        let mut out = String::with_capacity(ace.len());
        for (i, label) in ace.split('.').enumerate() {
            if i > 0 {
                out.push('.');
            }
            if label.starts_with("xn--")
                && let Some(u) = idna::label_to_unicode_strict(label)
            {
                out.push_str(&u);
            } else {
                out.push_str(label);
            }
        }
        out
    }

    fn suffix_of(registrable: &str) -> String {
        registrable
            .split_once('.')
            .map(|(_, s)| s.to_string())
            .unwrap_or_default()
    }

    fn registrable_of_address(&self, address: &str) -> String {
        let Some((_, domain)) = address.rsplit_once('@') else {
            return String::new();
        };
        let Some(ace) = self.to_ace(domain) else {
            return String::new();
        };
        self.registrable_domain(&ace)
    }

    fn safe_to_display(&self, label: &str, tld: &str, tld_u: &str) -> IdnReason {
        // 1. Chromium-configured ICU uspoof_check checks:
        //    CHAR_LIMIT + MIXED_NUMBERS + INVISIBLE + HIDDEN_OVERLAY + HIGHLY_RESTRICTIVE.
        if !label.chars().all(is_chromium_allowed_char)
            || has_mixed_numbers(label)
            || has_icu_invisible_or_hidden_overlay(label)
        {
            return IdnReason::IcuSpoofChecks;
        }
        let level = script_restriction_level(label);
        if level > RestrictionLevel::HighlyRestrictive {
            return IdnReason::IcuSpoofChecks;
        }

        // 2. TLD-specific characters (þ/ð outside .is/.fo; ə outside .az).
        let label_u16_len: usize = label.chars().map(char::len_utf16).sum();
        if label_u16_len > 1
            && tld != "is"
            && tld != "fo"
            && label.chars().any(|c| matches!(c, '\u{00FE}' | '\u{00F0}'))
        {
            return IdnReason::TldSpecificCharacters;
        }
        if label_u16_len > 1 && tld != "az" && label.contains('\u{0259}') {
            return IdnReason::TldSpecificCharacters;
        }

        // 3. Middle dot U+00B7 only allowed between two 'l's under .cat.
        if label.contains('\u{00B7}') {
            if tld != "cat" {
                return IdnReason::UnsafeMiddleDot;
            }
            let chars: Vec<char> = label.chars().collect();
            for (idx, &ch) in chars.iter().enumerate() {
                if ch == '\u{00B7}' {
                    if idx == 0
                        || idx + 1 == chars.len()
                        || chars[idx - 1] != 'l'
                        || chars[idx + 1] != 'l'
                    {
                        return IdnReason::UnsafeMiddleDot;
                    }
                }
            }
        }

        let is_all_digit_lookalike = || -> bool {
            let mut has = false;
            for c in label.chars() {
                if c.is_ascii_digit() {
                    continue;
                }
                if is_digit_lookalike(c) {
                    has = true;
                    continue;
                }
                return false;
            }
            has
        };

        if level == RestrictionLevel::ASCIIOnly {
            return IdnReason::Safe;
        }

        if level == RestrictionLevel::SingleScript
            && !label.chars().any(is_kana_exc)
            && !label.chars().any(is_comb_exc)
        {
            const ALLOWED_WORDS: &[&str] = &[
                "секс",
                "как",
                "коса",
                "курс",
                "парк",
                "такий",
                "укроп",
                "сахарок",
                "покраска",
                "театр",
                "астро",
                "пхукет",
            ];
            for w in WSC_TABLE {
                let mut has_in_script = false;
                let mut all_lookalikes = true;
                for c in label.chars() {
                    if c.script() == w.script {
                        has_in_script = true;
                        if !w.lookalikes.contains(c) {
                            all_lookalikes = false;
                            break;
                        }
                    }
                }
                if !(has_in_script && all_lookalikes) {
                    continue;
                }
                let tld_ok =
                    tld_u.chars().any(|c| c.script() == w.script) || w.allowed_tlds.contains(&tld);
                let word_ok = ALLOWED_WORDS.contains(&label);
                if !tld_ok && !word_ok {
                    return IdnReason::WholeScriptConfusable;
                }
            }
            if is_all_digit_lookalike() {
                return IdnReason::DigitLookalikes;
            }
            return IdnReason::Safe;
        }

        if is_all_digit_lookalike() {
            return IdnReason::DigitLookalikes;
        }
        if label.chars().any(is_non_ascii_latin)
            && !label.chars().all(is_lgc_letter_or_ascii_domain)
        {
            return IdnReason::NonAsciiLatinMixed;
        }
        if dangerous_pattern_regex().is_match(label) {
            return IdnReason::DangerousPattern;
        }
        IdnReason::Safe
    }

    fn lure_only(&self, s: &[char]) -> bool {
        let mut i = 0;
        while i < s.len() {
            if s[i] == '-' || s[i].is_ascii_digit() {
                i += 1;
                continue;
            }
            let mut j = i;
            while j < s.len() && s[j] != '-' && !s[j].is_ascii_digit() {
                j += 1;
            }
            let n = j - i;
            let mut ok = vec![false; n + 1];
            ok[0] = true;
            for a in 0..n {
                if !ok[a] {
                    continue;
                }
                let max_l = (n - a).min(self.max_lure_len);
                for len in 1..=max_l {
                    if self.lure.contains(&s[i + a..i + a + len]) {
                        ok[a + len] = true;
                    }
                }
            }
            if !ok[n] {
                return false;
            }
            i = j;
        }
        true
    }

    fn typo_edit_counts(&self, a: &[char], b: &[char]) -> bool {
        if !self.opt.typo_ignore_digit_edits || a == b {
            return true;
        }
        let strip = |x: &[char]| -> Vec<char> {
            x.iter()
                .copied()
                .filter(|&c| !('2'..='9').contains(&c))
                .collect()
        };
        strip(a) != strip(b)
    }

    fn add_entry(
        &mut self,
        target: TargetKind,
        registrable_ace: String,
        brand: String,
        swap_typo_ok: bool,
    ) -> u32 {
        let suffix = Self::suffix_of(&registrable_ace);
        let idx = self.entries.len() as u32;
        self.exact
            .entry(registrable_ace.clone())
            .or_default()
            .push(idx);
        self.entries.push(Entry {
            target,
            registrable: registrable_ace,
            suffix,
            brand,
            swap_typo_ok,
            label_keys: Vec::new(),
            label_len: 0,
        });
        idx
    }

    fn index_entry(&mut self, idx: u32) {
        let registrable = self.entries[idx as usize].registrable.clone();
        let swap_typo_ok = self.entries[idx as usize].swap_typo_ok;
        let uni = self.ace_to_unicode_name(&registrable);
        for k in self.dkeys(&uni) {
            self.full_key.entry(k).or_default().push(idx);
        }
        if !swap_typo_ok {
            return;
        }
        let label_u = uni.split('.').next().unwrap_or("");
        let label_len = label_u.chars().count();
        self.entries[idx as usize].label_len = label_len;
        let keys = self.dkeys(label_u);
        for k in keys {
            self.label_key.entry(k.clone()).or_default().push(idx);
            self.entries[idx as usize].label_keys.push(k.clone());
            let kr = expand_m(&k);
            self.labelh.add(poly_hash(&k), idx);
            if kr != k {
                self.labelh.add(poly_hash(&kr), idx);
            }
            if label_len >= self.opt.typo_min_len {
                let mut hs = Vec::new();
                deletion_hashes(&k, &mut hs);
                if kr != k {
                    deletion_hashes(&kr, &mut hs);
                }
                for h in hs {
                    self.deletes_idx.add(h, idx);
                }
            }
        }
    }

    /// Rebuild all indexes from `profile`. Call again whenever contacts or brands change.
    pub fn set_profile(&mut self, profile: &Profile) {
        self.entries.clear();
        self.exact.clear();
        self.full_key.clear();
        self.label_key.clear();
        self.deletes_idx.clear();
        self.labelh.clear();
        self.tokens.clear();
        self.tokdel.clear();
        self.brand_tokens.clear();
        self.brand_token_set.clear();
        self.top_key.clear();
        self.persons.clear();
        self.person_key.clear();
        self.person_first_token.clear();
        self.brands = profile.brands.clone();
        self.brand_registrables.clear();
        self.brand_names.clear();
        self.org_names.clear();
        self.own_registrables.clear();
        self.shared.clear();
        self.popular.clear();
        self.max_token_len = 0;
        self.min_token_len = if self.opt.contact_token_min_len > 0 {
            self.opt
                .brand_token_min_len
                .min(self.opt.contact_token_min_len)
        } else {
            self.opt.brand_token_min_len
        };

        for d in &profile.shared_mailbox_domains {
            self.shared.insert(d.to_ascii_lowercase());
        }

        // Own domains
        for a in &profile.own_addresses {
            let r = self.registrable_of_address(a);
            if r.is_empty() || !self.own_registrables.insert(r.clone()) {
                continue;
            }
            let idx = self.add_entry(TargetKind::Own, r, String::new(), true);
            self.index_entry(idx);
        }

        // Contact domains
        let mut seen_contact = HashSet::new();
        for contact in &profile.contacts {
            for a in &contact.addresses {
                let r = self.registrable_of_address(a);
                if r.is_empty()
                    || self.own_registrables.contains(&r)
                    || !seen_contact.insert(r.clone())
                {
                    continue;
                }
                let idx = self.add_entry(TargetKind::Contact, r, String::new(), true);
                self.index_entry(idx);
            }
        }

        // Brands
        let brands_clone = self.brands.clone();
        for b in &brands_clone {
            let mut token_keys: HashSet<Vec<char>> = HashSet::new();
            for t in &b.tokens {
                for k in self.dkeys(t) {
                    token_keys.insert(k);
                }
            }
            let mut regs = HashSet::new();
            let mut first: Option<u32> = None;
            for d in &b.domains {
                let Some(ace) = self.to_ace(d) else {
                    continue;
                };
                let r = self.registrable_domain(&ace);
                if r.is_empty() || !regs.insert(r.clone()) {
                    continue;
                }
                let ok = if self.opt.brand_swap_tokens_only {
                    let uni = self.ace_to_unicode_name(&r);
                    let label_u = uni.split('.').next().unwrap_or("");
                    self.dkeys(label_u).iter().any(|k| token_keys.contains(k))
                } else {
                    true
                };
                let idx = self.add_entry(TargetKind::Brand, r, b.id.clone(), ok);
                self.index_entry(idx);
                if first.is_none() {
                    first = Some(idx);
                }
            }
            self.brand_registrables.push(regs);
            let Some(first_idx) = first else { continue };
            for k in token_keys {
                if k.len() < self.opt.brand_token_min_len {
                    continue;
                }
                self.tokens.entry(k.clone()).or_default().push(TokenRef {
                    entry: first_idx,
                    contact: false,
                });
                self.brand_token_set.insert(k.clone());
                self.max_token_len = self.max_token_len.max(k.len());
                let kr = expand_m(&k);
                if kr.len() >= self.opt.typo_min_len {
                    let ti = self.brand_tokens.len() as u32;
                    self.brand_tokens.push((k.clone(), first_idx));
                    let mut hs = Vec::new();
                    deletion_hashes(&k, &mut hs);
                    if kr != k {
                        deletion_hashes(&kr, &mut hs);
                    }
                    for h in hs {
                        self.tokdel.add(h, ti);
                    }
                }
            }
        }

        // Optional contact/own labels as tokens
        if self.opt.contact_token_min_len > 0 {
            let n_entries = self.entries.len();
            for i in 0..n_entries {
                if self.entries[i].target == TargetKind::Brand {
                    continue;
                }
                let uni = self.ace_to_unicode_name(&self.entries[i].registrable);
                let label_u = uni.split('.').next().unwrap_or("");
                for k in self.dkeys(label_u) {
                    if k.len() < self.opt.contact_token_min_len {
                        continue;
                    }
                    self.tokens.entry(k.clone()).or_default().push(TokenRef {
                        entry: i as u32,
                        contact: true,
                    });
                    self.max_token_len = self.max_token_len.max(k.len());
                }
            }
        }

        self.deletes_idx.finalize();
        self.labelh.finalize();
        self.tokdel.finalize();
        self.token_lens = vec![false; self.max_token_len + 1];
        for k in self.tokens.keys() {
            self.token_lens[k.len()] = true;
        }

        self.popular.reserve(profile.popular_domains.len());
        for d in &profile.popular_domains {
            self.popular.insert(d.to_ascii_lowercase());
        }

        for d in &profile.top_domains {
            let Some(ace) = self.to_ace(d) else {
                continue;
            };
            let r = self.registrable_domain(&ace);
            if r.is_empty() {
                continue;
            }
            let uni = self.ace_to_unicode_name(&r);
            for k in self.dkeys(&uni) {
                self.top_key.entry(k).or_default().push(r.clone());
            }
        }

        // Display names (persons, brands, orgs)
        for n in &profile.own_names {
            self.add_person(NameMatchKind::OwnName, n, &profile.own_addresses);
        }
        for c in &profile.contacts {
            self.add_person(NameMatchKind::ContactName, &c.name, &c.addresses);
        }

        for (bi, b) in brands_clone.iter().enumerate() {
            for n in &b.names {
                let bn = self.make_brand_name(bi as u32, n, b.generic_name);
                self.brand_names.push(bn);
            }
        }
        for n in &profile.org_names {
            let bn = self.make_brand_name(0, n, false);
            self.org_names.push(bn);
        }
        self.brand_name_index.build(&self.brand_names);
        self.org_name_index.build(&self.org_names);
    }

    fn add_person(&mut self, kind: NameMatchKind, name: &str, addrs: &[String]) {
        let nk = self.name_keys(name);
        if nk.tokens.is_empty() || nk.tokens[0].is_empty() {
            return;
        }
        let mut addresses = HashSet::new();
        let mut registrables = HashSet::new();
        for a in addrs {
            addresses.insert(a.to_ascii_lowercase());
            let r = self.registrable_of_address(a);
            if !r.is_empty() {
                registrables.insert(r);
            }
        }
        let pid = self.persons.len() as u32;
        self.persons.push(Person {
            name: name.to_string(),
            addresses,
            registrables,
            tokens: nk.tokens.clone(),
        });
        let pref = PersonRef { kind, person: pid };
        for toks in &nk.tokens {
            if toks.len() < self.opt.contact_name_min_tokens {
                continue;
            }
            let joined = join_char_tokens(toks);
            let mut sorted = toks.clone();
            sorted.sort();
            let sorted_joined = join_char_tokens(&sorted);
            push_unique_person(&mut self.person_key.entry(joined).or_default(), pref);
            push_unique_person(&mut self.person_key.entry(sorted_joined).or_default(), pref);
            push_unique_person(
                &mut self.person_first_token.entry(toks[0].clone()).or_default(),
                pref,
            );
        }
    }

    fn make_brand_name(&self, owner: u32, text: &str, generic: bool) -> BrandName {
        let nk = self.name_keys(text);
        let mut tokens = Vec::with_capacity(nk.tokens.len());
        let mut concat = Vec::with_capacity(nk.tokens.len());
        for toks in nk.tokens {
            let mut c = Vec::new();
            for t in &toks {
                c.extend_from_slice(t);
            }
            tokens.push(toks);
            concat.push(c);
        }
        BrandName {
            brand: owner,
            text: text.to_string(),
            tokens,
            concat,
            generic,
        }
    }

    fn add_match(&self, r: &mut HostReport, kind: MatchKind, e: u32, sev: Severity) {
        let en = &self.entries[e as usize];
        for m in &mut r.matches {
            if m.matched_domain == en.registrable && m.target == en.target {
                if sev > m.severity || (sev == m.severity && kind < m.kind) {
                    m.kind = kind;
                    m.severity = sev;
                }
                return;
            }
        }
        r.matches.push(DomainMatch {
            kind,
            target: en.target,
            severity: sev,
            matched_domain: en.registrable.clone(),
            brand: en.brand.clone(),
        });
    }

    fn find_matches(&self, ascii_host: &str, registrable: &str, r: &mut HostReport) {
        let reg_u = self.ace_to_unicode_name(registrable);
        let suffix = Self::suffix_of(registrable);
        let label_u = reg_u.split('.').next().unwrap_or("");
        let reg_ascii = reg_u.is_ascii();
        let label_cp_len = label_u.chars().count();

        // Homoglyph / visual pair: whole registrable skeleton
        for k in self.dkeys(&reg_u) {
            if let Some(entries) = self.full_key.get(&k) {
                for &e in entries {
                    if self.entries[e as usize].registrable != registrable {
                        let kind = if reg_ascii {
                            MatchKind::VisualPair
                        } else {
                            MatchKind::Homoglyph
                        };
                        self.add_match(r, kind, e, Severity::Danger);
                    }
                }
            }
        }

        let lkeys = self.dkeys(label_u);
        for k in &lkeys {
            // TLD swap
            if let Some(entries) = self.label_key.get(k) {
                for &e in entries {
                    if self.entries[e as usize].suffix == suffix {
                        continue;
                    }
                    let plabel_full =
                        self.ace_to_unicode_name(&self.entries[e as usize].registrable);
                    let plabel = plabel_full.split('.').next().unwrap_or("");
                    if plabel != label_u {
                        if k.len() >= self.opt.swap_min_len {
                            let kind = if label_u.is_ascii() {
                                MatchKind::VisualPair
                            } else {
                                MatchKind::Homoglyph
                            };
                            self.add_match(r, kind, e, Severity::Danger);
                        }
                    } else if k.len() >= self.opt.swap_min_len {
                        let s = if self.entries[e as usize].target == TargetKind::Brand {
                            self.opt.tld_swap_brand
                        } else {
                            self.opt.tld_swap_contact
                        };
                        self.add_match(r, MatchKind::TldSwap, e, s);
                    }
                }
            }

            // Typo (OSA distance == 1)
            if label_cp_len + usize::from(self.opt.typo_shorter_candidate) >= self.opt.typo_min_len
            {
                let kr = expand_m(k);
                let mut cand = BTreeSet::new();
                let mut hs = Vec::new();
                let forms: Vec<&[char]> = if kr == *k {
                    vec![k.as_slice()]
                } else {
                    vec![k.as_slice(), kr.as_slice()]
                };
                for form in forms {
                    hs.clear();
                    deletion_hashes(form, &mut hs);
                    for &h in &hs {
                        self.deletes_idx.each(h, |e| {
                            cand.insert(e);
                        });
                    }
                    hs.clear();
                    transposition_hashes(form, &mut hs);
                    for &h in &hs {
                        self.labelh.each(h, |e| {
                            cand.insert(e);
                        });
                    }
                }
                for e in cand {
                    let en = &self.entries[e as usize];
                    if en.registrable == registrable
                        || (self.opt.typo_same_suffix && en.suffix != suffix)
                    {
                        continue;
                    }
                    let mut hit = false;
                    for ek in &en.label_keys {
                        if (osa_distance(k, ek, 1) == 1 || osa_distance(&kr, &expand_m(ek), 1) == 1)
                            && self.typo_edit_counts(k, ek)
                        {
                            hit = true;
                            break;
                        }
                    }
                    if !hit {
                        continue;
                    }
                    let s = if en.target == TargetKind::Contact
                        && en.label_len < self.opt.typo_contact_danger_min_len
                    {
                        Severity::Caution
                    } else {
                        Severity::Danger
                    };
                    self.add_match(r, MatchKind::Typo, e, s);
                }
            }

            // Tokens inside the label
            if !self.tokens.is_empty() {
                let boundary = |pos: usize| -> bool {
                    pos == 0
                        || pos >= k.len()
                        || k[pos] == '-'
                        || k[pos - 1] == '-'
                        || k[pos].is_ascii_digit()
                        || k[pos - 1].is_ascii_digit()
                };
                let token_severity = |from: usize, to: usize| -> Severity {
                    if !self.opt.brand_token_needs_lure {
                        return self.opt.brand_token;
                    }
                    if self.lure_only(&k[..from]) && self.lure_only(&k[to..]) {
                        self.opt.brand_token
                    } else {
                        Severity::Caution
                    }
                };

                for i in 0..k.len() {
                    let max_l = (k.len() - i).min(self.max_token_len);
                    for len in self.min_token_len..=max_l {
                        if i == 0 && len == k.len() {
                            continue;
                        }
                        if !self.token_lens[len] {
                            continue;
                        }
                        let Some(refs) = self.tokens.get(&k[i..i + len]) else {
                            continue;
                        };
                        let bounded = boundary(i) && boundary(i + len);
                        for &tref in refs {
                            if self.entries[tref.entry as usize].registrable == registrable {
                                continue;
                            }
                            if tref.contact {
                                if bounded {
                                    self.add_match(
                                        r,
                                        MatchKind::BrandToken,
                                        tref.entry,
                                        self.opt.contact_token,
                                    );
                                }
                            } else if bounded || len >= self.opt.brand_token_anywhere_len {
                                let sev = token_severity(i, i + len);
                                self.add_match(r, MatchKind::BrandToken, tref.entry, sev);
                            }
                        }
                    }
                }

                // Typo'd brand tokens over 1-3 hyphen/digit-separated parts
                let mut parts: Vec<(usize, usize)> = Vec::new();
                let mut start = 0usize;
                for i in 0..=k.len() {
                    let sep = i == k.len() || k[i] == '-' || k[i].is_ascii_digit();
                    if !sep {
                        continue;
                    }
                    if i > start {
                        parts.push((start, i));
                    }
                    start = i + 1;
                }
                for a in 0..parts.len() {
                    for b in a..parts.len().min(a + 3) {
                        let from = parts[a].0;
                        let to = parts[b].1;
                        if to - from > self.max_token_len + 1 {
                            continue;
                        }
                        let part = &k[from..to];
                        if part.len() < self.opt.token_typo_min_len {
                            continue;
                        }
                        let part_raw = expand_m(part);
                        let whole_label = from == 0 && to == k.len();
                        let mut hs = Vec::new();
                        deletion_hashes(part, &mut hs);
                        if part_raw.as_slice() != part {
                            deletion_hashes(&part_raw, &mut hs);
                        }
                        let mut tis = Vec::new();
                        for h in hs {
                            self.tokdel.each(h, |ti| tis.push(ti));
                        }
                        tis.sort_unstable();
                        tis.dedup();
                        for ti in tis {
                            let (tk, e) = &self.brand_tokens[ti as usize];
                            if self.entries[*e as usize].registrable == registrable
                                || !self.typo_edit_counts(part, tk)
                            {
                                continue;
                            }
                            let tk_raw = expand_m(tk);
                            let d1 =
                                osa_distance(part, tk, 1).min(osa_distance(&part_raw, &tk_raw, 1));
                            if (d1 == 0 && whole_label) || d1 > 1 {
                                continue;
                            }
                            let mut sev = token_severity(from, to);
                            if d1 == 1
                                && whole_label
                                && tk_raw.len() < self.opt.token_typo_danger_min_len
                            {
                                sev = Severity::Caution;
                            }
                            self.add_match(r, MatchKind::BrandToken, *e, sev);
                        }
                    }
                }
            }
        }

        // Subdomain abuse
        let labels: Vec<&str> = ascii_host.split('.').collect();
        let reg_labels = registrable.split('.').count();
        if labels.len() > reg_labels {
            let nsub = labels.len() - reg_labels;
            let ul: Vec<String> = labels[..nsub]
                .iter()
                .map(|l| self.ace_to_unicode_name(l))
                .collect();
            for i in 0..nsub {
                for len in 2..=4 {
                    if i + len > nsub {
                        break;
                    }
                    let run = ul[i..i + len].join(".");
                    for k in self.dkeys(&run) {
                        if let Some(entries) = self.full_key.get(&k) {
                            for &e in entries {
                                if self.entries[e as usize].registrable != registrable {
                                    self.add_match(
                                        r,
                                        MatchKind::SubdomainAbuse,
                                        e,
                                        Severity::Danger,
                                    );
                                }
                            }
                        }
                    }
                }
                for k in self.dkeys(&ul[i]) {
                    if !self.brand_token_set.contains(&k) {
                        continue;
                    }
                    if let Some(refs) = self.tokens.get(&k) {
                        for &tref in refs {
                            if !tref.contact
                                && self.entries[tref.entry as usize].registrable != registrable
                            {
                                self.add_match(
                                    r,
                                    MatchKind::SubdomainLabel,
                                    tref.entry,
                                    self.opt.subdomain_label,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn check_host(&self, host_in: &str) -> HostReport {
        let mut r = HostReport::default();
        let Some(ace) = self.to_ace(host_in) else {
            let mut end = host_in.len().min(MAX_HOST_BYTES);
            while end > 0 && !host_in.is_char_boundary(end) {
                end -= 1;
            }
            r.display = host_in[..end].to_string();
            r.idn = IdnReason::InvalidIdna;
            return r;
        };
        r.ascii = ace.clone();
        r.unicode = self.ace_to_unicode_name(&ace);
        r.registrable = self.registrable_domain(&ace);

        // Per-label display decision (Chromium IDNToUnicodeWithAdjustments)
        let labels: Vec<&str> = ace.split('.').collect();
        let tld = *labels.last().unwrap_or(&"");
        let tld_u = if tld.starts_with("xn--") {
            idna::label_to_unicode_strict(tld).unwrap_or_else(|| tld.to_string())
        } else {
            tld.to_string()
        };

        let mut has_idn = false;
        let mut all_safe = true;
        let mut shown: Vec<String> = Vec::with_capacity(labels.len());
        let mut scripts: BTreeSet<String> = BTreeSet::new();

        for &l in &labels {
            if !l.starts_with("xn--") || l.ends_with('-') {
                shown.push(l.to_string());
                continue;
            }
            let Some(u) = idna::label_to_unicode_strict(l) else {
                shown.push(l.to_string());
                all_safe = false;
                if matches!(r.idn, IdnReason::Ascii | IdnReason::Safe) {
                    r.idn = IdnReason::InvalidIdna;
                }
                continue;
            };
            has_idn = true;
            for c in u.chars() {
                if !c.is_ascii() {
                    let sc = c.script();
                    if !matches!(sc, Script::Common | Script::Inherited) {
                        scripts.insert(sc.full_name().to_string());
                    }
                }
            }
            if script_restriction_level(&u) > RestrictionLevel::HighlyRestrictive {
                r.mixed_script = true;
            }
            let why = self.safe_to_display(&u, tld, &tld_u);
            if why == IdnReason::Safe {
                shown.push(u);
                if r.idn == IdnReason::Ascii {
                    r.idn = IdnReason::Safe;
                }
            } else {
                shown.push(l.to_string());
                all_safe = false;
                if matches!(r.idn, IdnReason::Ascii | IdnReason::Safe) {
                    r.idn = why;
                }
            }
        }

        r.scripts = scripts.into_iter().collect();
        r.display = shown.join(".");
        r.show_unicode = has_idn && all_safe;

        // Skeleton of the registrable domain against protected and top domains.
        if has_idn && !r.registrable.is_empty() {
            let reg_u = self.ace_to_unicode_name(&r.registrable);
            for k in self.dkeys(&reg_u) {
                if let Some(entries) = self.full_key.get(&k) {
                    for &e in entries {
                        if self.entries[e as usize].registrable != r.registrable
                            && r.similar_to.is_empty()
                        {
                            r.similar_to = self.entries[e as usize].registrable.clone();
                        }
                    }
                }
                if let Some(tops) = self.top_key.get(&k) {
                    for d in tops {
                        if d != &r.registrable && r.similar_to.is_empty() {
                            r.similar_to = d.clone();
                        }
                    }
                }
            }
            if !r.similar_to.is_empty() {
                r.display = ace.clone();
                r.show_unicode = false;
                r.idn = IdnReason::SimilarToProtected;
            }
        }

        if !r.registrable.is_empty() {
            let n = r.registrable.split('.').count();
            let dl: Vec<&str> = r.display.split('.').collect();
            let start = dl.len().saturating_sub(n);
            r.registrable_display = dl[start..].join(".");
        }
        r.valid = !r.registrable.is_empty();
        if !r.valid {
            return r;
        }
        r.known_self = self.exact.contains_key(&r.registrable);
        r.popular = self.popular.contains(&r.registrable);
        if !r.known_self && !r.popular {
            let reg = r.registrable.clone();
            self.find_matches(&ace, &reg, &mut r);
        }
        r
    }

    fn name_keys(&self, text: &str) -> NameKeys {
        let def_ign = CodePointSetData::new::<DefaultIgnorableCodePoint>();
        let bidi_ctrl = CodePointSetData::new::<BidiControl>();
        let gc = CodePointMapData::<GeneralCategory>::new();

        let mut cleaned = String::with_capacity(text.len());
        let mut removed_invisible = false;
        for c in text.chars().take(MAX_NAME_CODE_POINTS) {
            if def_ign.contains(c)
                || bidi_ctrl.contains(c)
                || (gc.get(c) == GeneralCategory::Control && c != ' ')
            {
                removed_invisible = true;
                continue;
            }
            cleaned.push(c);
        }
        let normalized = nfkc_normalize(&cleaned);

        let (mut v1, mut v2) = if normalized.is_ascii() {
            let mut s1 = String::with_capacity(normalized.len());
            let mut s2 = String::with_capacity(normalized.len());
            for b in normalized.bytes() {
                let idx = (b & 0x7F) as usize;
                for &ch in &self.ascii_name_v1[idx] {
                    s1.push(ch);
                }
                for &ch in &self.ascii_key[idx] {
                    s2.push(ch);
                }
            }
            (s1, s2)
        } else {
            let base = if normalized.chars().all(is_name_lgc) {
                remove_diacritics(&normalized)
            } else {
                normalized.clone()
            };
            let s1 = uts39_skeleton(&extra_map(&case_fold(&base)));
            let s2 = uts39_skeleton(&extra_map(&case_fold(&uts39_skeleton(&base))));
            (s1, s2)
        };

        v1 = v1.replace("vv", "w").replace("rn", "m");
        v2 = v2.replace("vv", "w").replace("rn", "m");

        let tokenize = |v: &str| -> Vec<Vec<char>> {
            let mut toks = Vec::new();
            let mut cur = Vec::new();
            for c in v.chars() {
                let cat = gc.get(c);
                let is_mark = GeneralCategoryGroup::Mark.contains(cat);
                if c.is_alphanumeric() || is_mark {
                    cur.push(c);
                } else if !cur.is_empty() {
                    toks.push(std::mem::take(&mut cur));
                }
            }
            if !cur.is_empty() {
                toks.push(cur);
            }
            toks
        };

        NameKeys {
            normalized,
            removed_invisible,
            tokens: vec![tokenize(&v1), tokenize(&v2)],
        }
    }

    pub fn check_display_name(
        &self,
        display_name: &str,
        address: &str,
        verified_domain: &str,
    ) -> NameReport {
        let mut rep = NameReport::default();
        let nk = self.name_keys(display_name);
        rep.normalized = nk.normalized.clone();
        rep.removed_invisible = nk.removed_invisible;

        // Mixed-script check per whitespace-delimited token
        for tok in nk.normalized.split(is_unicode_whitespace) {
            if !tok.is_empty()
                && !tok.is_ascii()
                && script_restriction_level(tok) > RestrictionLevel::HighlyRestrictive
            {
                rep.mixed_script = true;
            }
        }

        let addr = address.to_ascii_lowercase();
        let sender_reg = self.registrable_of_address(&addr);
        let verified_reg = if !verified_domain.is_empty() {
            self.to_ace(verified_domain)
                .map(|ace| self.registrable_domain(&ace))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let sender_shared = self.shared.contains(&sender_reg);

        let add = |rep: &mut NameReport,
                   kind: NameMatchKind,
                   sev: Severity,
                   matched: String,
                   confusable: bool| {
            for m in &mut rep.matches {
                if m.kind == kind && m.matched == matched {
                    if sev > m.severity {
                        m.severity = sev;
                    }
                    m.confusable &= confusable;
                    return;
                }
            }
            rep.matches.push(NameMatch {
                kind,
                severity: sev,
                matched,
                confusable,
            });
        };

        let person_backed = |p: &Person| -> bool {
            if p.addresses.contains(&addr) {
                return true;
            }
            !sender_reg.is_empty()
                && !sender_shared
                && p.registrables.contains(&sender_reg)
                && verified_reg == sender_reg
        };

        let folded_raw = case_fold(&nk.normalized);

        // People
        let mut exact_people: BTreeMap<u32, NameMatchKind> = BTreeMap::new();
        let mut contained_people: BTreeMap<u32, NameMatchKind> = BTreeMap::new();
        for (vi, toks) in nk.tokens.iter().enumerate() {
            if toks.is_empty() {
                continue;
            }
            let joined = join_char_tokens(toks);
            let mut sorted = toks.clone();
            sorted.sort();
            let sorted_joined = join_char_tokens(&sorted);
            for key in [&joined, &sorted_joined] {
                if let Some(refs) = self.person_key.get(key) {
                    for &pref in refs {
                        exact_people.entry(pref.person).or_insert(pref.kind);
                    }
                }
            }
            for i in 0..toks.len() {
                if let Some(refs) = self.person_first_token.get(&toks[i]) {
                    for &pref in refs {
                        let ptoks = &self.persons[pref.person as usize].tokens[vi];
                        if ptoks.len() < self.opt.contact_name_min_tokens
                            || i + ptoks.len() > toks.len()
                        {
                            continue;
                        }
                        if &toks[i..i + ptoks.len()] == ptoks.as_slice() {
                            contained_people.entry(pref.person).or_insert(pref.kind);
                        }
                    }
                }
            }
        }

        let mut name_backed = false;
        for &pi in exact_people.keys().chain(contained_people.keys()) {
            name_backed |= person_backed(&self.persons[pi as usize]);
        }
        if !name_backed {
            for (&pi, &kind) in &exact_people {
                let pname = &self.persons[pi as usize].name;
                let pf = case_fold(pname);
                add(
                    &mut rep,
                    kind,
                    Severity::Danger,
                    pname.clone(),
                    pf != folded_raw,
                );
            }
            for (&pi, &kind) in &contained_people {
                if !exact_people.contains_key(&pi) {
                    let pname = &self.persons[pi as usize].name;
                    add(&mut rep, kind, Severity::Caution, pname.clone(), true);
                }
            }
        }

        // Brands & org names
        self.match_names(
            &nk.tokens,
            &folded_raw,
            &self.brand_names,
            &self.brand_name_index,
            NameMatchKind::BrandName,
            |bn| self.brand_registrables[bn.brand as usize].contains(&sender_reg),
            &mut rep,
            &add,
        );
        self.match_names(
            &nk.tokens,
            &folded_raw,
            &self.org_names,
            &self.org_name_index,
            NameMatchKind::OrgName,
            |_| self.own_registrables.contains(&sender_reg),
            &mut rep,
            &add,
        );

        // Addresses and domain-shaped tokens inside the display name
        let hay = &nk.normalized;
        for m in domain_token_regex().find_iter(hay) {
            let email = m.start() > 0 && hay.as_bytes()[m.start() - 1] == b'@';
            let cand = m.as_str();
            let Some(ace) = self.to_ace(cand) else {
                continue;
            };
            let reg = self.registrable_domain(&ace);
            if reg.is_empty() {
                continue;
            }
            let suf = Self::suffix_of(&reg);
            if suf.is_empty() || !self.psl.listed(&suf) {
                continue;
            }
            if reg == sender_reg {
                continue;
            }
            if email {
                add(
                    &mut rep,
                    NameMatchKind::EmbeddedAddress,
                    Severity::Danger,
                    reg,
                    false,
                );
            } else if reg.find('.').unwrap_or(0) >= 2 {
                add(
                    &mut rep,
                    NameMatchKind::EmbeddedAddress,
                    self.opt.embedded_domain,
                    reg,
                    false,
                );
            }
        }

        rep
    }

    #[allow(clippy::too_many_arguments)]
    fn match_names(
        &self,
        nk_tokens: &[Vec<Vec<char>>],
        folded_raw: &str,
        names: &[BrandName],
        index: &NameIndex,
        kind: NameMatchKind,
        backed: impl Fn(&BrandName) -> bool,
        rep: &mut NameReport,
        add: &impl Fn(&mut NameReport, NameMatchKind, Severity, String, bool),
    ) {
        let mut cand: BTreeSet<u32> = BTreeSet::new();
        for variant in nk_tokens {
            let mut all = Vec::new();
            for t in variant {
                if let Some(ids) = index.first.get(t) {
                    cand.extend(ids.iter().copied());
                }
                all.extend_from_slice(t);
            }
            for i in 0..all.len() {
                let max_l = (all.len() - i).min(index.concat_lens.len().saturating_sub(1));
                for len in 5..=max_l {
                    if !index.concat_lens[len] {
                        continue;
                    }
                    if let Some(ids) = index.concat.get(&all[i..i + len]) {
                        cand.extend(ids.iter().copied());
                    }
                }
            }
        }

        let svc = service_words();
        for ni in cand {
            let bn = &names[ni as usize];
            for vi in 0..nk_tokens.len().min(bn.tokens.len()) {
                let toks = &nk_tokens[vi];
                let btoks = &bn.tokens[vi];
                if btoks.is_empty() || toks.is_empty() {
                    continue;
                }
                let mut hit = false;
                if bn.generic {
                    let mut pos = None;
                    if toks.len() >= btoks.len() {
                        for i in 0..=toks.len() - btoks.len() {
                            if &toks[i..i + btoks.len()] == btoks.as_slice() {
                                pos = Some(i);
                                break;
                            }
                        }
                    }
                    if let Some(p) = pos {
                        hit = true;
                        for (i, tok) in toks.iter().enumerate() {
                            if (i < p || i >= p + btoks.len()) && !svc.contains(tok) {
                                hit = false;
                                break;
                            }
                        }
                    }
                } else {
                    if toks.len() >= btoks.len() {
                        for i in 0..=toks.len() - btoks.len() {
                            if &toks[i..i + btoks.len()] == btoks.as_slice() {
                                hit = true;
                                break;
                            }
                        }
                    }
                    if !hit && bn.concat[vi].len() >= 5 {
                        let mut all = Vec::new();
                        for t in toks {
                            all.extend_from_slice(t);
                        }
                        if slice_contains(&all, &bn.concat[vi]) {
                            hit = true;
                        }
                    }
                }
                if !hit {
                    continue;
                }
                if backed(bn) {
                    break;
                }
                let bf = case_fold(&bn.text);
                let matched = if kind == NameMatchKind::BrandName {
                    self.brands[bn.brand as usize].id.clone()
                } else {
                    bn.text.clone()
                };
                add(
                    rep,
                    kind,
                    Severity::Danger,
                    matched,
                    !folded_raw.contains(&bf),
                );
                break;
            }
        }
    }

    pub fn check_sender(&self, input: SenderInput<'_>) -> SenderReport {
        let from = match input.address.rsplit_once('@') {
            Some((_, domain)) => self.check_host(domain),
            None => HostReport::default(),
        };
        let name =
            self.check_display_name(input.display_name, input.address, input.verified_domain);
        let severity = from.severity().max(name.severity());
        SenderReport {
            from,
            name,
            severity,
        }
    }
}

fn join_char_tokens(toks: &[Vec<char>]) -> Vec<char> {
    let mut out = Vec::new();
    for (i, t) in toks.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.extend_from_slice(t);
    }
    out
}

fn push_unique_person(v: &mut Vec<PersonRef>, pref: PersonRef) {
    if !v.iter().any(|x| x.person == pref.person) {
        v.push(pref);
    }
}

fn slice_contains(hay: &[char], needle: &[char]) -> bool {
    if needle.is_empty() {
        return true;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}
