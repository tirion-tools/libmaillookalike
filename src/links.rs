//! Link deception checks from raw link facts: the href, visible text samples, and source.
//!
//! No network, no I/O. [`LinkLists`] and [`Psl`] are immutable (`Send + Sync`); [`assess`] is
//! pure and reentrant.

use std::collections::HashSet;
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use regex::Regex;

use crate::psl::Psl;
use crate::text::{clean_text, clip_utf8, is_bidi, is_invisible};
use crate::url::{Refusal, Url, host_forms, percent_decode};

const MAX_UNWRAP: usize = 3;

/// One rule of a shipped list: regular expressions matched anywhere in the ASCII host and path
/// (an empty `path_re` matches every path).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct HostPathRule {
    pub kind: String,
    pub host_re: String,
    pub path_re: String,
    pub params: Vec<String>,
    pub decode: String,
}

/// Uncompiled link lists (redirectors, generic redirect params, ESP trackers, shorteners,
/// user-content hosts, OAuth authorization endpoints, and device-login endpoints).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct LinkListsData {
    pub redirectors: Vec<HostPathRule>,
    pub generic_params: Vec<String>,
    pub esp_trackers: Vec<String>,
    pub shorteners: Vec<String>,
    pub user_content_hosts: Vec<String>,
    pub oauth: Vec<HostPathRule>,
    pub device: Vec<HostPathRule>,
}

/// Parse the tab-separated list format of `tools/lists_tsv.py`. Unknown rows are skipped.
pub fn parse_link_lists(tsv: &str) -> LinkListsData {
    let mut d = LinkListsData::default();
    for line in tsv.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let f: Vec<&str> = line.split('\t').collect();
        if f.first() == Some(&"rule") && f.len() == 7 {
            let params = if f[5].is_empty() {
                Vec::new()
            } else {
                f[5].split(',').map(str::to_string).collect()
            };
            let rule = HostPathRule {
                kind: f[2].to_string(),
                host_re: f[3].to_string(),
                path_re: f[4].to_string(),
                params,
                decode: f[6].to_string(),
            };
            match f[1] {
                "redirectors" => d.redirectors.push(rule),
                "oauth_endpoints" => d.oauth.push(rule),
                "device_login" => d.device.push(rule),
                _ => {}
            }
        } else if f.first() == Some(&"item") && f.len() == 3 {
            match f[1] {
                "generic_redirect_params" => d.generic_params.push(f[2].to_string()),
                "esp_trackers" => d.esp_trackers.push(f[2].to_string()),
                "shorteners" => d.shorteners.push(f[2].to_string()),
                "user_content_hosts" => d.user_content_hosts.push(f[2].to_string()),
                _ => {}
            }
        }
    }
    d
}

#[derive(Debug)]
struct CompiledRule {
    kind: String,
    host: Regex,
    path: Option<Regex>,
    params: Vec<String>,
    decode: String,
}

/// Compiled link lists; immutable and `Send + Sync`.
#[derive(Debug)]
pub struct LinkLists {
    redirectors: Vec<CompiledRule>,
    oauth: Vec<CompiledRule>,
    device: Vec<CompiledRule>,
    generic_params: HashSet<String>,
    shorteners: HashSet<String>,
    esp: Vec<String>,
    user_content: Vec<String>,
}

impl LinkLists {
    /// Compile all host/path regexes in `data`.
    pub fn compile(data: &LinkListsData) -> Result<Self, String> {
        let compile_rules = |in_rules: &[HostPathRule]| -> Result<Vec<CompiledRule>, String> {
            let mut out = Vec::with_capacity(in_rules.len());
            for r in in_rules {
                let host = Regex::new(&r.host_re)
                    .map_err(|e| format!("link list regex '{}': {e}", r.host_re))?;
                let path = if r.path_re.is_empty() {
                    None
                } else {
                    Some(
                        Regex::new(&r.path_re)
                            .map_err(|e| format!("link list regex '{}': {e}", r.path_re))?,
                    )
                };
                out.push(CompiledRule {
                    kind: r.kind.clone(),
                    host,
                    path,
                    params: r.params.clone(),
                    decode: r.decode.clone(),
                });
            }
            Ok(out)
        };

        Ok(Self {
            redirectors: compile_rules(&data.redirectors)?,
            oauth: compile_rules(&data.oauth)?,
            device: compile_rules(&data.device)?,
            generic_params: data.generic_params.iter().cloned().collect(),
            shorteners: data.shorteners.iter().cloned().collect(),
            esp: data.esp_trackers.clone(),
            user_content: data.user_content_hosts.clone(),
        })
    }
}

/// Letters of hidden text inside an anchor, grouped by first matching reason.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct HiddenCounts {
    pub hidden_attr: u32,
    pub display_none: u32,
    pub visibility_hidden: u32,
    pub font_size_zero: u32,
    pub opacity_zero: u32,
    pub zero_height: u32,
}

impl HiddenCounts {
    pub fn total(&self) -> u64 {
        u64::from(self.hidden_attr)
            + u64::from(self.display_none)
            + u64::from(self.visibility_hidden)
            + u64::from(self.font_size_zero)
            + u64::from(self.opacity_zero)
            + u64::from(self.zero_height)
    }
}

/// Link origin bit flags (stable values).
pub mod source {
    pub const HTML: u32 = 1 << 0;
    pub const PLAIN: u32 = 1 << 1;
    pub const CLICK: u32 = 1 << 2;
    pub const QR: u32 = 1 << 3;
    pub const DOCUMENT: u32 = 1 << 4;
}

/// Structural deception bit flags (stable values).
pub mod flag {
    pub const USERINFO: u32 = 1 << 0;
    pub const IP: u32 = 1 << 1;
    pub const ENCODED_HOST: u32 = 1 << 2;
    pub const IDN: u32 = 1 << 3;
    pub const PORT: u32 = 1 << 4;
    pub const SLASHES: u32 = 1 << 5;
    pub const MANY_SUBDOMAINS: u32 = 1 << 6;
    pub const DOMAIN_IN_SUBDOMAIN: u32 = 1 << 7;
    pub const INNER_USERINFO: u32 = 1 << 8;
    pub const INNER_IP: u32 = 1 << 9;
    pub const INNER_IDN: u32 = 1 << 10;
    pub const TEXT_INVISIBLE: u32 = 1 << 11;
    pub const TEXT_MATCHES_INNER: u32 = 1 << 12;
    pub const FROM_HTML: u32 = 1 << 13;
    pub const FROM_PLAIN: u32 = 1 << 14;
}

/// Raw facts describing a link extracted from a message or click event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct LinkFacts {
    pub href: String,
    pub source: u32,
    pub position: u32,
    pub texts: Vec<String>,
    pub hidden_text: HiddenCounts,
    pub anchor_hidden: bool,
}

/// Extracted OAuth authorization request metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OAuthLink {
    pub provider: String,
    pub client_id: String,
    pub scope: String,
}

/// Link deception assessment produced by [`assess`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct LinkAssessment {
    pub url: Option<Url>,
    pub refused: Refusal,
    pub reg: String,
    pub inner_reg: String,
    pub text_domain: String,
    pub text_mismatch: bool,
    pub flags: u32,
    pub redirector: bool,
    pub esp: String,
    pub shortener: bool,
    pub user_content: bool,
    pub device: bool,
    pub oauth: Option<OAuthLink>,
    pub embedded_domain: String,
    pub userinfo: String,
}

impl Default for Refusal {
    fn default() -> Self {
        Refusal::None
    }
}

/// True when `text` contains a bidi control or invisible format character.
pub fn has_invisible(text: &str) -> bool {
    text.chars().any(|c| is_bidi(c) || is_invisible(c))
}

/// The ASCII host a visible link text names when the whole (cleaned) text is URL-shaped
/// (`"https://www.paypal.com/x"`, `"paypal.com"`) with a known TLD; `""` otherwise.
pub fn url_shaped_host(text: &str, psl: &Psl) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r"^\s*(?:(?:https?://)|(?:www\.))?(?:[^\s@/]+@)?([A-Za-z0-9\u{00C0}-\u{10FFFF}.-]+\.[A-Za-z\u{00C0}-\u{10FFFF}]{2,63})(?::[0-9]+)?(?:[/?#]\S*)?\s*$",
        )
        .expect("url_shaped_host regex must compile")
    });
    let clean = clean_text(text, 256);
    let Some(caps) = re.captures(&clean) else {
        return String::new();
    };
    let candidate = &caps[1];
    let Some(h) = host_forms(candidate) else {
        return String::new();
    };
    if !psl.has_known_tld(&h.ascii) {
        return String::new();
    }
    h.ascii
}

/// Evaluate raw link facts against the pinned [`Psl`] and compiled [`LinkLists`].
pub fn assess(facts: &LinkFacts, psl: &Psl, lists: &LinkLists) -> LinkAssessment {
    let mut r = LinkAssessment::default();
    let u = match Url::parse_with_refusal(&facts.href) {
        Ok(u) => u,
        Err(why) => {
            r.refused = why;
            return r;
        }
    };

    let mut flags = 0u32;
    if (facts.source & source::HTML) != 0 {
        flags |= flag::FROM_HTML;
    }
    if (facts.source & source::PLAIN) != 0 {
        flags |= flag::FROM_PLAIN;
    }

    if u.scheme == "mailto" {
        r.reg = psl.registrable(&u.mailto_domain);
        r.flags = flags;
        r.url = Some(u);
        return r;
    }

    if u.userinfo {
        flags |= flag::USERINFO;
        r.userinfo = u.userinfo_text.clone();
    }
    if u.ip {
        flags |= flag::IP;
    }
    if u.encoded_host {
        flags |= flag::ENCODED_HOST;
    }
    if u.idn {
        flags |= flag::IDN;
    }
    if u.non_default_port {
        flags |= flag::PORT;
    }
    if u.bad_slashes {
        flags |= flag::SLASHES;
    }

    if u.scheme != "http" && u.scheme != "https" {
        r.flags = flags;
        r.url = Some(u);
        return r;
    }

    let reg = if u.ip {
        String::new()
    } else {
        psl.registrable(&u.host)
    };
    if !reg.is_empty() {
        let sub = if u.host.len() > reg.len() {
            &u.host[..u.host.len() - reg.len() - 1]
        } else {
            ""
        };
        let labels: Vec<&str> = if sub.is_empty() {
            Vec::new()
        } else {
            sub.split('.').collect()
        };
        if labels.len() >= 4 {
            flags |= flag::MANY_SUBDOMAINS;
        }
        if labels.len() >= 2 {
            r.embedded_domain = find_embedded_domain(psl, &labels);
            if !r.embedded_domain.is_empty() {
                flags |= flag::DOMAIN_IN_SUBDOMAIN;
            }
        }
    }
    r.reg = reg.clone();

    let mut inner_reg = String::new();
    unwrap(psl, lists, &u, &mut r, &mut flags, &mut inner_reg, 0);
    r.inner_reg = inner_reg.clone();

    for e in &lists.esp {
        if host_is(&u.host, e) {
            r.esp = e.clone();
            break;
        }
    }
    r.shortener =
        lists.shorteners.contains(&u.host) || (!reg.is_empty() && lists.shorteners.contains(&reg));
    for h in &lists.user_content {
        if host_is(&u.host, h) {
            r.user_content = true;
            break;
        }
    }

    let path_lower = u.path.to_ascii_lowercase();
    let params = u.query_params();
    let param = |key: &str| -> String {
        params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };

    for o in &lists.oauth {
        if !o.host.is_match(&u.host) {
            continue;
        }
        if !o.path.as_ref().is_some_and(|p| p.is_match(&path_lower)) {
            continue;
        }
        let cid = param("client_id");
        if cid.is_empty() {
            continue;
        }
        r.oauth = Some(OAuthLink {
            provider: clip_utf8(&o.kind, 64),
            client_id: clip_utf8(&cid, 256),
            scope: clip_utf8(&param("scope"), 256),
        });
        break;
    }

    for d in &lists.device {
        if d.host.is_match(&u.host) && d.path.as_ref().is_some_and(|p| p.is_match(&path_lower)) {
            r.device = true;
            break;
        }
    }
    if !r.device && params.iter().any(|(k, _)| k == "user_code") {
        r.device = true;
    }

    if !facts.texts.is_empty() {
        compare_text(psl, &mut r, &facts.texts, &reg, &inner_reg, &mut flags);
    }

    r.flags = flags;
    r.url = Some(u);
    r
}

fn host_is(host: &str, suffix: &str) -> bool {
    host == suffix
        || (host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
}

fn tld_like(l: &str) -> bool {
    (2..=24).contains(&l.len())
        && l.bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'-' || b.is_ascii_digit())
}

fn find_embedded_domain(psl: &Psl, labels: &[&str]) -> String {
    for i in 0..labels.len().saturating_sub(1) {
        for j in (i + 2)..=labels.len() {
            if !tld_like(labels[j - 1]) {
                continue;
            }
            let cand = labels[i..j].join(".");
            if !psl.has_known_tld(&cand) {
                continue;
            }
            if psl.registrable(&cand) == cand && labels[i].len() >= 3 {
                return cand;
            }
        }
    }
    String::new()
}

fn unwrap(
    psl: &Psl,
    lists: &LinkLists,
    u: &Url,
    r: &mut LinkAssessment,
    flags: &mut u32,
    inner_reg: &mut String,
    depth: usize,
) {
    if depth >= MAX_UNWRAP {
        return;
    }
    let mut inner: Option<String> = None;
    let mut kind = String::new();

    for rd in &lists.redirectors {
        if !rd.host.is_match(&u.host) {
            continue;
        }
        if let Some(ref pre) = rd.path
            && !pre.is_match(&u.path)
        {
            continue;
        }
        kind = rd.kind.clone();
        if rd.decode == "proofpoint-v3" {
            let p = if u.query.is_empty() {
                u.path.clone()
            } else {
                format!("{}?{}", u.path, u.query)
            };
            if let Some(a) = p.find("__")
                && let Some(b_rel) = p[a + 2..].find("__")
                && b_rel > 0
            {
                inner = Some(p[a + 2..a + 2 + b_rel].to_string());
            }
        } else {
            for (k, v) in u.query_params() {
                if !rd.params.iter().any(|p| p == &k) {
                    continue;
                }
                let mut val = v;
                if rd.decode == "proofpoint-v2" {
                    val = val.replace('-', "%").replace('_', "/");
                    val = percent_decode(&val);
                }
                if rd.decode == "bing"
                    && let Some(raw_b64) = val.strip_prefix("a1")
                {
                    let mut b64 = raw_b64.replace('-', "+").replace('_', "/");
                    let rem = b64.len() % 4;
                    if rem != 0 {
                        for _ in 0..(4 - rem) {
                            b64.push('=');
                        }
                    }
                    let Ok(dec) = BASE64.decode(&b64) else {
                        continue;
                    };
                    val = String::from_utf8_lossy(&dec).into_owned();
                }
                inner = Some(val);
                break;
            }
        }
        break;
    }

    if inner.is_none() && r.oauth.is_none() {
        for (k, v) in u.query_params() {
            if !lists.generic_params.contains(&k) {
                continue;
            }
            let t = v.trim_start_matches(|ch: char| {
                let c = ch as u32;
                ch == ' '
                    || (0x09..=0x0D).contains(&c)
                    || matches!(
                        c,
                        0x85 | 0xA0 | 0x1680 | 0x2000
                            ..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000
                    )
            });
            let lower_prefix = t.get(..8).unwrap_or(t).to_ascii_lowercase();
            if lower_prefix.starts_with("http://") || lower_prefix.starts_with("https://") {
                inner = Some(t.to_string());
                if kind.is_empty() {
                    kind = "generic".to_string();
                }
                break;
            }
        }
    }

    if !kind.is_empty() && depth == 0 {
        r.redirector = true;
    }
    let Some(inner_raw) = inner else { return };
    let Some(iu) = Url::parse(&inner_raw) else {
        return;
    };
    if iu.scheme != "http" && iu.scheme != "https" {
        return;
    }
    *inner_reg = if iu.ip {
        iu.host.clone()
    } else {
        psl.registrable(&iu.host)
    };
    if iu.userinfo && (*flags & flag::USERINFO) == 0 {
        *flags |= flag::INNER_USERINFO;
    }
    if iu.ip {
        *flags |= flag::INNER_IP;
    }
    if iu.idn {
        *flags |= flag::INNER_IDN;
    }
    unwrap(psl, lists, &iu, r, flags, inner_reg, depth + 1);
}

fn compare_text(
    psl: &Psl,
    r: &mut LinkAssessment,
    texts: &[String],
    reg: &str,
    inner_reg: &str,
    flags: &mut u32,
) {
    for t in texts {
        if has_invisible(t) {
            *flags |= flag::TEXT_INVISIBLE;
        }
        let h = url_shaped_host(t, psl);
        if h.is_empty() {
            continue;
        }
        let treg = psl.registrable(&h);
        if treg.is_empty() {
            continue;
        }
        r.text_domain = treg.clone();
        if reg.is_empty() || treg != reg {
            r.text_mismatch = true;
            if !inner_reg.is_empty() && inner_reg == treg {
                *flags |= flag::TEXT_MATCHES_INNER;
            }
            return;
        }
    }
}
