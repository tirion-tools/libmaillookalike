//! Privacy-preserving URL tracking-parameter stripping.
//!
//! Removes universal marketing/click-ID query parameters (UTM, HubSpot, Mailchimp,
//! Marketo, Salesforce, Eloqua, Facebook/Google/Microsoft/Twitter click IDs, etc.)
//! and domain-scoped tracking parameters (YouTube, Spotify, Amazon, LinkedIn, X,
//! Reddit, Facebook, TikTok, Substack, eBay, AliExpress) while preserving
//! authentication tokens, unsubscribe links, and non-HTTP(S) URIs untouched.

const UNIVERSAL_PREFIXES: &[&str] = &[
    "utm_",    // Urchin / Google Analytics
    "hsa_",    // HubSpot Ads
    "mtm_",    // Matomo
    "matomo_", // Matomo
    "piwik_",  // Piwik
    "pk_",     // Piwik / Matomo
    "ga_",     // Google Analytics legacy
    "vero_",   // Vero
];

const UNIVERSAL_EXACT: &[&str] = &[
    // Ad / social click IDs
    "fbclid",
    "gclid",
    "gbraid",
    "wbraid",
    "dclid",
    "gclsrc",
    "msclkid",
    "twclid",
    "li_fat_id",
    "yclid",
    "ymclid",
    "rb_clickid",
    "wickedid",
    "epik",
    "irclickid",
    "irgwc",
    "ttclid",
    "sccid",
    "ndclid",
    "s_cid",
    "s_kwcid",
    "ef_id",
    "zanpid",
    // Mailchimp / HubSpot / Klaviyo / MailerLite / Kit / ActiveCampaign / Drip / Bronto / Dotdigital
    "mc_cid",
    "mc_eid",
    "_hsenc",
    "_hsmi",
    "hsctatracking",
    "__hsfp",
    "__hssc",
    "__hstc",
    "_ke",
    "_kx",
    "ml_subscriber",
    "ml_subscriber_hash",
    "ck_subscriber_id",
    "vgo_ee",
    "__s",
    "_bta_tid",
    "_bta_c",
    "dm_i",
    // Salesforce Marketing Cloud / Oracle Eloqua / Omeda / Adobe / Coremetrics
    "sfmc_id",
    "sfmc_activityid",
    "sfmc_sub",
    "sfmc_l",
    "sfmc_u",
    "sfmc_jb",
    "sfmc_mid",
    "elq",
    "elqtrack",
    "elqtrackid",
    "elqaid",
    "elqat",
    "elqcampaignid",
    "elqak",
    "oly_enc_id",
    "oly_anon_id",
    "sc_cid",
    "cm_mmc",
    // Yahoo / Instagram / Facebook / Yandex / Squarespace / AT Internet
    "guce_referrer",
    "guce_referrer_sig",
    "guccounter",
    "igshid",
    "igsh",
    "_openstat",
    "fb_action_ids",
    "fb_action_types",
    "fb_source",
    "ss_source",
    "ss_campaign_id",
    "ss_email_id",
    "ss_campaign_name",
    "ss_campaign_sent_date",
    "at_medium",
    "at_campaign",
];

fn starts_with_ascii_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len()
        && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

fn contains_ascii_ci(hay: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = hay.as_bytes();
    let n = needle.as_bytes();
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

fn host_matches(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

fn host_matches_label_prefix(host: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(rel) = host[start..].find(needle) {
        let pos = start + rel;
        if pos == 0 || host.as_bytes()[pos - 1] == b'.' {
            let rest = &host[pos + needle.len()..];
            if !rest.is_empty() && !rest.contains('/') {
                return true;
            }
        }
        start = pos + needle.len();
    }
    false
}

fn host_matches_amazon(host: &str) -> bool {
    host_matches(host, "a.co")
        || host_matches(host, "amzn.to")
        || host_matches_label_prefix(host, "amazon.")
}

fn host_matches_ebay(host: &str) -> bool {
    host_matches_label_prefix(host, "ebay.")
}

fn extract_host_lower(base: &str) -> String {
    let Some(sep) = base.find("://") else {
        return String::new();
    };
    let mut auth = &base[sep + 3..];
    if let Some(slash) = auth.find('/') {
        auth = &auth[..slash];
    }
    if let Some(at) = auth.rfind('@') {
        auth = &auth[at + 1..];
    }
    if auth.is_empty() {
        return String::new();
    }
    if auth.starts_with('[') {
        if let Some(close) = auth.find(']') {
            auth = &auth[..=close];
        }
    } else if let Some(colon) = auth.rfind(':') {
        auth = &auth[..colon];
    }
    auth = auth.trim_end_matches('.');
    auth.to_ascii_lowercase()
}

fn is_tracking_param(key_lower: &str, host: &str, full_url: &str) -> bool {
    if key_lower.is_empty() {
        return false;
    }
    if UNIVERSAL_PREFIXES.iter().any(|p| key_lower.starts_with(p)) {
        return true;
    }
    if UNIVERSAL_EXACT.contains(&key_lower) {
        return true;
    }
    // Conditional Marketo tracker: preserve mkt_tok on unsubscribe links.
    if key_lower == "mkt_tok" {
        return !contains_ascii_ci(full_url, "unsubscribe");
    }

    if host_matches(host, "youtube.com")
        || host_matches(host, "youtu.be")
        || host_matches(host, "youtube-nocookie.com")
    {
        if matches!(key_lower, "si" | "pp" | "feature" | "kw") {
            return true;
        }
    }
    if host_matches(host, "spotify.com") && matches!(key_lower, "si" | "nd" | "dlsi") {
        return true;
    }
    if host_matches_amazon(host) {
        if key_lower.starts_with("pf_rd_") || key_lower.starts_with("pd_rd_") {
            return true;
        }
        if matches!(
            key_lower,
            "ref"
                | "ref_"
                | "tag"
                | "linkcode"
                | "linkid"
                | "camp"
                | "creative"
                | "creativeasin"
                | "crid"
                | "sprefix"
                | "dib"
                | "dib_tag"
                | "qid"
                | "sr"
                | "dchild"
                | "content-id"
                | "ascsubtag"
                | "hvadid"
        ) {
            return true;
        }
    }
    if (host_matches(host, "linkedin.com") || host_matches(host, "lnkd.in"))
        && matches!(
            key_lower,
            "trk"
                | "trkemail"
                | "trki"
                | "lipi"
                | "licu"
                | "midtoken"
                | "midsig"
                | "eid"
                | "otptoken"
                | "originalreferer"
                | "originalsubdomain"
        )
    {
        return true;
    }
    if (host_matches(host, "twitter.com") || host_matches(host, "x.com"))
        && matches!(key_lower, "s" | "t" | "ref_src" | "ref_url" | "cn" | "refsrc")
    {
        return true;
    }
    if host_matches(host, "reddit.com")
        && matches!(
            key_lower,
            "rdt_cid" | "share_id" | "correlation_id" | "ref_campaign" | "ref_source"
        )
    {
        return true;
    }
    if (host_matches(host, "facebook.com") || host_matches(host, "fb.com"))
        && matches!(
            key_lower,
            "mibextid" | "__cft__[0]" | "__tn__" | "ref" | "fref" | "hc_ref"
        )
    {
        return true;
    }
    if host_matches(host, "tiktok.com")
        && matches!(
            key_lower,
            "is_from_webapp"
                | "sender_device"
                | "sender_web_id"
                | "_r"
                | "_t"
                | "checksum"
                | "tt_from"
        )
    {
        return true;
    }
    if host_matches(host, "substack.com") && matches!(key_lower, "isfreemail" | "triedredirect") {
        return true;
    }
    if host_matches_ebay(host)
        && matches!(
            key_lower,
            "mkcid"
                | "mkrid"
                | "campid"
                | "toolid"
                | "customid"
                | "mkevt"
                | "amdata"
                | "itmmeta"
                | "itmprp"
        )
    {
        return true;
    }
    if (host_matches(host, "aliexpress.com")
        || host_matches(host, "aliexpress.us")
        || host_matches(host, "taobao.com"))
        && matches!(
            key_lower,
            "spm"
                | "scm"
                | "scm_id"
                | "scm-url"
                | "pvid"
                | "algo_pvid"
                | "algo_exp_id"
                | "aff_fcid"
                | "aff_fsk"
                | "aff_platform"
                | "aff_trace_key"
                | "terminal_id"
        )
    {
        return true;
    }
    false
}

/// Strip known tracking query parameters from an `http://` or `https://` URL.
///
/// Non-HTTP(S) URIs, URLs without a query string, and URLs with no matching
/// tracking parameters are returned unchanged (byte-for-byte).
pub fn clean_url(url: &str) -> String {
    if !starts_with_ascii_ci(url, "http://") && !starts_with_ascii_ci(url, "https://") {
        return url.to_string();
    }
    let (before_frag, fragment) = match url.find('#') {
        Some(pos) => (&url[..pos], &url[pos..]),
        None => (url, ""),
    };
    let Some(q_pos) = before_frag.find('?') else {
        return url.to_string();
    };
    let base = &before_frag[..q_pos];
    let query = &before_frag[q_pos + 1..];
    if query.is_empty() {
        return url.to_string();
    }

    let host = extract_host_lower(base);
    let mut kept = Vec::new();
    let mut removed_any = false;
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let key = match part.find('=') {
            Some(eq) => &part[..eq],
            None => part,
        };
        let key_lower = key.to_ascii_lowercase();
        if is_tracking_param(&key_lower, &host, url) {
            removed_any = true;
        } else {
            kept.push(part);
        }
    }

    if !removed_any {
        return url.to_string();
    }

    let mut out = String::with_capacity(url.len());
    out.push_str(base);
    if !kept.is_empty() {
        out.push('?');
        for (i, part) in kept.iter().enumerate() {
            if i > 0 {
                out.push('&');
            }
            out.push_str(part);
        }
    }
    out.push_str(fragment);
    out
}

#[cfg(test)]
mod tests {
    use super::clean_url;

    #[test]
    fn preserves_non_http_and_clean_urls() {
        assert_eq!(
            clean_url("mailto:alice@example.com?subject=Hi&utm_source=x"),
            "mailto:alice@example.com?subject=Hi&utm_source=x"
        );
        assert_eq!(
            clean_url("https://example.com/article#section-2"),
            "https://example.com/article#section-2"
        );
        assert_eq!(
            clean_url("https://example.com/path?id=42&page=3"),
            "https://example.com/path?id=42&page=3"
        );
        assert_eq!(clean_url(""), "");
    }

    #[test]
    fn strips_universal_and_esp_trackers() {
        assert_eq!(
            clean_url("https://example.com/post?utm_source=newsletter&utm_medium=email&utm_campaign=launch"),
            "https://example.com/post"
        );
        assert_eq!(
            clean_url("https://example.com/post?utm_source=nl&fbclid=IwAR123&gclid=abc#comments"),
            "https://example.com/post#comments"
        );
        assert_eq!(
            clean_url("https://example.com/item?id=99&mc_cid=abc&mc_eid=def&_hsmi=1234&ref_keep=1"),
            "https://example.com/item?id=99&ref_keep=1"
        );
        assert_eq!(
            clean_url("https://news.example.org/story?UTM_SOURCE=Mail&ElqTrackId=xyz&pk_campaign=spring&p=2"),
            "https://news.example.org/story?p=2"
        );
    }

    #[test]
    fn preserves_auth_tokens_and_marketo_unsubscribe() {
        let reset = "https://accounts.example.com/reset?token=abc123&state=xyz&redirect=%2Fhome";
        assert_eq!(clean_url(reset), reset);
        assert_eq!(
            clean_url("https://go.example.com/promo?mkt_tok=eyJ0eXAiOiJKV1QifQ&page=1"),
            "https://go.example.com/promo?page=1"
        );
        assert_eq!(
            clean_url("https://go.example.com/unsubscribe?mkt_tok=eyJ0eXAiOiJKV1QifQ"),
            "https://go.example.com/unsubscribe?mkt_tok=eyJ0eXAiOiJKV1QifQ"
        );
        assert_eq!(
            clean_url("https://go.example.com/email/UnsubscribePage?mkt_tok=tok123&utm_medium=email"),
            "https://go.example.com/email/UnsubscribePage?mkt_tok=tok123"
        );
    }

    #[test]
    fn strips_domain_scoped_trackers_without_leaking_to_other_hosts() {
        assert_eq!(
            clean_url("https://www.youtube.com/watch?v=dQw4w9WgXcQ&si=track123&feature=youtu.be&t=42s"),
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42s"
        );
        assert_eq!(
            clean_url("https://youtu.be/dQw4w9WgXcQ?si=sharetoken"),
            "https://youtu.be/dQw4w9WgXcQ"
        );
        assert_eq!(
            clean_url("https://open.spotify.com/track/4cOdK2wGLETKBW3PvgPWqT?si=abc123&nd=1"),
            "https://open.spotify.com/track/4cOdK2wGLETKBW3PvgPWqT"
        );
        assert_eq!(
            clean_url("https://www.amazon.co.uk/dp/B09V3KXJPB?tag=aff-20&pf_rd_r=XYZ&pd_rd_wg=ABC&th=1&ref_=nav"),
            "https://www.amazon.co.uk/dp/B09V3KXJPB?th=1"
        );
        assert_eq!(
            clean_url("https://www.linkedin.com/in/someone/?trk=email_job&lipi=urn%3Ali&midToken=AQE"),
            "https://www.linkedin.com/in/someone/"
        );
        assert_eq!(
            clean_url("https://x.com/user/status/12345?s=20&t=AbCdEf"),
            "https://x.com/user/status/12345"
        );
        assert_eq!(
            clean_url("https://example.com/search?s=rust&t=2026&si=keep"),
            "https://example.com/search?s=rust&t=2026&si=keep"
        );
    }
}
