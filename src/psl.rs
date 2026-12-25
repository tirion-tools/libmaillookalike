//! The Public Suffix List loaded strictly from the caller's pinned `public_suffix_list.dat`
//! (ICANN and private sections; no built-in or system list is ever used).
//!
//! Pure Rust, zero filesystem I/O, immutable and `Send + Sync` after load.

use std::collections::HashSet;

use crate::idna;

/// Parsed Public Suffix List over the caller's pinned list text.
#[derive(Debug, Clone)]
pub struct Psl {
    exact: HashSet<String>,
    wildcards: HashSet<String>,
    exceptions: HashSet<String>,
    fixture_tlds: Vec<String>,
}

impl Psl {
    /// Load a Public Suffix List from `psl_text` (the contents of `public_suffix_list.dat`).
    ///
    /// `fixture_tlds`: optional extra top-level labels accepted by [`Psl::has_known_tld`]
    /// (for RFC 2606 test fixtures such as `"example"`; empty in production).
    pub fn load(psl_text: &str, fixture_tlds: Vec<String>) -> Result<Self, String> {
        let mut exact = HashSet::new();
        let mut wildcards = HashSet::new();
        let mut exceptions = HashSet::new();

        for raw_line in psl_text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            // PSL specification: each rule ends at the first whitespace character.
            let rule = line.split_whitespace().next().unwrap_or("");
            if rule.is_empty() {
                continue;
            }
            if let Some(rest) = rule.strip_prefix('!') {
                if let Some(ace) = normalize_rule(rest) {
                    exceptions.insert(ace);
                }
            } else if let Some(rest) = rule.strip_prefix("*.") {
                if let Some(ace) = normalize_rule(rest) {
                    wildcards.insert(ace);
                }
            } else if rule == "*" {
                // Implicit "*" rule is always handled; ignore bare "*".
                continue;
            } else if let Some(ace) = normalize_rule(rule) {
                exact.insert(ace);
            }
        }

        let total = exact.len() + wildcards.len() + exceptions.len();
        // A real list has thousands of rules; refuse truncated or wrong files.
        if total < 1000 {
            return Err("the public suffix list could not be loaded".to_string());
        }

        let fixture_tlds = fixture_tlds
            .into_iter()
            .map(|t| t.to_ascii_lowercase())
            .collect();

        Ok(Self {
            exact,
            wildcards,
            exceptions,
            fixture_tlds,
        })
    }

    /// The registrable domain (public suffix by the longest matching rule, exceptions first,
    /// implicit `*` rule, plus one label), or `""` when the host is empty, longer than 253 bytes,
    /// has an empty label, or is itself a public suffix.
    pub fn registrable(&self, host: &str) -> String {
        if host.is_empty()
            || host.len() > 253
            || host.starts_with('.')
            || host.ends_with('.')
            || host.contains("..")
        {
            return String::new();
        }
        let lower = host.to_ascii_lowercase();
        let labels: Vec<&str> = lower.split('.').collect();
        if labels.len() < 2 {
            return String::new();
        }

        // Find longest prevailing rule (PSL algorithm):
        // Exception rules take precedence over any matching rule; otherwise longest rule wins;
        // if no rule matches, the implicit `*` rule matches the last label (length 1).
        let mut best_exception: Option<usize> = None; // number of labels in the exception rule
        let mut best_rule: usize = 1; // implicit "*" rule = 1 label

        for start in 0..labels.len() {
            let suffix = labels[start..].join(".");
            let len = labels.len() - start;
            if self.exceptions.contains(&suffix) {
                best_exception = Some(best_exception.map_or(len, |cur| cur.max(len)));
            }
            if self.exact.contains(&suffix) && len > best_rule {
                best_rule = len;
            }
            // A wildcard rule `*.foo.bar` matches `anything.foo.bar` (length `len + 1`)
            if start > 0 && self.wildcards.contains(&suffix) && len + 1 > best_rule {
                best_rule = len + 1;
            }
        }

        let suffix_labels = if let Some(exc_len) = best_exception {
            // An exception rule `!foo.bar.baz` means the public suffix is `bar.baz` (`exc_len - 1`).
            exc_len.saturating_sub(1)
        } else {
            best_rule
        };

        if labels.len() <= suffix_labels {
            return String::new();
        }

        let reg_start = labels.len() - (suffix_labels + 1);
        labels[reg_start..].join(".")
    }

    /// True when an explicit rule lists the suffix (the implicit `*` rule does not count).
    pub fn listed(&self, suffix: &str) -> bool {
        if suffix.is_empty()
            || suffix.len() > 253
            || suffix.starts_with('.')
            || suffix.ends_with('.')
            || suffix.contains("..")
        {
            return false;
        }
        let lower = suffix.to_ascii_lowercase();
        if self.exceptions.contains(&lower) {
            return false;
        }
        if self.exact.contains(&lower) || self.wildcards.contains(&lower) {
            return true;
        }
        if let Some((_, parent)) = lower.split_once('.')
            && self.wildcards.contains(parent)
        {
            return true;
        }
        false
    }

    /// True when the last label of the host is a listed top-level suffix or a fixture TLD.
    pub fn has_known_tld(&self, host: &str) -> bool {
        let Some(dot) = host.rfind('.') else {
            return false;
        };
        if dot == 0 || dot + 1 == host.len() {
            return false;
        }
        let tld = &host[dot + 1..];
        if self.listed(tld) {
            return true;
        }
        let tld_lower = tld.to_ascii_lowercase();
        self.fixture_tlds.iter().any(|f| f == &tld_lower)
    }
}

fn normalize_rule(rule: &str) -> Option<String> {
    if rule.is_ascii() {
        let lower = rule.to_ascii_lowercase();
        if lower.is_empty() || lower.len() > 253 {
            return None;
        }
        return Some(lower);
    }
    idna::to_ascii(rule)
}
