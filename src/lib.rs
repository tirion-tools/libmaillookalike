#![forbid(unsafe_code)]

//! Pure-Rust lookalike, IDN spoof-check, Public Suffix List, and link deception library.
//!
//! No network calls and no filesystem I/O after construction. All inputs are bounded untrusted
//! UTF-8; all lookup structures are immutable and `Send + Sync`.

pub mod clean;
mod idna;
pub mod links;
pub mod lookalike;
pub mod psl;
mod text;
pub mod url;

pub use clean::clean_url;
pub use links::{
    HiddenCounts, HostPathRule, LinkAssessment, LinkFacts, LinkLists, LinkListsData, OAuthLink,
    assess, flag, has_invisible, parse_link_lists, source, url_shaped_host,
};
pub use lookalike::{
    Brand, Contact, DomainMatch, Engine, HostReport, IdnReason, MatchKind, NameMatch,
    NameMatchKind, NameReport, Options, Profile, SenderInput, SenderReport, Severity, TargetKind,
};
pub use psl::Psl;
pub use url::{HostForms, Refusal, Url, host_forms, parse_ipv4, percent_decode};
