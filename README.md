# libmaillookalike

Pure-Rust lookalike domain, Chromium IDN spoof-check, Public Suffix List, and link-deception library (`#![forbid(unsafe_code)]`, stable Rust 1.88+). Compiles cleanly to Linux, Windows, macOS, `wasm32-unknown-unknown` (browsers / mobile), and a C ABI (`ffi/` staticlib/cdylib for C++20, Swift, and Kotlin consumers).

Zero network calls, zero filesystem I/O, zero C/C++ dependencies (no C++ ICU, no `libpsl`, no temporary files on Windows). All inputs are bounded untrusted UTF-8; all lookup structures are immutable and `Send + Sync`.

## Builds on

- **ICU4X (`icu_normalizer`, `icu_properties`, `icu_casemap`) + `idna` (UTS #46):** Non-transitional ToASCII/ToUnicode with `CheckBidi` and `CheckJoiners`, NFKC / NFKC_Casefold / NFD / NFC, and Unicode properties in 100% pure Rust.
- **UTS #39 (`unicode-security` + `unicode-script`):** Confusable skeletons, restriction levels, `Recommended ∪ Inclusion` identifier profiles, mixed-number detection, and invisible/hidden-overlay checks.
- **Pure-Rust Public Suffix List (`src/psl.rs`):** Runtime parser over the caller's pinned `public_suffix_list.dat` (ICANN + private sections, exceptions, wildcards, implicit `*` rule — zero built-in or system lists).
- **Linear-time `regex` (`O(n)`):** Eliminates ReDoS backtracking risk across link lists and dangerous-pattern rules.
- **Chromium's IDN spoof checker** (`components/url_formatter/spoof_checks`, 156.0.8078.88, BSD-3-Clause): faithful pure-Rust port of `SafeToDisplayAsUnicode`, whole-script confusables, dangerous patterns, and skeleton supplements.

## Modules

- `lookalike` (`src/lookalike.rs`): lookalike detection for sender and link hosts against own domains, contacts, brands, and top-domain lists (homoglyph, visual pair, Damerau-Levenshtein typo, brand token, subdomain abuse, TLD swap), display-name impersonation, popular-domain exemption, and Chromium 156 IDN display decisions.
- `links` (`src/links.rs`): link deception assessment from raw link facts (`LinkFacts`), structural flags, 3-level redirector unwrapping (Google, SafeLinks, Proofpoint v2/v3, Bing, generic params), URL-shaped visible text mismatch detection, invisible/bidi checks, shorteners, user-content hosts, OAuth consent, and device-login endpoints.
- `url` (`src/url.rs`): WHATWG-style URL parsing (`Url::parse`, `Url::parse_with_refusal`), IPv4 number forms, percent-decoding, WHATWG dot-segment & component normalization, and `host_forms` sharing one UTS #46 configuration with `lookalike`.
- `psl` (`src/psl.rs`): registrable domains, explicit `listed` suffixes, and `has_known_tld` over the caller's pinned PSL text.
- `ffi/` (`maillookalike-ffi` + `ffi/include/maillookalike.h`): C ABI `staticlib`/`cdylib` for C++20 and mobile consumers.

## Verification

Every module is verified against the complete 33,973-vector golden suite (carried over verbatim from `v0.1.7`):

```bash
RUSTFLAGS="-D warnings" cargo test --release --workspace --all-features
RUSTFLAGS="-D warnings" cargo check --target wasm32-unknown-unknown --features serde
```

- `tests/psl_url_tests.rs`: **31,856** PSL vectors (`tests/vectors/psl.tsv`) + **824** URL vectors (`tests/vectors/urls.tsv`) + WHATWG/joiner/length refusal unit tests.
- `tests/links_tests.rs`: **710** link deception vectors (`tests/vectors/links.tsv`) + long-domain and redirector text-match tests.
- `tests/lookalike_tests.rs`: **487 / 487** Chromium 156 IDN spoof-checker cases (`tests/data/chromium_idn_cases.tsv`) + **96 / 96** lookalike attack & control verdicts (`tests/vectors/lookalike_attacks.tsv`).
- `tests/fuzz_smoke.rs`: hostile bounded-latency stress tests (20 KiB URLs, combining-mark bombs, deep redirect chains, invalid percent-escapes).
- `ffi/`: C ABI round-trip tests (`MlPsl`, `MlLinkLists`, `MlEngine`).

## Data & Licences

`tests/data/public_suffix_list.dat` is a copy of the Public Suffix List (MPL-2.0) at
`publicsuffix/list@aa004f90b4cbe1c54ea96375622eca83d76059f0`. `tests/data/chromium_idn_*` come from Chromium
156.0.8078.88 (BSD-3-Clause, Copyright The Chromium Authors). `tests/data/brands.tsv` and `shared_mailbox.txt`
are test fixtures, not a shipped brand list.

MIT (see `LICENSE`), except the data files named above and the parts of `src/lookalike.rs` ported from Chromium
(BSD-3-Clause). `THIRD-PARTY-NOTICES.md` lists them with their licence texts.

## Contributing

This repository is not accepting contributions at this time: issues and pull requests are not accepted. Report
security vulnerabilities privately as described in [`SECURITY.md`](SECURITY.md).
