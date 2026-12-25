use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use maillookalike::{Brand, Engine, IdnReason, Options, Profile, Psl, SenderInput, host_forms};

fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data")
}

fn vectors_dir() -> PathBuf {
    if let Ok(d) = std::env::var("MAILLOOKALIKE_VECTORS_DIR")
        && !d.is_empty()
    {
        return PathBuf::from(d);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors")
}

fn read_lines(path: PathBuf) -> Vec<String> {
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()));
    raw.split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

fn load_psl() -> Arc<Psl> {
    let raw = fs::read_to_string(data_dir().join("public_suffix_list.dat")).unwrap();
    Arc::new(Psl::load(&raw, vec![]).unwrap())
}

fn load_brands() -> Vec<Brand> {
    let mut out = Vec::new();
    for line in read_lines(data_dir().join("brands.tsv")) {
        if line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() != 5 {
            continue;
        }
        out.push(Brand {
            id: f[0].to_string(),
            names: f[1].split('|').map(str::to_string).collect(),
            domains: f[2].split('|').map(str::to_string).collect(),
            tokens: if f[3] == "-" {
                Vec::new()
            } else {
                f[3].split('|').map(str::to_string).collect()
            },
            generic_name: f[4] == "generic",
        });
    }
    out
}

fn build_engine() -> Engine {
    let mut eng = Engine::new(load_psl(), Options::default());
    let profile = Profile {
        brands: load_brands(),
        shared_mailbox_domains: read_lines(data_dir().join("shared_mailbox.txt")),
        own_names: vec!["Alex Morgan".into()],
        own_addresses: vec![
            "alex.morgan@kestrelworks.com".into(),
            "alex.morgan.home@gmail.com".into(),
        ],
        org_names: vec!["Kestrel Works".into()],
        popular_domains: read_lines(data_dir().join("popular_subset.txt")),
        ..Default::default()
    };
    eng.set_profile(&profile);
    eng
}

#[test]
fn lookalike_all_96_attack_and_control_verdicts() {
    let eng = build_engine();
    let mut protected_domains: HashSet<String> =
        ["kestrelworks.com".to_string(), "gmail.com".to_string()]
            .into_iter()
            .collect();
    for b in load_brands() {
        for d in b.domains {
            protected_domains.insert(d);
        }
    }

    let raw = fs::read_to_string(vectors_dir().join("lookalike_attacks.tsv")).unwrap();
    let mut n = 0usize;
    let mut failures = Vec::new();
    for line in raw.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        assert!(f.len() >= 3, "bad row: {line}");
        let mut expected_parts = Vec::new();
        if f.len() > 3 {
            for e in f[3].split(',') {
                if e.is_empty() {
                    continue;
                }
                let target = e.rsplit(':').next().unwrap_or("");
                if f[2].is_empty() && !protected_domains.contains(target) {
                    continue;
                }
                expected_parts.push(e);
            }
        }
        let expected = expected_parts.join(",");

        let mut got_parts = Vec::new();
        if !f[2].is_empty() {
            let r = eng.check_sender(SenderInput {
                display_name: f[1],
                address: f[2],
                verified_domain: "",
            });
            for m in &r.name.matches {
                got_parts.push(format!(
                    "{}:{}:{}",
                    m.kind.as_str(),
                    m.severity.as_str(),
                    m.matched
                ));
            }
            for m in &r.from.matches {
                got_parts.push(format!(
                    "{}:{}:{}",
                    m.kind.as_str(),
                    m.severity.as_str(),
                    m.matched_domain
                ));
            }
        } else {
            let r = eng.check_host(f[1]);
            for m in &r.matches {
                got_parts.push(format!(
                    "{}:{}:{}",
                    m.kind.as_str(),
                    m.severity.as_str(),
                    m.matched_domain
                ));
            }
        }
        let got = got_parts.join(",");
        if got != expected {
            failures.push(format!(
                "[{}] input={:?} addr={:?}\n  expected: {:?}\n  got:      {:?}",
                f[0], f[1], f[2], expected, got
            ));
        }
        n += 1;
    }
    assert_eq!(n, 96);
    assert!(
        failures.is_empty(),
        "{} / {n} lookalike attack verdicts failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn lookalike_url_layer_and_engine_agree_on_hosts() {
    let eng = build_engine();
    assert_eq!(eng.registrable_domain("Paypal.COM.evil.top"), "evil.top");
    assert_eq!(eng.registrable_domain("a.b.github.io"), "b.github.io");

    for host in [
        "pay\u{200D}pal.com",
        "pay\u{200C}pal.com",
        "\u{200D}paypal.com",
        "\u{0915}\u{094D}\u{200D}\u{0937}.example",
        "bücher.example",
        "ab--cd.example",
        "-paypal.com",
        "paypal.com",
    ] {
        let url_ok = host_forms(host).is_some();
        let r = eng.check_host(host);
        assert_eq!(url_ok, r.idn != IdnReason::InvalidIdna, "host={host:?}");
    }
    assert_eq!(
        eng.check_host("pay\u{200D}pal.com").idn,
        IdnReason::InvalidIdna
    );
    assert!(host_forms("pay\u{200D}pal.com").is_none());
}

#[test]
fn chromium_all_487_idn_cases_agree() {
    let mut eng = Engine::new(load_psl(), Options::default());
    let profile = Profile {
        top_domains: read_lines(data_dir().join("chromium_idn_test_domains.list")),
        ..Default::default()
    };
    eng.set_profile(&profile);

    let raw = fs::read_to_string(data_dir().join("chromium_idn_cases.tsv")).unwrap();
    let mut total = 0usize;
    let mut failures = Vec::new();
    for line in raw.lines() {
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 4, "bad row: {line}");
        let input = f[1];
        total += 1;
        let expected = if f[3] == "kSafe" { f[2] } else { input };
        let r = eng.check_host(input);
        let mut got = if r.ascii.is_empty() && r.display.is_empty() {
            input.to_string()
        } else {
            r.display.clone()
        };
        if input.ends_with('.') && !got.ends_with('.') {
            got.push('.');
        }
        if input.is_empty() {
            got.clear();
        }
        if got != expected {
            failures.push(format!(
                "case {} input={:?} expected={:?} ({}) got={:?} (reason={})",
                f[0],
                input,
                expected,
                f[3],
                got,
                r.idn.as_str()
            ));
        }
    }
    assert_eq!(total, 487);
    assert!(
        failures.is_empty(),
        "{} / {total} Chromium IDN cases failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
