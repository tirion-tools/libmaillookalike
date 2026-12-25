use std::fs;
use std::path::PathBuf;

use maillookalike::{
    HostPathRule, LinkFacts, LinkLists, LinkListsData, Psl, assess, flag, parse_link_lists, source,
    url_shaped_host,
};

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

fn read_file(path: PathBuf) -> String {
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed reading {}: {e}", path.display()))
}

fn unescape_list(f: &str) -> Vec<String> {
    if f.is_empty() {
        return Vec::new();
    }
    let mut r = vec![String::new()];
    let mut chars = f.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            r.last_mut().unwrap().push(c);
            continue;
        }
        match chars.next() {
            None => r.last_mut().unwrap().push('\\'),
            Some('|') => r.push(String::new()),
            Some('t') => r.last_mut().unwrap().push('\t'),
            Some('n') => r.last_mut().unwrap().push('\n'),
            Some('r') => r.last_mut().unwrap().push('\r'),
            Some(other) => r.last_mut().unwrap().push(other),
        }
    }
    r
}

fn unescape(f: &str) -> String {
    unescape_list(f).into_iter().next().unwrap_or_default()
}

fn fixture() -> (Psl, LinkLists) {
    let psl = Psl::load(
        &read_file(data_dir().join("public_suffix_list.dat")),
        vec![],
    )
    .unwrap();
    let lists =
        LinkLists::compile(&parse_link_lists(&read_file(data_dir().join("lists.tsv")))).unwrap();
    (psl, lists)
}

#[test]
fn links_lists_compile_rejects_bad_regex() {
    let mut d = LinkListsData::default();
    d.redirectors.push(HostPathRule {
        kind: "x".into(),
        host_re: "(".into(),
        path_re: String::new(),
        params: vec![],
        decode: String::new(),
    });
    assert!(LinkLists::compile(&d).is_err());
    let _ = fixture();
}

#[test]
fn links_all_710_shared_vectors() {
    let (psl, lists) = fixture();
    let content = read_file(vectors_dir().join("links.tsv"));
    let mut n = 0usize;
    for line in content.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 14, "bad row: {line}");
        let href = unescape(f[0]);
        let src: u32 = f[2].parse().unwrap();
        let texts = if (src & source::HTML) == 0 {
            Vec::new()
        } else {
            unescape_list(f[1])
        };
        let facts = LinkFacts {
            href: href.clone(),
            texts,
            source: src,
            ..Default::default()
        };
        let a = assess(&facts, &psl, &lists);
        n += 1;
        assert!(a.url.is_some(), "url must parse: {href}");
        assert_eq!(a.reg, unescape(f[3]), "reg for {href}");
        assert_eq!(a.inner_reg, unescape(f[4]), "inner_reg for {href}");
        assert_eq!(a.flags, f[5].parse::<u32>().unwrap(), "flags for {href}");
        assert_eq!(a.text_domain, unescape(f[6]), "text_domain for {href}");
        assert_eq!(a.text_mismatch, f[7] == "1", "text_mismatch for {href}");
        assert_eq!(a.redirector, f[8] == "1", "redirector for {href}");
        assert_eq!(a.esp, unescape(f[9]), "esp for {href}");
        assert_eq!(a.shortener, f[10] == "1", "shortener for {href}");
        assert_eq!(a.user_content, f[11] == "1", "user_content for {href}");
        assert_eq!(a.device, f[12] == "1", "device for {href}");
        let oauth = unescape_list(f[13]);
        assert_eq!(a.oauth.is_some(), !oauth.is_empty(), "oauth for {href}");
        if let Some(o) = a.oauth {
            assert_eq!(o.provider, oauth[0], "oauth.provider for {href}");
            assert_eq!(o.client_id, oauth[1], "oauth.client_id for {href}");
            assert_eq!(o.scope, oauth[2], "oauth.scope for {href}");
        }
    }
    assert!(n > 700, "expected >700 link vectors, got {n}");
}

#[test]
fn links_direct_unit_cases_and_long_registrable_domains() {
    let (psl, lists) = fixture();
    let run = |href: &str, texts: &[&str], src: u32| {
        assess(
            &LinkFacts {
                href: href.into(),
                texts: texts.iter().map(|s| (*s).to_string()).collect(),
                source: src,
                ..Default::default()
            },
            &psl,
            &lists,
        )
    };

    // SafeLinks text matches destination
    let a = run(
        "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fwww.paypal.com%2F&data=x",
        &["www.paypal.com"],
        source::CLICK,
    );
    assert!(a.redirector);
    assert_eq!(a.inner_reg, "paypal.com");
    assert!(a.text_mismatch);
    assert_ne!(a.flags & flag::TEXT_MATCHES_INNER, 0);

    // Embedded domain needs known TLD
    let a = run("http://abc.qwz.paypal.com.evil.net/", &[], source::HTML);
    assert_ne!(a.flags & flag::DOMAIN_IN_SUBDOMAIN, 0);
    assert_eq!(a.embedded_domain, "paypal.com");
    assert_eq!(
        run("http://www.mybank.com.evil.net/", &[], source::HTML).embedded_domain,
        "mybank.com"
    );

    // Text checks
    let a = run(
        "https://evil.example.net/x",
        &["https://www.paypal.com/signin"],
        source::HTML,
    );
    assert!(a.text_mismatch);
    assert_eq!(a.text_domain, "paypal.com");
    assert_eq!(a.flags & flag::TEXT_MATCHES_INNER, 0);
    assert!(!run("https://www.paypal.com/x", &["PayPal.com"], source::HTML).text_mismatch);
    let a = run(
        "https://evil.example.net/x",
        &["pay\u{200B}pal.com"],
        source::HTML,
    );
    assert_ne!(a.flags & flag::TEXT_INVISIBLE, 0);
    assert!(a.text_mismatch);
    assert_eq!(a.text_domain, "paypal.com");
    assert_eq!(url_shaped_host("Click here", &psl), "");
    assert_eq!(
        url_shaped_host("  user@Bücher.de:8080/x  ", &psl),
        "xn--bcher-kva.de"
    );

    // Structural flags
    assert_ne!(
        run("http://0xC0A80001/", &[], source::HTML).flags & flag::IP,
        0
    );
    let a = run("http://paypal.com@evil.net/", &[], source::HTML);
    assert_ne!(a.flags & flag::USERINFO, 0);
    assert_eq!(a.userinfo, "paypal.com");
    assert!(run("https://bit.ly/abc", &[], source::HTML).shortener);
    assert!(run("https://example.com/?user_code=ABCD", &[], source::HTML).device);
    assert!(run("not a url", &[], source::HTML).url.is_none());

    // Long registrable domains (> 64 bytes, up to 253 bytes)
    let label = "a".repeat(63);
    let longcom = format!("{label}.com");
    let replit = "c0ffee00-1234-4abc-8def-0123456789ab-00-2k4yq1x9z7m3p.riker.replit.dev";
    assert_eq!(
        run(&format!("https://login.{longcom}/x"), &[], source::HTML).reg,
        longcom
    );
    assert_eq!(
        run(&format!("https://www.{replit}/pay"), &[], source::HTML).reg,
        replit
    );
    assert_eq!(
        run(&format!("mailto:billing@{longcom}"), &[], source::HTML).reg,
        longcom
    );

    let a = run(&format!("https://{longcom}/"), &[&longcom], source::HTML);
    assert!(!a.text_mismatch);
    assert_eq!(a.text_domain, longcom);
    let a = run(
        "https://evil.example.net/",
        &[&format!("https://{replit}/")],
        source::HTML,
    );
    assert!(a.text_mismatch);
    assert_eq!(a.text_domain, replit);

    let a = run(
        &format!(
            "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2F{longcom}%2F&data=x"
        ),
        &[],
        source::HTML,
    );
    assert!(a.redirector);
    assert_eq!(a.inner_reg, longcom);

    let host = format!("{label}.{label}.{label}.{}.com", "b".repeat(57));
    assert_eq!(host.len(), 253);
    let a = run(&format!("https://{host}/"), &[], source::HTML);
    assert!(a.url.is_some());
    assert_eq!(a.reg, format!("{}.com", "b".repeat(57)));
    assert!(
        run(&format!("https://x{host}/"), &[], source::HTML)
            .url
            .is_none()
    );
}
