use std::fs;
use std::path::PathBuf;

use maillookalike::{Psl, Refusal, Url, parse_ipv4, percent_decode};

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

fn load_psl(fixture_tlds: Vec<String>) -> Psl {
    let text = read_file(data_dir().join("public_suffix_list.dat"));
    Psl::load(&text, fixture_tlds).expect("pinned PSL must load")
}

#[test]
fn psl_known_cases_and_strict_list_isolation() {
    let p = load_psl(vec![]);
    assert_eq!(p.registrable("www.example.co.uk"), "example.co.uk");
    assert_eq!(p.registrable("a.b.github.io"), "b.github.io");
    assert_eq!(p.registrable("foo.xn--p1ai"), "foo.xn--p1ai");
    assert_eq!(p.registrable("x.y.xn--55qx5d.cn"), "y.xn--55qx5d.cn");
    assert_eq!(p.registrable("paypal.com.evil.top"), "evil.top");
    assert_eq!(p.registrable("sub.unknown-tld-zz"), "sub.unknown-tld-zz");
    assert_eq!(p.registrable("co.uk"), "");
    assert_eq!(p.registrable("localhost"), "");
    assert_eq!(p.registrable("a..b.com"), "");
    assert_eq!(p.registrable(&format!("{}.com", "a".repeat(250))), "");
    assert!(p.listed("co.uk"));
    assert!(!p.listed("unknown-tld-zz"));
    assert!(p.has_known_tld("paypal.com"));
    assert!(!p.has_known_tld("paypal.example"));
    assert!(load_psl(vec!["example".into()]).has_known_tld("paypal.example"));

    // Truncated list refused
    assert!(Psl::load("com\nnet\n", vec![]).is_err());

    // Uses ONLY the caller's list (handle both LF and CRLF checkouts)
    let raw = read_file(data_dir().join("public_suffix_list.dat"));
    let mut removed = false;
    let mut text: String = raw
        .lines()
        .filter(|line| {
            if !removed && line.trim() == "co.uk" {
                removed = true;
                false
            } else {
                true
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(removed, "co.uk in PSL");
    text.push_str("\nmaillookalike-fixture.test\n");
    let custom = Psl::load(&text, vec![]).expect("custom PSL");
    assert_eq!(custom.registrable("a.b.co.uk"), "co.uk");
    assert!(!custom.listed("co.uk"));
    assert_eq!(
        custom.registrable("a.b.maillookalike-fixture.test"),
        "b.maillookalike-fixture.test"
    );
    assert!(custom.listed("maillookalike-fixture.test"));
}

#[test]
fn psl_all_31856_shared_vectors() {
    let p = load_psl(vec![]);
    let content = read_file(vectors_dir().join("psl.tsv"));
    let mut n = 0usize;
    for line in content.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 3, "bad row: {line}");
        assert_eq!(
            p.registrable(f[0]),
            f[1],
            "registrable mismatch for {}",
            f[0]
        );
        assert_eq!(
            p.has_known_tld(f[0]),
            f[2] == "1",
            "has_known_tld mismatch for {}",
            f[0]
        );
        n += 1;
    }
    assert!(n > 30_000, "expected >30k PSL vectors, got {n}");
}

#[test]
fn url_all_824_shared_vectors() {
    let content = read_file(vectors_dir().join("urls.tsv"));
    let mut n = 0usize;
    for line in content.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 10, "bad row: {line}");
        let raw = unescape(f[0]);
        let u = Url::parse(&raw);
        n += 1;
        assert_eq!(
            u.is_some(),
            f[1] == "1",
            "parse presence mismatch for {raw:?}"
        );
        let Some(u) = u else { continue };
        if f[1] != "1" {
            continue;
        }
        assert_eq!(u.scheme, unescape(f[2]), "scheme for {raw:?}");
        assert_eq!(u.host, unescape(f[3]), "host for {raw:?}");
        assert_eq!(u.path, unescape(f[4]), "path for {raw:?}");
        assert_eq!(u.query, unescape(f[5]), "query for {raw:?}");
        assert_eq!(u.canonical, unescape(f[6]), "canonical for {raw:?}");
        assert_eq!(u.mailto_domain, unescape(f[7]), "mailto_domain for {raw:?}");
        let flags = (u.userinfo as u32)
            | ((u.ip as u32) << 1)
            | ((u.encoded_host as u32) << 2)
            | ((u.idn as u32) << 3)
            | ((u.non_default_port as u32) << 4)
            | ((u.bad_slashes as u32) << 5);
        assert_eq!(flags, f[8].parse::<u32>().unwrap(), "flags for {raw:?}");
        if matches!(
            u.scheme.as_str(),
            "http" | "https" | "ftp" | "ws" | "wss" | "file"
        ) {
            let mut params = Vec::new();
            for (k, v) in u.query_params() {
                params.push(k);
                params.push(v);
            }
            assert_eq!(params, unescape_list(f[9]), "query_params for {raw:?}");
        }
    }
    assert!(n > 800, "expected >800 URL vectors, got {n}");
}

#[test]
fn url_direct_unit_cases_ipv4_percent_joiners_length_whatwg() {
    assert_eq!(parse_ipv4("0xC0A80001").as_deref(), Some("192.168.0.1"));
    assert_eq!(parse_ipv4("3232235521").as_deref(), Some("192.168.0.1"));
    assert_eq!(parse_ipv4("0300.0250.0.1").as_deref(), Some("192.168.0.1"));
    assert_eq!(parse_ipv4("192.168.1").as_deref(), Some("192.168.0.1"));
    assert!(parse_ipv4("256.1.1.1").is_none());
    assert!(parse_ipv4("1.2.3.4.5").is_none());
    assert!(parse_ipv4("example.com").is_none());

    assert_eq!(percent_decode("%E2%82%AC"), "€");
    assert_eq!(percent_decode("%FF%41"), "%FFA");
    assert_eq!(percent_decode("%zz%4"), "%zz%4");

    for bad in [
        "http://evil%0d%0a.example.com/",
        "http://a%0aexample.com/",
        "http://a%20b.com/",
        "http://a%2fb.com/",
        "http://a%zzb.com/",
    ] {
        assert!(Url::parse(bad).is_none(), "must reject {bad}");
    }
    let ok = Url::parse("http://p%61ypal.com/").unwrap();
    assert_eq!(ok.host, "paypal.com");
    assert!(ok.encoded_host);

    // Joiner out of context is BadHost; after virama is accepted
    for href in [
        "https://pay\u{200D}pal.com/login",
        "https://pay\u{200C}pal.com/",
        "https://www.\u{200D}paypal.com/",
    ] {
        assert_eq!(
            Url::parse_with_refusal(href),
            Err(Refusal::BadHost),
            "{href}"
        );
    }
    let devanagari =
        Url::parse_with_refusal("https://\u{0915}\u{094D}\u{200D}\u{0937}.example/").unwrap();
    assert!(devanagari.idn);

    // Overlong input refused as TooLong
    let head = "https://example.com/?q=";
    assert!(
        Url::parse_with_refusal(&format!(
            "{head}{}",
            "a".repeat(Url::MAX_INPUT - head.len())
        ))
        .is_ok()
    );
    assert_eq!(
        Url::parse_with_refusal(&format!(
            "{head}{}",
            "a".repeat(Url::MAX_INPUT - head.len() + 1)
        )),
        Err(Refusal::TooLong)
    );
    assert_eq!(
        Url::parse_with_refusal(&"a".repeat(Url::MAX_INPUT * 7)),
        Err(Refusal::TooLong)
    );
    assert_eq!(
        Url::parse_with_refusal("no scheme here"),
        Err(Refusal::Other)
    );

    // WHATWG path & query normalization
    for (raw, expected) in [
        (
            "https://evil.example/x/../login",
            "https://evil.example/login",
        ),
        (
            "https://evil.example/x/%2e%2E/login",
            "https://evil.example/login",
        ),
        (
            "https://evil.example/x/.%2e/./login",
            "https://evil.example/login",
        ),
        (
            "https://evil.example/../../login",
            "https://evil.example/login",
        ),
        ("https://evil.example/a/b/..", "https://evil.example/a/"),
        ("https://evil.example/a/.", "https://evil.example/a/"),
        ("https://evil.example/a//b", "https://evil.example/a//b"),
        ("https://evil.example/%6Cogin", "https://evil.example/login"),
        (
            "https://evil.example/x%5C..%5Clogin",
            "https://evil.example/x%5C..%5Clogin",
        ),
        (
            "https://evil.example\\x\\..\\login",
            "https://evil.example/login",
        ),
        (
            "https://evil.example/a b/%7e?q=a b&r='x'%2f%7E",
            "https://evil.example/a%20b/~?q=a%20b&r=%27x%27%2F~",
        ),
        (
            "https://evil.example/а?б",
            "https://evil.example/%D0%B0?%D0%B1",
        ),
        (
            "https://evil.example/100%/{a}|^`",
            "https://evil.example/100%/%7Ba%7D%7C%5E%60",
        ),
    ] {
        let u = Url::parse(raw).unwrap_or_else(|| panic!("must parse {raw}"));
        assert_eq!(u.canonical, expected, "canonical for {raw}");
    }
    assert_eq!(
        Url::parse("https://evil.example/x/../oauth2/%61uthorize")
            .unwrap()
            .path,
        "/oauth2/authorize"
    );
}
