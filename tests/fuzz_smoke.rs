use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use maillookalike::{
    Engine, LinkFacts, LinkLists, Options, Profile, Psl, SenderInput, Url, assess,
    parse_link_lists, source,
};

fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data")
}

#[test]
fn adversarial_inputs_never_panic_or_hang() {
    let psl = Arc::new(
        Psl::load(
            &fs::read_to_string(data_dir().join("public_suffix_list.dat")).unwrap(),
            vec![],
        )
        .unwrap(),
    );
    let lists = LinkLists::compile(&parse_link_lists(
        &fs::read_to_string(data_dir().join("lists.tsv")).unwrap(),
    ))
    .unwrap();
    let mut eng = Engine::new(Arc::clone(&psl), Options::default());
    eng.set_profile(&Profile::default());

    let hostile = vec![
        String::new(),
        "a".repeat(20_000),
        format!("https://{}.com/", "a.".repeat(5_000)),
        format!("https://example.com/{}", "../".repeat(4_000)),
        format!("https://example.com/?{}", "a=1&".repeat(5_000)),
        format!("https://p\u{0301}{}.com/", "\u{0301}".repeat(5_000)),
        format!("https://{}@evil.example/", "paypal.com:".repeat(1_000)),
        "https://xn--".repeat(200),
        "https://\u{202E}moc.lapyap\u{200B}.evil.example/".to_string(),
        "https://%FF%FE%00%0D%0A.example/".to_string(),
        "mailto:".to_string() + &"a@b.com,".repeat(2_000),
        "https://eur01.safelinks.protection.outlook.com/?url=".to_string()
            + &"https%3A%2F%2Feur01.safelinks.protection.outlook.com%2F%3Furl%3D".repeat(20),
    ];

    let start = Instant::now();
    for input in &hostile {
        let _ = Url::parse_with_refusal(input);
        let _ = assess(
            &LinkFacts {
                href: input.clone(),
                source: source::HTML,
                texts: vec![input.clone()],
                ..Default::default()
            },
            &psl,
            &lists,
        );
        let _ = eng.check_host(input);
        let _ = eng.check_sender(SenderInput {
            display_name: input,
            address: input,
            verified_domain: input,
        });
    }
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "adversarial batch took too long: {:?}",
        start.elapsed()
    );
}
