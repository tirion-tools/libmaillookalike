//! Minimal C ABI for `maillookalike`.
//!
//! Opaque handles (`MlPsl`, `MlLinkLists`, `MlEngine`) are thread-safe (`Send + Sync`) for read
//! operations after construction/configuration. All returned `char*` strings are heap-allocated
//! NUL-terminated UTF-8 and must be freed with `ml_string_free`.

use std::ffi::{CStr, CString, c_char};
use std::ptr;
use std::sync::Arc;

use maillookalike::{
    Engine, LinkFacts, LinkLists, LinkListsData, Options, Profile, Psl, SenderInput, Url, assess,
    clean_url, has_invisible, host_forms, parse_ipv4, parse_link_lists, percent_decode,
    url_shaped_host,
};

pub struct MlPsl(Arc<Psl>);
pub struct MlLinkLists(LinkLists);
pub struct MlEngine(Engine);

fn cstr_to_str<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p) }.to_str().ok()
}

fn to_c_string(s: String) -> *mut c_char {
    // Replace any embedded NUL defensively so CString::new never panics.
    let clean = if s.contains('\0') {
        s.replace('\0', "\u{FFFD}")
    } else {
        s
    };
    match CString::new(clean) {
        Ok(cs) => cs.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

fn write_error(out_err: *mut *mut c_char, msg: String) {
    if !out_err.is_null() {
        unsafe {
            *out_err = to_c_string(msg);
        }
    }
}

/// Free a string previously returned by any `ml_*` function.
#[unsafe(no_mangle)]
pub extern "C" fn ml_string_free(s: *mut c_char) {
    if !s.is_null() {
        unsafe {
            let _ = CString::from_raw(s);
        }
    }
}

/// Load a Public Suffix List from UTF-8 `public_suffix_list.dat` text.
#[unsafe(no_mangle)]
pub extern "C" fn ml_psl_load(psl_text: *const c_char, out_error: *mut *mut c_char) -> *mut MlPsl {
    ml_psl_load_with_fixtures(psl_text, ptr::null(), out_error)
}

/// Load a Public Suffix List with optional JSON array of fixture TLDs (`NULL` = none).
#[unsafe(no_mangle)]
pub extern "C" fn ml_psl_load_with_fixtures(
    psl_text: *const c_char,
    fixtures_json: *const c_char,
    out_error: *mut *mut c_char,
) -> *mut MlPsl {
    let Some(text) = cstr_to_str(psl_text) else {
        write_error(out_error, "null or invalid UTF-8 psl_text".to_string());
        return ptr::null_mut();
    };
    let fixtures: Vec<String> = if fixtures_json.is_null() {
        Vec::new()
    } else {
        let Some(fj) = cstr_to_str(fixtures_json) else {
            write_error(out_error, "invalid UTF-8 fixtures_json".to_string());
            return ptr::null_mut();
        };
        match serde_json::from_str(fj) {
            Ok(v) => v,
            Err(err) => {
                write_error(out_error, format!("invalid fixtures_json: {err}"));
                return ptr::null_mut();
            }
        }
    };
    match Psl::load(text, fixtures) {
        Ok(psl) => Box::into_raw(Box::new(MlPsl(Arc::new(psl)))),
        Err(err) => {
            write_error(out_error, err);
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ml_psl_free(psl: *mut MlPsl) {
    if !psl.is_null() {
        unsafe {
            let _ = Box::from_raw(psl);
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ml_psl_registrable(psl: *const MlPsl, host: *const c_char) -> *mut c_char {
    let (Some(p), Some(h)) = (unsafe { psl.as_ref() }, cstr_to_str(host)) else {
        return ptr::null_mut();
    };
    to_c_string(p.0.registrable(h))
}

#[unsafe(no_mangle)]
pub extern "C" fn ml_clean_url(url: *const c_char) -> *mut c_char {
    let Some(s) = cstr_to_str(url) else {
        return ptr::null_mut();
    };
    to_c_string(clean_url(s))
}

#[unsafe(no_mangle)]
pub extern "C" fn ml_psl_listed(psl: *const MlPsl, suffix: *const c_char) -> bool {
    let (Some(p), Some(s)) = (unsafe { psl.as_ref() }, cstr_to_str(suffix)) else {
        return false;
    };
    p.0.listed(s)
}

#[unsafe(no_mangle)]
pub extern "C" fn ml_psl_has_known_tld(psl: *const MlPsl, host: *const c_char) -> bool {
    let (Some(p), Some(h)) = (unsafe { psl.as_ref() }, cstr_to_str(host)) else {
        return false;
    };
    p.0.has_known_tld(h)
}

/// Parse a URL and return JSON (`{"ok": {...}}` or `{"refused": "..."}`).
#[unsafe(no_mangle)]
pub extern "C" fn ml_url_parse_json(raw: *const c_char) -> *mut c_char {
    let Some(s) = cstr_to_str(raw) else {
        return ptr::null_mut();
    };
    let json = match Url::parse_with_refusal(s) {
        Ok(u) => serde_json::json!({ "ok": u }),
        Err(why) => serde_json::json!({ "refused": why }),
    };
    to_c_string(json.to_string())
}

#[unsafe(no_mangle)]
pub extern "C" fn ml_host_forms_json(host: *const c_char) -> *mut c_char {
    let Some(s) = cstr_to_str(host) else {
        return ptr::null_mut();
    };
    match host_forms(s) {
        Some(hf) => match serde_json::to_string(&hf) {
            Ok(j) => to_c_string(j),
            Err(_) => ptr::null_mut(),
        },
        None => ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ml_parse_ipv4(host: *const c_char) -> *mut c_char {
    let Some(s) = cstr_to_str(host) else {
        return ptr::null_mut();
    };
    match parse_ipv4(s) {
        Some(ip) => to_c_string(ip),
        None => ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ml_percent_decode(s: *const c_char) -> *mut c_char {
    let Some(v) = cstr_to_str(s) else {
        return ptr::null_mut();
    };
    to_c_string(percent_decode(v))
}

/// Compile tab-separated link lists (`lists.tsv`).
#[unsafe(no_mangle)]
pub extern "C" fn ml_link_lists_compile_tsv(
    tsv: *const c_char,
    out_error: *mut *mut c_char,
) -> *mut MlLinkLists {
    let Some(s) = cstr_to_str(tsv) else {
        write_error(out_error, "null or invalid UTF-8 tsv".to_string());
        return ptr::null_mut();
    };
    let data = parse_link_lists(s);
    match LinkLists::compile(&data) {
        Ok(lists) => Box::into_raw(Box::new(MlLinkLists(lists))),
        Err(err) => {
            write_error(out_error, err);
            ptr::null_mut()
        }
    }
}

/// Compile JSON-serialized `LinkListsData`.
#[unsafe(no_mangle)]
pub extern "C" fn ml_link_lists_compile_json(
    data_json: *const c_char,
    out_error: *mut *mut c_char,
) -> *mut MlLinkLists {
    let Some(s) = cstr_to_str(data_json) else {
        write_error(out_error, "null or invalid UTF-8 data_json".to_string());
        return ptr::null_mut();
    };
    let data: LinkListsData = match serde_json::from_str(s) {
        Ok(d) => d,
        Err(err) => {
            write_error(out_error, format!("invalid LinkListsData JSON: {err}"));
            return ptr::null_mut();
        }
    };
    match LinkLists::compile(&data) {
        Ok(lists) => Box::into_raw(Box::new(MlLinkLists(lists))),
        Err(err) => {
            write_error(out_error, err);
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ml_link_lists_free(lists: *mut MlLinkLists) {
    if !lists.is_null() {
        unsafe {
            let _ = Box::from_raw(lists);
        }
    }
}

/// Assess a JSON-serialized `LinkFacts` object and return a JSON-serialized `LinkAssessment`.
#[unsafe(no_mangle)]
pub extern "C" fn ml_links_assess_json(
    facts_json: *const c_char,
    psl: *const MlPsl,
    lists: *const MlLinkLists,
    out_error: *mut *mut c_char,
) -> *mut c_char {
    let (Some(fj), Some(p), Some(l)) = (cstr_to_str(facts_json), unsafe { psl.as_ref() }, unsafe {
        lists.as_ref()
    }) else {
        write_error(
            out_error,
            "null argument to ml_links_assess_json".to_string(),
        );
        return ptr::null_mut();
    };
    let facts: LinkFacts = match serde_json::from_str(fj) {
        Ok(f) => f,
        Err(err) => {
            write_error(out_error, format!("invalid LinkFacts JSON: {err}"));
            return ptr::null_mut();
        }
    };
    let assessment = assess(&facts, &p.0, &l.0);
    match serde_json::to_string(&assessment) {
        Ok(s) => to_c_string(s),
        Err(err) => {
            write_error(out_error, err.to_string());
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ml_url_shaped_host(text: *const c_char, psl: *const MlPsl) -> *mut c_char {
    let (Some(t), Some(p)) = (cstr_to_str(text), unsafe { psl.as_ref() }) else {
        return ptr::null_mut();
    };
    to_c_string(url_shaped_host(t, &p.0))
}

#[unsafe(no_mangle)]
pub extern "C" fn ml_has_invisible(text: *const c_char) -> bool {
    let Some(t) = cstr_to_str(text) else {
        return false;
    };
    has_invisible(t)
}

/// Create a lookalike engine backed by `psl` and optional JSON-serialized `Options` (NULL = default).
#[unsafe(no_mangle)]
pub extern "C" fn ml_engine_create(
    psl: *const MlPsl,
    options_json: *const c_char,
    out_error: *mut *mut c_char,
) -> *mut MlEngine {
    let Some(p) = (unsafe { psl.as_ref() }) else {
        write_error(out_error, "null psl".to_string());
        return ptr::null_mut();
    };
    let opts = if options_json.is_null() {
        Options::default()
    } else {
        let Some(oj) = cstr_to_str(options_json) else {
            write_error(out_error, "invalid UTF-8 options_json".to_string());
            return ptr::null_mut();
        };
        match serde_json::from_str(oj) {
            Ok(o) => o,
            Err(err) => {
                write_error(out_error, format!("invalid Options JSON: {err}"));
                return ptr::null_mut();
            }
        }
    };
    Box::into_raw(Box::new(MlEngine(Engine::new(Arc::clone(&p.0), opts))))
}

#[unsafe(no_mangle)]
pub extern "C" fn ml_engine_free(engine: *mut MlEngine) {
    if !engine.is_null() {
        unsafe {
            let _ = Box::from_raw(engine);
        }
    }
}

/// Rebuild engine indexes from a JSON-serialized `Profile`. Returns `true` on success.
#[unsafe(no_mangle)]
pub extern "C" fn ml_engine_set_profile_json(
    engine: *mut MlEngine,
    profile_json: *const c_char,
    out_error: *mut *mut c_char,
) -> bool {
    let (Some(eng), Some(pj)) = (unsafe { engine.as_mut() }, cstr_to_str(profile_json)) else {
        write_error(out_error, "null argument".to_string());
        return false;
    };
    let profile: Profile = match serde_json::from_str(pj) {
        Ok(p) => p,
        Err(err) => {
            write_error(out_error, format!("invalid Profile JSON: {err}"));
            return false;
        }
    };
    eng.0.set_profile(&profile);
    true
}

/// Check a host and return a JSON-serialized `HostReport`.
#[unsafe(no_mangle)]
pub extern "C" fn ml_engine_check_host_json(
    engine: *const MlEngine,
    host: *const c_char,
) -> *mut c_char {
    let (Some(eng), Some(h)) = (unsafe { engine.as_ref() }, cstr_to_str(host)) else {
        return ptr::null_mut();
    };
    match serde_json::to_string(&eng.0.check_host(h)) {
        Ok(s) => to_c_string(s),
        Err(_) => ptr::null_mut(),
    }
}

/// Check a display name and return a JSON-serialized `NameReport`.
#[unsafe(no_mangle)]
pub extern "C" fn ml_engine_check_display_name_json(
    engine: *const MlEngine,
    display_name: *const c_char,
    address: *const c_char,
    verified_domain: *const c_char,
) -> *mut c_char {
    let (Some(eng), Some(dn), Some(addr)) = (
        unsafe { engine.as_ref() },
        cstr_to_str(display_name),
        cstr_to_str(address),
    ) else {
        return ptr::null_mut();
    };
    let vd = cstr_to_str(verified_domain).unwrap_or("");
    match serde_json::to_string(&eng.0.check_display_name(dn, addr, vd)) {
        Ok(s) => to_c_string(s),
        Err(_) => ptr::null_mut(),
    }
}

/// Check a sender (`display_name`, `address`, `verified_domain`) and return a JSON-serialized `SenderReport`.
#[unsafe(no_mangle)]
pub extern "C" fn ml_engine_check_sender_json(
    engine: *const MlEngine,
    display_name: *const c_char,
    address: *const c_char,
    verified_domain: *const c_char,
) -> *mut c_char {
    let (Some(eng), Some(dn), Some(addr)) = (
        unsafe { engine.as_ref() },
        cstr_to_str(display_name),
        cstr_to_str(address),
    ) else {
        return ptr::null_mut();
    };
    let vd = cstr_to_str(verified_domain).unwrap_or("");
    let rep = eng.0.check_sender(SenderInput {
        display_name: dn,
        address: addr,
        verified_domain: vd,
    });
    match serde_json::to_string(&rep) {
        Ok(s) => to_c_string(s),
        Err(_) => ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ml_engine_registrable_domain(
    engine: *const MlEngine,
    ace_host: *const c_char,
) -> *mut c_char {
    let (Some(eng), Some(h)) = (unsafe { engine.as_ref() }, cstr_to_str(ace_host)) else {
        return ptr::null_mut();
    };
    to_c_string(eng.0.registrable_domain(h))
}

#[unsafe(no_mangle)]
pub extern "C" fn ml_engine_skeleton(engine: *const MlEngine, utf8: *const c_char) -> *mut c_char {
    let (Some(eng), Some(s)) = (unsafe { engine.as_ref() }, cstr_to_str(utf8)) else {
        return ptr::null_mut();
    };
    to_c_string(eng.0.skeleton(s))
}

#[unsafe(no_mangle)]
pub extern "C" fn ml_engine_domain_keys_json(
    engine: *const MlEngine,
    unicode: *const c_char,
) -> *mut c_char {
    let (Some(eng), Some(u)) = (unsafe { engine.as_ref() }, cstr_to_str(unicode)) else {
        return ptr::null_mut();
    };
    match serde_json::to_string(&eng.0.domain_keys(u)) {
        Ok(s) => to_c_string(s),
        Err(_) => ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ml_engine_index_bytes(engine: *const MlEngine) -> usize {
    match unsafe { engine.as_ref() } {
        Some(eng) => eng.0.index_bytes(),
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    #[test]
    fn ffi_roundtrip_psl_url_links_and_engine() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
        let psl_raw = CString::new(
            fs::read_to_string(root.join("tests/data/public_suffix_list.dat")).unwrap(),
        )
        .unwrap();
        let mut err: *mut c_char = ptr::null_mut();
        let psl = ml_psl_load(psl_raw.as_ptr(), &mut err);
        assert!(!psl.is_null());
        assert!(err.is_null());

        let host = CString::new("www.example.co.uk").unwrap();
        let reg = ml_psl_registrable(psl, host.as_ptr());
        assert_eq!(
            unsafe { CStr::from_ptr(reg) }.to_str().unwrap(),
            "example.co.uk"
        );
        ml_string_free(reg);

        let gh = CString::new("github.io").unwrap();
        assert!(ml_psl_listed(psl, gh.as_ptr()));
        let inv = CString::new("a\u{200B}b").unwrap();
        assert!(ml_has_invisible(inv.as_ptr()));

        let eng = ml_engine_create(psl, ptr::null(), &mut err);
        assert!(!eng.is_null());
        let cyr = CString::new("xn--p1ai.com").unwrap();
        let rep = ml_engine_check_host_json(eng, cyr.as_ptr());
        assert!(!rep.is_null());
        let rep_str = unsafe { CStr::from_ptr(rep) }.to_str().unwrap();
        assert!(rep_str.contains("\"valid\":true"));
        ml_string_free(rep);

        let sk_in = CString::new("paypal").unwrap();
        let sk = ml_engine_skeleton(eng, sk_in.as_ptr());
        assert!(!sk.is_null());
        ml_string_free(sk);

        ml_engine_free(eng);
        ml_psl_free(psl);
    }
}
