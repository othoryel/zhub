use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use serde_json::json;
use zhub_core::vpn::import_profiles_report;

fn json_list(n: usize) -> String {
    let row = json!({"type":"socks","tag":"node","server":"192.0.2.2","server_port":1080});
    serde_json::to_string(&vec![row; n]).unwrap()
}
fn clash_list(n: usize) -> String {
    let mut body = String::from("proxies:\n");
    for i in 0..n {
        body.push_str(&format!(
            "  - {{name: node-{i}, type: socks5, server: 192.0.2.2, port: 1080}}\n"
        ));
    }
    body
}
fn service_container(n: usize) -> String {
    let key = STANDARD.encode([1u8; 32]);
    let ini = format!("[Interface]\nPrivateKey = {key}\nAddress = 192.0.2.3/32\n[Peer]\nPublicKey = {key}\nEndpoint = 192.0.2.1:4123\nAllowedIPs = 192.0.2.0/24\n");
    let row =
        json!({"container":"amnezia-awg","awg":{"last_config":json!({"config":ini}).to_string()}});
    let body = json!({"containers":vec![row; n]}).to_string();
    format!("vpn://{}", URL_SAFE_NO_PAD.encode(body))
}
fn check(doc: fn(usize) -> String) {
    let (profiles, rejected) = import_profiles_report(&doc(1000), None).expect("document at limit");
    assert_eq!(profiles.len(), 1000);
    assert!(rejected.is_empty());
    let result = import_profiles_report(&doc(1001), None);
    let error = match result {
        Err(err) => err.to_string(),
        Ok((accepted, errors)) => panic!(
            "oversized source accepted: {} profiles, {} errors",
            accepted.len(),
            errors.len()
        ),
    };
    assert!(
        error.contains("1000"),
        "diagnostic should explain the limit"
    );
}
#[test]
fn json_document_never_silently_truncates() {
    check(json_list);
}
#[test]
fn clash_document_never_silently_truncates() {
    check(clash_list);
}
#[test]
fn amnezia_document_observes_same_per_document_limit() {
    check(service_container);
}

#[test]
fn bounded_table_cannot_expand_past_the_profile_limit() {
    let node = json!({"type":"socks","tag":"node","server":"192.0.2.2","server_port":1080});
    let mut rows = vec![node.clone(); 999];
    rows.push(json!({"outbounds":[node, node]}));
    assert_eq!(rows.len(), 1000);
    let doc = serde_json::to_string(&rows).unwrap();
    let err = match import_profiles_report(&doc, None) {
        Err(err) => err.to_string(),
        Ok((accepted, _)) => panic!(
            "1000-row document expanded into {} profiles",
            accepted.len()
        ),
    };
    assert!(err.contains("1000"));
}
#[test]
fn singbox_document_observes_same_per_document_limit() {
    fn object(n: usize) -> String {
        let row = json!({"type":"socks","tag":"node","server":"192.0.2.2","server_port":1080});
        json!({"outbounds":vec![row; n]}).to_string()
    }
    check(object);
}

#[tokio::test]
async fn independent_documents_keep_valid_sources_and_report_an_oversized_source() {
    // Includes an explicitly disallowed scheme so the client never performs
    // external I/O. The two base64 documents are independent sources.
    let small = URL_SAFE_NO_PAD.encode(json_list(1));
    let large = URL_SAFE_NO_PAD.encode(json_list(1001));
    let input = format!("http://example.test/no-network\n{small}\n{large}");
    let (profiles, rejected, metas) = zhub_core::vpn::import_smart_with_meta(&input, None)
        .await
        .unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(rejected.len(), 2);
    assert!(rejected.iter().any(|e| e.contains("1000")));
    assert!(metas.is_empty());
}

// A UI file is bounded at 16 MiB before decoding. UTF-16 BMP text can
// expand by 3/2 when transferred to Rust as UTF-8.
#[tokio::test]
async fn normalized_text_size_is_bounded_before_trimming_at_both_public_entries() {
    const LIMIT: usize = 24 * 1024 * 1024;
    let mut doc = String::from("socks5://192.0.2.1:1080#node");
    doc.push_str(&" ".repeat(LIMIT - doc.len()));
    assert_eq!(doc.len(), LIMIT);
    assert_eq!(import_profiles_report(&doc, None).unwrap().0.len(), 1);
    assert_eq!(
        zhub_core::vpn::import_smart_with_meta(&doc, None)
            .await
            .unwrap()
            .0
            .len(),
        1
    );
    doc.push(' ');
    let manual = import_profiles_report(&doc, None)
        .err()
        .expect("manual size error");
    let smart = zhub_core::vpn::import_smart_with_meta(&doc, None)
        .await
        .err()
        .expect("smart size error");
    for err in [manual, smart] {
        assert!(err.to_string().contains("24 MiB"));
    }
}
