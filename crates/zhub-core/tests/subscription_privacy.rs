use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use zhub_core::vpn::import_smart_with_meta;

#[tokio::test]
async fn skipped_subscription_does_not_expose_its_full_url() {
    const MARKER: &str = "private-fixture-source-token";
    // HTTP is rejected before the HTTP client is constructed; these fixtures
    // must not cause any DNS lookup, connection attempt or user-data access.
    let mut sources: Vec<_> = (0..20)
        .map(|i| format!("http://example.test/fixture/{i}"))
        .collect();
    sources.push(format!("http://example.test/private/{MARKER}?key={MARKER}"));
    let (profiles, rejected, metas) = import_smart_with_meta(&sources.join("\n"), None)
        .await
        .unwrap();
    assert!(profiles.is_empty() && metas.is_empty());
    assert_eq!(rejected.len(), 21);
    assert!(rejected
        .iter()
        .any(|e| e.contains("skipped") && e.contains("20")));
    assert!(!rejected
        .iter()
        .any(|e| e.contains(MARKER) || e.contains("http://")));
}

#[tokio::test]
async fn opaque_subscription_deeplink_is_not_presented_as_a_display_hostname() {
    const MARKER: &str = "private-fixture-source-token";
    let wrapped = URL_SAFE_NO_PAD.encode(format!("http://example.test/{MARKER}"));
    let input = format!("sub://{wrapped}\nsocks5://192.0.2.1:1080#offline");
    let (profiles, rejected, metas) = import_smart_with_meta(&input, None).await.unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(rejected.len(), 1);
    assert!(metas.is_empty());
    assert!(!rejected[0]
        .to_ascii_lowercase()
        .contains(&wrapped.to_ascii_lowercase()));
    assert!(!rejected[0].contains(MARKER) && rejected[0].contains("HTTPS"));
}
