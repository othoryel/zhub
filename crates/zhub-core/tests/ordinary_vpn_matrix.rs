
//! Deterministic local input/metadata matrix. All endpoint names and keys are fixtures.
//! No tunnel, relay, process, network request, interface or system routing is used.
use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine};
use serde_json::{json, Value};
use zhub_core::{types::VpnProfileSecret, vpn::import_profiles_report, warp_relay::parse_awg_for_singbox};

fn keys() -> (String,String) {
    (STANDARD.encode([17u8;32]), STANDARD.encode([31u8;32]))
}
fn ini(address:&str, routes:&str, endpoint:&str, options:&str, peer_options:&str) -> String {
    let (a,b)=keys();
    format!("[Interface]\nPrivateKey = {a}\nAddress = {address}\n{options}[Peer]\nPublicKey = {b}\nEndpoint = {endpoint}\nAllowedIPs = {routes}\n{peer_options}")
}
fn typed_awg(config:&str)->String {
    let payload=json!({"containers":[{"container":"amnezia-awg","awg":{"last_config":json!({"config":config}).to_string()}}]});
    format!("vpn://{}",URL_SAFE_NO_PAD.encode(payload.to_string()))
}
fn import_one(text:&str, case:usize)->VpnProfileSecret {
    let Ok((mut profiles,errors))=import_profiles_report(text,None) else { panic!("case {case}: valid fixture rejected"); };
    assert!(errors.is_empty() && profiles.len()==1,"case {case}: wrong import cardinality");
    profiles.pop().unwrap()
}
fn secret_free_summary(profile:&VpnProfileSecret,case:usize) {
    let (a,b)=keys();
    let encoded=serde_json::to_string(&profile.to_summary(None)).expect("summary serialization");
    assert!(!encoded.contains(&a) && !encoded.contains(&b)
        && !encoded.contains("PrivateKey") && !encoded.contains("private_key")
        && !encoded.contains("awg_config"),"case {case}: summary disclosed config content");
}
fn rejected_without_marker(text:&str,marker:&str,case:usize) {
    match import_profiles_report(text,None) {
        Ok((accepted,rejected)) => {
            assert!(accepted.is_empty() && !rejected.is_empty(),"case {case}: unsupported config accepted");
            assert!(rejected.iter().all(|e| !e.contains(marker)),"case {case}: diagnostic exposed marker");
        }
        Err(e)=>assert!(!e.to_string().contains(marker),"case {case}: diagnostic exposed marker"),
    }
}
fn options(dns:bool,listen:Option<u16>,mtu:Option<u32>)->String {
    let mut extra=String::new();
    if dns {extra.push_str("DNS = 192.0.2.53\n");}
    if let Some(lp)=listen {extra.push_str(&format!("ListenPort = {lp}\n"));}
    if let Some(m)=mtu {extra.push_str(&format!("MTU = {m}\n"));}
    extra
}

#[test]
fn typed_awg_ordinary_state_and_metadata_cross_product() {
    // Implicit defaults remain implicit; explicit values must be preserved or
    // cause a native-only decision. We never exercise packet transformations.
    let route_cases=[
        ("192.0.2.3/32","192.0.2.0/24",vec!["192.0.2.0/24"]),
        ("192.0.2.3/32","0.0.0.0/0",vec!["0.0.0.0/0"]),
        ("192.0.2.3/32, 2001:db8::3/128","192.0.2.7/32, 2001:db8::7/128",vec!["192.0.2.7/32","2001:db8::7/128"]),
        ("192.0.2.3/32, 2001:db8::3/128","0.0.0.0/0, ::/0",vec!["0.0.0.0/0","::/0"]),
    ];
    let mut visits=0usize;
    for (address,routes,expected_routes) in route_cases {
        for endpoint in ["192.0.2.1:51820","[2001:db8::1]:51820","fixture.invalid:65535"] {
            for dns in [false,true] { for listen in [None,Some(0),Some(51820)] {
                for (raw_ka,normalized_ka) in [(None,None),(Some("off"),Some(0u32)),(Some("12"),Some(12)),(Some("301"),Some(301))] {
                    for mtu in [None,Some(1420),Some(9001)] {for windows_lines in [false,true] {
                        visits+=1;
                        let peer=raw_ka.map(|ka|format!("PersistentKeepalive = {ka}\n")).unwrap_or_default();
                        let mut raw=ini(address,routes,endpoint,&options(dns,listen,mtu),&peer);
                        if windows_lines {raw=format!("\u{feff}# fixture\r\n{}",raw.replace('\n',"\r\n"));}
                        let imported=import_one(&typed_awg(&raw),visits);
                        assert_eq!(imported.kind,"amneziawg","case {visits}: misclassified");
                        let canonical=imported.awg_config.as_deref().expect("native document preserved");
                        assert!(canonical.contains(&format!("AllowedIPs = {routes}\n")),"case {visits}: native policy changed");
                        assert_eq!(canonical.contains("DNS = 192.0.2.53\n"),dns,"case {visits}: DNS lost or invented");
                        if let Some(lp)=listen {assert!(canonical.contains(&format!("ListenPort = {lp}\n")),"case {visits}: listen policy lost");}
                        if let Some(m)=mtu {assert!(canonical.contains(&format!("MTU = {m}\n")),"case {visits}: MTU lost");}
                        if let Some(k)=normalized_ka {assert!(canonical.contains(&format!("PersistentKeepalive = {k}\n")),"case {visits}: keepalive lost");}
                        let eligible=!dns && listen.is_none_or(|p| p==0) && mtu.is_none_or(|m| m<=9000)
                            && normalized_ka.is_none_or(|k| k<=300);
                        let plan=parse_awg_for_singbox(canonical);
                        assert_eq!(plan.is_some(),eligible,"case {visits}: managed eligibility");
                        assert_eq!(imported.to_summary(None).native_only,Some(!eligible),"case {visits}: wrong compatibility metadata");
                        secret_free_summary(&imported,visits);
                        let restored:VpnProfileSecret=serde_json::from_slice(&serde_json::to_vec(&imported).unwrap()).unwrap();
                        assert!(restored.awg_config==imported.awg_config,"case {visits}: persistence changed config");
                        assert_eq!(restored.to_summary(None).native_only,Some(!eligible),"case {visits}: persistence changed runtime metadata");
                        if let Some(plan)=plan {
                            assert_eq!(plan.endpoint["peers"][0]["allowed_ips"],json!(expected_routes),"case {visits}: managed routes changed");
                            assert_eq!(plan.endpoint["address"],json!(address.split(", ").collect::<Vec<_>>()),"case {visits}: managed addresses changed");
                            if let Some(m)=mtu { assert_eq!(plan.endpoint["mtu"],json!(m),"case {visits}: managed MTU changed"); }
                            let actual=plan.endpoint["peers"][0].get("persistent_keepalive_interval").and_then(Value::as_u64);
                            assert_eq!(actual,normalized_ka.filter(|k| *k>0).map(u64::from),"case {visits}: managed keepalive changed");
                        }
                    }}
                }
            }}
        }
    }
    assert_eq!(visits,1728);
}

#[test]
fn wireguard_plain_supported_route_and_socket_address_matrix() {
    let mut visits=0;
    for (address,routes,list) in [
        ("192.0.2.3/32","192.0.2.0/24",vec!["192.0.2.0/24"]),
        ("192.0.2.3/32","0.0.0.0/0",vec!["0.0.0.0/0"]),
        ("192.0.2.3/32, 2001:db8::3/128","192.0.2.7/32, 2001:db8::7/128",vec!["192.0.2.7/32","2001:db8::7/128"]),
        ("192.0.2.3/32, 2001:db8::3/128","0.0.0.0/0, ::/0",vec!["0.0.0.0/0","::/0"]),
    ] {
        for ep in ["192.0.2.1:51820","[2001:db8::1]:51820","fixture.invalid:65535"] {
            for mtu in [None,Some(576),Some(1420),Some(9000)] {
                for ka in [None,Some(0u32),Some(25)] {for crlf in [false,true] {
                    visits+=1;
                    let k=ka.map(|v|format!("PersistentKeepalive = {v}\n")).unwrap_or_default();
                    let raw=ini(address,routes,ep,&options(false,None,mtu),&k);
                    let input=if crlf {format!("\u{feff}# synthetic\r\n{}",raw.replace('\n',"\r\n"))} else {raw};
                    let profile=import_one(&input,visits);
                    assert_eq!(profile.kind,"wireguard");
                    let endpoint=profile.endpoint.as_ref().expect("managed WireGuard");
                    assert_eq!(endpoint["peers"][0]["allowed_ips"],json!(list),"case {visits}: route changed");
                    if let Some(m)=mtu {assert_eq!(endpoint["mtu"],json!(m));}
                    let actual=endpoint["peers"][0].get("persistent_keepalive_interval").and_then(Value::as_u64);
                    assert_eq!(actual,ka.map(u64::from),"case {visits}: explicit keepalive changed");
                    secret_free_summary(&profile,visits);
                }}
            }
        }
    }
    assert_eq!(visits,288);
}

#[test]
fn plain_wireguard_rejects_unrepresentable_explicit_settings_without_leaking_values() {
    let marker="SYNTHETIC_OPTION_VALUE_9851";
    for (n,(interface,peer,tail)) in [
        ("DNS = 192.0.2.53\n","",""),
        ("ListenPort = 51820\n","",""),
        ("Table = off\n","",""),
        ("Table = 123\n","",""),
        ("UnknownSetting = SYNTHETIC_OPTION_VALUE_9851\n","",""),
        ("","UnknownPeerSetting = SYNTHETIC_OPTION_VALUE_9851\n",""),
        ("","","[Unsupported]\nSecret = SYNTHETIC_OPTION_VALUE_9851\n"),
    ].into_iter().enumerate() {
        let c=ini("192.0.2.3/32","192.0.2.0/24","192.0.2.1:51820",interface,peer)+tail;
        rejected_without_marker(&c,marker,n);
    }
}

#[test]
fn harmless_plain_defaults_and_documented_disabled_keepalive_remain_valid() {
    let c=ini("192.0.2.3/32","192.0.2.0/24","192.0.2.1:51820",
        "DNS = \nListenPort = 0\nTable = auto\n","PersistentKeepalive = off\n");
    let profile=import_one(&c,0);
    let ep=profile.endpoint.as_ref().unwrap();
    assert_eq!(ep["peers"][0]["allowed_ips"],json!(["192.0.2.0/24"]));
    assert_eq!(ep["peers"][0]["persistent_keepalive_interval"],0);
    secret_free_summary(&profile,0);
}

fn wg_uri(query:&str)->String {
    let (a,b)=keys();
    format!("wireguard://{a}@192.0.2.1:51820?publickey={b}{query}#fixture")
}
#[test]
fn explicit_empty_or_conflicting_uri_routes_cannot_widen_policy() {
    for (n,q) in [
        "&address=192.0.2.3/32&allowedips=",
        "&address=192.0.2.3/32&AllowedIPs=%20",
        "&address=&allowedips=192.0.2.0/24",
        "&address=%20%2C%20&allowedips=192.0.2.0/24",
        "&address=192.0.2.3/32&allowedips=192.0.2.0/24&allowed_ips=0.0.0.0/0",
        "&address=192.0.2.3/32&allowedips=192.0.2.0/24&allowedips=0.0.0.0/0",
        "&address=192.0.2.3/32&ip=192.0.2.4/32&allowedips=192.0.2.0/24",
    ].into_iter().enumerate() {
        rejected_without_marker(&wg_uri(q),"unused-synthetic-marker",n);
    }
}
#[test]
fn invalid_uri_allowed_ips_diagnostic_does_not_disclose_raw_value() {
    let marker="SYNTHETIC_PROTECTED_ROUTE_VALUE_8765";
    rejected_without_marker(&wg_uri(&format!("&address=192.0.2.3/32&allowedips={marker}")),marker,0);
}
#[test]
fn omitted_uri_fields_keep_existing_defaults_and_identical_aliases_do_not_break() {
    let legacy=import_one(&wg_uri(""),0);
    assert_eq!(legacy.endpoint.as_ref().unwrap()["peers"][0]["allowed_ips"],json!(["0.0.0.0/0","::/0"]));
    let explicit=import_one(&wg_uri("&address=192.0.2.3/32&ip=192.0.2.3/32&allowedips=192.0.2.0/24&Allowed_IPs=192.0.2.0/24"),1);
    assert_eq!(explicit.endpoint.as_ref().unwrap()["peers"][0]["allowed_ips"],json!(["192.0.2.0/24"]));
    secret_free_summary(&explicit,1);
}

fn awg_uri(query:&str)->String {wg_uri(query).replacen("wireguard://","awg://",1)}
#[test]
fn explicit_native_awg_uri_routes_also_fail_closed() {
    for (n,q) in [
        "&address=192.0.2.3/32&allowedips=",
        "&address=192.0.2.3/32&AllowedIPs=%20",
        "&address=&allowedips=192.0.2.0/24",
        "&address=192.0.2.3/32&allowedips=192.0.2.0/24&allowed_ips=0.0.0.0/0",
        "&address=192.0.2.3/32&allowedips=192.0.2.0/24&allowedips=0.0.0.0/0",
        "&address=192.0.2.3/32&ip=192.0.2.4/32&allowedips=192.0.2.0/24",
        "&address=192.0.2.3/32&allowedips=192.0.2.0/24%0A%23",
    ].into_iter().enumerate() {
        rejected_without_marker(&awg_uri(q),"unused-synthetic-marker",n);
    }
    let omitted=import_one(&awg_uri(""),8);
    assert_eq!(omitted.kind,"amneziawg");
    assert!(omitted.awg_config.as_deref().unwrap().contains("AllowedIPs = 0.0.0.0/0, ::/0\n"));
    let exact=import_one(&awg_uri("&address=192.0.2.3/32&ip=192.0.2.3/32&allowedips=192.0.2.0/24&Allowed_IPs=192.0.2.0/24"),9);
    assert!(exact.awg_config.as_deref().unwrap().contains("AllowedIPs = 192.0.2.0/24\n"));
    secret_free_summary(&exact,9);
}
