use super::*;

pub(super) fn format_hwid_uuid(digest: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3],
        digest[4], digest[5],
        digest[6], digest[7],
        digest[8], digest[9],
        digest[10], digest[11], digest[12], digest[13], digest[14], digest[15]
    )
}

#[cfg_attr(windows, allow(dead_code))]
pub(super) fn parse_machine_id_hwid(machine_id: &str, hostname: &str) -> Option<String> {
    let clean_id = machine_id.trim();
    if clean_id.is_empty() {
        return None;
    }
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"zhub-hwid-v1:");
    hasher.update(clean_id.as_bytes());
    let clean_host = hostname.trim();
    if !clean_host.is_empty() {
        hasher.update(b":");
        hasher.update(clean_host.as_bytes());
    }
    let digest = hasher.finalize();
    Some(format_hwid_uuid(&digest))
}

#[cfg(unix)]
pub(super) fn unix_hostname() -> String {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast::<libc::c_char>(), buf.len()) };
    if rc == 0 {
        let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        let s = String::from_utf8_lossy(&buf[..len]).trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        let s = h.trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    std::env::var("HOSTNAME").unwrap_or_default()
}

#[cfg(windows)]
fn hash_windows_machine_guid(guid: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"zhub:win-hwid:v1:");
    hasher.update(guid.as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..16])
}

pub(super) fn deterministic_device_hwid() -> String {
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        use winreg::RegKey;
        if let Ok(key) =
            RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey("SOFTWARE\\Microsoft\\Cryptography")
        {
            if let Ok(guid) = key.get_value::<String, _>("MachineGuid") {
                let clean = guid.trim().to_ascii_lowercase();
                if clean.len() >= 16 {
                    return hash_windows_machine_guid(&clean);
                }
            }
        }
    }

    #[cfg(unix)]
    {
        let machine_id = std::fs::read_to_string("/etc/machine-id")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::fs::read_to_string("/var/lib/dbus/machine-id")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });
        if let Some(id) = machine_id {
            let host = unix_hostname();
            if let Some(hwid) = parse_machine_id_hwid(&id, &host) {
                return hwid;
            }
        }
    }

    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"zhub-hwid-v1:");
    if let Ok(host) = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")) {
        hasher.update(host.as_bytes());
    }
    hasher.update(b":");
    if let Ok(user) = std::env::var("USERNAME").or_else(|_| std::env::var("USER")) {
        hasher.update(user.as_bytes());
    }
    hasher.update(b":");
    hasher.update(std::env::consts::OS.as_bytes());
    let digest = hasher.finalize();
    format_hwid_uuid(&digest)
}

const DEEPLINK_PATH_PREFIXES: &[&str] = &[
    "happ://add/",
    "v2raytun://import/",
    "hiddify://import/",
    "streisand://import/",
];

const DEEPLINK_QUERY_PREFIXES: &[&str] = &[
    "hiddify://install-config",
    "clash://install-config",
    "clashmeta://install-config",
    "flclash://install-config",
    "karing://install-config",
    "v2rayng://install-sub",
    "v2rayng://install-config",
    "sing-box://import-remote-profile",
    "nekobox://import",
];

pub(super) fn is_subscription_deeplink(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.starts_with("sub://") {
        return true;
    }
    if DEEPLINK_PATH_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    DEEPLINK_QUERY_PREFIXES.iter().any(|p| {
        lower.starts_with(p)
            && matches!(lower.as_bytes().get(p.len()), Some(b'?') | Some(b'/'))
    })
}

pub(super) fn happ_crypt_error() -> ZhubError {
    ZhubError::validation(
        "url",
        "Ссылка happ://crypt... зашифрована закрытым RSA-ключом приложения Happ — сторонние клиенты не могут её расшифровать. В боте или личном кабинете скопируйте обычную HTTPS-подписку, ссылку happ://add/... или vless:// ключ.",
    )
}

/// Unwraps client deeplink wrappers like `happ://add/https://...`, `v2raytun://import/https://...`,
/// `hiddify://import/...`, `clash://install-config?url=...`, `sing-box://import-remote-profile?url=...`,
/// `nekobox://import?url=...`, `sub://<base64-url>` into the underlying HTTPS URL.
/// Rejects proprietary RSA-encrypted `happ://crypt*` links with a clear explanation.
pub fn unwrap_subscription_url(raw: &str) -> ZhubResult<String> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();

    if lower.starts_with("happ://crypt") {
        return Err(happ_crypt_error());
    }

    if lower.starts_with("sub://") {
        let rest = &trimmed[6..];
        let b64_part = rest.split('#').next().unwrap_or(rest).trim();
        let decoded = decode64(b64_part)
            .map_err(|e| ZhubError::validation("url", format!("invalid sub:// base64 URL: {e}")))?;
        let candidate = decoded.trim();
        if candidate.to_ascii_lowercase().starts_with("happ://crypt") {
            return Err(happ_crypt_error());
        }
        if is_subscription_deeplink(candidate) {
            return unwrap_subscription_url(candidate);
        }
        return Ok(candidate.to_string());
    }

    for prefix in DEEPLINK_PATH_PREFIXES {
        if lower.starts_with(prefix) {
            let rest = trimmed[prefix.len()..].trim();
            let rest_lower = rest.to_ascii_lowercase();
            let candidate = if rest_lower.starts_with("https%3a") || rest_lower.starts_with("http%3a") {
                percent_decode(rest)
            } else {
                rest.to_string()
            };
            return Ok(candidate.trim().to_string());
        }
    }

    for prefix in DEEPLINK_QUERY_PREFIXES {
        if lower.starts_with(prefix)
            && matches!(lower.as_bytes().get(prefix.len()), Some(b'?') | Some(b'/'))
        {
            if let Ok(parsed) = Url::parse(trimmed) {
                for (k, v) in parsed.query_pairs() {
                    if k.eq_ignore_ascii_case("url") && !v.trim().is_empty() {
                        return Ok(v.trim().to_string());
                    }
                }
            }
            if let Some((_, query)) = trimmed.split_once('?') {
                for pair in query.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k.eq_ignore_ascii_case("url") {
                            let decoded = percent_decode(v);
                            if !decoded.trim().is_empty() {
                                return Ok(decoded.trim().to_string());
                            }
                        }
                    }
                }
            }
            return Err(ZhubError::validation(
                "url",
                format!("deeplink '{prefix}' is missing required 'url' query parameter"),
            ));
        }
    }

    Ok(trimmed.to_string())
}

pub(super) fn convert_xray_outbound(ob: &Map<String, Value>, fallback_name: &str) -> ZhubResult<Option<VpnProfileSecret>> {
    let proto = ob
        .get("protocol")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if matches!(proto.as_str(), "" | "freedom" | "blackhole" | "dns" | "loopback" | "direct" | "block") {
        return Ok(None);
    }

    let settings = ob
        .get("settings")
        .and_then(|v| v.as_object())
        .ok_or_else(|| ZhubError::validation("xray", format!("outbound '{proto}' missing settings")))?;

    let mut out = Map::new();
    let server: String;
    let port: u16;
    

    let kind: String = match proto.as_str() {
        "vless" => {
            let vnext = settings
                .get("vnext")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object())
                .ok_or_else(|| ZhubError::validation("xray.vless", "missing settings.vnext[0]"))?;
            server = vnext
                .get("address")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.vless", "missing vnext.address"))?
                .to_string();
            port = vnext
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| ZhubError::validation("xray.vless", "invalid vnext.port"))?;
            let user = vnext
                .get("users")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object())
                .ok_or_else(|| ZhubError::validation("xray.vless", "missing vnext.users[0]"))?;
            let uid_raw = user
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ZhubError::validation("xray.vless", "missing user.id"))?;
            let parsed_uuid = Uuid::parse_str(uid_raw)
                .map_err(|_| ZhubError::validation("xray.vless", "invalid user.id UUID"))?;
            let enc = user.get("encryption").and_then(|v| v.as_str()).unwrap_or("none");
            if !enc.is_empty() && enc != "none" {
                return Err(ZhubError::validation("xray.vless", "unsupported VLESS encryption"));
            }

            out.insert("type".to_string(), json!("vless"));
            out.insert("server".to_string(), json!(server));
            out.insert("server_port".to_string(), json!(port));
            out.insert("uuid".to_string(), json!(parsed_uuid.to_string()));
            if let Some(flow) = user.get("flow").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                out.insert("flow".to_string(), json!(flow));
            }
            "vless".to_string()
        }
        "vmess" => {
            let vnext = settings
                .get("vnext")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object())
                .ok_or_else(|| ZhubError::validation("xray.vmess", "missing settings.vnext[0]"))?;
            server = vnext
                .get("address")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.vmess", "missing vnext.address"))?
                .to_string();
            port = vnext
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| ZhubError::validation("xray.vmess", "invalid vnext.port"))?;
            let user = vnext
                .get("users")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object())
                .ok_or_else(|| ZhubError::validation("xray.vmess", "missing vnext.users[0]"))?;
            let uid_raw = user
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ZhubError::validation("xray.vmess", "missing user.id"))?;
            let parsed_uuid = Uuid::parse_str(uid_raw)
                .map_err(|_| ZhubError::validation("xray.vmess", "invalid user.id UUID"))?;
            let scy = user.get("security").and_then(|v| v.as_str()).unwrap_or("auto");
            let aid = user.get("alterId").and_then(|v| v.as_u64()).unwrap_or(0);

            out.insert("type".to_string(), json!("vmess"));
            out.insert("server".to_string(), json!(server));
            out.insert("server_port".to_string(), json!(port));
            out.insert("uuid".to_string(), json!(parsed_uuid.to_string()));
            out.insert("security".to_string(), json!(scy));
            out.insert("alter_id".to_string(), json!(aid));
            "vmess".to_string()
        }
        "trojan" => {
            let srv = settings
                .get("servers")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object())
                .ok_or_else(|| ZhubError::validation("xray.trojan", "missing settings.servers[0]"))?;
            server = srv
                .get("address")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.trojan", "missing server address"))?
                .to_string();
            port = srv
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| ZhubError::validation("xray.trojan", "invalid server port"))?;
            let pw = srv
                .get("password")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.trojan", "missing password"))?;

            out.insert("type".to_string(), json!("trojan"));
            out.insert("server".to_string(), json!(server));
            out.insert("server_port".to_string(), json!(port));
            out.insert("password".to_string(), json!(pw));
            "trojan".to_string()
        }
        "shadowsocks" => {
            let srv = settings
                .get("servers")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_object())
                .ok_or_else(|| ZhubError::validation("xray.ss", "missing settings.servers[0]"))?;
            server = srv
                .get("address")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.ss", "missing server address"))?
                .to_string();
            port = srv
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| ZhubError::validation("xray.ss", "invalid server port"))?;
            let method = srv
                .get("method")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.ss", "missing method"))?;
            let pw = srv
                .get("password")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ZhubError::validation("xray.ss", "missing password"))?;

            out.insert("type".to_string(), json!("shadowsocks"));
            out.insert("server".to_string(), json!(server));
            out.insert("server_port".to_string(), json!(port));
            out.insert("method".to_string(), json!(method));
            out.insert("password".to_string(), json!(pw));
            "shadowsocks".to_string()
        }
        "hysteria" | "hysteria2" => {
            server = settings
                .get("address")
                .or_else(|| settings.get("server"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.hysteria", "missing server address"))?
                .to_string();
            port = settings
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| ZhubError::validation("xray.hysteria", "invalid server port"))?;
            let hs = ob
                .get("streamSettings")
                .and_then(|s| s.get("hysteriaSettings"))
                .and_then(|v| v.as_object());
            let pw = hs
                .and_then(|m| m.get("auth").or_else(|| m.get("password")))
                .or_else(|| settings.get("auth").or_else(|| settings.get("password")))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.hysteria", "missing hysteria auth"))?;

            out.insert("type".to_string(), json!("hysteria2"));
            out.insert("server".to_string(), json!(server));
            out.insert("server_port".to_string(), json!(port));
            out.insert("password".to_string(), json!(pw));
            if let Some(m) = hs {
                if let Some(obfs_pw) = m
                    .get("obfs")
                    .and_then(|v| v.as_object())
                    .filter(|o| {
                        o.get("type")
                            .and_then(|t| t.as_str())
                            .is_some_and(|t| t.eq_ignore_ascii_case("salamander"))
                    })
                    .and_then(|o| o.get("password"))
                    .and_then(|p| p.as_str())
                    .filter(|s| !s.is_empty())
                {
                    out.insert(
                        "obfs".to_string(),
                        json!({ "type": "salamander", "password": obfs_pw }),
                    );
                }
                if let Some(up) = m
                    .get("up")
                    .or_else(|| m.get("up_mbps"))
                    .and_then(|v| {
                        v.as_u64()
                            .and_then(|n| u32::try_from(n).ok())
                            .or_else(|| v.as_str().and_then(parse_mbps_u32))
                    })
                    .filter(|&v| v > 0)
                {
                    out.insert("up_mbps".to_string(), json!(up));
                }
                if let Some(down) = m
                    .get("down")
                    .or_else(|| m.get("down_mbps"))
                    .and_then(|v| {
                        v.as_u64()
                            .and_then(|n| u32::try_from(n).ok())
                            .or_else(|| v.as_str().and_then(parse_mbps_u32))
                    })
                    .filter(|&v| v > 0)
                {
                    out.insert("down_mbps".to_string(), json!(down));
                }
            }
            "hysteria2".to_string()
        }
        other => {
            return Err(ZhubError::validation(
                "xray",
                format!("unsupported Xray outbound protocol '{other}'"),
            ));
        }
    };

    // Parse Xray streamSettings (TLS, Reality, Transport)
    if let Some(stream) = ob.get("streamSettings").and_then(|v| v.as_object()) {
        let security = stream
            .get("security")
            .and_then(|v| v.as_str())
            .unwrap_or("none")
            .to_ascii_lowercase();

        if security == "tls" {
            let ts = stream.get("tlsSettings").and_then(|v| v.as_object());
            if ts
                .and_then(|m| m.get("allowInsecure"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                return Err(ZhubError::Security(
                    "profile disables TLS certificate verification".to_string(),
                ));
            }
            let sni = ts
                .and_then(|m| m.get("serverName"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&server);
            let mut tls_obj = Map::new();
            tls_obj.insert("enabled".to_string(), json!(true));
            tls_obj.insert("server_name".to_string(), json!(sni));
            if let Some(alpn) = ts.and_then(|m| m.get("alpn")).and_then(|v| v.as_array()) {
                let items: Vec<&str> = alpn
                    .iter()
                    .filter_map(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !items.is_empty() {
                    tls_obj.insert("alpn".to_string(), json!(items));
                }
            }
            if let Some(fp) = ts
                .and_then(|m| m.get("fingerprint"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                tls_obj.insert(
                    "utls".to_string(),
                    json!({ "enabled": true, "fingerprint": fp }),
                );
            }
            out.insert("tls".to_string(), Value::Object(tls_obj));
        } else if security == "reality" {
            let rs = stream
                .get("realitySettings")
                .and_then(|v| v.as_object())
                .ok_or_else(|| ZhubError::validation("xray.reality", "missing realitySettings"))?;
            let pbk = rs
                .get("publicKey")
                .or_else(|| rs.get("pbk"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("xray.reality", "publicKey is required"))?;
            let sid = rs
                .get("shortId")
                .or_else(|| rs.get("sid"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let sni = rs
                .get("serverName")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&server);
            let mut tls_obj = Map::new();
            tls_obj.insert("enabled".to_string(), json!(true));
            tls_obj.insert("server_name".to_string(), json!(sni));
            if let Some(fp) = rs
                .get("fingerprint")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                tls_obj.insert(
                    "utls".to_string(),
                    json!({ "enabled": true, "fingerprint": fp }),
                );
            }
            tls_obj.insert(
                "reality".to_string(),
                json!({ "enabled": true, "public_key": pbk, "short_id": sid }),
            );
            out.insert("tls".to_string(), Value::Object(tls_obj));
        }

        // Parse Xray streamSettings.finalmask (e.g. salamander, udphop, xicmp).
        // Supported Hysteria2 masks map to sing-box fields; unsupported masks
        // (such as XICMP / XDNS / mKCP masks) are rejected explicitly instead of
        // silently importing a broken profile that fails with 502 Bad Gateway.
        if let Some(fm) = stream.get("finalmask").and_then(|v| v.as_object()) {
            for (layer, items) in [("udp", fm.get("udp")), ("tcp", fm.get("tcp"))] {
                let Some(arr) = items.and_then(|v| v.as_array()) else {
                    continue;
                };
                for mask in arr {
                    let Some(mobj) = mask.as_object() else {
                        continue;
                    };
                    let mtype = mobj
                        .get("type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    if mtype.is_empty() || mtype == "none" {
                        continue;
                    }
                    let msettings = mobj.get("settings").and_then(|v| v.as_object());
                    if layer == "tcp" && mtype == "fragment" {
                        let tls = out
                            .get_mut("tls")
                            .and_then(Value::as_object_mut)
                            .ok_or_else(|| {
                                ZhubError::validation(
                                    "xray.finalmask",
                                    "TCP fragment finalmask requires TLS or REALITY",
                                )
                            })?;
                        // Xray's TCP finalmask fragment maps to sing-box-lx's
                        // TLS ClientHello fragmentation. The fork owns the
                        // timing and record details, so the Xray mask settings
                        // are intentionally not copied as unknown fields.
                        tls.insert("fragment".to_string(), json!(true));
                    } else if kind == "hysteria2" && layer == "udp" && mtype == "salamander" {
                        let pw = msettings
                            .and_then(|s| s.get("password"))
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                ZhubError::validation(
                                    "xray.finalmask",
                                    "salamander finalmask missing password",
                                )
                            })?;
                        out.insert(
                            "obfs".to_string(),
                            json!({ "type": "salamander", "password": pw }),
                        );
                    } else if kind == "hysteria2" && layer == "udp" && mtype == "udphop" {
                        if let Some(ports) = msettings
                            .and_then(|s| s.get("port").or_else(|| s.get("ports")))
                            .and_then(|v| v.as_str())
                            .and_then(super::parse_hysteria2_ports)
                        {
                            out.insert("server_ports".to_string(), json!(ports));
                        }
                        if let Some(iv) = msettings
                            .and_then(|s| s.get("interval"))
                            .and_then(|v| {
                                v.as_u64()
                                    .map(|n| format!("{n}s"))
                                    .or_else(|| v.as_str().and_then(super::parse_hop_interval))
                            })
                        {
                            out.insert("hop_interval".to_string(), json!(iv));
                        }
                    } else {
                        return Err(ZhubError::validation(
                            "xray.finalmask",
                            format!(
                                "unsupported Xray finalmask '{mtype}' (not supported by sing-box)"
                            ),
                        ));
                    }
                }
            }
        }

        let net = stream
            .get("network")
            .and_then(|v| v.as_str())
            .unwrap_or("tcp")
            .to_ascii_lowercase();
        if kind != "hysteria2" && net != "hysteria" && net != "hysteria2" {
            let mut q = HashMap::new();
            q.insert("type".to_string(), net.clone());
            match net.as_str() {
                "ws" => {
                    if let Some(ws) = stream.get("wsSettings").and_then(|v| v.as_object()) {
                        if let Some(p) = ws.get("path").and_then(|v| v.as_str()) {
                            q.insert("path".to_string(), p.to_string());
                        }
                        let host = ws
                            .get("host")
                            .and_then(|v| v.as_str())
                            .or_else(|| {
                                ws.get("headers")
                                    .and_then(|h| h.get("Host").or_else(|| h.get("host")))
                                    .and_then(|v| v.as_str())
                            });
                        if let Some(h) = host {
                            q.insert("host".to_string(), h.to_string());
                        }
                    }
                }
                "grpc" => {
                    if let Some(g) = stream.get("grpcSettings").and_then(|v| v.as_object()) {
                        if let Some(sn) = g.get("serviceName").and_then(|v| v.as_str()) {
                            q.insert("serviceName".to_string(), sn.to_string());
                        }
                    }
                }
                "httpupgrade" => {
                    if let Some(hu) = stream.get("httpupgradeSettings").and_then(|v| v.as_object()) {
                        if let Some(p) = hu.get("path").and_then(|v| v.as_str()) {
                            q.insert("path".to_string(), p.to_string());
                        }
                        if let Some(h) = hu.get("host").and_then(|v| v.as_str()) {
                            q.insert("host".to_string(), h.to_string());
                        }
                    }
                }
                _ => {}
            }
            if matches!(net.as_str(), "xhttp" | "splithttp") {
                let settings = stream.get("xhttpSettings").or_else(|| stream.get("splithttpSettings"));
                out.insert("transport".into(), xhttp_transport(settings.unwrap_or(&json!({})))?);
            } else {
                apply_transport(&mut out, &q)?;
            }
        }
    }

    if kind == "hysteria2" && !out.contains_key("tls") {
        out.insert(
            "tls".to_string(),
            json!({ "enabled": true, "server_name": server }),
        );
    }

    let tag_name = ob
        .get("tag")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && !matches!(*s, "proxy" | "out" | "outbound"));
    let final_name = if !fallback_name.is_empty() {
        fallback_name.to_string()
    } else if let Some(t) = tag_name {
        t.to_string()
    } else {
        server
    };

    Ok(Some(VpnProfileSecret {
        id: Uuid::new_v4().simple().to_string(),
        name: truncate_name(&final_name),
        kind,
        outbound: Some(Value::Object(out)),
        endpoint: None,
        awg_config: None,
        source_url: None,
        source_group: None,
        awg_junk: None,
        dns_server: None,
        warp_routing: None,
    }))
}

pub(super) fn convert_singbox_wireguard(
    ob: &Map<String, Value>,
    fallback_name: &str,
) -> ZhubResult<VpnProfileSecret> {
    let priv_key = ob
        .get("private_key")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ZhubError::validation("singbox.wireguard", "missing private_key"))?;
    validate_wg_key(priv_key, "singbox.wireguard.private_key")?;

    let addr_val = ob.get("address").or_else(|| ob.get("local_address"));
    let mut addresses = Vec::new();
    match addr_val {
        Some(Value::Array(arr)) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    addresses.push(parse_ip_interface(s)?);
                }
            }
        }
        Some(Value::String(s)) => {
            for item in s.split(',') {
                if !item.trim().is_empty() {
                    addresses.push(parse_ip_interface(item)?);
                }
            }
        }
        _ => {}
    }
    if addresses.is_empty() {
        return Err(ZhubError::validation(
            "singbox.wireguard",
            "missing wireguard address / local_address",
        ));
    }

    let mtu = ob
        .get("mtu")
        .and_then(|v| v.as_u64())
        .and_then(|m| u32::try_from(m).ok())
        .filter(|&m| m > 0)
        .unwrap_or(1408);

    let mut peers = Vec::new();
    let mut first_server = String::new();

    if let Some(peer_arr) = ob.get("peers").and_then(|v| v.as_array()) {
        for (peer_index, pval) in peer_arr.iter().enumerate() {
            let Some(pobj) = pval.as_object() else {
                continue;
            };
            let host = pobj
                .get("address")
                .or_else(|| pobj.get("server"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ZhubError::validation("singbox.wireguard", "peer missing address"))?;
            let port = pobj
                .get("port")
                .or_else(|| pobj.get("server_port"))
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
                .ok_or_else(|| ZhubError::validation("singbox.wireguard", "peer missing port"))?;
            let pub_key = pobj
                .get("public_key")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ZhubError::validation("singbox.wireguard", "peer missing public_key")
                })?;
            validate_wg_key(pub_key, "singbox.wireguard.public_key")?;

            // The upstream Listable<Prefix> accepts a single prefix or a list.
            // Neither a missing policy nor malformed entries imply a default route.
            let field = "singbox.wireguard.allowed_ips";
            let routes: &[Value] = match pobj.get("allowed_ips") {
                Some(Value::Array(list)) if !list.is_empty() => list,
                Some(single @ Value::String(_)) => std::slice::from_ref(single),
                _ => return Err(ZhubError::validation(field, format!(
                    "peer {}: expected one or more explicit allowed IP prefixes", peer_index + 1
                ))),
            };
            let mut allowed_ips = Vec::with_capacity(routes.len());
            for (route_index, item) in routes.iter().enumerate() {
                let net = item.as_str().and_then(|v| v.trim().parse::<IpNet>().ok())
                    .ok_or_else(|| ZhubError::validation(field, format!(
                        "peer {}, prefix {}: invalid CIDR", peer_index + 1, route_index + 1
                    )))?;
                allowed_ips.push(net.trunc().to_string());
            }

            let mut clean_peer = Map::new();
            clean_peer.insert("address".to_string(), json!(strip_ipv6_brackets(host)));
            clean_peer.insert("port".to_string(), json!(port));
            clean_peer.insert("public_key".to_string(), json!(pub_key));
            clean_peer.insert("allowed_ips".to_string(), json!(allowed_ips));
            if let Some(psk) = pobj
                .get("pre_shared_key")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                validate_wg_key(psk, "singbox.wireguard.pre_shared_key")?;
                clean_peer.insert("pre_shared_key".to_string(), json!(psk));
            }
            if let Some(res) = pobj.get("reserved") {
                clean_peer.insert("reserved".to_string(), res.clone());
            }
            if let Some(ka) = pobj
                .get("persistent_keepalive_interval")
                .and_then(|v| v.as_u64())
                .and_then(|k| u32::try_from(k).ok())
            {
                clean_peer.insert("persistent_keepalive_interval".to_string(), json!(ka));
            }
            if first_server.is_empty() {
                first_server = strip_ipv6_brackets(host).to_string();
            }
            peers.push(Value::Object(clean_peer));
        }
    } else {
        // Legacy sing-box outbound wireguard schema -> normalize to modern endpoint
        let host = ob
            .get("server")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ZhubError::validation("singbox.wireguard", "missing server"))?;
        let port = ob
            .get("server_port")
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0)
            .ok_or_else(|| ZhubError::validation("singbox.wireguard", "invalid server_port"))?;
        let pub_key = ob
            .get("peer_public_key")
            .or_else(|| ob.get("public_key"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ZhubError::validation("singbox.wireguard", "missing peer_public_key")
            })?;
        validate_wg_key(pub_key, "singbox.wireguard.public_key")?;

        let mut clean_peer = Map::new();
        clean_peer.insert("address".to_string(), json!(strip_ipv6_brackets(host)));
        clean_peer.insert("port".to_string(), json!(port));
        clean_peer.insert("public_key".to_string(), json!(pub_key));
        clean_peer.insert("allowed_ips".to_string(), json!(["0.0.0.0/0", "::/0"]));
        if let Some(psk) = ob
            .get("pre_shared_key")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            validate_wg_key(psk, "singbox.wireguard.pre_shared_key")?;
            clean_peer.insert("pre_shared_key".to_string(), json!(psk));
        }
        if let Some(res) = ob.get("reserved") {
            clean_peer.insert("reserved".to_string(), res.clone());
        }
        first_server = strip_ipv6_brackets(host).to_string();
        peers.push(Value::Object(clean_peer));
    }

    if peers.is_empty() {
        return Err(ZhubError::validation(
            "singbox.wireguard",
            "wireguard config must contain at least one peer",
        ));
    }

    let endpoint = json!({
        "type": "wireguard",
        "tag": "vpn",
        "system": false,
        "address": addresses,
        "private_key": priv_key,
        "mtu": mtu,
        "peers": peers,
    });

    let fallback = fallback_name.trim();
    let name = ob
        .get("tag")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "proxy" && *s != "vpn")
        .unwrap_or(if !fallback.is_empty() {
            fallback
        } else {
            &first_server
        });

    Ok(VpnProfileSecret {
        id: Uuid::new_v4().simple().to_string(),
        name: truncate_name(name),
        kind: "wireguard".to_string(),
        outbound: None,
        endpoint: Some(endpoint),
        awg_config: None,
        source_url: None,
        source_group: None,
        awg_junk: None,
        dns_server: None,
        warp_routing: None,
    })
}

pub(super) fn convert_singbox_outbound(
    ob: &Map<String, Value>,
    fallback_name: &str,
) -> ZhubResult<Option<VpnProfileSecret>> {
    let raw_kind = ob
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        raw_kind.as_str(),
        "" | "direct" | "block" | "dns" | "selector" | "urltest"
    ) {
        return Ok(None);
    }
    if !matches!(
        raw_kind.as_str(),
        "vless"
            | "vmess"
            | "trojan"
            | "shadowsocks"
            | "hysteria2"
            | "hysteria"
            | "tuic"
            | "anytls"
            | "wireguard"
            | "socks"
            | "socks5"
            | "http"
            | "ssh"
    ) {
        return Err(ZhubError::validation(
            "singbox",
            format!("unsupported sing-box outbound type '{raw_kind}'"),
        ));
    }

    let mut clean_val = Value::Object(ob.clone());
    sanitize_and_reject_path_fields(&mut clean_val)?;
    let Value::Object(mut clean_ob) = clean_val else {
        unreachable!();
    };

    if super::has_insecure_tls_flag(&Value::Object(clean_ob.clone())) {
        return Err(ZhubError::Security(
            "profile disables TLS certificate verification".to_string(),
        ));
    }

    if raw_kind == "wireguard" {
        return Ok(Some(convert_singbox_wireguard(&clean_ob, fallback_name)?));
    }

    let kind = if raw_kind == "socks5" {
        "socks".to_string()
    } else {
        raw_kind
    };
    clean_ob.insert("type".to_string(), json!(kind));

    let server = clean_ob
        .get("server")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ZhubError::validation("singbox", "missing outbound server"))?
        .to_string();

    let port = match clean_ob
        .get("server_port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p > 0)
    {
        Some(p) => p,
        None if kind == "ssh" && !clean_ob.contains_key("server_port") => {
            clean_ob.insert("server_port".to_string(), json!(22));
            22
        }
        None => {
            return Err(ZhubError::validation(
                "singbox",
                "invalid outbound server_port",
            ));
        }
    };
    let _ = port;

    // Fields required by the supported sing-box outbound schemas. Validate
    // presence and string type only; do not normalize or echo credentials.
    let credential = match kind.as_str() {
        "vless" | "vmess" => Some("uuid"),
        "trojan" => Some("password"),
        _ => None,
    };
    if let Some(field) = credential {
        if !clean_ob.get(field).and_then(Value::as_str).is_some_and(|s| !s.is_empty()) {
            return Err(ZhubError::validation("singbox", format!("missing or invalid required {field}")));
        }
    }

    match kind.as_str() {
        "shadowsocks" => {
            let plugin_keys: Vec<String> = clean_ob
                .keys()
                .filter(|k| k.eq_ignore_ascii_case("plugin"))
                .cloned()
                .collect();
            let opts_keys: Vec<String> = clean_ob
                .keys()
                .filter(|k| k.eq_ignore_ascii_case("plugin_opts"))
                .cloned()
                .collect();
            let mut plugin_raw: Option<String> = None;
            for k in &plugin_keys {
                if let Some(v) = clean_ob.remove(k) {
                    if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
                        plugin_raw = Some(s.to_string());
                    } else if !v.is_null() && !v.as_str().is_some_and(|s| s.is_empty()) {
                        return Err(ZhubError::Security(
                            "Shadowsocks plugin must be a string".to_string(),
                        ));
                    }
                }
            }
            let mut opts_raw: Option<String> = None;
            for k in &opts_keys {
                if let Some(v) = clean_ob.remove(k) {
                    if let Some(s) = v.as_str() {
                        opts_raw = Some(s.to_string());
                    } else if !v.is_null() {
                        return Err(ZhubError::Security(
                            "Shadowsocks plugin_opts must be a string".to_string(),
                        ));
                    }
                }
            }
            if let Some(plugin_raw) = plugin_raw {
                let (norm_plugin, norm_opts) =
                    validate_and_normalize_ss_plugin(&plugin_raw, opts_raw.as_deref())?;
                clean_ob.insert("plugin".to_string(), json!(norm_plugin));
                if let Some(opts) = norm_opts {
                    clean_ob.insert("plugin_opts".to_string(), json!(opts));
                }
            }
        }
        "hysteria" => {
            if let Some(obfs_val) = clean_ob.get("obfs") {
                if !obfs_val.is_string() && !obfs_val.is_null() {
                    return Err(ZhubError::validation(
                        "singbox.hysteria",
                        "hysteria v1 obfs must be a plain string",
                    ));
                }
            }
            if !clean_ob.contains_key("auth_str") && !clean_ob.contains_key("auth") {
                if let Some(pw) = clean_ob.remove("password") {
                    if let Some(pw_s) = pw.as_str().filter(|s| !s.is_empty()) {
                        clean_ob.insert("auth_str".to_string(), json!(pw_s));
                    }
                }
            }
            let has_up = clean_ob
                .get("up_mbps")
                .and_then(|v| v.as_u64())
                .map(|n| n > 0)
                .unwrap_or(false)
                || clean_ob
                    .get("up")
                    .and_then(|v| v.as_str())
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
            if !has_up {
                clean_ob.insert("up_mbps".to_string(), json!(50));
            }
            let has_down = clean_ob
                .get("down_mbps")
                .and_then(|v| v.as_u64())
                .map(|n| n > 0)
                .unwrap_or(false)
                || clean_ob
                    .get("down")
                    .and_then(|v| v.as_str())
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
            if !has_down {
                clean_ob.insert("down_mbps".to_string(), json!(100));
            }
        }
        "socks" => {
            if let Some(ver_val) = clean_ob.get("version").cloned() {
                let ver_str = match ver_val {
                    Value::String(s) => s.trim().to_ascii_lowercase(),
                    Value::Number(n) => n.to_string(),
                    _ => {
                        return Err(ZhubError::validation(
                            "singbox.socks",
                            "invalid socks version",
                        ))
                    }
                };
                if !matches!(ver_str.as_str(), "4" | "4a" | "5") {
                    return Err(ZhubError::validation(
                        "singbox.socks",
                        format!("unsupported socks version '{ver_str}'"),
                    ));
                }
                clean_ob.insert("version".to_string(), json!(ver_str));
            } else {
                clean_ob.insert("version".to_string(), json!("5"));
            }
        }
        "ssh" => {
            if !clean_ob.contains_key("user") {
                if let Some(u_val) = clean_ob.remove("username") {
                    clean_ob.insert("user".to_string(), u_val);
                }
            }
            if clean_ob
                .get("user")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
            {
                return Err(ZhubError::validation("singbox.ssh", "missing ssh user"));
            }
        }
        _ => {}
    }

    let name = clean_ob
        .get("tag")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "proxy" && *s != "vpn")
        .unwrap_or(if !fallback_name.trim().is_empty() {
            fallback_name.trim()
        } else {
            &server
        })
        .to_string();

    Ok(Some(VpnProfileSecret {
        id: Uuid::new_v4().simple().to_string(),
        name: truncate_name(&name),
        kind,
        outbound: Some(Value::Object(clean_ob)),
        endpoint: None,
        awg_config: None,
        source_url: None,
        source_group: None,
        awg_junk: None,
        dns_server: None,
        warp_routing: None,
    }))
}

pub(super) fn process_json_config_obj(
    obj: &Map<String, Value>,
    idx_label: &str,
    default_name: &str,
    profiles: &mut Vec<VpnProfileSecret>,
    rejected: &mut Vec<String>,
    notices: &mut Vec<String>,
) -> ZhubResult<()> {
    // A selector/urltest outbound uses an array of tag strings named
    // "outbounds"; those tags are not malformed entries of a config document.
    if obj.get("type").and_then(Value::as_str).is_some_and(|kind|
        kind.eq_ignore_ascii_case("selector") || kind.eq_ignore_ascii_case("urltest"))
    {
        return Ok(());
    }
    let remarks = obj
        .get("remarks")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_name);

    let outbounds = obj.get("outbounds").and_then(|v| v.as_array());
    let endpoints = obj.get("endpoints").and_then(|v| v.as_array());

    check_document_count(outbounds.map_or(0, Vec::len) + endpoints.map_or(0, Vec::len))?;
    if outbounds.is_none() && endpoints.is_none() {
        rejected.push(format!("{idx_label}: missing outbounds/endpoints array"));
        return check_document_count(profiles.len() + rejected.len());
    }

    // Parse modern sing-box 1.11+ `endpoints` array (e.g. wireguard)
    if let Some(eps) = endpoints {
        for (index, ep_val) in eps.iter().enumerate() {
            let Some(ep) = ep_val.as_object() else {
                rejected.push(format!("{idx_label}: endpoint {}: expected an object", index + 1));
                check_document_count(profiles.len() + rejected.len())?;
                continue;
            };
            match convert_singbox_outbound(ep, remarks) {
                Ok(Some(prof)) => profiles.push(prof),
                Ok(None) => {}
                Err(err) => rejected.push(format!("{idx_label}: {err}")),
            }
            check_document_count(profiles.len() + rejected.len())?;
        }
    }

    let Some(outbounds) = outbounds else {
        return check_document_count(profiles.len() + rejected.len());
    };

    // Detect Xray (`protocol`) vs sing-box (`type`)
    let is_xray = outbounds
        .iter()
        .any(|o| o.get("protocol").and_then(|v| v.as_str()).is_some());

    let mut added_from_cfg = false;
    let mut last_err: Option<String> = None;

    for (index, ob_val) in outbounds.iter().enumerate() {
        let Some(ob) = ob_val.as_object() else {
            rejected.push(format!("{idx_label}: outbound {}: expected an object", index + 1));
            check_document_count(profiles.len() + rejected.len())?;
            continue;
        };
        if is_xray {
            if added_from_cfg {
                // Preserve Xray's first-usable-node policy, but continue to
                // account for malformed structural entries in this document.
                continue;
            }
            match convert_xray_outbound(ob, remarks) {
                Ok(Some(prof)) => {
                    profiles.push(prof);
                    added_from_cfg = true;
                }
                Ok(None) => {}
                Err(err) => {
                    last_err = Some(err.to_string());
                }
            }
        } else {
            match convert_singbox_outbound(ob, remarks) {
                Ok(Some(prof)) => {
                    profiles.push(prof);
                    added_from_cfg = true;
                }
                Ok(None) => {}
                Err(err) => {
                    rejected.push(format!("{idx_label}: {err}"));
                }
            }
        }
        check_document_count(profiles.len() + rejected.len())?;
    }

    if is_xray && !added_from_cfg {
        if let Some(err) = last_err {
            rejected.push(format!("{remarks}: {err}"));
        } else if !remarks.is_empty() && remarks != default_name {
            // Blackhole-only notice item (e.g. HWID device limit / expired subscription)
            let desc = obj
                .get("meta")
                .and_then(|m| m.get("serverDescription"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(d) = desc {
                notices.push(format!("{remarks} ({d})"));
            } else {
                notices.push(remarks.to_string());
            }
        }
    }
    check_document_count(profiles.len() + rejected.len())
}

pub(super) fn parse_json_subscription(
    trimmed: &str,
    default_name: &str,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>)> {
    let val: Value = serde_json::from_str(trimmed)
        .map_err(|e| ZhubError::validation("json", format!("invalid JSON subscription: {e}")))?;

    let mut profiles = Vec::new();
    let mut rejected = Vec::new();
    let mut notices = Vec::new();

    match val {
        Value::Array(items) => {
            check_document_count(items.len())?;
            for (idx, item) in items.iter().enumerate() {
                if let Some(obj) = item.as_object() {
                    if obj.get("outbounds").is_some() || obj.get("endpoints").is_some() {
                        process_json_config_obj(
                            obj,
                            &format!("item {}", idx + 1),
                            default_name,
                            &mut profiles,
                            &mut rejected,
                            &mut notices,
                        )?;
                    } else if obj.get("protocol").is_some() {
                        match convert_xray_outbound(obj, default_name) {
                            Ok(Some(p)) => profiles.push(p),
                            Ok(None) => {}
                            Err(e) => rejected.push(format!("item {}: {e}", idx + 1)),
                        }
                    } else if obj.get("type").is_some() {
                        match convert_singbox_outbound(obj, default_name) {
                            Ok(Some(p)) => profiles.push(p),
                            Ok(None) => {}
                            Err(e) => rejected.push(format!("item {}: {e}", idx + 1)),
                        }
                    }
                } else {
                    rejected.push(format!("item {}: expected an object", idx + 1));
                }
                check_document_count(profiles.len() + rejected.len())?;
            }
        }
        Value::Object(obj) => {
            if obj.get("outbounds").is_some() || obj.get("endpoints").is_some() {
                process_json_config_obj(
                    &obj,
                    "config",
                    default_name,
                    &mut profiles,
                    &mut rejected,
                    &mut notices,
                )?;
            } else if obj.get("protocol").is_some() {
                if let Some(p) = convert_xray_outbound(&obj, default_name)? {
                    profiles.push(p);
                }
            } else if obj.get("type").is_some() {
                if let Some(p) = convert_singbox_outbound(&obj, default_name)? {
                    profiles.push(p);
                }
            } else {
                return Err(ZhubError::validation(
                    "json",
                    "JSON does not contain supported Xray or sing-box outbounds",
                ));
            }
        }
        _ => {
            return Err(ZhubError::validation(
                "json",
                "expected JSON object or array of VPN configs",
            ));
        }
    }

    if profiles.is_empty() && rejected.is_empty() {
        if !notices.is_empty() {
            return Err(ZhubError::validation("subscription", notices.join(" · ")));
        }
        return Err(ZhubError::validation(
            "json",
            "Подписка вернула пустой список серверов (0 профилей) — возможно, превышен лимит устройств (HWID) в кабинете провайдера или подписка неактивна.",
        ));
    }

    Ok((profiles, rejected))
}

fn yaml_fields(s: &str, split: bool) -> Vec<&str> {
    let mut fields = Vec::new();
    let (mut quote, mut depth, mut start, mut escaped) = (None, 0usize, 0, false);
    for (i,c) in s.char_indices() {
        if escaped { escaped = false; continue; }
        if let Some(q) = quote {
            if q == '"' && c == '\\' { escaped = true; }
            else if c == q { quote = None; }
            continue;
        }
        match c {
            '"' | '\'' if s[..i].trim_end().ends_with([':', '[', ',', '{']) || i == 0 => quote = Some(c),
            '#' if i == 0 || s[..i].ends_with(char::is_whitespace) => { fields.push(s[start..i].trim_end()); return fields; }
            '[' | '{' => depth += 1,
            ']' | '}' => depth = depth.saturating_sub(1),
            ',' if split && depth == 0 => { fields.push(&s[start..i]); start = i+1; }
            _ => {}
        }
    }
    fields.push(&s[start..]);
    fields
}

pub(super) fn unquote_yaml_val(raw: &str) -> String {
    let t = raw.trim();
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

/// Lightweight parser for Clash / Mihomo YAML `proxies:` lists (block-style & flow-style).
pub(super) fn parse_clash_yaml_proxies(
    text: &str,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>)> {
    let mut entries: Vec<HashMap<String, String>> = Vec::new();
    let mut in_proxies = false;
    let mut current: Option<HashMap<String, String>> = None;
    let mut proxy_indent: Option<usize> = None;
    let mut prefix_stack: Vec<(usize, String)> = Vec::new();

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let trimmed = yaml_fields(trimmed, false)[0];
        let indent = raw_line.len() - raw_line.trim_start().len();
        if indent == 0 && !(in_proxies && trimmed.starts_with("- ")) {
            if let Some(cur) = current.take() {
                push_document_entry(&mut entries, cur)?;
            }
            proxy_indent = None;
            prefix_stack.clear();
            in_proxies = trimmed == "proxies:" || trimmed.starts_with("proxies:");
            continue;
        }
        if !in_proxies {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("- ") {
            if current.is_some() && proxy_indent.is_some_and(|pi| indent > pi) {
                while prefix_stack.last().is_some_and(|(pi, _)| *pi > indent) {
                    prefix_stack.pop();
                }
                if !prefix_stack.is_empty() {
                    if let Some(ref mut map) = current {
                        let mut full_key = String::new();
                        for (i, (_, seg)) in prefix_stack.iter().enumerate() {
                            if i > 0 {
                                full_key.push('.');
                            }
                            full_key.push_str(seg);
                        }
                        let item = unquote_yaml_val(rest.trim());
                        if !item.is_empty() {
                            map.entry(full_key)
                                .and_modify(|existing| {
                                    if !existing.is_empty() {
                                        existing.push(',');
                                    }
                                    existing.push_str(&item);
                                })
                                .or_insert(item);
                        }
                    }
                }
                continue;
            }
            if let Some(cur) = current.take() {
                push_document_entry(&mut entries, cur)?;
            }
            proxy_indent.get_or_insert(indent);
            prefix_stack.clear();
            let mut map = HashMap::new();
            let rest_t = rest.trim();
            if rest_t.starts_with('{') && rest_t.ends_with('}') {
                let inner = &rest_t[1..rest_t.len() - 1];
                for part in yaml_fields(inner, true) {
                    if let Some((k, v)) = part.split_once(':') {
                        map.insert(k.trim().to_ascii_lowercase(), unquote_yaml_val(v));
                    }
                }
                push_document_entry(&mut entries, map)?;
                continue;
            }
            if let Some((k, v)) = rest_t.split_once(':') {
                map.insert(k.trim().to_ascii_lowercase(), unquote_yaml_val(v));
            }
            current = Some(map);
        } else if let Some(ref mut map) = current {
            if let Some((k, v)) = trimmed.split_once(':') {
                let key_l = k.trim().to_ascii_lowercase();
                let val_t = v.trim();
                while prefix_stack.last().is_some_and(|(pi, _)| *pi >= indent) {
                    prefix_stack.pop();
                }
                if val_t.is_empty() {
                    prefix_stack.push((indent, key_l));
                } else {
                    let full_key = if prefix_stack.is_empty() {
                        key_l
                    } else {
                        let mut full = String::new();
                        for (_, seg) in &prefix_stack {
                            full.push_str(seg);
                            full.push('.');
                        }
                        full.push_str(&key_l);
                        full
                    };
                    map.insert(full_key, unquote_yaml_val(val_t));
                }
            }
        }
    }
    if let Some(cur) = current.take() {
        push_document_entry(&mut entries, cur)?;
    }

    let mut profiles = Vec::new();
    let mut rejected = Vec::new();
    let mut notices = Vec::new();

    for (idx, m) in entries.into_iter().enumerate() {
        let ptype = m.get("type").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let name = m.get("name").cloned().unwrap_or_else(|| format!("Node {}", idx + 1));
        let server = m.get("server").cloned().unwrap_or_default();
        let port: u16 = m.get("port").and_then(|s| s.parse().ok()).unwrap_or(0);

        if port == 1 || server == "127.0.0.1" || server == "0.0.0.0" {
            if !name.trim().is_empty() {
                notices.push(name.trim().to_string());
            }
            continue;
        }
        if server.is_empty() || port == 0 {
            continue;
        }
        if m.get("skip-cert-verify").map(|v| is_insecure_flag(v)).unwrap_or(false) {
            rejected.push(format!("{name}: profile disables TLS certificate verification"));
            continue;
        }

        let mut out = Map::new();
        let kind: &str;
        let mut default_alpn: Option<Vec<&str>> = None;
        match ptype.as_str() {
            "vless" => {
                let Some(uuid_s) = m.get("uuid").and_then(|u| Uuid::parse_str(u).ok()) else {
                    rejected.push(format!("{name}: invalid VLESS UUID"));
                    continue;
                };
                out.insert("type".to_string(), json!("vless"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("uuid".to_string(), json!(uuid_s.to_string()));
                if let Some(flow) = m.get("flow").filter(|s| !s.is_empty()) {
                    out.insert("flow".to_string(), json!(flow));
                }
                kind = "vless";
            }
            "trojan" => {
                let Some(pw) = m.get("password").filter(|s| !s.is_empty()) else {
                    rejected.push(format!("{name}: missing trojan password"));
                    continue;
                };
                out.insert("type".to_string(), json!("trojan"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("password".to_string(), json!(pw));
                kind = "trojan";
            }
            "hysteria2" => {
                let Some(pw) = m.get("password").filter(|s| !s.is_empty()) else {
                    rejected.push(format!("{name}: missing hysteria2 password"));
                    continue;
                };
                out.insert("type".to_string(), json!("hysteria2"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("password".to_string(), json!(pw));
                let obfs = m.get("obfs").map(String::as_str).unwrap_or("");
                let key = m.get("obfs-password").map(String::as_str).unwrap_or("");
                if !obfs.is_empty() || !key.is_empty() {
                    if !obfs.eq_ignore_ascii_case("salamander") || key.is_empty() {
                        rejected.push(format!("{name}: expected obfs=salamander and obfs-password"));
                        continue;
                    }
                    out.insert("obfs".into(), json!({"type": "salamander", "password": key}));
                }
                if let Some(ports) = m
                    .get("ports")
                    .or_else(|| m.get("mport"))
                    .and_then(|v| super::parse_hysteria2_ports(v))
                {
                    out.insert("server_ports".to_string(), json!(ports));
                }
                if let Some(hop) = m
                    .get("hop-interval")
                    .or_else(|| m.get("hop_interval"))
                    .and_then(|v| super::parse_hop_interval(v))
                {
                    out.insert("hop_interval".to_string(), json!(hop));
                }
                if let Some(up) = m
                    .get("up")
                    .or_else(|| m.get("up-speed"))
                    .and_then(|v| parse_mbps_u32(v))
                    .filter(|&v| v > 0)
                {
                    out.insert("up_mbps".to_string(), json!(up));
                }
                if let Some(down) = m
                    .get("down")
                    .or_else(|| m.get("down-speed"))
                    .and_then(|v| parse_mbps_u32(v))
                    .filter(|&v| v > 0)
                {
                    out.insert("down_mbps".to_string(), json!(down));
                }
                kind = "hysteria2";
            }
            "hysteria" => {
                out.insert("type".to_string(), json!("hysteria"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                if let Some(auth) = m
                    .get("auth-str")
                    .or_else(|| m.get("auth_str"))
                    .or_else(|| m.get("auth"))
                    .filter(|s| !s.is_empty())
                {
                    out.insert("auth_str".to_string(), json!(auth));
                }
                let up_mbps = m
                    .get("up")
                    .or_else(|| m.get("up-speed"))
                    .and_then(|s| parse_mbps_u32(s))
                    .unwrap_or(50);
                let down_mbps = m
                    .get("down")
                    .or_else(|| m.get("down-speed"))
                    .and_then(|s| parse_mbps_u32(s))
                    .unwrap_or(100);
                out.insert("up_mbps".to_string(), json!(up_mbps));
                out.insert("down_mbps".to_string(), json!(down_mbps));
                if let Some(obfs) = m
                    .get("obfs")
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                {
                    out.insert("obfs".to_string(), json!(obfs));
                }
                default_alpn = Some(vec!["h3"]);
                kind = "hysteria";
            }
            "tuic" => {
                let Some(uuid_s) = m.get("uuid").and_then(|u| Uuid::parse_str(u).ok()) else {
                    rejected.push(format!("{name}: invalid TUIC UUID"));
                    continue;
                };
                out.insert("type".to_string(), json!("tuic"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("uuid".to_string(), json!(uuid_s.to_string()));
                if let Some(pw) = m.get("password").filter(|s| !s.is_empty()) {
                    out.insert("password".to_string(), json!(pw));
                }
                let cc = m
                    .get("congestion-controller")
                    .or_else(|| m.get("congestion-control"))
                    .map(|s| s.to_ascii_lowercase())
                    .filter(|s| matches!(s.as_str(), "cubic" | "new_reno" | "bbr"))
                    .unwrap_or_else(|| "bbr".to_string());
                out.insert("congestion_control".to_string(), json!(cc));
                if let Some(mode) = m
                    .get("udp-relay-mode")
                    .map(|s| s.to_ascii_lowercase())
                    .filter(|s| matches!(s.as_str(), "native" | "quic"))
                {
                    out.insert("udp_relay_mode".to_string(), json!(mode));
                }
                if m.get("reduce-rtt").map(|v| is_insecure_flag(v)).unwrap_or(false) {
                    out.insert("zero_rtt_handshake".to_string(), json!(true));
                }
                default_alpn = Some(vec!["h3"]);
                kind = "tuic";
            }
            "anytls" => {
                let Some(pw) = m.get("password").filter(|s| !s.is_empty()) else {
                    rejected.push(format!("{name}: missing anytls password"));
                    continue;
                };
                out.insert("type".to_string(), json!("anytls"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("password".to_string(), json!(pw));
                kind = "anytls";
            }
            "wireguard" => {
                let (Some(priv_key), Some(pub_key)) = (
                    m.get("private-key").filter(|s| !s.is_empty()),
                    m.get("public-key").filter(|s| !s.is_empty()),
                ) else {
                    rejected.push(format!("{name}: missing wireguard private-key/public-key"));
                    continue;
                };
                if let Err(err) = validate_wg_key(priv_key, "clash.wireguard.private_key")
                    .and_then(|_| validate_wg_key(pub_key, "clash.wireguard.public_key"))
                {
                    rejected.push(format!("{name}: {err}"));
                    continue;
                }
                let mut addresses = Vec::new();
                if let Some(ip4) = m.get("ip").filter(|s| !s.is_empty()) {
                    match parse_ip_interface(ip4) {
                        Ok(a) => addresses.push(a),
                        Err(e) => {
                            rejected.push(format!("{name}: {e}"));
                            continue;
                        }
                    }
                }
                if let Some(ip6) = m.get("ipv6").filter(|s| !s.is_empty()) {
                    match parse_ip_interface(ip6) {
                        Ok(a) => addresses.push(a),
                        Err(e) => {
                            rejected.push(format!("{name}: {e}"));
                            continue;
                        }
                    }
                }
                if addresses.is_empty() {
                    addresses.push("10.0.0.2/32".to_string());
                }
                let mtu: u32 = m
                    .get("mtu")
                    .and_then(|s| s.parse().ok())
                    .filter(|&v| v > 0)
                    .unwrap_or(1408);
                let mut peer_obj = Map::new();
                peer_obj.insert("address".to_string(), json!(strip_ipv6_brackets(&server)));
                peer_obj.insert("port".to_string(), json!(port));
                peer_obj.insert("public_key".to_string(), json!(pub_key));
                peer_obj.insert("allowed_ips".to_string(), json!(["0.0.0.0/0", "::/0"]));
                if let Some(psk) = m.get("pre-shared-key").filter(|s| !s.is_empty()) {
                    if let Err(e) = validate_wg_key(psk, "clash.wireguard.pre_shared_key") {
                        rejected.push(format!("{name}: {e}"));
                        continue;
                    }
                    peer_obj.insert("pre_shared_key".to_string(), json!(psk));
                }
                if let Some(res_raw) = m.get("reserved").filter(|s| !s.is_empty()) {
                    if let Ok(bytes) = parse_reserved_bytes(res_raw) {
                        peer_obj.insert("reserved".to_string(), json!(bytes));
                    }
                }
                let endpoint = json!({
                    "type": "wireguard",
                    "tag": "vpn",
                    "system": false,
                    "address": addresses,
                    "private_key": priv_key,
                    "mtu": mtu,
                    "peers": [Value::Object(peer_obj)],
                });
                profiles.push(VpnProfileSecret {
                    id: Uuid::new_v4().simple().to_string(),
                    name: truncate_name(&name),
                    kind: "wireguard".to_string(),
                    outbound: None,
                    endpoint: Some(endpoint),
                    awg_config: None,
                    source_url: None,
                    source_group: None,
        awg_junk: None,
        dns_server: None,
        warp_routing: None,
                });
                continue;
            }
            "socks5" | "socks" | "socks4" | "socks4a" => {
                let version = match ptype.as_str() {
                    "socks4" => "4",
                    "socks4a" => "4a",
                    _ => "5",
                };
                out.insert("type".to_string(), json!("socks"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("version".to_string(), json!(version));
                if let Some(u_name) = m.get("username").filter(|s| !s.is_empty()) {
                    out.insert("username".to_string(), json!(u_name));
                }
                if let Some(pw) = m.get("password").filter(|s| !s.is_empty()) {
                    out.insert("password".to_string(), json!(pw));
                }
                kind = "socks";
            }
            "http" | "https" => {
                out.insert("type".to_string(), json!("http"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                if let Some(u_name) = m.get("username").filter(|s| !s.is_empty()) {
                    out.insert("username".to_string(), json!(u_name));
                }
                if let Some(pw) = m.get("password").filter(|s| !s.is_empty()) {
                    out.insert("password".to_string(), json!(pw));
                }
                kind = "http";
            }
            "ssh" => {
                if m.get("private-key-path")
                    .or_else(|| m.get("private_key_path"))
                    .map(|s| !s.is_empty())
                    .unwrap_or(false)
                {
                    rejected.push(format!(
                        "{name}: local file path private-key-path is not allowed"
                    ));
                    continue;
                }
                let Some(user) = m
                    .get("username")
                    .or_else(|| m.get("user"))
                    .filter(|s| !s.is_empty())
                else {
                    rejected.push(format!("{name}: missing ssh username"));
                    continue;
                };
                out.insert("type".to_string(), json!("ssh"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("user".to_string(), json!(user));
                if let Some(pw) = m.get("password").filter(|s| !s.is_empty()) {
                    out.insert("password".to_string(), json!(pw));
                }
                if let Some(pk) = m.get("private-key").filter(|s| !s.is_empty()) {
                    out.insert("private_key".to_string(), json!(pk));
                }
                kind = "ssh";
            }
            "ss" | "shadowsocks" => {
                let (Some(cipher), Some(pw)) = (
                    m.get("cipher").filter(|s| !s.is_empty()),
                    m.get("password").filter(|s| !s.is_empty()),
                ) else {
                    rejected.push(format!("{name}: missing shadowsocks cipher/password"));
                    continue;
                };
                out.insert("type".to_string(), json!("shadowsocks"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("method".to_string(), json!(cipher));
                out.insert("password".to_string(), json!(pw));
                if let Some(plugin_raw) = m.get("plugin").filter(|s| !s.is_empty()) {
                    let mut opts_parts = Vec::new();
                    if plugin_raw.eq_ignore_ascii_case("obfs")
                        || plugin_raw.eq_ignore_ascii_case("obfs-local")
                        || plugin_raw.eq_ignore_ascii_case("simple-obfs")
                    {
                        if let Some(mode) = m.get("plugin-opts.mode").filter(|s| !s.is_empty()) {
                            opts_parts.push(format!("obfs={mode}"));
                        }
                        if let Some(host) = m.get("plugin-opts.host").filter(|s| !s.is_empty()) {
                            opts_parts.push(format!("obfs-host={host}"));
                        }
                    } else if plugin_raw.eq_ignore_ascii_case("v2ray-plugin") {
                        if m.get("plugin-opts.tls")
                            .map(|v| is_insecure_flag(v))
                            .unwrap_or(false)
                        {
                            opts_parts.push("tls".to_string());
                        }
                        if m.get("plugin-opts.skip-cert-verify")
                            .map(|v| is_insecure_flag(v))
                            .unwrap_or(false)
                        {
                            opts_parts.push("skip-cert-verify=true".to_string());
                        }
                        if let Some(mode) = m.get("plugin-opts.mode").filter(|s| !s.is_empty()) {
                            opts_parts.push(format!("mode={mode}"));
                        }
                        if let Some(host) = m.get("plugin-opts.host").filter(|s| !s.is_empty()) {
                            opts_parts.push(format!("host={host}"));
                        }
                        if let Some(path) = m.get("plugin-opts.path").filter(|s| !s.is_empty()) {
                            opts_parts.push(format!("path={path}"));
                        }
                    }
                    let opts_joined = (!opts_parts.is_empty()).then(|| opts_parts.join(";"));
                    match validate_and_normalize_ss_plugin(plugin_raw, opts_joined.as_deref()) {
                        Ok((norm_plugin, norm_opts)) => {
                            out.insert("plugin".to_string(), json!(norm_plugin));
                            if let Some(o) = norm_opts {
                                out.insert("plugin_opts".to_string(), json!(o));
                            }
                        }
                        Err(e) => {
                            rejected.push(format!("{name}: {e}"));
                            continue;
                        }
                    }
                }
                kind = "shadowsocks";
            }
            "vmess" => {
                let Some(uuid_s) = m.get("uuid").and_then(|u| Uuid::parse_str(u).ok()) else {
                    rejected.push(format!("{name}: invalid VMess UUID"));
                    continue;
                };
                out.insert("type".to_string(), json!("vmess"));
                out.insert("server".to_string(), json!(server));
                out.insert("server_port".to_string(), json!(port));
                out.insert("uuid".to_string(), json!(uuid_s.to_string()));
                out.insert(
                    "security".to_string(),
                    json!(m.get("cipher").map(|s| s.as_str()).unwrap_or("auto")),
                );
                out.insert(
                    "alter_id".to_string(),
                    json!(m.get("alterid").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0)),
                );
                kind = "vmess";
            }
            other => {
                rejected.push(format!("{name}: unsupported Clash proxy type '{other}'"));
                continue;
            }
        }

        let has_reality = m.contains_key("reality-opts.public-key");
        let tls_allowed = !matches!(kind, "shadowsocks" | "socks" | "ssh");
        let tls_on = tls_allowed
            && (matches!(kind, "hysteria2" | "hysteria" | "tuic" | "anytls" | "trojan")
                || ptype == "https"
                || has_reality
                || m.get("tls").map(|v| is_insecure_flag(v)).unwrap_or(false));
        if tls_on {
            let sni = m
                .get("servername")
                .or_else(|| m.get("sni"))
                .filter(|s| !s.is_empty())
                .map(|s| s.as_str())
                .unwrap_or(&server);
            let mut tls_obj = Map::new();
            tls_obj.insert("enabled".to_string(), json!(true));
            tls_obj.insert("server_name".to_string(), json!(sni));
            if let Some(alpn_raw) = m.get("alpn").filter(|s| !s.is_empty()) {
                let items: Vec<String> = alpn_raw
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .split(',')
                    .map(unquote_yaml_val)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !items.is_empty() {
                    tls_obj.insert("alpn".to_string(), json!(items));
                }
            } else if let Some(alpn_items) = default_alpn {
                tls_obj.insert("alpn".to_string(), json!(alpn_items));
            }
            let out_kind_preview = out.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(fp) = m.get("client-fingerprint").filter(|s| !s.is_empty()) {
                if supports_utls_outbound_type(out_kind_preview) {
                    tls_obj.insert("utls".to_string(), json!({ "enabled": true, "fingerprint": fp }));
                }
            }
            if let Some(pbk) = m.get("reality-opts.public-key").filter(|s| !s.is_empty()) {
                let sid = m.get("reality-opts.short-id").map(|s| s.as_str()).unwrap_or("");
                tls_obj.insert(
                    "reality".to_string(),
                    json!({ "enabled": true, "public_key": pbk, "short_id": sid }),
                );
            }
            // Clash `fingerprint` / `pinsha256` hashes the full DER certificate, not SPKI,
            // so do not map it into sing-box `certificate_public_key_sha256`.
            out.insert("tls".to_string(), Value::Object(tls_obj));
        }

        if matches!(kind, "vless" | "vmess" | "trojan") {
            let mut q = HashMap::new();
            if let Some(net) = m.get("network") {
                q.insert("type".to_string(), net.to_ascii_lowercase());
            }
            if matches!(q.get("type").map(String::as_str), Some("xhttp" | "splithttp")) {
                rejected.push(format!("{name}: XHTTP requires Xray JSON or a share link"));
                continue;
            }
            if let Some(p) = m.get("ws-opts.path") {
                q.insert("path".to_string(), p.clone());
            }
            if let Some(h) = m.get("ws-opts.headers.host") {
                q.insert("host".to_string(), h.clone());
            }
            if let Some(sn) = m.get("grpc-opts.grpc-service-name") {
                q.insert("serviceName".to_string(), sn.clone());
            }
            if let Err(err) = apply_transport(&mut out, &q) {
                rejected.push(format!("{name}: {err}"));
                continue;
            }
        }

        profiles.push(VpnProfileSecret {
            id: Uuid::new_v4().simple().to_string(),
            name: truncate_name(&name),
            kind: kind.to_string(),
            outbound: Some(Value::Object(out)),
            endpoint: None,
            awg_config: None,
            source_url: None,
            source_group: None,
        awg_junk: None,
        dns_server: None,
        warp_routing: None,
        });
    }

    if profiles.is_empty() && rejected.is_empty() && !notices.is_empty() {
        return Err(ZhubError::validation("subscription", notices.join(" · ")));
    }

    Ok((profiles, rejected))
}

pub(super) fn is_provider_notice_stub(profile: &VpnProfileSecret) -> bool {
    let summary = profile.to_summary(None);
    summary.port == Some(1)
        || (summary.server == "127.0.0.1" && summary.port.unwrap_or(0) <= 10)
        || (summary.server == "0.0.0.0" && summary.port.unwrap_or(0) <= 10)
}

/// Local, secret-free validation result for the Studio. This is format
/// compatibility, not a component/connection health verdict. No registration,
/// subscriptions, routing changes or persistence are performed by this call.
#[derive(Debug, serde::Serialize)]
pub struct LocalProfilePreview {
    pub format: &'static str,
    pub engine: &'static str,
    pub combined_eligible: bool,
    pub address_count: usize,
    pub route_count: usize,
    pub default_ipv4: bool,
    pub default_ipv6: bool,
    pub dns_explicit: bool,
    pub mtu: Option<u64>,
}

pub fn preview_local_vpn_profile(text: &str) -> ZhubResult<LocalProfilePreview> {
    let invalid = || ZhubError::validation("profile_studio", "invalid or unsupported local configuration");
    // Never treat a link, document or subscription as a Studio profile.
    if text.len() > 64 * 1024 || !has_interface_header(text) {
        return Err(invalid());
    }
    let (profiles, rejected) = import_profiles_report(text, None).map_err(|error| {
        // Only use our own fixed diagnostics. Do not expose arbitrary parser
        // text, user-provided field values, or any secret configuration bytes.
        let reason = match &error {
            ZhubError::Validation { field, .. } => match field.as_str() {
                "wireguard.dns" => "explicit profile DNS cannot be preserved by this managed runtime",
                "wireguard.listen_port" => "fixed ListenPort cannot be preserved by this managed runtime",
                "wireguard.table" => "custom route tables cannot be preserved by this managed runtime",
                "wireguard.private_key" => "invalid private key",
                "wireguard.public_key" => "invalid public key",
                "wireguard.preshared_key" => "invalid preshared key",
                "wireguard.address" => "invalid interface address",
                "wireguard.allowed_ips" => "missing or invalid allowed IPs",
                _ => "invalid or unsupported local configuration",
            },
            ZhubError::Security(_) => "unsafe directive in local configuration",
            _ => "invalid or unsupported local configuration",
        };
        ZhubError::validation("profile_studio", reason)
    })?;
    if profiles.len() != 1 || !rejected.is_empty() {
        return Err(invalid());
    }
    let profile = &profiles[0];
    let (format, engine, combined_eligible, addresses, allowed, dns_explicit, mtu) =
        if profile.kind == "wireguard" {
            let ep = profile.endpoint.as_ref().ok_or_else(invalid)?;
            let addresses = ep.get("address").and_then(Value::as_array).ok_or_else(invalid)?;
            let allowed = ep.get("peers").and_then(Value::as_array)
                .and_then(|peers| peers.first())
                .and_then(|peer| peer.get("allowed_ips")).and_then(Value::as_array).ok_or_else(invalid)?;
            let addresses: Vec<IpNet> = addresses.iter().filter_map(|value|
                value.as_str().and_then(|value| value.parse::<IpNet>().ok())).collect();
            let allowed: Vec<IpNet> = allowed.iter().filter_map(|value|
                value.as_str().and_then(|value| value.parse::<IpNet>().ok())).collect();
            ("wireguard", "sing-box", true, addresses, allowed, false,
             ep.get("mtu").and_then(Value::as_u64))
        } else if profile.kind == "amneziawg" {
            let canonical = profile.awg_config.as_deref().ok_or_else(invalid)?;
            // Read only standard network metadata from the canonical parser
            // result; never return a config string or extended options.
            let field = |name: &str| canonical.lines().find_map(|line| {
                let (key, value) = line.split_once('=')?;
                key.trim().eq_ignore_ascii_case(name).then_some(value.trim())
            });
            let networks = |name: &str| field(name).into_iter()
                .flat_map(|value| value.split(','))
                .filter_map(native_route_or_host).collect::<Vec<_>>();
            let eligible = profile.to_summary(None).native_only == Some(false);
            ("amneziawg", if eligible { "sing-box" } else { "AmneziaWG" }, eligible,
             networks("Address"), networks("AllowedIPs"),
             field("DNS").is_some_and(|value| !value.is_empty()),
             field("MTU").and_then(|value| value.parse::<u64>().ok()))
        } else {
            return Err(invalid());
        };
    if addresses.is_empty() || allowed.is_empty() {
        return Err(invalid());
    }
    Ok(LocalProfilePreview {
        format,
        engine,
        combined_eligible,
        address_count: addresses.len(),
        route_count: allowed.len(),
        default_ipv4: allowed.iter().any(|net| net.addr().is_ipv4() && net.prefix_len() == 0),
        default_ipv6: allowed.iter().any(|net| net.addr().is_ipv6() && net.prefix_len() == 0),
        dns_explicit,
        mtu,
    })
}

pub fn import_profiles_report(
    text: &str,
    default_name: Option<&str>,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>)> {
    check_import_text_size(text)?;
    let trimmed = text.trim();
    let name = default_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("VPN");

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("happ://crypt") {
        return Err(happ_crypt_error());
    }
    if lower.starts_with("<!doctype") || lower.starts_with("<html") {
        return Err(ZhubError::validation(
            "import",
            "Сервер вернул HTML-страницу вместо подписки (это веб-страница настройки, а не прямая ссылка подписки). Откройте её в браузере и скопируйте прямую ссылку подписки или vless:// ключ.",
        ));
    }

    // AmneziaVPN vpn://... container(s)
    if lower.starts_with("vpn://") && !trimmed.contains('\n') {
        return parse_amnezia_vpn_uri(trimmed, name);
    }

    if has_interface_header(trimmed) {
        let prof = if has_amneziawg_keys(trimmed) {
            parse_amneziawg(trimmed, name)?
        } else {
            parse_wireguard(trimmed, name)?
        };
        return Ok((vec![prof], Vec::new()));
    }

    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return parse_json_subscription(trimmed, name);
    }

    if trimmed.lines().any(|l| l.trim() == "proxies:") {
        return parse_clash_yaml_proxies(trimmed);
    }

    let content = if starts_with_node_link(trimmed) {
        trimmed.to_string()
    } else {
        decode64(trimmed).map_err(|_| {
            ZhubError::validation(
                "import",
                "Неподдерживаемый формат. Поддерживаются: HTTPS-подписки, deeplink (happ://add, v2raytun, hiddify, clash, sub://), vless/vmess/trojan/ss/hy2/hysteria/tuic/anytls/wg/awg/socks/http/ssh, AmneziaVPN (vpn://), WireGuard/AWG (.conf), Clash YAML и Xray/sing-box JSON",
            )
        })?
    };

    let content = content.strip_prefix('\u{feff}').unwrap_or(&content);
    // A native INI begins with [Interface], which is not a JSON array.
    // Preserve the same format precedence as the unwrapped import path.
    if has_interface_header(content) {
        let prof = if has_amneziawg_keys(content) {
            parse_amneziawg(content, name)?
        } else {
            parse_wireguard(content, name)?
        };
        return Ok((vec![prof], Vec::new()));
    }

    if content.trim_start().starts_with('{') || content.trim_start().starts_with('[') {
        return parse_json_subscription(content.trim(), name);
    }
    if content.lines().any(|l| l.trim() == "proxies:") {
        return parse_clash_yaml_proxies(content);
    }
    let lines: Vec<&str> = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .take(MAX_PROFILES + 1)
        .collect();
    check_document_count(lines.len())?;
    if lines.is_empty() {
        return Err(ZhubError::validation(
            "import",
            format!("expected between 1 and {MAX_PROFILES} profiles"),
        ));
    }

    let mut profiles = Vec::new();
    let mut rejected = Vec::new();
    let mut notices = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if line.to_ascii_lowercase().starts_with("vpn://") {
            match parse_amnezia_vpn_uri(line, name) {
                Ok((mut ps, mut rj)) => {
                    check_document_count(profiles.len() + rejected.len() + ps.len() + rj.len())?;
                    profiles.append(&mut ps);
                    rejected.append(&mut rj);
                }
                Err(err) if is_document_count_error(&err) => return Err(err),
                Err(err) => rejected.push(format!("line {}: {err}", idx + 1)),
            }
            check_document_count(profiles.len() + rejected.len())?;
            continue;
        }
        match parse_link(line) {
            Ok(profile) => {
                if is_provider_notice_stub(&profile) {
                    if !profile.name.trim().is_empty() {
                        notices.push(profile.name.trim().to_string());
                    }
                } else {
                    profiles.push(profile);
                }
            }
            Err(err) => rejected.push(format!("line {}: {err}", idx + 1)),
        }
        check_document_count(profiles.len() + rejected.len())?;
    }
    if profiles.is_empty() && rejected.is_empty() {
        if !notices.is_empty() {
            return Err(ZhubError::validation("subscription", notices.join(" · ")));
        }
        return Err(ZhubError::validation(
            "import",
            "Подписка вернула пустой список серверов (0 профилей) — возможно, превышен лимит устройств (HWID) в кабинете провайдера или подписка неактивна.",
        ));
    }

    Ok((profiles, rejected))
}

pub(super) fn decode_profile_title_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let decoded = if trimmed.len() >= 7
        && trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"base64:")
    {
        decode64(&trimmed[7..]).ok()?
    } else if trimmed.contains('%') {
        percent_decode(trimmed)
    } else {
        trimmed.to_string()
    };
    let clean = decoded.trim();
    if clean.is_empty() {
        None
    } else {
        Some(truncate_name(clean))
    }
}

pub(super) fn extract_profile_title_from_lines(text: &str) -> Option<String> {
    for raw_line in text.lines().take(40) {
        let line = raw_line.trim();
        let lower = line.to_ascii_lowercase();
        let rest = if lower.starts_with("#profile-title:") {
            Some(&line["#profile-title:".len()..])
        } else if lower.starts_with("//profile-title:") {
            Some(&line["//profile-title:".len()..])
        } else {
            None
        };
        if let Some(val) = rest {
            if let Some(title) = decode_profile_title_value(val) {
                return Some(title);
            }
        }
    }
    None
}

pub(super) fn extract_body_profile_title(body: &str) -> Option<String> {
    if let Some(t) = extract_profile_title_from_lines(body) {
        return Some(t);
    }
    let trimmed = body.trim();
    if !trimmed.is_empty()
        && !trimmed.starts_with('{')
        && !trimmed.starts_with('[')
        && !has_interface_header(trimmed)
        && !starts_with_node_link(trimmed)
    {
        if let Ok(decoded) = decode64(trimmed) {
            return extract_profile_title_from_lines(&decoded);
        }
    }
    None
}

pub fn parse_subscription_userinfo(
    raw: &str,
) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
    let mut upload = None;
    let mut download = None;
    let mut total = None;
    let mut expire = None;
    for part in raw.split(';') {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let Ok(value) = value.trim().parse::<u64>() else {
            continue;
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "upload" => upload = Some(value),
            "download" => download = Some(value),
            "total" => total = (value > 0).then_some(value),
            "expire" => {
                expire = Some(if value > 100_000_000_000 {
                    value / 1000
                } else {
                    value
                })
            }
            _ => {}
        }
    }
    (upload, download, total, expire)
}

pub(super) fn subscription_meta_from_headers(
    subscription_id: String,
    userinfo: Option<&str>,
    update_interval_hours: Option<&str>,
) -> SubscriptionMeta {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let (upload, download, total, expire) = userinfo
        .map(parse_subscription_userinfo)
        .unwrap_or((None, None, None, None));
    let interval_secs = update_interval_hours
        .and_then(|raw| raw.trim().parse::<f64>().ok())
        .filter(|hours| hours.is_finite() && *hours > 0.0)
        .map(|hours| (hours * 3600.0) as u64)
        .unwrap_or(24 * 60 * 60)
        .clamp(60 * 60, 7 * 24 * 60 * 60);
    SubscriptionMeta {
        subscription_id,
        upload,
        download,
        total,
        expire,
        updated_at: now,
        next_refresh_at: Some(now.saturating_add(interval_secs)),
        retry_count: 0,
        last_error: String::new(),
    }
}

pub(super) fn subscription_http_error(phase: &'static str, error: reqwest::Error) -> ZhubError {
    // reqwest's Display can include credentials in a full subscription URL.
    // Report only a category and the numeric HTTP status, never the source text.
    let reason = if let Some(status) = error.status() {
        format!("HTTP {}", status.as_u16())
    } else if error.is_timeout() {
        "timed out".into()
    } else if error.is_redirect() {
        "redirect rejected".into()
    } else if error.is_connect() {
        "connection failed".into()
    } else if error.is_body() || error.is_decode() {
        "could not read response body".into()
    } else if error.is_builder() {
        "invalid request configuration".into()
    } else {
        "transport error".into()
    };
    ZhubError::Network(format!("{phase}: {reason}"))
}

pub(super) fn subscription_issue_label(source: &str, position: usize) -> String {
    // Only network URLs have a meaningful hostname here. The authority of an
    // opaque deep link can be an encoded bearer URL, not a human-readable host.
    let host = Url::parse(source.trim()).ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .and_then(|url| url.host_str().map(str::to_owned));
    match host {
        Some(host) => format!("subscription {position} ({host})"),
        None => format!("subscription {position}"),
    }
}

#[cfg(test)]
#[test]
pub(super) fn subscription_http_failure_does_not_expose_request_url() {
    let source = Url::parse("https://example.test/path/private-fixture-token?q=private-fixture-token").unwrap();
    // A local HTTP response supplies a real reqwest error without creating a
    // client, opening a socket or relying on a TLS provider during this test.
    let response: reqwest::Response = http::Response::builder().status(503).body("").unwrap().into();
    let error = response.error_for_status().unwrap_err().with_url(source);
    let shown = subscription_http_error("subscription request failed", error).to_string();
    assert!(shown.contains("subscription request failed") && shown.contains("503"));
    assert!(!shown.contains("private-fixture-token") && !shown.contains("https://"));
}

pub async fn fetch_subscription_with_meta(
    url: &str,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>, SubscriptionMeta)> {
    fetch_subscription_with_meta_as(url, None).await
}

fn subscription_same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str().map(|h| h.to_ascii_lowercase())
            == b.host_str().map(|h| h.to_ascii_lowercase())
        && a.port_or_known_default() == b.port_or_known_default()
}

fn is_allowed_local_sub_proxy_url(parsed: &Url, allowed_local_port: Option<u16>) -> bool {
    let Some(expected_port) = allowed_local_port else {
        return false;
    };
    parsed.scheme() == "http"
        && matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
        && parsed.port_or_known_default() == Some(expected_port)
        && parsed.path().starts_with("/sub/")
}

async fn validate_subscription_url(
    parsed: &Url,
    allowed_local_port: Option<u16>,
) -> ZhubResult<()> {
    let is_local_http = is_allowed_local_sub_proxy_url(parsed, allowed_local_port);
    if (parsed.scheme() != "https" && !is_local_http) || parsed.host_str().is_none() {
        return Err(ZhubError::Security(
            "subscription URL must use HTTPS".to_string(),
        ));
    }
    if !is_local_http {
        crate::sub_proxy::validate_upstream_url_host_pub(parsed)
            .map_err(ZhubError::Security)?;
        let host = parsed.host_str().unwrap_or("");
        let port = parsed.port_or_known_default().unwrap_or(443);
        let addrs = tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| ZhubError::Network(format!("failed to resolve subscription host: {e}")))?;
        for addr in addrs {
            if crate::sub_proxy::is_disallowed_upstream_ip_pub(addr.ip()) {
                return Err(ZhubError::Security(
                    "subscription host resolved to a private or loopback IP".to_string(),
                ));
            }
        }
    }
    Ok(())
}

pub async fn fetch_subscription_with_meta_as(
    url: &str,
    identity: Option<&crate::sub_proxy::DeviceIdentity>,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>, SubscriptionMeta)> {
    fetch_subscription_with_meta_scoped(url, identity, None).await
}

fn shared_safe_subscription_client() -> ZhubResult<&'static reqwest::Client> {
    static CLIENT: std::sync::OnceLock<Result<reqwest::Client, String>> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            crate::init_crypto_provider();
            reqwest::Client::builder()
                .timeout(Duration::from_secs(SUBSCRIPTION_TIMEOUT_SECS))
                .redirect(Policy::none())
                .dns_resolver(std::sync::Arc::new(crate::sub_proxy::SafeUpstreamResolver))
                .build()
                .map_err(|e| format!("failed to create HTTP client: {e}"))
        })
        .as_ref()
        .map_err(|msg| ZhubError::Network(msg.clone()))
}

fn shared_local_subscription_client() -> ZhubResult<&'static reqwest::Client> {
    static CLIENT: std::sync::OnceLock<Result<reqwest::Client, String>> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            crate::init_crypto_provider();
            reqwest::Client::builder()
                .timeout(Duration::from_secs(SUBSCRIPTION_TIMEOUT_SECS))
                .redirect(Policy::none())
                .build()
                .map_err(|e| format!("failed to create HTTP client: {e}"))
        })
        .as_ref()
        .map_err(|msg| ZhubError::Network(msg.clone()))
}

pub(crate) async fn fetch_subscription_with_meta_scoped(
    url: &str,
    identity: Option<&crate::sub_proxy::DeviceIdentity>,
    allowed_local_port: Option<u16>,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>, SubscriptionMeta)> {
    crate::init_crypto_provider();

    let unwrapped = unwrap_subscription_url(url)?;
    let parsed = Url::parse(&unwrapped)
        .map_err(|e| ZhubError::validation("url", format!("invalid subscription URL: {e}")))?;
    let is_local_http = is_allowed_local_sub_proxy_url(&parsed, allowed_local_port);
    validate_subscription_url(&parsed, allowed_local_port).await?;

    let safe_client = shared_safe_subscription_client()?;
    let local_client = if is_local_http {
        Some(shared_local_subscription_client()?)
    } else {
        None
    };

    let initial_url = parsed.clone();
    let mut current_url = parsed.clone();
    let mut send_custom_headers = true;
    let mut resp = None;

    for hop in 0..=MAX_REDIRECTS {
        let active_client = if hop == 0 {
            local_client.unwrap_or(safe_client)
        } else {
            safe_client
        };
        let mut req = active_client.get(current_url.clone()).header("Accept", "*/*");
        if send_custom_headers {
            if let Some(id) = identity {
                if !id.user_agent.trim().is_empty() {
                    req = req.header("User-Agent", id.user_agent.trim());
                }
                if !id.hwid.trim().is_empty() {
                    req = req.header("x-hwid", id.hwid.trim());
                }
                if !id.device_os.trim().is_empty() {
                    req = req.header("x-device-os", id.device_os.trim());
                }
                if !id.ver_os.trim().is_empty() {
                    req = req.header("x-ver-os", id.ver_os.trim());
                }
                if !id.device_model.trim().is_empty() {
                    req = req.header("x-device-model", id.device_model.trim());
                }
                for (k, v) in &id.extra_headers {
                    let key = k.trim();
                    let val = v.trim();
                    if is_allowed_subscription_extra_header(key, val) {
                        req = req.header(key, val);
                    }
                }
            } else {
                let hwid = deterministic_device_hwid();
                let (ua, dev_os) = if cfg!(windows) {
                    ("Happ/4.6.0/windows", "Windows")
                } else {
                    ("Happ/4.6.0/linux", "Linux")
                };
                req = req
                    .header("User-Agent", ua)
                    .header("x-hwid", &hwid)
                    .header("x-device-os", dev_os)
                    .header("x-ver-os", "11")
                    .header("x-device-model", "PC");
            }
        }

        let r = req
            .send()
            .await
            .map_err(|e| subscription_http_error("subscription request failed", e))?;

        if r.status().is_redirection() {
            if hop == MAX_REDIRECTS {
                return Err(ZhubError::Network("too many redirects (max 5)".to_string()));
            }
            let Some(loc) = r.headers().get(reqwest::header::LOCATION) else {
                resp = Some(r);
                break;
            };
            let loc_str = loc
                .to_str()
                .map_err(|_| ZhubError::Security("invalid redirect Location header".to_string()))?;
            let next_url = current_url
                .join(loc_str)
                .map_err(|e| ZhubError::Network(format!("invalid redirect URL: {e}")))?;
            validate_subscription_url(&next_url, None).await?;
            if !subscription_same_origin(&initial_url, &next_url) {
                send_custom_headers = false;
            }
            current_url = next_url;
            continue;
        }

        resp = Some(r);
        break;
    }

    let resp = resp.ok_or_else(|| ZhubError::Network("subscription request returned no response".to_string()))?;

    if !resp.status().is_success() {
        return Err(ZhubError::Network(format!(
            "subscription server returned HTTP {}",
            resp.status()
        )));
    }
    if let Some(len) = resp.content_length() {
        if len > MAX_SUBSCRIPTION_BYTES as u64 {
            return Err(ZhubError::Network(
                format!(
                    "subscription response exceeds {} MiB limit",
                    MAX_SUBSCRIPTION_BYTES / (1024 * 1024)
                ),
            ));
        }
    }

    // Read raw header bytes so UTF-8 Cyrillic / emoji Profile-Title headers work cleanly.
    let header_title = resp
        .headers()
        .get("profile-title")
        .and_then(|v| {
            let raw = String::from_utf8_lossy(v.as_bytes());
            decode_profile_title_value(&raw)
        });
    let subscription_userinfo = resp
        .headers()
        .get("subscription-userinfo")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let profile_update_interval = resp
        .headers()
        .get("profile-update-interval")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);

    let mut body = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes =
            chunk.map_err(|e| subscription_http_error("failed reading subscription", e))?;
        if body.len().saturating_add(bytes.len()) > MAX_SUBSCRIPTION_BYTES {
            return Err(ZhubError::Network(
                format!(
                    "subscription response exceeds {} MiB limit",
                    MAX_SUBSCRIPTION_BYTES / (1024 * 1024)
                ),
            ));
        }
        body.extend_from_slice(&bytes);
    }

    let text = String::from_utf8(body)
        .map_err(|_| ZhubError::Network("subscription response is not valid UTF-8".to_string()))?;

    let group_title = header_title
        .or_else(|| extract_body_profile_title(&text))
        .or_else(|| parsed.host_str().map(str::to_string))
        .unwrap_or_else(|| "Subscription".to_string());

    let (mut profiles, rejected) = import_profiles_report(&text, Some(&group_title))?;
    for p in &mut profiles {
        p.source_url = Some(unwrapped.clone());
        p.source_group = Some(group_title.clone());
    }
    let meta = subscription_meta_from_headers(
        subscription_id_for_url(&unwrapped),
        subscription_userinfo.as_deref(),
        profile_update_interval.as_deref(),
    );
    Ok((profiles, rejected, meta))
}

pub async fn fetch_subscription(url: &str) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>)> {
    let (profiles, rejected, _meta) = fetch_subscription_with_meta(url).await?;
    Ok((profiles, rejected))
}

const MAX_SMART_SUBSCRIPTIONS: usize = 20;

/// Unified smart importer accepting configs (`.conf`, JSON, Clash YAML, `vpn://`),
/// HTTPS subscription URLs, client deeplinks (`happ://add/...`, `v2raytun://...`, `hiddify://...`,
/// `clash://...`, `sub://...`), direct proxy/VPN URIs, base64 bundles, or mixed multi-line input.
pub async fn import_smart_with_meta(
    text: &str,
    default_name: Option<&str>,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>, Vec<SubscriptionMeta>)> {
    import_smart_with_meta_as(text, default_name, None).await
}

pub async fn import_smart_with_meta_as(
    text: &str,
    default_name: Option<&str>,
    identity: Option<&crate::sub_proxy::DeviceIdentity>,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>, Vec<SubscriptionMeta>)> {
    import_smart_with_meta_scoped(text, default_name, identity, None).await
}

pub(crate) async fn import_smart_with_meta_scoped(
    text: &str,
    default_name: Option<&str>,
    identity: Option<&crate::sub_proxy::DeviceIdentity>,
    allowed_local_port: Option<u16>,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>, Vec<SubscriptionMeta>)> {
    check_import_text_size(text)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ZhubError::validation("import", "input is empty"));
    }

    let default_group = default_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(truncate_name);

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("<!doctype") || lower.starts_with("<html") {
        let (profiles, rejected) = import_profiles_report(trimmed, default_group.as_deref())?;
        return Ok((profiles, rejected, Vec::new()));
    }

    // Config / container formats handled directly by `import_profiles_report`.
    let non_comment_lines: Vec<&str> = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    let is_single_vpn_container = non_comment_lines.len() == 1
        && non_comment_lines[0]
            .to_ascii_lowercase()
            .starts_with("vpn://");

    if has_interface_header(trimmed)
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
        || trimmed.lines().any(|l| l.trim() == "proxies:")
        || is_single_vpn_container
    {
        let (mut profiles, rejected) = import_profiles_report(trimmed, default_group.as_deref())?;
        if let Some(ref grp) = default_group {
            for p in &mut profiles {
                if p.source_group.is_none() {
                    p.source_group = Some(grp.clone());
                }
            }
        }
        return Ok((profiles, rejected, Vec::new()));
    }

    let body_title = extract_profile_title_from_lines(trimmed);

    let mut sub_urls: Vec<String> = Vec::new();
    let mut sub_seen: HashSet<String> = HashSet::new();
    let mut direct_lines: Vec<&str> = Vec::new();
    let mut crypt_lines: Vec<&str> = Vec::new();
    let mut other_lines: Vec<&str> = Vec::new();

    for line in &non_comment_lines {
        let l_lower = line.to_ascii_lowercase();
        if l_lower.starts_with("happ://crypt") {
            crypt_lines.push(line);
        } else if is_subscription_deeplink(line)
            || ((l_lower.starts_with("https://") || l_lower.starts_with("http://"))
                && !is_http_proxy_uri(line))
        {
            if sub_seen.insert((*line).to_string()) {
                sub_urls.push((*line).to_string());
            }
        } else if SCHEME_START_RE.is_match(line) || is_http_proxy_uri(line) {
            direct_lines.push(line);
        } else {
            other_lines.push(line);
        }
    }

    // Pure raw base64 bundle (or unrecognized single/multi-line payload)
    if sub_urls.is_empty() && direct_lines.is_empty() && crypt_lines.is_empty() {
        let effective_group = default_group
            .clone()
            .or_else(|| extract_body_profile_title(trimmed));
        let (mut profiles, rejected) =
            import_profiles_report(trimmed, effective_group.as_deref())?;
        if let Some(ref grp) = effective_group {
            for p in &mut profiles {
                if p.source_group.is_none() {
                    p.source_group = Some(grp.clone());
                }
            }
        }
        return Ok((profiles, rejected, Vec::new()));
    }

    // Only happ://crypt* links provided -> surface clean honest error directly
    if sub_urls.is_empty() && direct_lines.is_empty() && other_lines.is_empty() && !crypt_lines.is_empty() {
        return Err(happ_crypt_error());
    }

    let mut all_profiles: Vec<VpnProfileSecret> = Vec::new();
    let mut all_rejected: Vec<String> = Vec::new();
    let mut all_metas: Vec<SubscriptionMeta> = Vec::new();

    // 1. Fetch all subscription URLs concurrently
    if !sub_urls.is_empty() {
        let single_sub_only = sub_urls.len() == 1
            && direct_lines.is_empty()
            && other_lines.is_empty()
            && crypt_lines.is_empty();

        if sub_urls.len() > MAX_SMART_SUBSCRIPTIONS {
            for (offset, extra) in sub_urls.drain(MAX_SMART_SUBSCRIPTIONS..).enumerate() {
                let label = subscription_issue_label(&extra, MAX_SMART_SUBSCRIPTIONS + offset + 1);
                all_rejected.push(format!(
                    "{label}: skipped (max {MAX_SMART_SUBSCRIPTIONS} subscriptions per import)"
                ));
            }
        }

        let single_sub = sub_urls.len() == 1;
        let futures = sub_urls
            .iter()
            .map(|u| fetch_subscription_with_meta_scoped(u, identity, allowed_local_port));
        let results = futures_util::future::join_all(futures).await;

        for (index, (url, res)) in sub_urls.into_iter().zip(results).enumerate() {
            match res {
                Ok((mut ps, mut rj, meta)) => {
                    all_metas.push(meta);
                    if single_sub {
                        if let Some(ref custom_grp) = default_group {
                            for p in &mut ps {
                                p.source_group = Some(custom_grp.clone());
                            }
                        }
                    }
                    all_profiles.append(&mut ps);
                    all_rejected.append(&mut rj);
                }
                Err(err) => {
                    if single_sub_only {
                        return Err(err);
                    }
                    let label = subscription_issue_label(&url, index + 1);
                    all_rejected.push(format!("{label}: {err}"));
                }
            }
        }
    }

    // 2. Parse all direct node links together
    if !direct_lines.is_empty() {
        let joined = direct_lines.join("\n");
        let direct_group = default_group.clone().or_else(|| body_title.clone());
        match import_profiles_report(&joined, direct_group.as_deref()) {
            Ok((mut ps, mut rj)) => {
                if let Some(ref grp) = direct_group {
                    for p in &mut ps {
                        if p.source_group.is_none() {
                            p.source_group = Some(grp.clone());
                        }
                    }
                }
                all_profiles.append(&mut ps);
                all_rejected.append(&mut rj);
            }
            Err(err) => {
                if all_profiles.is_empty()
                    && all_rejected.is_empty()
                    && other_lines.is_empty()
                    && crypt_lines.is_empty()
                {
                    return Err(err);
                }
                all_rejected.push(err.to_string());
            }
        }
    }

    // 3. Handle any remaining lines (e.g. inline base64 bundle mixed with URLs/links)
    for other in other_lines {
        match import_profiles_report(other, default_group.as_deref()) {
            Ok((mut ps, mut rj)) => {
                let grp = default_group.clone().or_else(|| extract_body_profile_title(other));
                if let Some(ref g) = grp {
                    for p in &mut ps {
                        if p.source_group.is_none() {
                            p.source_group = Some(g.clone());
                        }
                    }
                }
                all_profiles.append(&mut ps);
                all_rejected.append(&mut rj);
            }
            Err(err) => {
                all_rejected.push(format!("line: {err}"));
            }
        }
    }

    // 4. Record happ://crypt* lines cleanly in rejected
    for _ in crypt_lines {
        all_rejected.push(happ_crypt_error().to_string());
    }

    if all_profiles.is_empty() && all_rejected.is_empty() {
        return Err(ZhubError::validation(
            "import",
            "Не найдено поддерживаемых VPN-профилей",
        ));
    }

    Ok((all_profiles, all_rejected, all_metas))
}

pub async fn import_smart(
    text: &str,
    default_name: Option<&str>,
) -> ZhubResult<(Vec<VpnProfileSecret>, Vec<String>)> {
    let (profiles, rejected, _metas) = import_smart_with_meta(text, default_name).await?;
    Ok((profiles, rejected))
}


pub(super) fn is_allowed_subscription_extra_header(key: &str, val: &str) -> bool {
    const FORBIDDEN_EXTRA_HEADERS: &[&str] = &[
        "host",
        "authorization",
        "cookie",
        "proxy-authorization",
        "user-agent",
        "accept",
        "x-hwid",
        "x-device-os",
        "x-ver-os",
        "x-device-model",
    ];
    !key.is_empty()
        && !val.is_empty()
        && !key.chars().any(|c| c == '\r' || c == '\n' || c == '\0')
        && !val.chars().any(|c| c == '\r' || c == '\n' || c == '\0')
        && !FORBIDDEN_EXTRA_HEADERS
            .iter()
            .any(|forbidden| key.eq_ignore_ascii_case(forbidden))
}

#[cfg(test)]
mod audit_regression_tests {
    use super::*;

    #[test]
    fn singbox_json_rejects_mixed_case_insecure_tls_and_ss_plugin_opts() {
        let vless_mixed_tls = serde_json::json!({
            "type": "vless",
            "server": "vpn.example.com",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "TLS": { "enabled": true, "Insecure": true }
        });
        assert!(convert_singbox_outbound(vless_mixed_tls.as_object().unwrap(), "test").is_err());

        let ss_mixed_plugin = serde_json::json!({
            "type": "shadowsocks",
            "server": "vpn.example.com",
            "server_port": 443,
            "method": "aes-256-gcm",
            "password": "secret",
            "Plugin": "v2ray-plugin",
            "Plugin_Opts": "tls;skip-cert-verify=true"
        });
        assert!(convert_singbox_outbound(ss_mixed_plugin.as_object().unwrap(), "ss").is_err());
    }

    #[test]
    fn clash_yaml_hysteria2_preserves_salamander() {
        let yaml = "proxies:\n  - name: test\n    type: hysteria2\n    server: hy.example.org\n    port: 443\n    password: auth\n    obfs: salamander\n    obfs-password: secret\n";
        let (profiles, rejected) = parse_clash_yaml_proxies(yaml).unwrap();
        assert!(rejected.is_empty());
        let outbound = profiles[0].outbound.as_ref().unwrap();
        assert_eq!(outbound["obfs"]["type"], "salamander");
        assert_eq!(outbound["obfs"]["password"], "secret");
        assert_eq!(outbound["password"], "auth");
        let incomplete = yaml.replace("    obfs-password: secret\n", "");
        let (profiles, rejected) = parse_clash_yaml_proxies(&incomplete).unwrap();
        assert!(profiles.is_empty());
        assert_eq!(rejected.len(), 1);
    }

    #[test]
    fn clash_yaml_preserves_ws_headers_host_and_zero_indent_proxies() {
        let yaml = "\
proxies:
- name: WS-CDN
  type: vless
  server: 1.2.3.4
  port: 443
  uuid: 11111111-2222-3333-4444-555555555555
  tls: true
  network: ws
  ws-opts:
    path: /ws
    headers:
      Host: cdn.example.com
";
        let (profiles, rejected) = parse_clash_yaml_proxies(yaml).expect("valid clash yaml");
        assert!(rejected.is_empty(), "unexpected rejections: {rejected:?}");
        assert_eq!(profiles.len(), 1);
        let ob = profiles[0].outbound.as_ref().expect("outbound");
        assert_eq!(ob["transport"]["path"], "/ws");
        assert_eq!(ob["transport"]["headers"]["Host"], "cdn.example.com");
    }

    #[test]
    fn amneziawg_uri_rejects_newline_ini_injection() {
        let uri = "awg://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@1.2.3.4:51820?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=&allowedips=10.0.0.0/8&keepalive=25%0AAllowedIPs=0.0.0.0/0";
        assert!(super::parse_link(uri).is_err());
    }

    #[test]
    fn singbox_json_whitespace_tag_falls_back_to_server() {
        let vless = serde_json::json!({
            "type": "vless",
            "tag": "   ",
            "server": "vpn.example.com",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": { "enabled": true, "server_name": "vpn.example.com" }
        });
        let profile = convert_singbox_outbound(vless.as_object().unwrap(), "   ")
            .unwrap()
            .expect("profile");
        assert_eq!(profile.name, "vpn.example.com");
    }

    #[test]
    fn clash_yaml_preserves_fields_after_nested_list() {
        let yaml = "\
proxies:
  - name: Nested-List-Node
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    alpn:
      - h2
      - http/1.1
    servername: sni.example.com
";
        let (profiles, rejected) = parse_clash_yaml_proxies(yaml).expect("valid clash yaml");
        assert!(rejected.is_empty(), "unexpected rejections: {rejected:?}");
        assert_eq!(profiles.len(), 1);
        let ob = profiles[0].outbound.as_ref().expect("outbound");
        assert_eq!(ob["tls"]["server_name"], "sni.example.com");
    }

    #[test]
    fn hysteria2_links_clash_and_xray_preserve_ports_salamander_and_reject_xicmp() {
        let pin_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let hy2_uri = format!(
            "hy2://pass123@hy.example.com:443?sni=cdn.example.com&mport=20000-30000,40000&hop_interval=30&upmbps=50&downmbps=100&obfs=salamander&obfs-password=obfpw&pinSHA256={pin_hex}#PL"
        );
        let p = super::parse_link(&hy2_uri).expect("hy2 link");
        let ob = p.outbound.as_ref().expect("outbound");
        assert_eq!(ob["server_ports"], json!(["20000:30000", "40000:40000"]));
        assert_eq!(ob["hop_interval"], "30s");
        assert_eq!(ob["up_mbps"], 50);
        assert_eq!(ob["down_mbps"], 100);
        assert_eq!(ob["obfs"]["type"], "salamander");
        assert_eq!(ob["obfs"]["password"], "obfpw");
        // Leaf-cert pinSHA256 must NOT be placed into SPKI-only certificate_public_key_sha256.
        assert!(ob["tls"].get("certificate_public_key_sha256").is_none());

        // Clash YAML hysteria2 preserves ports, hop-interval, up/down without corrupting TLS pin
        let yaml = format!(
            "proxies:\n  - name: PL-Hy2\n    type: hysteria2\n    server: hy.example.com\n    port: 443\n    ports: 20000-30000\n    hop-interval: 45\n    up: 80 Mbps\n    down: 200 Mbps\n    password: auth\n    obfs: salamander\n    obfs-password: secret\n    fingerprint: {pin_hex}\n"
        );
        let (profiles, rejected) = parse_clash_yaml_proxies(&yaml).unwrap();
        assert!(rejected.is_empty(), "{rejected:?}");
        let cob = profiles[0].outbound.as_ref().unwrap();
        assert_eq!(cob["server_ports"], json!(["20000:30000"]));
        assert_eq!(cob["hop_interval"], "45s");
        assert_eq!(cob["up_mbps"], 80);
        assert_eq!(cob["down_mbps"], 200);
        assert!(cob["tls"].get("certificate_public_key_sha256").is_none());

        // Xray JSON hysteria2 maps finalmask salamander + udphop and ensures tls.enabled
        let xray_hy2 = serde_json::json!({
            "tag": "PL-Xray-Hy2",
            "protocol": "hysteria",
            "settings": { "address": "hy.example.com", "port": 443 },
            "streamSettings": {
                "hysteriaSettings": { "auth": "pw123", "up": "60 Mbps", "down": "150 Mbps" },
                "finalmask": {
                    "udp": [
                        { "type": "salamander", "settings": { "password": "maskpw" } },
                        { "type": "udphop", "settings": { "port": "30000-35000", "interval": 30 } }
                    ]
                }
            }
        });
        let xprof = convert_xray_outbound(xray_hy2.as_object().unwrap(), "")
            .expect("xray hy2")
            .expect("some");
        let xob = xprof.outbound.as_ref().unwrap();
        assert_eq!(xob["obfs"]["type"], "salamander");
        assert_eq!(xob["obfs"]["password"], "maskpw");
        assert_eq!(xob["server_ports"], json!(["30000:35000"]));
        assert_eq!(xob["hop_interval"], "30s");
        assert_eq!(xob["up_mbps"], 60);
        assert_eq!(xob["down_mbps"], 150);
        assert_eq!(xob["tls"]["enabled"], true);

        // Xray TCP finalmask fragment maps to sing-box-lx TLS fragmentation.
        let xray_fragment = serde_json::json!({
            "tag": "DE | Fragment",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": "edge.example.com",
                    "port": 443,
                    "users": [{
                        "id": "00000000-0000-0000-0000-000000000001",
                        "encryption": "none"
                    }]
                }]
            },
            "streamSettings": {
                "security": "tls",
                "tlsSettings": { "serverName": "edge.example.com" },
                "finalmask": {
                    "tcp": [{ "type": "fragment", "settings": { "length": "1-10" } }]
                }
            }
        });
        let fragment_prof = convert_xray_outbound(xray_fragment.as_object().unwrap(), "")
            .expect("xray fragment")
            .expect("some");
        assert_eq!(fragment_prof.outbound.as_ref().unwrap()["tls"]["fragment"], true);

        // Xray JSON with unsupported XICMP finalmask must be rejected explicitly
        let xray_xicmp = serde_json::json!({
            "tag": "PL | XICMP",
            "protocol": "hysteria",
            "settings": { "address": "hy.example.com", "port": 443 },
            "streamSettings": {
                "hysteriaSettings": { "auth": "pw123" },
                "finalmask": {
                    "udp": [{ "type": "xicmp", "settings": {} }]
                }
            }
        });
        let err = convert_xray_outbound(xray_xicmp.as_object().unwrap(), "").unwrap_err();
        assert!(err.to_string().contains("xicmp"), "unexpected err: {err}");
    }
}
