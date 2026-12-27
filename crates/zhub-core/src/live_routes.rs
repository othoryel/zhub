//! sing-box watches local source rule sets. Each session owns a separate
//! directory so that preparing a replacement cannot modify the active tunnel.
use crate::{combined, platform, AppRouteRule, ZhubError, ZhubResult};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

pub(crate) struct LiveRoutes {
    dir: TempDir,
    mode: String,
    clash_api: Option<(u16, String)>,
}

struct Set {
    tag: String,
    outbound: &'static str,
    bytes: Vec<u8>,
}

fn sets(mode: &str, fallback: &str, rules: &[AppRouteRule]) -> ZhubResult<Vec<Set>> {
    let (default, rules, _) = combined::effective(mode, fallback, rules, &[]);
    let mut result = Vec::new();
    // Full paths before basenames, then the default for new TCP/UDP flows.
    for tier in ["path", "name", "default"] {
        for target in ["vpn", "zapret", "direct"] {
            let outbound = match (mode, target) {
                ("vpn", "zapret") | ("zapret", "vpn") => continue,
                (_, "vpn") => "vpn",
                ("vpn", _) | (_, "zapret") => "direct",
                _ => "bypass",
            };
            let mut entries = Vec::new();
            if tier == "default" {
                if default == target {
                    entries.push(json!({"network": ["tcp", "udp"]}));
                }
            } else {
                for rule in &rules {
                    if rule.route == target && rule.process.contains(['/', '\\']) == (tier == "path") {
                        let (key, value) = combined::process_match(rule.process.clone());
                        entries.push(json!({(key): [value]}));
                    }
                }
            }
            result.push(Set {
                tag: format!("apps-{tier}-{target}"),
                outbound,
                bytes: serde_json::to_vec(&json!({"version": 3, "rules": entries}))?,
            });
        }
    }
    Ok(result)
}

impl LiveRoutes {
    pub(crate) async fn prepare(
        paths: &platform::AppPaths, mode: &str, default: &str, rules: &[AppRouteRule],
        domain_count: usize, cfg: &mut Value,
    ) -> ZhubResult<Self> {
        let dir = tempfile::Builder::new().prefix("routes-").tempdir_in(&paths.config_dir)?;
        let mut sources = Vec::new();
        // The template ends with the validated domain/IP rules, most specific
        // first. Insert live process sets before them and catch-all sets after.
        let routes = cfg["route"]["rules"].as_array_mut().expect("route template");
        let mut process_index = routes.len().checked_sub(domain_count)
            .ok_or_else(|| ZhubError::Config("Missing domain routes".into()))?;
        let mut process_dns_rules = Vec::new();
        let mut default_dns_rules = Vec::new();
        let mut need_dns_zapret = false;
        for set in sets(mode, default, rules)? {
            let path = dir.path().join(&set.tag);
            platform::atomic_write_bytes(&path, &set.bytes, true)?;
            sources.push(json!({"type":"local", "tag":set.tag, "format":"source", "path":path}));
            let entry = json!({"rule_set":[set.tag], "action":"route", "outbound":set.outbound});
            // In combined/local-split mode, apps routed through Zapret (`outbound == "direct"`)
            // use `dns-zapret` (1.1.1.1 via the Zapret outbound) so ISP DNS poisoning cannot
            // break Zapret apps, while Direct/Bypass apps keep local `bootstrap` DNS.
            let dns_server = if set.outbound == "vpn" {
                "dns"
            } else if mode != "vpn" && set.outbound == "direct" {
                need_dns_zapret = true;
                "dns-zapret"
            } else {
                "bootstrap"
            };
            if set.tag.starts_with("apps-default-") {
                routes.push(entry);
                // Keep default DNS policy synchronized with live default-route changes
                // (apps-default-* sits after explicit process and domain DNS rules).
                default_dns_rules.push(json!({"rule_set": [set.tag], "server": dns_server}));
            } else {
                // Process-level DNS rules mirror route priority so apps routed
                // to VPN resolve through VPN DNS while Zapret/Direct apps use
                // their corresponding DNS servers.
                process_dns_rules.push(json!({"rule_set": [set.tag], "server": dns_server}));
                routes.insert(process_index, entry);
                process_index += 1;
            }
        }
        cfg["route"]["rule_set"] = Value::Array(sources);
        cfg["route"]["find_process"] = json!(true);
        if need_dns_zapret {
            combined::ensure_dns_server(cfg, "dns-zapret", "direct");
        }
        if !process_dns_rules.is_empty() || !default_dns_rules.is_empty() {
            if cfg["dns"].get("rules").is_none() {
                cfg["dns"]["rules"] = json!([]);
            }
            if let Some(dns_rules) = cfg["dns"]["rules"].as_array_mut() {
                // Keep inbound-scoped rules (such as hub-check) ahead of process
                // DNS rules, followed by domain DNS rules and catch-all defaults.
                let mut inbound_dns = Vec::new();
                let mut domain_dns = Vec::new();
                for rule in dns_rules.drain(..) {
                    if rule.get("inbound").is_some() {
                        inbound_dns.push(rule);
                    } else {
                        domain_dns.push(rule);
                    }
                }
                inbound_dns.append(&mut process_dns_rules);
                inbound_dns.append(&mut domain_dns);
                inbound_dns.append(&mut default_dns_rules);
                *dns_rules = inbound_dns;
            }
        }
        // Local-only Clash API with ephemeral port + random secret so live
        // routing edits can flush stale TCP/UDP connections immediately
        // without restarting sing-box or the user's apps.
        let clash_api = std::net::TcpListener::bind(("127.0.0.1", 0))
            .ok()
            .and_then(|l| l.local_addr().ok().map(|a| a.port()))
            .map(|port| {
                let secret = uuid::Uuid::new_v4().simple().to_string();
                let exp = cfg
                    .as_object_mut()
                    .and_then(|obj| {
                        obj.entry("experimental")
                            .or_insert_with(|| json!({}))
                            .as_object_mut()
                    });
                if let Some(exp_obj) = exp {
                    exp_obj.insert(
                        "clash_api".to_string(),
                        json!({
                            "external_controller": format!("127.0.0.1:{port}"),
                            "secret": secret,
                        }),
                    );
                }
                (port, secret)
            });
        #[cfg(not(test))]
        platform::check_singbox(paths, &serde_json::to_vec(cfg)?).await?;
        Ok(Self { dir, mode: mode.into(), clash_api })
    }

    pub(crate) async fn stage(
        &self, paths: &platform::AppPaths, config: &[u8], default: &str, rules: &[AppRouteRule],
    ) -> ZhubResult<Update> {
        let mut cfg: Value = serde_json::from_slice(config)?;
        let staged = tempfile::Builder::new().prefix("check-").tempdir_in(&paths.config_dir)?;
        let mut changes = Vec::new();
        for (i, set) in sets(&self.mode, default, rules)?.into_iter().enumerate() {
            let path = self.dir.path().join(&set.tag);
            let old = std::fs::read(&path)?;
            if old == set.bytes { continue; }
            let candidate = staged.path().join(&set.tag);
            platform::atomic_write_bytes(&candidate, &set.bytes, true)?;
            cfg["route"]["rule_set"][i]["path"] = json!(candidate);
            changes.push((path, old, set.bytes));
        }
        #[cfg(not(test))]
        if !changes.is_empty() {
            platform::check_singbox(paths, &serde_json::to_vec(&cfg)?).await?;
        }
        Ok(Update(changes))
    }

    /// Close only affected sing-box connections via the local Clash API after a
    /// brief settle delay so sing-box's file watcher finishes reloading the
    /// updated rule_set files without tearing down unrelated sessions (downloads,
    /// voice calls, SSH).
    pub(crate) async fn close_connections(
        &self,
        changed_processes: &[String],
        default_changed: bool,
        unchanged_processes: &[String],
    ) {
        #[cfg(test)]
        {
            let _ = (&self.clash_api, changed_processes, default_changed, unchanged_processes);
        }
        #[cfg(not(test))]
        {
            let Some((port, secret)) = &self.clash_api else {
                return;
            };
            if changed_processes.is_empty() && !default_changed {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            let base = format!("http://127.0.0.1:{port}");
            close_affected_connections_at(
                &base,
                secret,
                changed_processes,
                default_changed,
                unchanged_processes,
            )
            .await;
        }
    }
}

fn process_matches_rule(rule_proc: &str, conn_path: &str, conn_name: &str) -> bool {
    let norm = |s: &str| {
        let s = s.trim().replace('\\', "/");
        if cfg!(windows) { s.to_ascii_lowercase() } else { s }
    };
    let rule_n = norm(rule_proc);
    if rule_n.is_empty() {
        return false;
    }
    let path_n = norm(conn_path);
    let name_n = if !conn_name.trim().is_empty() {
        norm(conn_name)
    } else {
        path_n.rsplit('/').next().unwrap_or("").to_string()
    };
    if rule_n.contains('/') {
        path_n == rule_n
    } else {
        name_n == rule_n || path_n.rsplit('/').next() == Some(rule_n.as_str())
    }
}

fn clash_api_client() -> Option<&'static reqwest::Client> {
    static CLIENT: std::sync::OnceLock<Option<reqwest::Client>> = std::sync::OnceLock::new();
    CLIENT
        .get_or_init(|| {
            crate::init_crypto_provider();
            reqwest::Client::builder()
                .no_proxy()
                .timeout(std::time::Duration::from_secs(2))
                .build()
                .ok()
        })
        .as_ref()
}

async fn close_affected_connections_at(
    base_url: &str,
    secret: &str,
    changed_processes: &[String],
    default_changed: bool,
    unchanged_processes: &[String],
) {
    let Some(client) = clash_api_client() else {
        return;
    };
    let auth = format!("Bearer {secret}");
    let list_url = format!("{base_url}/connections");
    let resp = match client
        .get(&list_url)
        .header("Authorization", &auth)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            tracing::warn!(
                "live_routes: Clash API GET /connections returned HTTP {}",
                r.status()
            );
            return;
        }
        Err(err) => {
            tracing::warn!("live_routes: Clash API GET /connections skipped: {err}");
            return;
        }
    };
    let Ok(body) = resp.json::<Value>().await else {
        return;
    };
    let Some(conns) = body.get("connections").and_then(|v| v.as_array()) else {
        return;
    };
    let ids: Vec<String> = conns
        .iter()
        .filter_map(|conn| {
            let id = conn
                .get("id")
                .and_then(|v| v.as_str())
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 128
                        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                })?;
            let meta = conn.get("metadata");
            let proc_path = meta
                .and_then(|m| m.get("processPath"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let proc_name = meta
                .and_then(|m| m.get("process"))
                .and_then(|v| v.as_str())
                .unwrap_or("");

            if combined::is_protected_process(proc_path) || combined::is_protected_process(proc_name) {
                return None;
            }

            // Clash reports the matched rule, e.g. "rule_set=apps-default-vpn => route(vpn)".
            // Domain, LAN and inbound rules do not change with the default. Older
            // controllers may omit the rule; retain process-based selection then.
            let matched = conn.get("rule").and_then(Value::as_str).unwrap_or("").trim();
            let uses_default = matched.is_empty() || matched.starts_with("rule_set=apps-default-");
            let is_full_path = |p: &str| p.contains('/') || p.contains('\\');
            let unchanged_full_path = unchanged_processes
                .iter()
                .any(|p| is_full_path(p) && process_matches_rule(p, proc_path, proc_name));
            let explicitly_changed = changed_processes.iter().any(|p| {
                (!unchanged_full_path || is_full_path(p))
                    && process_matches_rule(p, proc_path, proc_name)
            });
            let affected_by_default = default_changed && uses_default
                && !unchanged_processes
                    .iter()
                    .any(|p| process_matches_rule(p, proc_path, proc_name));
            (explicitly_changed || affected_by_default).then(|| id.to_string())
        })
        .collect();

    if ids.is_empty() {
        return;
    }

    use futures_util::stream::{self, StreamExt};
    let bail = std::sync::atomic::AtomicBool::new(false);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        stream::iter(ids)
            .map(|id| {
                let client = &client;
                let auth = auth.as_str();
                let bail = &bail;
                async move {
                    if bail.load(std::sync::atomic::Ordering::Relaxed) {
                        return;
                    }
                    let del_url = format!("{base_url}/connections/{id}");
                    match client.delete(&del_url).header("Authorization", auth).send().await {
                        Ok(r) if r.status().is_success() => {}
                        Ok(r) => tracing::warn!(
                            "live_routes: Clash API DELETE /connections/{id} returned HTTP {}",
                            r.status()
                        ),
                        Err(err) => {
                            tracing::warn!(
                                "live_routes: Clash API DELETE /connections/{id} failed: {err}"
                            );
                            if err.is_connect() || err.is_timeout() {
                                bail.store(true, std::sync::atomic::Ordering::Relaxed);
                            }
                        }
                    }
                }
            })
            .buffer_unordered(16)
            .for_each(|_| async {})
            .await;
    })
    .await;
}

pub(crate) struct Update(Vec<(PathBuf, Vec<u8>, Vec<u8>)>);

impl Update {
    pub(crate) fn has_changes(&self) -> bool {
        !self.0.is_empty()
    }
}

// Never unlink a watched file on Windows if the replacement fails.
pub(crate) fn replace(path: &Path, bytes: &[u8]) -> ZhubResult<()> {
    use std::io::Write;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    let mut pending = Some(file);
    for attempt in 0..6 {
        let current = pending.take().expect("pending temp file");
        match current.persist(path) {
            Ok(_) => return Ok(()),
            Err(e) => {
                let retryable = e.error.kind() == std::io::ErrorKind::PermissionDenied
                    || matches!(e.error.raw_os_error(), Some(5) | Some(32));
                if retryable && attempt < 5 {
                    pending = Some(e.file);
                    std::thread::sleep(std::time::Duration::from_millis(40));
                    continue;
                }
                return Err(e.error.into());
            }
        }
    }
    unreachable!("retry loop always returns on final attempt")
}

impl Update {
    pub(crate) fn commit(self, save: impl FnOnce() -> ZhubResult<()>) -> ZhubResult<()> {
        let mut written = 0;
        let result = self.0.iter().try_for_each(|(path, _, bytes)| {
            replace(path, bytes)?;
            written += 1;
            Ok(())
        }).and_then(|()| save());
        if let Err(error) = result {
            let mut failed = false;
            for (path, old, _) in self.0[..written].iter().rev() {
                failed |= replace(path, old).is_err();
            }
            if failed {
                return Err(ZhubError::Config(format!("{error}; route rollback failed, reconnect required")));
            }
            return Err(error);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_follow_enabled_outputs_and_path_priority() {
        let rules = [
            AppRouteRule { process: "chat.exe".into(), route: "vpn".into() },
            AppRouteRule { process: "C:/Apps/chat.exe".into(), route: "direct".into() },
            AppRouteRule { process: "browser.exe".into(), route: "zapret".into() },
        ];
        for mode in ["vpn", "zapret", "combined"] {
            let active: Vec<_> = sets(mode, "direct", &rules).unwrap().into_iter()
                .filter(|s| {
                    let doc: Value = serde_json::from_slice(&s.bytes).unwrap();
                    !doc["rules"].as_array().unwrap().is_empty()
                })
                .collect();
            let direct = if mode == "vpn" { "direct" } else { "bypass" };
            assert_eq!(active[0].tag, "apps-path-direct");
            assert_eq!(active[0].outbound, direct);
            assert_eq!(active.last().unwrap().tag, "apps-default-direct");
            let outputs: Vec<_> = active.iter().map(|s| s.outbound).collect();
            match mode {
                "vpn" => assert_eq!(outputs, ["direct", "vpn", "direct"]),
                "zapret" => assert_eq!(outputs, ["bypass", "direct", "bypass"]),
                _ => assert_eq!(outputs, ["bypass", "vpn", "direct", "bypass"]),
            }
        }
    }

    #[test]
    fn restores_all_changed_files_when_settings_fail() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        let changes = Update(vec![
            (a.clone(), vec![1], vec![2]),
            (b.clone(), vec![3], vec![4]),
        ]);
        for (path, old, _) in &changes.0 { std::fs::write(path, old).unwrap(); }
        assert!(changes.commit(|| {
            assert_eq!(std::fs::read(&a)?, vec![2]);
            assert_eq!(std::fs::read(&b)?, vec![4]);
            Err(ZhubError::Config("simulated save failure".into()))
        }).is_err());
        assert_eq!(std::fs::read(a).unwrap(), vec![1]);
        assert_eq!(std::fs::read(b).unwrap(), vec![3]);
    }

    #[tokio::test]
    async fn targeted_clash_api_close_only_closes_changed_process_connections() {
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let deleted_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let deleted_clone = deleted_paths.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break; };
                let deleted = deleted_clone.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("GET /connections ") {
                        let body = r#"{"connections":[
                            {"id":"conn-chrome","rule":"rule_set=apps-default-vpn => route(vpn)","metadata":{"process":"chrome.exe","processPath":"C:\\Program Files\\Chrome\\chrome.exe"}},
                            {"id":"../bad-id","metadata":{"process":"chrome.exe"}},
                            {"id":"bad?q=1","metadata":{"process":"chrome.exe"}},
                            {"id":"conn-ssh","rule":"domain_suffix=example.org => route(direct)","metadata":{"process":"ssh.exe"}},
                            {"id":"conn-lan","rule":"ip_is_private=true => route(direct)","metadata":{"process":"other.exe"}},
                            {"id":"conn-zhub","metadata":{"processPath":"/opt/ZHub/ZHub"}},
                            {"id":"conn-box","metadata":{"process":"SING-BOX.EXE"}},
                            {"id":"conn-app","rule":"rule_set=apps-name-direct => route(direct)","metadata":{"process":"editor.exe"}}
                        ]}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if first_line.starts_with("DELETE ") {
                        let path = first_line.split_whitespace().nth(1).unwrap_or("").to_string();
                        deleted.lock().unwrap().push(path);
                        let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await;
                    }
                });
            }
        });

        let base = format!("http://{addr}");
        close_affected_connections_at(
            &base,
            "test-secret",
            &["chrome.exe".to_string()],
            false,
            &["ssh.exe".to_string()],
        )
        .await;

        let calls = deleted_paths.lock().unwrap().clone();
        assert_eq!(calls, vec!["/connections/conn-chrome".to_string()]);
        for unchanged in [vec![], vec!["editor.exe".to_string()]] {
            deleted_paths.lock().unwrap().clear();
            close_affected_connections_at(&base, "test-secret", &[], true, &unchanged).await;
            assert_eq!(*deleted_paths.lock().unwrap(), ["/connections/conn-chrome"]);
        }
        server.abort();
    }

    #[tokio::test]
    async fn live_routes_keeps_protected_zhub_rules_before_user_and_default_rules() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().to_path_buf();
        let paths = platform::AppPaths {
            config_dir: base.join("config"),
            data_dir: base.join("data"),
            state_file: base.join("config/state.json"),
            secrets_file: base.join("config/secrets.json"),
            custom_strategies_dir: base.join("config/strategies"),
            zapret_dir: base.join("data/zapret"),
            zapret2_dir: base.join("data/zapret2"),
            lua_dir: base.join("data/zapret2/lua"),
            lists_dir: base.join("data/lists"),
            fake_dir: base.join("data/fake"),
            backup_dir: base.join("data/backups"),
        };
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        let profile = crate::vpn::import_profiles_report(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls&sni=example.com#Lab",
            None,
        )
        .unwrap()
        .0
        .remove(0);
        let (mut cfg, _scope) = combined::prepare(
            &profile,
            vec![],
            vec![crate::DomainRouteRule {
                domain_suffix: "example.org".into(),
                route: "vpn".into(),
                source: "manual".into(),
            }],
            "vpn",
        )
        .await
        .unwrap();
        let _scan = combined::add_scan_listener(&mut cfg).unwrap();
        let _live = LiveRoutes::prepare(
            &paths,
            "combined",
            "vpn",
            &[AppRouteRule {
                process: "browser.exe".into(),
                route: "vpn".into(),
            }],
            1,
            &mut cfg,
        )
        .await
        .unwrap();

        let route_rules = cfg["route"]["rules"].as_array().unwrap();
        let prot_route_idx = route_rules
            .iter()
            .position(combined::is_protected_process_rule)
            .expect("protected route rule");
        let first_ruleset_idx = route_rules
            .iter()
            .position(|r| r.get("rule_set").is_some())
            .expect("first live rule_set");
        assert!(prot_route_idx < first_ruleset_idx);
        assert_eq!(route_rules[prot_route_idx]["outbound"], "bypass");

        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        let prot_dns_idx = dns_rules
            .iter()
            .position(combined::is_protected_process_rule)
            .expect("protected dns rule");
        let first_dns_ruleset_idx = dns_rules
            .iter()
            .position(|r| r.get("rule_set").is_some())
            .expect("first live dns rule_set");
        assert!(prot_dns_idx < first_dns_ruleset_idx);
        assert_eq!(dns_rules[prot_dns_idx]["server"], "bootstrap");

        // Zapret process/default rule sets in combined mode must resolve via `dns-zapret`
        // (1.1.1.1 over Zapret outbound), while bypass/direct keeps `bootstrap`.
        assert!(cfg["dns"]["servers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["tag"] == "dns-zapret"));
        assert!(dns_rules
            .iter()
            .any(|r| r["rule_set"] == json!(["apps-name-zapret"]) && r["server"] == "dns-zapret"));
        assert!(dns_rules
            .iter()
            .any(|r| r["rule_set"] == json!(["apps-default-zapret"]) && r["server"] == "dns-zapret"));
        assert!(dns_rules
            .iter()
            .any(|r| r["rule_set"] == json!(["apps-name-direct"]) && r["server"] == "bootstrap"));

        if let Some(bin) = std::env::var_os("ZHUB_TEST_SING_BOX") {
            let check_path = dir.path().join("live-routes-check.json");
            std::fs::write(&check_path, serde_json::to_vec(&cfg).unwrap()).unwrap();
            let status = std::process::Command::new(bin)
                .args(["check", "-c"])
                .arg(&check_path)
                .status()
                .unwrap();
            assert!(status.success(), "sing-box check failed for live_routes combined config");
        }
    }
}
