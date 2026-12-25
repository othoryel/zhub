use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, Mutex, Semaphore};
use zhub_core::platform::AppPaths;
use zhub_core::{
    AppEvent, AppManager, AppRouteRule, DomainRouteRule, GameSettingsPatch, SaveZapretConfigRequest, SettingsPatch, WatchEntry,
    TgProxySettingsPatch, UiPrefsPatch, ZapretConfig, ZHUB_VERSION,
};

use zhub_core::DAEMON_RPC_MAX_REQUEST_BYTES as MAX_LINE_BYTES;
const MAX_CONCURRENT_REQUESTS: usize = 16;
const MAX_CONCURRENT_CLIENTS: usize = 64;
const HTTP_PREFIXES: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"OPTIONS ",
    b"DELETE ",
    b"PATCH ",
];

#[derive(Debug, Deserialize)]
struct RpcRequest {
    #[serde(default)]
    id: Value,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct RpcResponse {
    id: Value,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

impl RpcResponse {
    fn success(id: Value, result: Value) -> Self {
        Self {
            id,
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, message: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            result: None,
            error: Some(message.into()),
        }
    }

    fn from_result<T: Serialize, E: std::fmt::Display>(id: Value, res: Result<T, E>) -> Self {
        match res {
            Ok(val) => match serde_json::to_value(val) {
                Ok(v) => Self::success(id, v),
                Err(e) => Self::err(id, e.to_string()),
            },
            Err(e) => Self::err(id, e.to_string()),
        }
    }
}

fn param_str(params: &Value, key: &str) -> Option<String> {
    params
        .get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn warp_format_param(params: &Value) -> Result<Option<&str>, &'static str> {
    if params.is_null() {
        return Ok(None);
    }
    let fields = params.as_object().ok_or("expected an object for generate_warp_profile params")?;
    match fields.get("format") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.as_str())),
        Some(_) => Err("WARP profile format must be a string or null"),
    }
}

fn param_bool(params: &Value, key: &str) -> Option<bool> {
    params.get(key).and_then(|v| v.as_bool())
}

fn extract_wrapped_or_flat(params: &Value, wrapper_key: &str) -> Value {
    params
        .get(wrapper_key)
        .cloned()
        .unwrap_or_else(|| params.clone())
}

async fn dispatch_rpc(manager: &Arc<AppManager>, req: RpcRequest) -> RpcResponse {
    Box::pin(dispatch_rpc_inner(manager, req)).await
}

async fn dispatch_rpc_inner(manager: &Arc<AppManager>, req: RpcRequest) -> RpcResponse {
    let id = req.id.clone();
    let params = req.params;
    match req.method.as_str() {
        "ping" => RpcResponse::success(
            id,
            json!({
                "pong": true,
                "version": ZHUB_VERSION,
            }),
        ),
        "get_state" => RpcResponse::from_result(id, Ok::<_, String>(manager.get_state())),
        "set_mode" => match param_str(&params, "mode") {
            Some(mode) => RpcResponse::from_result(id, manager.set_mode(mode).await),
            None => RpcResponse::err(id, "missing required string parameter 'mode'"),
        },
        "update_settings" => {
            let patch_val = extract_wrapped_or_flat(&params, "patch");
            match serde_json::from_value::<SettingsPatch>(patch_val) {
                Ok(patch) => RpcResponse::from_result(id, manager.update_settings(patch)),
                Err(e) => RpcResponse::err(id, format!("invalid params for update_settings: {e}")),
            }
        }
        "update_ui_prefs" => {
            let patch_val = extract_wrapped_or_flat(&params, "patch");
            match serde_json::from_value::<UiPrefsPatch>(patch_val) {
                Ok(patch) => RpcResponse::from_result(id, manager.update_ui_prefs(patch)),
                Err(e) => RpcResponse::err(id, format!("invalid params for update_ui_prefs: {e}")),
            }
        }
        "refresh_system_theme" => {
            let mgr = Arc::clone(manager);
            let res = tokio::task::spawn_blocking(move || mgr.refresh_system_theme())
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r.map_err(|e| e.to_string()));
            RpcResponse::from_result(id, res)
        }
        "run_check" => {
            let services = params
                .get("services")
                .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok());
            let failed_only = param_bool(&params, "failed_only").unwrap_or(false);
            RpcResponse::from_result(id, manager.run_check(services, failed_only).await)
        }
        "run_failover" => {
            let strategy_id = param_str(&params, "strategy_id");
            let force = param_bool(&params, "force").unwrap_or(false);
            let quick = param_bool(&params, "quick").unwrap_or(false);
            RpcResponse::from_result(id, manager.run_failover(strategy_id, force, quick).await)
        }
        "apply_strategy" => match param_str(&params, "strategy_id").or_else(|| param_str(&params, "id")) {
            Some(strategy_id) => {
                let force = param_bool(&params, "force").unwrap_or(true);
                RpcResponse::from_result(id, manager.run_failover(Some(strategy_id), force, false).await)
            }
            None => RpcResponse::err(id, "missing required string parameter 'strategy_id'"),
        },
        "set_zapret_engine" => match param_str(&params, "engine").or_else(|| param_str(&params, "zapret_engine")) {
            Some(engine) => RpcResponse::from_result(
                id,
                manager.update_settings(SettingsPatch {
                    zapret_engine: Some(engine),
                    ..Default::default()
                }),
            ),
            None => RpcResponse::err(id, "missing required string parameter 'engine'"),
        },
        "cancel_scan" => RpcResponse::from_result(id, manager.cancel_scan().await),
        "undo_strategy" => RpcResponse::from_result(id, manager.undo_strategy().await),
        "get_zapret_config" => {
            let strategy_id = param_str(&params, "strategy_id");
            RpcResponse::from_result(id, manager.get_zapret_config(strategy_id))
        }
        "save_zapret_config" => {
            let payload_val = extract_wrapped_or_flat(&params, "payload");
            match serde_json::from_value::<SaveZapretConfigRequest>(payload_val) {
                Ok(payload) => RpcResponse::from_result(id, manager.save_zapret_config(payload).await),
                Err(e) => RpcResponse::err(id, format!("invalid params for save_zapret_config: {e}")),
            }
        }
        "save_custom_strategy" => {
            let name = param_str(&params, "name");
            let config = params
                .get("config")
                .cloned()
                .ok_or_else(|| "missing required parameter 'config'".to_string())
                .and_then(|v| {
                    serde_json::from_value::<ZapretConfig>(v)
                        .map_err(|e| format!("invalid 'config' parameter: {e}"))
                });
            match (name, config) {
                (Some(n), Ok(cfg)) => RpcResponse::from_result(id, manager.save_custom_strategy(n, cfg)),
                (None, _) => RpcResponse::err(id, "missing required string parameter 'name'"),
                (_, Err(e)) => RpcResponse::err(id, e),
            }
        }
        "delete_custom_strategy" => match param_str(&params, "id") {
            Some(strat_id) => RpcResponse::from_result(id, manager.delete_custom_strategy(strat_id)),
            None => RpcResponse::err(id, "missing required string parameter 'id'"),
        },
        "import_strategy" => {
            let name = param_str(&params, "name").unwrap_or_default();
            let content = param_str(&params, "content");
            let apply_now = param_bool(&params, "apply_now").unwrap_or(false);
            match content {
                Some(c) => RpcResponse::from_result(id, manager.import_strategy(name, c, apply_now).await),
                None => RpcResponse::err(id, "missing required string parameter 'content'"),
            }
        }
        "export_strategy_link" => match param_str(&params, "strategy_id") {
            Some(strategy_id) => RpcResponse::from_result(id, manager.export_strategy_link(strategy_id)),
            None => RpcResponse::err(id, "missing required string parameter 'strategy_id'"),
        },
        "check_updates" => RpcResponse::from_result(id, manager.check_updates().await),
        "install_official_zapret" => {
            RpcResponse::from_result(id, manager.install_official_zapret().await)
        }
        "diagnose_installation" => {
            RpcResponse::from_result(id, manager.diagnose_installation().await)
        }
        "diagnose_network" => RpcResponse::from_result(id, manager.diagnose_network().await),
        "diagnose_site" => match param_str(&params, "url") {
            Some(url) => RpcResponse::from_result(id, manager.diagnose_site(url).await),
            None => RpcResponse::err(id, "missing required string parameter 'url'"),
        },
        "recover_network" => RpcResponse::from_result(id, manager.recover_network().await),
        "update_game_settings" => {
            let patch_val = extract_wrapped_or_flat(&params, "patch");
            match serde_json::from_value::<GameSettingsPatch>(patch_val) {
                Ok(patch) => RpcResponse::from_result(id, manager.update_game_settings(patch).await),
                Err(e) => RpcResponse::err(id, format!("invalid params for update_game_settings: {e}")),
            }
        }
        "apply_game_fix" => {
            let fix_id = param_str(&params, "fix_id");
            let enabled = param_bool(&params, "enabled");
            let apply_recommended = param_bool(&params, "apply_recommended").unwrap_or(true);
            match (fix_id, enabled) {
                (Some(fid), Some(en)) => RpcResponse::from_result(
                    id,
                    manager.apply_game_fix(fid, en, apply_recommended).await,
                ),
                _ => RpcResponse::err(
                    id,
                    "missing required parameters 'fix_id' (string) and 'enabled' (bool)",
                ),
            }
        }
        "update_flowseal_ipset" => {
            RpcResponse::from_result(id, manager.update_flowseal_ipset().await)
        }
        "test_game_fixes" => RpcResponse::from_result(id, manager.test_game_fixes().await),
        "probe_custom_game_server" => match param_str(&params, "address") {
            Some(addr) => RpcResponse::from_result(id, manager.probe_custom_game_server(addr).await),
            None => RpcResponse::err(id, "missing required string parameter 'address'"),
        },
        "probe_custom_endpoint" => {
            let address = param_str(&params, "address");
            let port = params
                .get("port")
                .and_then(|v| v.as_u64())
                .and_then(|n| u16::try_from(n).ok());
            match address {
                Some(addr) => {
                    RpcResponse::from_result(id, manager.probe_custom_endpoint(addr, port).await)
                }
                None => RpcResponse::err(id, "missing required string parameter 'address'"),
            }
        }
        "add_custom_game_ip" => match (param_str(&params, "address"), param_str(&params, "mode")) {
            (Some(addr), Some(mode)) => {
                RpcResponse::from_result(id, manager.add_custom_game_ip(addr, mode).await)
            }
            _ => RpcResponse::err(
                id,
                "missing required string parameters 'address' and 'mode'",
            ),
        },
        "remove_custom_game_ip" => match (param_str(&params, "cidr"), param_str(&params, "mode")) {
            (Some(cidr), Some(mode)) => {
                RpcResponse::from_result(id, manager.remove_custom_game_ip(cidr, mode).await)
            }
            _ => RpcResponse::err(id, "missing required string parameters 'cidr' and 'mode'"),
        },
        "apply_game_scenario" => match param_str(&params, "scenario") {
            Some(sc) => RpcResponse::from_result(id, manager.apply_game_scenario(sc).await),
            None => RpcResponse::err(id, "missing required string parameter 'scenario'"),
        },
        "toggle_tg_proxy" => match param_bool(&params, "enabled") {
            Some(en) => RpcResponse::from_result(id, manager.toggle_tg_proxy(en).await),
            None => RpcResponse::err(id, "missing required boolean parameter 'enabled'"),
        },
        "update_tg_proxy_settings" => {
            let patch_val = extract_wrapped_or_flat(&params, "patch");
            match serde_json::from_value::<TgProxySettingsPatch>(patch_val) {
                Ok(patch) => {
                    RpcResponse::from_result(id, manager.update_tg_proxy_settings(patch).await)
                }
                Err(e) => RpcResponse::err(
                    id,
                    format!("invalid params for update_tg_proxy_settings: {e}"),
                ),
            }
        }
        "regenerate_tg_proxy_secret" => {
            RpcResponse::from_result(id, manager.regenerate_tg_proxy_secret().await)
        }
        "test_tg_proxy" => RpcResponse::from_result(id, manager.test_tg_proxy().await),
        "list_installed_apps" => {
            let mgr = Arc::clone(manager);
            let res = tokio::task::spawn_blocking(move || mgr.list_installed_apps())
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r.map_err(|e| e.to_string()));
            RpcResponse::from_result(id, res)
        }
        "save_app_rules" | "save_combined_rules" => {
            let rules_res = params
                .get("rules")
                .cloned()
                .ok_or_else(|| "missing required parameter 'rules'".to_string())
                .and_then(|v| {
                    serde_json::from_value::<Vec<AppRouteRule>>(v)
                        .map_err(|e| format!("invalid 'rules' parameter: {e}"))
                });
            let default_route = param_str(&params, "default_route");
            match (rules_res, default_route) {
                (Ok(rules), Some(route)) => {
                    if req.method == "save_combined_rules" {
                        RpcResponse::from_result(id, manager.save_combined_rules(rules, route).await)
                    } else {
                        RpcResponse::from_result(id, manager.save_app_rules(rules, route))
                    }
                }
                (Err(e), _) => RpcResponse::err(id, e),
                (_, None) => RpcResponse::err(id, "missing required string parameter 'default_route'"),
            }
        }
        "save_domain_rules" => {
            let rules_res = params
                .get("domain_rules")
                .cloned()
                .ok_or_else(|| "missing required parameter 'domain_rules'".to_string())
                .and_then(|v| {
                    serde_json::from_value::<Vec<DomainRouteRule>>(v)
                        .map_err(|e| format!("invalid 'domain_rules' parameter: {e}"))
                });
            match rules_res {
                Ok(rules) => RpcResponse::from_result(id, manager.save_domain_rules(rules).await),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        "save_watchlist" => {
            let entries_res = params
                .get("watchlist")
                .cloned()
                .ok_or_else(|| "missing required parameter 'watchlist'".to_string())
                .and_then(|v| {
                    serde_json::from_value::<Vec<WatchEntry>>(v)
                        .map_err(|e| format!("invalid 'watchlist' parameter: {e}"))
                });
            match entries_res {
                Ok(entries) => {
                    let remove = match params.get("remove_domains").filter(|v| !v.is_null()) {
                        Some(value) => match serde_json::from_value::<Vec<String>>(value.clone()) {
                            Ok(domains) => domains,
                            Err(e) => return RpcResponse::err(id, format!("invalid remove_domains: {e}")),
                        },
                        None => Vec::new(),
                    };
                    RpcResponse::from_result(id, manager.save_watchlist_and_remove(entries, remove).await)
                }
                Err(e) => RpcResponse::err(id, e),
            }
        }
        "fix_site_now" => match param_str(&params, "watch_id") {
            Some(watch_id) => {
                RpcResponse::from_result(id, manager.fix_site_now(&watch_id).await)
            }
            None => RpcResponse::err(id, "missing required string parameter 'watch_id'"),
        },
        "rollback_site_fix" => match param_str(&params, "watch_id") {
            Some(watch_id) => {
                RpcResponse::from_result(id, manager.rollback_site_fix(&watch_id).await)
            }
            None => RpcResponse::err(id, "missing required string parameter 'watch_id'"),
        },
        "import_vpn_profiles" => match param_str(&params, "text") {
            Some(text) => {
                let name = param_str(&params, "name");
                RpcResponse::from_result(id, manager.import_vpn_profiles(text, name))
            }
            None => RpcResponse::err(id, "missing required string parameter 'text'"),
        },
        "import_vpn_smart" => match param_str(&params, "text") {
            Some(text) => {
                let name = param_str(&params, "name");
                RpcResponse::from_result(id, manager.import_vpn_smart(text, name).await)
            }
            None => RpcResponse::err(id, "missing required string parameter 'text'"),
        },
        "fetch_vpn_subscription" => match param_str(&params, "url") {
            Some(url) => RpcResponse::from_result(id, manager.fetch_vpn_subscription(url).await),
            None => RpcResponse::err(id, "missing required string parameter 'url'"),
        },
        "refresh_vpn_subscription" => match param_str(&params, "subscription_id") {
            Some(sid) => {
                RpcResponse::from_result(id, manager.refresh_vpn_subscription(sid).await)
            }
            None => RpcResponse::err(id, "missing required string parameter 'subscription_id'"),
        },
        "sub_proxy_status" => {
            RpcResponse::from_result(id, Ok::<_, String>(manager.sub_proxy_status().await))
        }
        "sub_proxy_create" => match param_str(&params, "url") {
            Some(url) => {
                let custom_hwid = param_str(&params, "custom_hwid");
                let name = param_str(&params, "name");
                RpcResponse::from_result(
                    id,
                    manager.sub_proxy_create(url, custom_hwid, name).await,
                )
            }
            None => RpcResponse::err(id, "missing required string parameter 'url'"),
        },
        "sub_proxy_update_hwid" => match param_str(&params, "id") {
            Some(proxy_id) => {
                let custom_hwid = param_str(&params, "custom_hwid");
                RpcResponse::from_result(
                    id,
                    manager.sub_proxy_update_hwid(proxy_id, custom_hwid).await,
                )
            }
            None => RpcResponse::err(id, "missing required string parameter 'id'"),
        },
        "sub_proxy_delete" => match param_str(&params, "id") {
            Some(proxy_id) => RpcResponse::from_result(id, manager.sub_proxy_delete(proxy_id).await),
            None => RpcResponse::err(id, "missing required string parameter 'id'"),
        },
        "sub_proxy_set_allow_lan" => match param_bool(&params, "allow_lan") {
            Some(allow_lan) => {
                RpcResponse::from_result(id, manager.sub_proxy_set_allow_lan(allow_lan).await)
            }
            None => RpcResponse::err(id, "missing required bool parameter 'allow_lan'"),
        },
        "sub_proxy_sync_payload" => match param_str(&params, "id") {
            Some(proxy_id) => {
                RpcResponse::from_result(id, manager.sub_proxy_sync_payload(proxy_id).await)
            }
            None => RpcResponse::err(id, "missing required string parameter 'id'"),
        },
        "sub_proxy_start_capture" => {
            RpcResponse::from_result(id, manager.sub_proxy_start_capture().await)
        }
        "sub_proxy_capture_status" => {
            RpcResponse::from_result(id, Ok::<_, String>(manager.sub_proxy_capture_status().await))
        }
        "sub_proxy_stop_capture" => {
            RpcResponse::from_result(id, Ok::<_, String>(manager.sub_proxy_stop_capture().await))
        }
        "sub_proxy_set_spoof_identity" => {
            let identity = params
                .get("identity")
                .cloned()
                .ok_or_else(|| "missing required parameter 'identity'".to_string())
                .and_then(|v| {
                    serde_json::from_value::<zhub_core::sub_proxy::DeviceIdentity>(v)
                        .map_err(|e| format!("invalid 'identity' parameter: {e}"))
                });
            let enabled = param_bool(&params, "enabled").unwrap_or(true);
            match identity {
                Ok(ident) => RpcResponse::from_result(
                    id,
                    manager.sub_proxy_set_spoof_identity(ident, enabled).await,
                ),
                Err(e) => RpcResponse::err(id, e),
            }
        }
        "sub_proxy_set_spoof_enabled" => match param_bool(&params, "enabled") {
            Some(enabled) => {
                RpcResponse::from_result(id, manager.sub_proxy_set_spoof_enabled(enabled).await)
            }
            None => RpcResponse::err(id, "missing required bool parameter 'enabled'"),
        },
        "sub_proxy_clear_spoof_identity" => {
            RpcResponse::from_result(id, manager.sub_proxy_clear_spoof_identity().await)
        }
        "delete_vpn_group" => match param_str(&params, "group_key") {
            Some(gk) => RpcResponse::from_result(id, manager.delete_vpn_group(gk).await),
            None => RpcResponse::err(id, "missing required string parameter 'group_key'"),
        },
        "refresh_vpn_components" => RpcResponse::from_result(id, Ok::<_, String>(manager.refresh_vpn_components())),
        "install_singbox" => RpcResponse::from_result(id, manager.install_singbox().await),
        "connect_combined" => match param_str(&params, "id") {
            Some(profile) => RpcResponse::from_result(id, manager.connect_combined(profile).await),
            None => RpcResponse::err(id, "missing required string parameter 'id'"),
        },
        "connect_vpn" => match param_str(&params, "id") {
            Some(vpn_id) => RpcResponse::from_result(id, manager.connect_vpn(vpn_id).await),
            None => RpcResponse::err(id, "missing required string parameter 'id'"),
        },
        "ping_vpn_batch" => match params.get("ids").and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok()) {
            Some(ids) => RpcResponse::from_result(id, manager.ping_vpn_batch(ids).await),
            None => RpcResponse::err(id, "missing profile IDs"),
        },
        "ping_vpn" => match param_str(&params, "id") {
            Some(vpn_id) => RpcResponse::from_result(id, manager.ping_vpn(vpn_id).await),
            None => RpcResponse::err(id, "missing required string parameter 'id'"),
        },
        "delete_vpn" => match param_str(&params, "id") {
            Some(vpn_id) => RpcResponse::from_result(id, manager.delete_vpn(vpn_id).await),
            None => RpcResponse::err(id, "missing required string parameter 'id'"),
        },
        "export_encrypted_backup" => match param_str(&params, "passphrase") {
            Some(passphrase) => {
                let mgr = Arc::clone(manager);
                let res = tokio::task::spawn_blocking(move || mgr.export_encrypted_backup(passphrase))
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| r.map_err(|e| e.to_string()));
                RpcResponse::from_result(id, res)
            }
            None => RpcResponse::err(id, "missing required string parameter 'passphrase'"),
        },
        "import_encrypted_backup" => {
            match (param_str(&params, "base64_blob"), param_str(&params, "passphrase")) {
                (Some(blob), Some(passphrase)) => {
                    let mgr = Arc::clone(manager);
                    let res = tokio::task::spawn_blocking(move || {
                        mgr.import_encrypted_backup(blob, passphrase)
                    })
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| r.map_err(|e| e.to_string()));
                    RpcResponse::from_result(id, res)
                }
                _ => RpcResponse::err(
                    id,
                    "missing required string parameters 'base64_blob' and 'passphrase'",
                ),
            }
        }
        "toggle_favorite_service" => {
            match param_str(&params, "service_id").or_else(|| param_str(&params, "id")) {
                Some(service_id) => {
                    let mut list = manager.get_state().favorite_services;
                    if let Some(pos) = list.iter().position(|s| s == &service_id) {
                        list.remove(pos);
                    } else {
                        list.push(service_id);
                    }
                    RpcResponse::from_result(
                        id,
                        manager.update_settings(SettingsPatch {
                            favorite_services: Some(list),
                            ..Default::default()
                        }),
                    )
                }
                None => RpcResponse::err(id, "missing required string parameter 'service_id'"),
            }
        }
        "toggle_favorite_strategy" => {
            match param_str(&params, "strategy_id").or_else(|| param_str(&params, "id")) {
                Some(strategy_id) => {
                    let mut list = manager.get_state().favorite_strategies;
                    if let Some(pos) = list.iter().position(|s| s == &strategy_id) {
                        list.remove(pos);
                    } else {
                        list.push(strategy_id);
                    }
                    RpcResponse::from_result(
                        id,
                        manager.update_settings(SettingsPatch {
                            favorite_strategies: Some(list),
                            ..Default::default()
                        }),
                    )
                }
                None => RpcResponse::err(id, "missing required string parameter 'strategy_id'"),
            }
        }
        "add_custom_domain" => match param_str(&params, "domain") {
            Some(domain) => {
                let mut list = manager.get_state().custom_domains;
                let cleaned = domain.trim().to_string();
                if !cleaned.is_empty() && !list.iter().any(|d| d.eq_ignore_ascii_case(&cleaned)) {
                    list.push(cleaned);
                }
                RpcResponse::from_result(
                    id,
                    manager.update_settings(SettingsPatch {
                        custom_domains: Some(list),
                        ..Default::default()
                    }),
                )
            }
            None => RpcResponse::err(id, "missing required string parameter 'domain'"),
        },
        "remove_custom_domain" => match param_str(&params, "domain") {
            Some(domain) => {
                let cleaned = domain.trim();
                let mut list = manager.get_state().custom_domains;
                list.retain(|d| !d.eq_ignore_ascii_case(cleaned));
                RpcResponse::from_result(
                    id,
                    manager.update_settings(SettingsPatch {
                        custom_domains: Some(list),
                        ..Default::default()
                    }),
                )
            }
            None => RpcResponse::err(id, "missing required string parameter 'domain'"),
        },
        "set_monitored_services" => {
            let services_val = params
                .get("services")
                .or_else(|| params.get("monitored_services"))
                .cloned();
            match services_val.and_then(|v| serde_json::from_value::<Vec<String>>(v).ok()) {
                Some(services) => RpcResponse::from_result(
                    id,
                    manager.update_settings(SettingsPatch {
                        monitored_services: Some(services),
                        ..Default::default()
                    }),
                ),
                None => RpcResponse::err(id, "missing required string array parameter 'services'"),
            }
        }
        "clear_history" => RpcResponse::from_result(id, manager.clear_history()),
        "check_strategy_updates" => RpcResponse::from_result(
            id,
            Ok::<_, String>(manager.check_strategy_updates().await),
        ),
        "sync_upstream_strategies" => {
            match params
                .get("filenames")
                .cloned()
                .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok())
            {
                Some(filenames) => {
                    RpcResponse::from_result(id, manager.sync_upstream_strategies(filenames).await)
                }
                None => {
                    RpcResponse::err(id, "missing required string array parameter 'filenames'")
                }
            }
        }
        "set_twitch_1080p_mode" => match param_str(&params, "mode") {
            Some(mode) => {
                let custom_ip = param_str(&params, "custom_ip");
                let services = params
                    .get("services")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<Vec<String>>(v).ok());
                RpcResponse::from_result(
                    id,
                    manager.set_twitch_1080p_mode(mode, custom_ip, services).await,
                )
            }
            None => RpcResponse::err(id, "missing required string parameter 'mode'"),
        },
        "check_twitch_sni" => {
            let custom_ip = param_str(&params, "custom_ip");
            RpcResponse::from_result(id, manager.check_twitch_sni(custom_ip).await)
        }
        "check_network_conflicts" => {
            let mgr = Arc::clone(manager);
            let result = tokio::task::spawn_blocking(move || mgr.check_network_conflicts())
                .await
                .map_err(|_| "Conflict check unavailable".to_string())
                .and_then(|r| r.map_err(|e| e.to_string()));
            RpcResponse::from_result(id, result)
        },
        "stop_conflict_target" => Box::pin(async move {
            let pid = params
                .get("pid")
                .and_then(|v| v.as_u64())
                .and_then(|n| u32::try_from(n).ok());
            let service = param_str(&params, "service");
            let mgr = Arc::clone(manager);
            let result = tokio::task::spawn_blocking(move || mgr.stop_conflict_target(pid, service))
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r.map_err(|e| e.to_string()));
            RpcResponse::from_result(id, result)
        }).await,
        "test_youtube_cdn" => RpcResponse::from_result(id, manager.test_youtube_cdn().await),
        "generate_warp_profile" => match warp_format_param(&params) {
            Ok(format) => {
                let options: Option<zhub_core::types::WarpGeneratorOptions> = params
                    .get("options")
                    .and_then(|v| serde_json::from_value(v.clone()).ok());
                RpcResponse::from_result(id, manager.generate_warp_profile(format, options).await)
            }
            Err(message) => RpcResponse::err(id, message),
        },
        "run_targeted_scan" => {
            let favorites_only = params
                .get("favorites_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let target_domain = param_str(&params, "target_domain");
            RpcResponse::from_result(
                id,
                manager
                    .run_targeted_scan(favorites_only, target_domain)
                    .await,
            )
        }
        "reinstall_zapret" => RpcResponse::from_result(id, manager.reinstall_zapret().await),
        other => RpcResponse::err(id, format!("unknown method '{other}'")),
    }
}

async fn read_bounded_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> std::io::Result<Option<String>> {
    let mut buf = Vec::with_capacity(256);
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + pos + 1 > MAX_LINE_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "request exceeds maximum line size",
                ));
            }
            buf.extend_from_slice(&available[..=pos]);
            reader.consume(pos + 1);
            break;
        } else {
            if buf.len() + available.len() > MAX_LINE_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "request exceeds maximum line size",
                ));
            }
            let len = available.len();
            buf.extend_from_slice(available);
            reader.consume(len);
        }
    }

    if HTTP_PREFIXES.iter().any(|p| buf.starts_with(p)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "HTTP requests are rejected",
        ));
    }

    let line = String::from_utf8(buf).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "request must be valid UTF-8")
    })?;
    Ok(Some(line))
}

async fn write_json_line<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(value).unwrap_or_else(|_| {
        br#"{"id":null,"ok":false,"error":"response serialization failed"}"#.to_vec()
    });
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await
}

async fn write_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &RpcResponse,
) -> std::io::Result<()> {
    write_json_line(writer, resp).await
}

async fn stream_events<R, W>(
    manager: Arc<AppManager>,
    id: Value,
    reader: &mut BufReader<R>,
    writer: Arc<Mutex<W>>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut rx = manager.subscribe();
    {
        let mut w = writer.lock().await;
        if write_response(&mut *w, &RpcResponse::success(id, json!({"subscribed": true})))
            .await
            .is_err()
        {
            return;
        }
    }

    let mut eof_buf = [0u8; 64];
    loop {
        tokio::select! {
            ev = rx.recv() => {
                let to_send = match ev {
                    Ok(app_event) => app_event,
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::debug!("daemon event subscriber lagged by {skipped}; resyncing state");
                        AppEvent::StateChanged(Box::new(manager.get_state()))
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                let mut w = writer.lock().await;
                if write_json_line(&mut *w, &to_send).await.is_err() {
                    break;
                }
            }
            read_res = reader.read(&mut eof_buf) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    }
}

#[cfg(windows)]
mod transport {
    use super::*;
    use hmac::{Hmac, Mac};
    use rand::RngCore;
    use sha2::Sha256;
    use std::path::PathBuf;
    use subtle::ConstantTimeEq;
    use tokio::net::{TcpListener, TcpStream};
    use zhub_core::platform::atomic_write_bytes;

    type HmacSha256 = Hmac<Sha256>;

    #[derive(Debug, Deserialize)]
    struct AuthEnvelope {
        hmac: String,
        payload: String,
    }

    fn verify_hmac(secret_hex: &str, payload: &str, provided_hex: &str) -> bool {
        let Ok(provided_bytes) = hex::decode(provided_hex.trim()) else {
            return false;
        };
        let Ok(mut mac) = HmacSha256::new_from_slice(secret_hex.as_bytes()) else {
            return false;
        };
        mac.update(payload.as_bytes());
        let expected = mac.finalize().into_bytes();
        if expected.len() != provided_bytes.len() {
            return false;
        }
        bool::from(expected.as_slice().ct_eq(provided_bytes.as_slice()))
    }

    async fn handle_client(stream: TcpStream, manager: Arc<AppManager>, secret_hex: Arc<String>) {
        let (read_half, write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let writer = Arc::new(Mutex::new(write_half));
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));

        loop {
            let line = match read_bounded_line(&mut reader).await {
                Ok(Some(l)) => l,
                Ok(None) => break,
                Err(e) => {
                    let mut w = writer.lock().await;
                    let _ = write_response(&mut *w, &RpcResponse::err(Value::Null, e.to_string())).await;
                    break;
                }
            };

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let envelope: AuthEnvelope = match serde_json::from_str(trimmed) {
                Ok(env) => env,
                Err(_) => {
                    let mut w = writer.lock().await;
                    let _ = write_response(
                        &mut *w,
                        &RpcResponse::err(Value::Null, "unauthorized: expected {hmac, payload} envelope"),
                    )
                    .await;
                    continue;
                }
            };

            if !verify_hmac(&secret_hex, &envelope.payload, &envelope.hmac) {
                let mut w = writer.lock().await;
                let _ = write_response(
                    &mut *w,
                    &RpcResponse::err(Value::Null, "unauthorized: invalid HMAC"),
                )
                .await;
                continue;
            }

            let req: RpcRequest = match serde_json::from_str(&envelope.payload) {
                Ok(r) => r,
                Err(e) => {
                    let mut w = writer.lock().await;
                    let _ = write_response(
                        &mut *w,
                        &RpcResponse::err(Value::Null, format!("invalid JSON-RPC payload: {e}")),
                    )
                    .await;
                    continue;
                }
            };

            if req.method == "subscribe_events" {
                stream_events(Arc::clone(&manager), req.id, &mut reader, Arc::clone(&writer)).await;
                break;
            }

            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                break;
            };
            let mgr = Arc::clone(&manager);
            let w_arc = Arc::clone(&writer);
            tokio::spawn(async move {
                let _permit = permit;
                let resp = dispatch_rpc(&mgr, req).await;
                let mut w = w_arc.lock().await;
                let _ = write_response(&mut *w, &resp).await;
            });
        }
    }

    pub async fn run_server(manager: Arc<AppManager>, paths: &AppPaths) -> std::io::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();

        let mut secret_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut secret_bytes);
        let secret_hex = Arc::new(hex::encode(secret_bytes));

        let daemon_file: PathBuf = paths.data_dir.join("daemon.json");
        let meta = json!({
            "host": "127.0.0.1",
            "port": port,
            "secret": secret_hex.as_str(),
            "pid": std::process::id(),
            "version": ZHUB_VERSION,
        });
        let meta_bytes = serde_json::to_vec_pretty(&meta)
            .map_err(std::io::Error::other)?;
        atomic_write_bytes(&daemon_file, &meta_bytes, true)
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        tracing::info!(
            "zhub-daemon v{} listening on 127.0.0.1:{} (metadata: {})",
            ZHUB_VERSION,
            port,
            daemon_file.display()
        );

        let shutdown = tokio::signal::ctrl_c();
        tokio::pin!(shutdown);
        let client_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    tracing::info!("shutdown signal received");
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _addr)) => {
                            let Ok(permit) = Arc::clone(&client_sem).try_acquire_owned() else {
                                tracing::warn!("TCP client limit reached, dropping connection");
                                drop(stream);
                                continue;
                            };
                            let mgr = Arc::clone(&manager);
                            let sec = Arc::clone(&secret_hex);
                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_client(stream, mgr, sec).await;
                            });
                        }
                        Err(e) => {
                            tracing::warn!("TCP accept error: {e}");
                        }
                    }
                }
            }
        }

        let _ = std::fs::remove_file(&daemon_file);
        Ok(())
    }
}

#[cfg(unix)]
mod transport {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::FromRawFd;
    use std::path::{Path, PathBuf};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::signal::unix::{signal, SignalKind};

    const SYSTEM_SOCKET_PATH: &str = "/run/zhub/zhub.sock";
    const OWNER_UID_FILE: &str = "/etc/zhub/owner-uid";
    const SD_LISTEN_FDS_START: std::os::unix::io::RawFd = 3;
    const ALLOWED_PEER_GROUPS: &[&str] = &["zhub", "wheel", "sudo"];

    struct UmaskGuard(libc::mode_t);

    impl UmaskGuard {
        fn set(mask: libc::mode_t) -> Self {
            let prev = unsafe { libc::umask(mask) };
            Self(prev)
        }
    }

    impl Drop for UmaskGuard {
        fn drop(&mut self) {
            unsafe {
                libc::umask(self.0);
            }
        }
    }

    fn resolve_socket_path(euid: u32) -> PathBuf {
        // When running as root (euid == 0), ALWAYS bind /run/zhub/zhub.sock
        // and strictly ignore XDG_RUNTIME_DIR.
        if euid == 0 {
            return PathBuf::from(SYSTEM_SOCKET_PATH);
        }
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
            let trimmed = runtime_dir.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join("zhub.sock");
            }
        }
        PathBuf::from(SYSTEM_SOCKET_PATH)
    }

    fn read_owner_uid() -> Option<u32> {
        if let Ok(val) = std::env::var("ZHUB_OWNER_UID") {
            if let Ok(uid) = val.trim().parse::<u32>() {
                return Some(uid);
            }
        }
        std::fs::read_to_string(OWNER_UID_FILE)
            .ok()
            .and_then(|content| content.trim().parse::<u32>().ok())
    }

    fn lookup_group_gid(group_name: &str) -> Option<u32> {
        let cname = CString::new(group_name).ok()?;
        let mut grp = unsafe { std::mem::zeroed::<libc::group>() };
        let mut result: *mut libc::group = std::ptr::null_mut();
        let mut buf = vec![0u8; 4096];
        loop {
            let rc = unsafe {
                libc::getgrnam_r(
                    cname.as_ptr(),
                    &mut grp,
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len(),
                    &mut result,
                )
            };
            if rc == libc::ERANGE && buf.len() < 1024 * 1024 {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc == 0 && !result.is_null() {
                return Some(grp.gr_gid as u32);
            }
            return None;
        }
    }

    fn chown_path(path: &Path, uid: Option<u32>, gid: Option<u32>) -> std::io::Result<()> {
        let cpath = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL byte")
        })?;
        let raw_uid = uid.map(|u| u as libc::uid_t).unwrap_or(libc::uid_t::MAX);
        let raw_gid = gid.map(|g| g as libc::gid_t).unwrap_or(libc::gid_t::MAX);
        let rc = unsafe { libc::chown(cpath.as_ptr(), raw_uid, raw_gid) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    fn peer_belongs_to_any_group(peer_uid: u32, peer_gid: u32, allowed_gids: &[u32]) -> bool {
        if allowed_gids.is_empty() {
            return false;
        }
        if allowed_gids.contains(&peer_gid) {
            return true;
        }

        let mut pwd = unsafe { std::mem::zeroed::<libc::passwd>() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let mut buf = vec![0u8; 4096];
        loop {
            let rc = unsafe {
                libc::getpwuid_r(
                    peer_uid as libc::uid_t,
                    &mut pwd,
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len(),
                    &mut result,
                )
            };
            if rc == libc::ERANGE && buf.len() < 1024 * 1024 {
                buf.resize(buf.len() * 2, 0);
                continue;
            }
            if rc != 0 || result.is_null() || pwd.pw_name.is_null() {
                return false;
            }
            break;
        }

        if allowed_gids.contains(&(pwd.pw_gid as u32)) {
            return true;
        }

        #[cfg(target_os = "linux")]
        {
            let mut ngroups: libc::c_int = 64;
            let mut groups: Vec<libc::gid_t> = vec![0; ngroups as usize];
            let rc = unsafe {
                libc::getgrouplist(pwd.pw_name, pwd.pw_gid, groups.as_mut_ptr(), &mut ngroups)
            };
            if rc < 0 && ngroups > 0 && (ngroups as usize) <= 65536 {
                groups.resize(ngroups as usize, 0);
                let rc2 = unsafe {
                    libc::getgrouplist(pwd.pw_name, pwd.pw_gid, groups.as_mut_ptr(), &mut ngroups)
                };
                if rc2 < 0 {
                    return false;
                }
            } else if rc < 0 {
                return false;
            }
            let count = (ngroups.max(0) as usize).min(groups.len());
            groups[..count]
                .iter()
                .any(|&g| allowed_gids.contains(&(g as u32)))
        }

        #[cfg(not(target_os = "linux"))]
        {
            let mut ngroups: libc::c_int = 64;
            let mut groups: Vec<libc::c_int> = vec![0; ngroups as usize];
            let rc = unsafe {
                libc::getgrouplist(
                    pwd.pw_name,
                    pwd.pw_gid as libc::c_int,
                    groups.as_mut_ptr(),
                    &mut ngroups,
                )
            };
            if rc < 0 && ngroups > 0 && (ngroups as usize) <= 65536 {
                groups.resize(ngroups as usize, 0);
                let rc2 = unsafe {
                    libc::getgrouplist(
                        pwd.pw_name,
                        pwd.pw_gid as libc::c_int,
                        groups.as_mut_ptr(),
                        &mut ngroups,
                    )
                };
                if rc2 < 0 {
                    return false;
                }
            } else if rc < 0 {
                return false;
            }
            let count = (ngroups.max(0) as usize).min(groups.len());
            groups[..count]
                .iter()
                .any(|&g| allowed_gids.contains(&(g as u32)))
        }
    }

    fn is_peer_authorized(peer_uid: u32, peer_gid: u32, expected_uid: u32) -> bool {
        if peer_uid == 0 || peer_uid == expected_uid {
            return true;
        }
        if let Some(owner_uid) = read_owner_uid() {
            if peer_uid == owner_uid {
                return true;
            }
        }
        let allowed_gids: Vec<u32> = ALLOWED_PEER_GROUPS
            .iter()
            .filter_map(|name| lookup_group_gid(name))
            .collect();
        peer_belongs_to_any_group(peer_uid, peer_gid, &allowed_gids)
    }

    fn try_systemd_socket_activation() -> std::io::Result<Option<UnixListener>> {
        let Ok(pid_str) = std::env::var("LISTEN_PID") else {
            return Ok(None);
        };
        let Ok(fds_str) = std::env::var("LISTEN_FDS") else {
            return Ok(None);
        };
        let Ok(listen_pid) = pid_str.trim().parse::<u32>() else {
            return Ok(None);
        };
        let Ok(listen_fds) = fds_str.trim().parse::<usize>() else {
            return Ok(None);
        };
        if listen_pid != std::process::id() || listen_fds < 1 {
            return Ok(None);
        }

        // Prevent child processes (nfqws2, sing-box, openvpn, nft) from inheriting
        // the systemd socket-activation listener FD.
        let fd_flags = unsafe { libc::fcntl(SD_LISTEN_FDS_START, libc::F_GETFD) };
        if fd_flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if unsafe { libc::fcntl(SD_LISTEN_FDS_START, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) }
            < 0
        {
            return Err(std::io::Error::last_os_error());
        }

        let std_listener =
            unsafe { std::os::unix::net::UnixListener::from_raw_fd(SD_LISTEN_FDS_START) };
        std_listener.set_nonblocking(true)?;
        let listener = UnixListener::from_std(std_listener)?;
        Ok(Some(listener))
    }

    async fn handle_client(stream: UnixStream, manager: Arc<AppManager>, expected_uid: u32) {
        let peer_ok = match stream.peer_cred() {
            Ok(cred) => {
                let uid = cred.uid();
                let gid = cred.gid();
                tokio::task::spawn_blocking(move || is_peer_authorized(uid, gid, expected_uid))
                    .await
                    .unwrap_or(false)
            }
            Err(_) => false,
        };
        if !peer_ok {
            tracing::warn!("rejected Unix socket peer failing SO_PEERCRED authorization");
            return;
        }

        let (read_half, write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let writer = Arc::new(Mutex::new(write_half));
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS));

        loop {
            let line = match read_bounded_line(&mut reader).await {
                Ok(Some(l)) => l,
                Ok(None) => break,
                Err(e) => {
                    let mut w = writer.lock().await;
                    let _ = write_response(&mut *w, &RpcResponse::err(Value::Null, e.to_string())).await;
                    break;
                }
            };

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let req: RpcRequest = match serde_json::from_str(trimmed) {
                Ok(r) => r,
                Err(e) => {
                    let mut w = writer.lock().await;
                    let _ = write_response(
                        &mut *w,
                        &RpcResponse::err(Value::Null, format!("invalid JSON-RPC request: {e}")),
                    )
                    .await;
                    continue;
                }
            };

            if req.method == "subscribe_events" {
                stream_events(Arc::clone(&manager), req.id, &mut reader, Arc::clone(&writer)).await;
                break;
            }

            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                break;
            };
            let mgr = Arc::clone(&manager);
            let w_arc = Arc::clone(&writer);
            tokio::spawn(async move {
                let _permit = permit;
                let resp = dispatch_rpc(&mgr, req).await;
                let mut w = w_arc.lock().await;
                let _ = write_response(&mut *w, &resp).await;
            });
        }
    }

    pub async fn run_server(manager: Arc<AppManager>, _paths: &AppPaths) -> std::io::Result<()> {
        let expected_uid = unsafe { libc::geteuid() as u32 };
        let sock_path = resolve_socket_path(expected_uid);

        let (listener, socket_activated) = if let Some(sd_listener) =
            try_systemd_socket_activation()?
        {
            tracing::info!(
                "zhub-daemon v{} using systemd socket activation (fd={}, euid={})",
                ZHUB_VERSION,
                SD_LISTEN_FDS_START,
                expected_uid
            );
            (sd_listener, true)
        } else {
            let zhub_gid = lookup_group_gid("zhub");
            let owner_uid = read_owner_uid();

            if let Some(parent) = sock_path.parent() {
                std::fs::create_dir_all(parent)?;
                if expected_uid == 0 {
                    // Directory traversal is open (0755); kernel-verified SO_PEERCRED
                    // in handle_client is the authoritative authorization gate so
                    // /etc/zhub/owner-uid, zhub, wheel, and sudo all work immediately
                    // after install without requiring a logout/re-login.
                    let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
                }
            }
            if sock_path.exists() {
                let _ = std::fs::remove_file(&sock_path);
            }

            let listener = if expected_uid == 0 {
                let _umask_guard = UmaskGuard::set(0o111);
                let l = UnixListener::bind(&sock_path)?;
                if let Some(gid) = zhub_gid {
                    let _ = chown_path(&sock_path, Some(0), Some(gid));
                }
                std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o666))?;
                l
            } else {
                let _umask_guard = UmaskGuard::set(0o177);
                let l = UnixListener::bind(&sock_path)?;
                std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;
                l
            };

            tracing::info!(
                "zhub-daemon v{} listening on {} (euid={}, zhub_gid={:?}, owner_uid={:?})",
                ZHUB_VERSION,
                sock_path.display(),
                expected_uid,
                zhub_gid,
                owner_uid
            );
            (listener, false)
        };

        let mut sigterm = signal(SignalKind::terminate())?;
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);
        let client_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));

        loop {
            tokio::select! {
                _ = &mut ctrl_c => {
                    tracing::info!("SIGINT received, shutting down");
                    break;
                }
                _ = sigterm.recv() => {
                    tracing::info!("SIGTERM received, shutting down");
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _addr)) => {
                            let Ok(permit) = Arc::clone(&client_sem).try_acquire_owned() else {
                                tracing::warn!("Unix socket client limit reached, dropping connection");
                                drop(stream);
                                continue;
                            };
                            let mgr = Arc::clone(&manager);
                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_client(stream, mgr, expected_uid).await;
                            });
                        }
                        Err(e) => {
                            tracing::warn!("Unix socket accept error: {e}");
                        }
                    }
                }
            }
        }

        if !socket_activated {
            let _ = std::fs::remove_file(&sock_path);
        }
        Ok(())
    }
}

#[tokio::main]
async fn main() {
    zhub_core::init_crypto_provider();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    // Clean up any orphaned Linux nftables/iptables NFQUEUE rules left by a prior crash.
    zhub_core::linux_fw::cleanup_stale_firewall();

    let paths = AppPaths::discover();
    let manager = AppManager::new(paths.clone());
    manager.start_scheduler();

    if let Err(err) = transport::run_server(Arc::clone(&manager), &paths).await {
        tracing::error!("zhub-daemon server error: {err}");
    }

    // Ensure any running Zapret process, VPN, TG WS Proxy, and firewall rules are cleaned up before exit.
    manager.stop_tg_proxy().await;
    if let Err(err) = manager.stop_for_shutdown().await {
        tracing::warn!("cleanup stop_for_shutdown returned: {err}");
    }
    zhub_core::linux_fw::cleanup_stale_firewall();
    tracing::info!("zhub-daemon exited cleanly");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn warp_preflight_rpc_distinguishes_omitted_format_from_wrong_type() {
        for params in [Value::Null, json!({}), json!({"format":null})] {
            assert_eq!(warp_format_param(&params), Ok(None));
        }
        let params = json!({"format":"wireguard"});
        assert_eq!(warp_format_param(&params), Ok(Some("wireguard")));
        for params in [json!({"format": 12}), json!({"format": false}), json!({"format": []}),
                       json!({"format": {}}), json!([])] {
            assert!(warp_format_param(&params).is_err(), "invalid format input must never select the default");
        }
    }

    fn test_paths(root: &Path) -> AppPaths {
        AppPaths {
            config_dir: root.join("config"),
            data_dir: root.join("data"),
            state_file: root.join("config").join("state.json"),
            secrets_file: root.join("config").join("secrets.json"),
            custom_strategies_dir: root.join("config").join("strategies"),
            zapret_dir: root.join("data").join("zapret"),
            zapret2_dir: root.join("data").join("zapret2"),
            lua_dir: root.join("data").join("zapret2").join("lua"),
            lists_dir: root.join("data").join("lists"),
            fake_dir: root.join("data").join("fake"),
            backup_dir: root.join("data").join("backups"),
        }
    }

    #[tokio::test]
    async fn dispatch_rpc_supports_full_command_parity() {
        let dir = std::env::temp_dir().join(format!("zhub-daemon-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mgr = AppManager::new(test_paths(&dir));

        let ping = dispatch_rpc(
            &mgr,
            RpcRequest {
                id: json!(1),
                method: "ping".to_string(),
                params: json!({}),
            },
        )
        .await;
        assert!(ping.ok);

        let cancel = dispatch_rpc(
            &mgr,
            RpcRequest {
                id: json!(2),
                method: "cancel_scan".to_string(),
                params: json!({}),
            },
        )
        .await;
        assert!(cancel.ok);

        let cfg = dispatch_rpc(
            &mgr,
            RpcRequest {
                id: json!(3),
                method: "get_zapret_config".to_string(),
                params: json!({}),
            },
        )
        .await;
        assert!(cfg.ok);

        let prefs = dispatch_rpc(
            &mgr,
            RpcRequest {
                id: json!(4),
                method: "update_ui_prefs".to_string(),
                params: json!({"patch": {"language": "en"}}),
            },
        )
        .await;
        assert!(prefs.ok);

        let rules = dispatch_rpc(
            &mgr,
            RpcRequest {
                id: json!(5),
                method: "save_app_rules".to_string(),
                params: json!({
                    "rules": [{"process": "firefox", "route": "vpn"}],
                    "default_route": "direct"
                }),
            },
        )
        .await;
        assert!(rules.ok);

        let combined = dispatch_rpc(&mgr, RpcRequest {
            id: json!(51),
            method: "save_combined_rules".into(),
            params: json!({"rules": [{"process":"firefox", "route":"vpn"}], "default_route":"zapret"}),
        }).await;
        assert!(combined.ok);
        assert_eq!(mgr.get_state().combined_rules[0].route, "vpn");
        assert_eq!(mgr.get_state().default_route, "direct");

        let fav = dispatch_rpc(
            &mgr,
            RpcRequest {
                id: json!(6),
                method: "toggle_favorite_service".to_string(),
                params: json!({"service_id": "steam"}),
            },
        )
        .await;
        assert!(fav.ok);

        let domain_add = dispatch_rpc(
            &mgr,
            RpcRequest {
                id: json!(7),
                method: "add_custom_domain".to_string(),
                params: json!({"domain": "example.org"}),
            },
        )
        .await;
        assert!(domain_add.ok);

        let cleared = dispatch_rpc(
            &mgr,
            RpcRequest {
                id: json!(8),
                method: "clear_history".to_string(),
                params: json!({}),
            },
        )
        .await;
        assert!(cleared.ok);

        let sync_missing = dispatch_rpc(
            &mgr,
            RpcRequest {
                id: json!(9),
                method: "sync_upstream_strategies".to_string(),
                params: json!({}),
            },
        )
        .await;
        assert!(!sync_missing.ok);
        assert!(sync_missing
            .error
            .as_deref()
            .unwrap_or("")
            .contains("filenames"));

        let twitch_bad_mode = dispatch_rpc(
            &mgr,
            RpcRequest {
                id: json!(10),
                method: "set_twitch_1080p_mode".to_string(),
                params: json!({"mode": "invalid_mode"}),
            },
        )
        .await;
        assert!(!twitch_bad_mode.ok);

        let twitch_bad_ip = dispatch_rpc(
            &mgr,
            RpcRequest {
                id: json!(11),
                method: "check_twitch_sni".to_string(),
                params: json!({"custom_ip": "127.0.0.1"}),
            },
        )
        .await;
        assert!(!twitch_bad_ip.ok);

        let conflicts = dispatch_rpc(
            &mgr,
            RpcRequest {
                id: json!(12),
                method: "check_network_conflicts".to_string(),
                params: json!({}),
            },
        )
        .await;
        assert!(conflicts.ok);

        let stop_missing = dispatch_rpc(
            &mgr,
            RpcRequest {
                id: json!(13),
                method: "stop_conflict_target".to_string(),
                params: json!({}),
            },
        )
        .await;
        assert!(!stop_missing.ok);
        assert!(!stop_missing.error.as_deref().unwrap_or("").contains("unknown method"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
