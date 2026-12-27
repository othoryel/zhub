use super::*;

/// Interface octets as seen by applications (received, transmitted).
/// Never fall back to a physical adapter: that would count unrelated traffic.
pub fn tunnel_octets() -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        let read = |key: &str| -> Option<u64> {
            std::fs::read_to_string(format!("/sys/class/net/zh-tun/statistics/{key}"))
                .ok()?.trim().parse().ok()
        };
        Some((read("rx_bytes")?, read("tx_bytes")?))
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            ConvertInterfaceAliasToLuid, GetIfEntry2, MIB_IF_ROW2,
        };
        let alias: Vec<u16> = "zh-tun".encode_utf16().chain([0]).collect();
        // SAFETY: the UTF-16 alias is NUL terminated. The zeroed POD row is
        // initialized with the LUID before asking Windows to fill its counters.
        unsafe {
            let mut row: MIB_IF_ROW2 = std::mem::zeroed();
            if ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut row.InterfaceLuid) != 0
                || GetIfEntry2(&mut row) != 0
            {
                return None;
            }
            Some((row.InOctets, row.OutOctets))
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    None
}

/// Checks for common DPI bypass & VPN conflicts (duplicate/competing tools,
/// third-party VPN apps/services, lingering Windows system proxy, IPv6 leak,
/// disabled TCP timestamps on Windows, dual nftables tables on Linux, DoH/DoT with SNI hosts).
pub fn check_network_conflicts(
    zapret_active: bool,
    zhub_vpn_runtime: Option<&str>,
    active_uses_ts: bool,
    sni_hosts_active: bool,
    data_dir: Option<&Path>,
    own_pids: &[u32],
) -> ZhubResult<Vec<crate::types::DiagnosticItem>> {
    let mut items = Vec::new();

    // 1. Conflicting DPI bypass, third-party VPN, network accelerators, WinDivert driver & stuck ZHub
    let proc_conflicts = detect_conflicting_processes(zapret_active, zhub_vpn_runtime, own_pids)?;
    let mut dpi_conflicts = proc_conflicts.dpi;
    let mut vpn_conflicts = proc_conflicts.vpn;
    let mut accel_conflicts = proc_conflicts.accelerators;
    let mut driver_conflicts = proc_conflicts.drivers;
    let mut dpi_targets = proc_conflicts.dpi_targets;
    let mut vpn_targets = proc_conflicts.vpn_targets;
    let mut accel_targets = proc_conflicts.accelerator_targets;
    let mut driver_targets = proc_conflicts.driver_targets;
    let stuck_zhub_targets = proc_conflicts.stuck_zhub_targets;
    #[cfg(not(windows))]
    let _ = data_dir;
    #[cfg(windows)]
    {
        let merge_svc = |labels: &mut Vec<String>,
                         targets: &mut Vec<crate::types::ConflictTarget>,
                         label: String,
                         svc_name: String| {
            if !labels.contains(&label) {
                labels.push(label.clone());
            }
            if let Some(existing) = targets.iter_mut().find(|t| {
                t.service
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&svc_name))
            }) {
                existing.service = Some(svc_name);
            } else if let Some(existing) = targets
                .iter_mut()
                .find(|t| t.name == label && t.service.is_none())
            {
                existing.service = Some(svc_name);
            } else {
                targets.push(crate::types::ConflictTarget {
                    name: label,
                    pid: None,
                    service: Some(svc_name),
                    process: String::new(),
                });
            }
        };

        let (svc_dpi, svc_vpn, svc_accel) = detect_conflicting_windows_services();
        for (label, svc_name) in svc_dpi {
            merge_svc(&mut dpi_conflicts, &mut dpi_targets, label, svc_name);
        }
        for (label, svc_name) in svc_vpn {
            merge_svc(&mut vpn_conflicts, &mut vpn_targets, label, svc_name);
        }
        for (label, svc_name) in svc_accel {
            merge_svc(&mut accel_conflicts, &mut accel_targets, label, svc_name);
        }

        // Direct Win32 SCM checks (locale-independent)
        if let Some(bfe) = query_windows_service_info("BFE") {
            if bfe.exists && bfe.state != 4 {
                items.push(crate::types::DiagnosticItem {
                    id: "bfe_disabled".to_string(),
                    label: "Windows Base Filtering Engine (BFE) disabled".to_string(),
                    ok: false,
                    detail: "Service BFE is not running — WinDivert cannot filter packets.".to_string(),
                    severity: "error".to_string(),
                    targets: Vec::new(),
                });
            }
        }
        if query_windows_service_info("WinDivert14").is_some_and(|s| s.exists) {
            let label = "WinDivert14 (legacy driver)".to_string();
            if !driver_conflicts.contains(&label) {
                driver_conflicts.push(label.clone());
            }
            driver_targets.push(crate::types::ConflictTarget {
                name: label,
                pid: None,
                service: Some("WinDivert14".to_string()),
                process: String::new(),
            });
        }
        if let (Some(dir), Some(wd)) = (data_dir, query_windows_service_info("WinDivert")) {
            if wd.exists {
                let norm_dir = normalize_windows_driver_path(&dir.to_string_lossy());
                let norm_bp = wd
                    .binary_path
                    .as_deref()
                    .map(normalize_windows_driver_path)
                    .unwrap_or_default();
                let exists_on_disk = !norm_bp.is_empty() && Path::new(&norm_bp).is_file();
                if !exists_on_disk {
                    let label = "WinDivert (broken path)".to_string();
                    if !driver_conflicts.contains(&label) {
                        driver_conflicts.push(label.clone());
                    }
                    driver_targets.push(crate::types::ConflictTarget {
                        name: label,
                        pid: None,
                        service: Some("WinDivert".to_string()),
                        process: String::new(),
                    });
                } else if !norm_dir.is_empty() && !norm_bp.starts_with(&norm_dir) {
                    let label = "WinDivert (foreign driver)".to_string();
                    if !driver_conflicts.contains(&label) {
                        driver_conflicts.push(label.clone());
                    }
                    driver_targets.push(crate::types::ConflictTarget {
                        name: label,
                        pid: None,
                        service: Some("WinDivert".to_string()),
                        process: String::new(),
                    });
                }
            }
        }
    }
    if !dpi_conflicts.is_empty() {
        items.push(crate::types::DiagnosticItem {
            id: "dpi_conflict".to_string(),
            label: "Conflicting DPI bypass process".to_string(),
            ok: false,
            detail: format!("Detected: {}", dpi_conflicts.join(", ")),
            severity: "warn".to_string(),
            targets: dpi_targets,
        });
    }
    if !vpn_conflicts.is_empty() {
        items.push(crate::types::DiagnosticItem {
            id: "vpn_conflict".to_string(),
            label: "VPN or proxy process detected (ownership unconfirmed)".to_string(),
            ok: false,
            detail: format!("Detected: {}", vpn_conflicts.join(", ")),
            severity: "warn".to_string(),
            targets: vpn_targets,
        });
    }
    if !accel_conflicts.is_empty() {
        items.push(crate::types::DiagnosticItem {
            id: "network_accelerator_conflict".to_string(),
            label: "Network accelerator detected".to_string(),
            ok: false,
            detail: format!("Detected: {}", accel_conflicts.join(", ")),
            severity: "warn".to_string(),
            targets: accel_targets,
        });
    }
    if !driver_conflicts.is_empty() {
        items.push(crate::types::DiagnosticItem {
            id: "driver_conflict".to_string(),
            label: "WinDivert driver conflict".to_string(),
            ok: false,
            detail: format!("Detected: {}", driver_conflicts.join(", ")),
            severity: "warn".to_string(),
            targets: driver_targets,
        });
    }
    if !cfg!(test) && proc_conflicts.stuck_zhub_count > 1 {
        items.push(crate::types::DiagnosticItem {
            id: "stuck_zhub_conflict".to_string(),
            label: "Multiple ZHub instances running".to_string(),
            ok: false,
            detail: format!("Detected: zhub ({} processes)", proc_conflicts.stuck_zhub_count),
            severity: "warn".to_string(),
            targets: stuck_zhub_targets,
        });
    }

    // 2. Lingering Windows system proxy check
    #[cfg(windows)]
    if let Some(proxy) = detect_windows_system_proxy() {
        items.push(crate::types::DiagnosticItem {
            id: "system_proxy_conflict".to_string(),
            label: "System proxy enabled".to_string(),
            ok: false,
            detail: format!("Proxy: {proxy}"),
            severity: "warn".to_string(),
            targets: Vec::new(),
        });
    }

    // 3. Global IPv6 route check (zero packets sent)
    let ipv6_global = std::net::UdpSocket::bind("[::]:0")
        .and_then(|s| s.connect("[2606:4700:4700::1111]:443"))
        .is_ok();
    if ipv6_global {
        items.push(crate::types::DiagnosticItem {
            id: "ipv6_active".to_string(),
            label: "IPv6 route active".to_string(),
            ok: true,
            detail: "IPv6 connectivity detected — some sites may bypass IPv4-only Zapret rules."
                .to_string(),
            severity: "info".to_string(),
            targets: Vec::new(),
        });
    }

    // 4. Windows TCP Timestamps check when active strategy relies on ts fooling
    #[cfg(windows)]
    if active_uses_ts && windows_tcp_timestamps_disabled() {
        items.push(crate::types::DiagnosticItem {
            id: "tcp_timestamps_disabled".to_string(),
            label: "RFC 1323 Timestamps disabled".to_string(),
            ok: false,
            detail: "Active strategy uses ts fooling. ZHub will auto-enable timestamps on Zapret start."
                .to_string(),
            severity: "warn".to_string(),
            targets: Vec::new(),
        });
    }
    #[cfg(not(windows))]
    let _ = active_uses_ts;

    // 5. DoH / DoT hint when SNI hosts overrides are enabled
    if sni_hosts_active {
        let doh_detected = detect_system_doh_dot();
        if doh_detected {
            items.push(crate::types::DiagnosticItem {
                id: "doh_hosts_conflict".to_string(),
                label: "Encrypted DNS (DoH/DoT) enabled".to_string(),
                ok: true,
                detail: "Encrypted DNS may ignore hosts entries used by SNI proxy mode."
                    .to_string(),
                severity: "warn".to_string(),
                targets: Vec::new(),
            });
        }
    }

    // 6. Linux dual/conflicting nftables check
    #[cfg(target_os = "linux")]
    {
        let nft_bin = ["/usr/sbin/nft", "/sbin/nft", "nft"]
            .into_iter()
            .find(|p| *p == "nft" || Path::new(p).is_file())
            .unwrap_or("nft");
        if let Ok(out) = Command::new(nft_bin)
            .args(["list", "tables"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let has_v1 = text.lines().any(|l| l.trim().ends_with(" zapret"));
            let has_v2 = text.lines().any(|l| l.trim().ends_with(" zapret2"));
            let has_zhub = text.lines().any(|l| l.trim().ends_with(" zhub_zapret"));
            if (has_v1 && has_v2) || (has_zhub && (has_v1 || has_v2)) {
                items.push(crate::types::DiagnosticItem {
                    id: "dual_nftables".to_string(),
                    label: "Conflicting zapret nftables tables exist".to_string(),
                    ok: false,
                    detail: "Use clean reinstall in Settings if packets get dropped or filtered twice."
                        .to_string(),
                    severity: "warn".to_string(),
                    targets: Vec::new(),
                });
            }
        }
    }

    Ok(items)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ProcessConflicts {
    pub dpi: Vec<String>,
    pub vpn: Vec<String>,
    pub accelerators: Vec<String>,
    pub drivers: Vec<String>,
    pub stuck_zhub_count: usize,
    pub dpi_targets: Vec<crate::types::ConflictTarget>,
    pub vpn_targets: Vec<crate::types::ConflictTarget>,
    pub accelerator_targets: Vec<crate::types::ConflictTarget>,
    pub driver_targets: Vec<crate::types::ConflictTarget>,
    pub stuck_zhub_targets: Vec<crate::types::ConflictTarget>,
}

pub(super) fn known_service_for_process(lower_exe: &str) -> Option<&'static str> {
    match lower_exe {
        "warp-svc.exe" => Some("CloudflareWARP"),
        "amneziavpn-service.exe" => Some("AmneziaVPN-service"),
        "nordvpn-service.exe" => Some("nordvpn-service"),
        "protonvpnservice.exe" => Some("ProtonVPN Service"),
        "mullvad-daemon.exe" => Some("MullvadVPN"),
        "windscribeservice.exe" => Some("WindscribeService"),
        "nlsvc.exe" => Some("nlsvc"),
        "killernetworkservice.exe" => Some("KillerNetworkService"),
        "gamefirstservice.exe" => Some("GameFirstService"),
        "spd.exe" => Some("cFosSpeedS"),
        _ => None,
    }
}

pub(crate) fn classify_process_conflicts(
    processes: &[(String, Option<u32>)],
    zapret_active: bool,
    zhub_vpn_runtime: Option<&str>,
    own_pids: &[u32],
) -> ProcessConflicts {
    let mut dpi = Vec::new();
    let mut vpn = Vec::new();
    let mut accelerators = Vec::new();
    let drivers = Vec::new();
    let mut dpi_targets = Vec::new();
    let mut vpn_targets = Vec::new();
    let mut accelerator_targets = Vec::new();
    let driver_targets = Vec::new();
    let mut stuck_zhub_targets = Vec::new();

    let push_unique = |list: &mut Vec<String>, label: &str| {
        if !list.iter().any(|x| x == label) {
            list.push(label.to_string());
        }
    };
    let is_own = |pid: Option<u32>| pid.is_some_and(|p| own_pids.contains(&p));
    let push_target = |targets: &mut Vec<crate::types::ConflictTarget>,
                       label: &str,
                       pid: Option<u32>,
                       service: Option<&str>,
                       orig_name: &str| {
        if pid.is_some_and(|p| own_pids.contains(&p)) {
            return;
        }
        if let Some(p) = pid {
            if targets.iter().any(|t| t.pid == Some(p)) {
                return;
            }
        }
        targets.push(crate::types::ConflictTarget {
            name: label.to_string(),
            pid,
            service: service.map(str::to_string),
            process: orig_name.to_string(),
        });
    };

    let mut winws_procs: Vec<(String, Option<u32>)> = Vec::new();
    let mut nfqws_procs: Vec<(String, Option<u32>)> = Vec::new();
    let mut singbox_procs: Vec<(String, Option<u32>)> = Vec::new();
    let mut openvpn_procs: Vec<(String, Option<u32>)> = Vec::new();
    let mut amneziawg_procs: Vec<(String, Option<u32>)> = Vec::new();
    let mut stuck_zhub_count = 0usize;

    for (raw, pid_opt) in processes {
        let orig = raw.trim();
        let pid = *pid_opt;
        let name = orig.to_ascii_lowercase();
        let svc_hint = known_service_for_process(&name);
        match name.as_str() {
            "zhub.exe" | "zhub" => {
                stuck_zhub_count += 1;
                if pid.is_some() && !is_own(pid) {
                    push_target(&mut stuck_zhub_targets, "ZHub", pid, None, orig);
                }
            }
            "winws.exe" | "winws2.exe" => winws_procs.push((orig.to_string(), pid)),
            "nfqws" | "nfqws2" => nfqws_procs.push((orig.to_string(), pid)),
            "sing-box.exe" | "sing-box" => singbox_procs.push((orig.to_string(), pid)),
            "openvpn.exe" | "openvpn" => openvpn_procs.push((orig.to_string(), pid)),
            "amneziawg.exe" => amneziawg_procs.push((orig.to_string(), pid)),
            "goodbyedpi.exe" => {
                push_unique(&mut dpi, "GoodbyeDPI");
                push_target(&mut dpi_targets, "GoodbyeDPI", pid, svc_hint, orig);
            }
            "ciadpi.exe" | "byedpi.exe" | "byedpi" | "ciadpi" => {
                push_unique(&mut dpi, "ByeDPI");
                push_target(&mut dpi_targets, "ByeDPI", pid, svc_hint, orig);
            }
            "spoofdpi.exe" | "spoofdpi" => {
                push_unique(&mut dpi, "SpoofDPI");
                push_target(&mut dpi_targets, "SpoofDPI", pid, svc_hint, orig);
            }
            "powertunnel.exe" => {
                push_unique(&mut dpi, "PowerTunnel");
                push_target(&mut dpi_targets, "PowerTunnel", pid, svc_hint, orig);
            }
            "greentunnel.exe" => {
                push_unique(&mut dpi, "GreenTunnel");
                push_target(&mut dpi_targets, "GreenTunnel", pid, svc_hint, orig);
            }
            "zapret-tray.exe" => {
                push_unique(&mut dpi, "Zapret Tray");
                push_target(&mut dpi_targets, "Zapret Tray", pid, svc_hint, orig);
            }
            "blockcheck.exe" => {
                push_unique(&mut dpi, "blockcheck");
                push_target(&mut dpi_targets, "blockcheck", pid, svc_hint, orig);
            }
            "youtubeunblock" => {
                push_unique(&mut dpi, "youtubeUnblock");
                push_target(&mut dpi_targets, "youtubeUnblock", pid, svc_hint, orig);
            }
            "amneziavpn.exe" | "amneziavpn-service.exe" | "amneziavpn" => {
                push_unique(&mut vpn, "AmneziaVPN");
                push_target(&mut vpn_targets, "AmneziaVPN", pid, svc_hint, orig);
            }
            "wireguard.exe" | "wg-quick" => {
                push_unique(&mut vpn, "WireGuard");
                push_target(&mut vpn_targets, "WireGuard", pid, svc_hint, orig);
            }
            "warp-svc.exe" | "cloudflare warp.exe" | "warp-cli.exe" | "warp-svc" => {
                push_unique(&mut vpn, "Cloudflare WARP");
                push_target(&mut vpn_targets, "Cloudflare WARP", pid, svc_hint, orig);
            }
            "openvpn-gui.exe" | "ovpnconnector.exe" => {
                push_unique(&mut vpn, "OpenVPN");
                push_target(&mut vpn_targets, "OpenVPN", pid, svc_hint, orig);
            }
            "xray.exe" | "v2ray.exe" | "v2rayn.exe" | "xray" | "v2ray" => {
                push_unique(&mut vpn, "v2rayN / Xray");
                push_target(&mut vpn_targets, "v2rayN / Xray", pid, svc_hint, orig);
            }
            "hiddify.exe" | "hiddifycli.exe" | "hiddify" => {
                push_unique(&mut vpn, "Hiddify");
                push_target(&mut vpn_targets, "Hiddify", pid, svc_hint, orig);
            }
            "nekobox.exe" | "nekobox_core.exe" | "nekoray.exe" | "throne.exe" => {
                push_unique(&mut vpn, "NekoBox / Nekoray");
                push_target(&mut vpn_targets, "NekoBox / Nekoray", pid, svc_hint, orig);
            }
            "mihomo.exe" | "clash.exe" | "clash-verge.exe" | "flclash.exe" | "mihomo" => {
                push_unique(&mut vpn, "Clash / Mihomo");
                push_target(&mut vpn_targets, "Clash / Mihomo", pid, svc_hint, orig);
            }
            "happ.exe" | "karing.exe" => {
                push_unique(&mut vpn, "Happ / Karing");
                push_target(&mut vpn_targets, "Happ / Karing", pid, svc_hint, orig);
            }
            "adguardvpn.exe" | "adguardvpnsvc.exe" => {
                push_unique(&mut vpn, "AdGuard VPN");
                push_target(&mut vpn_targets, "AdGuard VPN", pid, svc_hint, orig);
            }
            "nordvpn-service.exe" | "nordlynx.exe" => {
                push_unique(&mut vpn, "NordVPN");
                push_target(&mut vpn_targets, "NordVPN", pid, svc_hint, orig);
            }
            "protonvpnservice.exe" | "protonvpn.wireguardservice.exe" => {
                push_unique(&mut vpn, "Proton VPN");
                push_target(&mut vpn_targets, "Proton VPN", pid, svc_hint, orig);
            }
            "mullvad-daemon.exe" | "mullvad-daemon" => {
                push_unique(&mut vpn, "Mullvad VPN");
                push_target(&mut vpn_targets, "Mullvad VPN", pid, svc_hint, orig);
            }
            "windscribeservice.exe" => {
                push_unique(&mut vpn, "Windscribe");
                push_target(&mut vpn_targets, "Windscribe", pid, svc_hint, orig);
            }
            "expressvpnd.exe" => {
                push_unique(&mut vpn, "ExpressVPN");
                push_target(&mut vpn_targets, "ExpressVPN", pid, svc_hint, orig);
            }
            "outline.exe" | "outlineclient.exe" => {
                push_unique(&mut vpn, "Outline VPN");
                push_target(&mut vpn_targets, "Outline VPN", pid, svc_hint, orig);
            }
            "psiphon3.exe" => {
                push_unique(&mut vpn, "Psiphon");
                push_target(&mut vpn_targets, "Psiphon", pid, svc_hint, orig);
            }
            "radminvpn.exe" | "rvpn.exe" => {
                push_unique(&mut vpn, "Radmin VPN");
                push_target(&mut vpn_targets, "Radmin VPN", pid, svc_hint, orig);
            }
            "tailscaled.exe" => {
                push_unique(&mut vpn, "Tailscale");
                push_target(&mut vpn_targets, "Tailscale", pid, svc_hint, orig);
            }
            "zerotier-one_x64.exe" => {
                push_unique(&mut vpn, "ZeroTier");
                push_target(&mut vpn_targets, "ZeroTier", pid, svc_hint, orig);
            }
            // Network accelerators / packet shapers that break WinDivert desync
            "killernetworkservice.exe"
            | "killeranalyticsservice.exe"
            | "xtendutilityservice.exe"
            | "kndbwm.exe"
            | "kapsservice.exe"
            | "killernetworkmanager.exe"
            | "killercontrolcenter.exe"
            | "rivetdynamicbandwidthmanagement.exe" => {
                push_unique(&mut accelerators, "Killer Network");
                push_target(&mut accelerator_targets, "Killer Network", pid, svc_hint, orig);
            }
            "gamefirstservice.exe"
            | "gamefirst.exe"
            | "gamefirst_v.exe"
            | "gamefirst_vi.exe"
            | "gamefirst_vii.exe"
            | "gamefirst_viii.exe" => {
                push_unique(&mut accelerators, "ASUS GameFirst");
                push_target(&mut accelerator_targets, "ASUS GameFirst", pid, svc_hint, orig);
            }
            "spd.exe" | "cfosspeed.exe" | "lanmanager.exe" | "cfos.exe" => {
                push_unique(&mut accelerators, "cFosSpeed / LAN Manager");
                push_target(&mut accelerator_targets, "cFosSpeed / LAN Manager", pid, svc_hint, orig);
            }
            "smartbyteservice.exe" | "smartbytenetworkservice.exe" => {
                push_unique(&mut accelerators, "SmartByte");
                push_target(&mut accelerator_targets, "SmartByte", pid, svc_hint, orig);
            }
            "nlsvc.exe" => {
                push_unique(&mut accelerators, "NetLimiter");
                push_target(&mut accelerator_targets, "NetLimiter", pid, svc_hint, orig);
            }
            _ => {}
        }
    }

    let winws_count = winws_procs.len();
    if (!zapret_active && winws_count > 0) || winws_count > 1 {
        push_unique(&mut dpi, &format!("Zapret / winws ({winws_count})"));
        for (orig, pid) in winws_procs {
            if !is_own(pid) {
                push_target(&mut dpi_targets, "Zapret / winws", pid, None, &orig);
            }
        }
    }
    let nfqws_count = nfqws_procs.len();
    if (!zapret_active && nfqws_count > 0) || nfqws_count > 1 {
        push_unique(&mut dpi, &format!("Zapret / nfqws ({nfqws_count})"));
        for (orig, pid) in nfqws_procs {
            if !is_own(pid) {
                push_target(&mut dpi_targets, "Zapret / nfqws", pid, None, &orig);
            }
        }
    }
    // A runtime kind or a process count is not evidence that a specific
    // process belongs to ZHub. Only its currently held live-child PID is.
    for (orig, pid) in singbox_procs {
        if !is_own(pid) {
            push_unique(&mut vpn, "sing-box");
            push_target(&mut vpn_targets, "sing-box", pid, None, &orig);
        }
    }
    if !openvpn_procs.is_empty() {
        push_unique(&mut vpn, "OpenVPN");
        for (orig, pid) in openvpn_procs {
            if !is_own(pid) {
                push_target(&mut vpn_targets, "OpenVPN", pid, None, &orig);
            }
        }
    }
    let amneziawg_count = amneziawg_procs.len();
    if (zhub_vpn_runtime != Some("amneziawg") && amneziawg_count > 0) || amneziawg_count > 1 {
        push_unique(&mut vpn, "AmneziaWG");
        for (orig, pid) in amneziawg_procs {
            if !is_own(pid) {
                push_target(&mut vpn_targets, "AmneziaWG", pid, None, &orig);
            }
        }
    }

    ProcessConflicts {
        dpi,
        vpn,
        accelerators,
        drivers,
        stuck_zhub_count,
        dpi_targets,
        vpn_targets,
        accelerator_targets,
        driver_targets,
        stuck_zhub_targets,
    }
}

pub(super) fn detect_conflicting_processes(
    zapret_active: bool,
    zhub_vpn_runtime: Option<&str>,
    own_pids: &[u32],
) -> ZhubResult<ProcessConflicts> {
    let mut procs: Vec<(String, Option<u32>)> = Vec::new();
    #[cfg(windows)]
    {
        let snapshot = enumerate_windows_processes()
            .ok_or_else(|| ZhubError::Platform("Unable to query processes".into()))?;
        for (name, pid) in snapshot {
            procs.push((name, Some(pid)));
        }
    }
    #[cfg(target_os = "linux")]
    {
        let entries = fs::read_dir("/proc").map_err(|_| ZhubError::Platform("Unable to query processes".into()))?;
        {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                let Ok(pid) = name_str.parse::<u32>() else {
                    continue;
                };
                if let Ok(comm) = fs::read_to_string(entry.path().join("comm")) {
                    let c = comm.trim();
                    if !c.is_empty() {
                        procs.push((c.to_string(), Some(pid)));
                    }
                }
            }
        }
    }
    if !procs.iter().any(|(_, pid)| pid.is_some()) {
        return Err(ZhubError::Platform("Process snapshot unavailable".into()));
    }
    Ok(classify_process_conflicts(&procs, zapret_active, zhub_vpn_runtime, own_pids))
}

#[cfg(windows)]
static TCP_TIMESTAMPS_DISABLED_CACHE: std::sync::LazyLock<
    std::sync::Mutex<Option<(std::time::Instant, bool)>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(None));

#[cfg(windows)]
pub(super) fn mark_windows_tcp_timestamps_enabled_in_cache() {
    if let Ok(mut guard) = TCP_TIMESTAMPS_DISABLED_CACHE.lock() {
        *guard = Some((std::time::Instant::now(), false));
    }
}

#[cfg(windows)]
fn windows_tcp_timestamps_disabled() -> bool {
    const CACHE_TTL: Duration = Duration::from_secs(60);
    if let Ok(guard) = TCP_TIMESTAMPS_DISABLED_CACHE.lock() {
        if let Some((checked_at, disabled)) = *guard {
            if checked_at.elapsed() < CACHE_TTL {
                return disabled;
            }
        }
    }
    let netsh = std::env::var_os("SystemRoot")
        .map(|root| PathBuf::from(root).join("System32").join("netsh.exe"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\netsh.exe"));
    let disabled = Command::new(netsh)
        .args(["interface", "tcp", "show", "global"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .is_some_and(|out| {
            let text = decode_windows_oem(&out.stdout).to_lowercase();
            text.lines().any(|l| {
                (l.contains("timestamp")
                    || l.contains("отметки времени")
                    || l.contains("метки времени"))
                    && (l.contains("disabled") || l.contains("отключ"))
            })
        });
    if let Ok(mut guard) = TCP_TIMESTAMPS_DISABLED_CACHE.lock() {
        *guard = Some((std::time::Instant::now(), disabled));
    }
    disabled
}

#[cfg(windows)]
pub(super) type ConflictingWindowsServices = (
    Vec<(String, String)>,
    Vec<(String, String)>,
    Vec<(String, String)>,
);

#[cfg(windows)]
fn classify_conflicting_windows_services<'a>(
    service_names: impl IntoIterator<Item = &'a str>,
) -> ConflictingWindowsServices {
    let mut dpi: Vec<(String, String)> = Vec::new();
    let mut vpn: Vec<(String, String)> = Vec::new();
    let mut accel: Vec<(String, String)> = Vec::new();
    let push_unique = |list: &mut Vec<(String, String)>, label: &str, svc: &str| {
        if !list.iter().any(|(_, s)| s.eq_ignore_ascii_case(svc)) {
            list.push((label.to_string(), svc.to_string()));
        }
    };
    for raw in service_names {
        let svc = raw.trim();
        if svc.is_empty() {
            continue;
        }
        let lower = svc.to_ascii_lowercase();
        // ZHub runs winws/winws2 as child processes, never as Windows services.
        if matches!(
            lower.as_str(),
            "zapret" | "zapret1" | "zapret2" | "winws" | "winws1" | "winws2"
        ) {
            push_unique(&mut dpi, "Zapret service", svc);
        } else if matches!(lower.as_str(), "goodbyedpi" | "byedpi") {
            push_unique(&mut dpi, "GoodbyeDPI / ByeDPI", svc);
        } else if lower.starts_with("amneziawgtunnel$") && lower != "amneziawgtunnel$zhub-awg" {
            push_unique(&mut vpn, "AmneziaWG Tunnel Service", svc);
        } else if lower.starts_with("wireguardtunnel$") || lower == "wireguardmanager" {
            push_unique(&mut vpn, "WireGuard Tunnel Service", svc);
        } else if matches!(
            lower.as_str(),
            "cloudflarewarp"
                | "amneziavpn-service"
                | "openvpnservice"
                | "openvpnserviceinteractive"
                | "nordvpn-service"
                | "protonvpnservice"
                | "mullvad-daemon"
                | "windscribeservice"
                | "radminvpn"
                | "tailscale"
                | "zerotieroneservice"
        ) {
            push_unique(&mut vpn, svc, svc);
        } else if matches!(
            lower.as_str(),
            "killernetworkservice"
                | "killer network service"
                | "kndbwm"
                | "kapsservice"
                | "killer analytics service"
                | "xtendutilityservice"
        ) {
            push_unique(&mut accel, "Killer Network", svc);
        } else if lower == "cfosspeeds" {
            push_unique(&mut accel, "cFosSpeed / LAN Manager", svc);
        } else if lower == "gamefirstservice" {
            push_unique(&mut accel, "ASUS GameFirst", svc);
        } else if lower == "smartbyte network service" {
            push_unique(&mut accel, "SmartByte", svc);
        } else if lower == "nlsvc" {
            push_unique(&mut accel, "NetLimiter", svc);
        }
    }
    (dpi, vpn, accel)
}

#[cfg(windows)]
fn enumerate_active_windows_services() -> Vec<String> {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::ERROR_MORE_DATA;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
        SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE,
        SERVICE_WIN32,
    };

    struct ScmHandle(SC_HANDLE);
    impl Drop for ScmHandle {
        fn drop(&mut self) {
            unsafe { CloseServiceHandle(self.0) };
        }
    }

    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ENUMERATE_SERVICE) };
    if manager.is_null() {
        return Vec::new();
    }
    let manager = ScmHandle(manager);

    let mut names = Vec::new();
    let mut resume_handle: u32 = 0;
    let word_size = std::mem::size_of::<usize>();
    let entry_size = std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
    let mut buf_bytes: usize = 64 * 1024;
    let mut buf: Vec<usize> = vec![0; buf_bytes.div_ceil(word_size)];

    for _ in 0..16 {
        let mut bytes_needed: u32 = 0;
        let mut services_returned: u32 = 0;
        let cap_bytes = (buf.len() * word_size) as u32;
        let ok = unsafe {
            EnumServicesStatusExW(
                manager.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                buf.as_mut_ptr().cast::<u8>(),
                cap_bytes,
                &mut bytes_needed,
                &mut services_returned,
                &mut resume_handle,
                null(),
            )
        };
        let last_err = if ok == 0 {
            std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
        } else {
            0
        };
        let count = services_returned as usize;
        if count > 0
            && count
                .checked_mul(entry_size)
                .is_some_and(|used| used <= cap_bytes as usize)
        {
            let entries = buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>();
            for i in 0..count {
                let ptr = unsafe { (*entries.add(i)).lpServiceName };
                if !ptr.is_null() {
                    let mut len = 0usize;
                    unsafe {
                        while len < 512 && *ptr.add(len) != 0 {
                            len += 1;
                        }
                        if len > 0 {
                            names.push(String::from_utf16_lossy(std::slice::from_raw_parts(
                                ptr, len,
                            )));
                        }
                    }
                }
            }
        }
        if ok != 0 {
            break;
        }
        if last_err != ERROR_MORE_DATA as i32 {
            break;
        }
        let next_bytes = (bytes_needed as usize)
            .saturating_add(16 * 1024)
            .min(256 * 1024);
        if next_bytes > buf_bytes {
            buf_bytes = next_bytes;
            buf.resize(buf_bytes.div_ceil(word_size), 0);
        }
    }
    names
}

#[cfg(windows)]
pub(super) fn detect_conflicting_windows_services() -> ConflictingWindowsServices {
    let active = enumerate_active_windows_services();
    classify_conflicting_windows_services(active.iter().map(String::as_str))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn is_known_conflict_process_name(raw_name: &str) -> bool {
    let name = raw_name.trim().to_ascii_lowercase();
    let stripped = name.strip_suffix(".exe").unwrap_or(&name);
    matches!(
        stripped,
        "zhub"
            | "winws"
            | "winws2"
            | "nfqws"
            | "nfqws2"
            | "sing-box"
            | "openvpn"
            | "amneziawg"
            | "goodbyedpi"
            | "ciadpi"
            | "byedpi"
            | "spoofdpi"
            | "powertunnel"
            | "greentunnel"
            | "zapret-tray"
            | "blockcheck"
            | "youtubeunblock"
            | "amneziavpn"
            | "amneziavpn-service"
            | "wireguard"
            | "wg-quick"
            | "warp-svc"
            | "cloudflare warp"
            | "warp-cli"
            | "openvpn-gui"
            | "ovpnconnector"
            | "xray"
            | "v2ray"
            | "v2rayn"
            | "hiddify"
            | "hiddifycli"
            | "nekobox"
            | "nekobox_core"
            | "nekoray"
            | "throne"
            | "mihomo"
            | "clash"
            | "clash-verge"
            | "flclash"
            | "happ"
            | "karing"
            | "adguardvpn"
            | "adguardvpnsvc"
            | "nordvpn-service"
            | "nordlynx"
            | "protonvpnservice"
            | "protonvpn.wireguardservice"
            | "mullvad-daemon"
            | "windscribeservice"
            | "expressvpnd"
            | "outline"
            | "outlineclient"
            | "psiphon3"
            | "radminvpn"
            | "rvpn"
            | "tailscaled"
            | "zerotier-one_x64"
            | "killernetworkservice"
            | "killeranalyticsservice"
            | "xtendutilityservice"
            | "kndbwm"
            | "kapsservice"
            | "killernetworkmanager"
            | "killercontrolcenter"
            | "rivetdynamicbandwidthmanagement"
            | "gamefirstservice"
            | "gamefirst"
            | "gamefirst_v"
            | "gamefirst_vi"
            | "gamefirst_vii"
            | "gamefirst_viii"
            | "spd"
            | "cfosspeed"
            | "lanmanager"
            | "cfos"
            | "smartbyteservice"
            | "smartbytenetworkservice"
            | "nlsvc"
    )
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn verify_linux_conflict_process_identity(
    expected_process: &str,
    comm: Option<&str>,
    exe_name: Option<&str>,
) -> bool {
    let norm = |s: &str| {
        let lower = s.trim().to_ascii_lowercase();
        lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
    };
    let candidates: Vec<String> = [exe_name, comm]
        .into_iter()
        .flatten()
        .map(norm)
        .filter(|s| !s.is_empty())
        .collect();
    if candidates.is_empty() {
        return false;
    }
    let has_known = candidates.iter().any(|c| is_known_conflict_process_name(c));
    if !has_known {
        return false;
    }
    let expected = norm(expected_process);
    if expected.is_empty() {
        return true;
    }
    candidates.iter().any(|c| c == &expected)
}

#[cfg(target_os = "linux")]
fn read_linux_proc_identity(pid: u32) -> (Option<String>, Option<String>) {
    let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let exe_name = fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .map(|s| s.strip_suffix(" (deleted)").unwrap_or(&s).to_string())
        .filter(|s| !s.is_empty());
    (comm, exe_name)
}

pub fn stop_conflict_target(target: &crate::types::ConflictTarget) -> ZhubResult<()> {
    if target.pid == Some(std::process::id()) {
        return Err(ZhubError::validation(
            "conflict",
            "Refusing to terminate the active ZHub process",
        ));
    }
    #[cfg(windows)]
    {
        let mut last_err: Option<String> = None;
        let mut stopped_any = false;
        if let Some(svc) = target.service.as_deref().filter(|s| !s.trim().is_empty()) {
            let sc = std::env::var_os("SystemRoot")
                .map(|root| PathBuf::from(root).join("System32").join("sc.exe"))
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\sc.exe"));
            match Command::new(&sc)
                .args(["stop", svc])
                .stdin(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                Ok(out) => {
                    if out.status.success() {
                        stopped_any = true;
                    } else {
                        let detail = format!(
                            "{} {}",
                            decode_windows_oem(&out.stdout).trim(),
                            decode_windows_oem(&out.stderr).trim()
                        )
                        .trim()
                        .to_string();
                        if !detail.is_empty() {
                            last_err = Some(format!("sc stop {svc}: {detail}"));
                        }
                    }
                }
                Err(e) => {
                    last_err = Some(format!("sc stop {svc}: {e}"));
                }
            }
            if svc.eq_ignore_ascii_case("WinDivert14") || svc.eq_ignore_ascii_case("WinDivert") {
                if let Ok(del_out) = Command::new(&sc)
                    .args(["delete", svc])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                {
                    // Exit code 1060 = ERROR_SERVICE_DOES_NOT_EXIST (already deleted).
                    if del_out.status.success() || del_out.status.code() == Some(1060) {
                        stopped_any = true;
                    }
                }
            }
            if target.pid.is_some() {
                std::thread::sleep(Duration::from_millis(400));
            }
        }
        if let Some(pid) = target.pid {
            let taskkill = std::env::var_os("SystemRoot")
                .map(|root| PathBuf::from(root).join("System32").join("taskkill.exe"))
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\taskkill.exe"));
            let out = Command::new(taskkill)
                .args(["/F", "/PID", &pid.to_string()])
                .stdin(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| ZhubError::Platform(format!("taskkill failed: {e}")))?;
            if out.status.success() {
                return Ok(());
            }
            // Exit code 128 means process already exited (e.g., stopped via sc stop).
            if out.status.code() == Some(128) || stopped_any {
                return Ok(());
            }
            let detail = format!(
                "{} {}",
                decode_windows_oem(&out.stdout).trim(),
                decode_windows_oem(&out.stderr).trim()
            )
            .trim()
            .to_string();
            return Err(ZhubError::Platform(if detail.is_empty() {
                format!("Failed to stop PID {pid}. Try running ZHub as Administrator.")
            } else {
                format!("Failed to stop PID {pid}: {detail}")
            }));
        }
        if !stopped_any {
            if let Some(err) = last_err {
                return Err(ZhubError::Platform(err));
            }
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(pid) = target.pid {
            if pid <= 1 || pid == std::process::id() {
                return Err(ZhubError::Security(format!(
                    "Refusing to signal invalid or self PID {pid}"
                )));
            }
            let (comm, exe_name) = read_linux_proc_identity(pid);
            if !verify_linux_conflict_process_identity(
                &target.process,
                comm.as_deref(),
                exe_name.as_deref(),
            ) {
                return Err(ZhubError::Security(format!(
                    "Refusing to signal PID {pid}: process does not match a known conflict target"
                )));
            }
            let pid_i32 = i32::try_from(pid)
                .map_err(|_| ZhubError::Platform(format!("Invalid PID {pid}")))?;
            let _ = unsafe { libc::kill(pid_i32, libc::SIGTERM) };
            std::thread::sleep(Duration::from_millis(250));
            if Path::new(&format!("/proc/{pid}")).exists() {
                let (comm2, exe_name2) = read_linux_proc_identity(pid);
                if !verify_linux_conflict_process_identity(
                    &target.process,
                    comm2.as_deref(),
                    exe_name2.as_deref(),
                ) {
                    return Ok(());
                }
                let rc = unsafe { libc::kill(pid_i32, libc::SIGKILL) };
                if rc != 0 && Path::new(&format!("/proc/{pid}")).exists() {
                    return Err(ZhubError::Platform(format!("Failed to stop PID {pid}")));
                }
            }
        }
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    Ok(())
}

#[cfg(windows)]
pub(super) fn detect_windows_system_proxy() -> Option<String> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu
        .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
        .ok()?;
    let enabled: u32 = key.get_value("ProxyEnable").ok()?;
    if enabled != 1 {
        return None;
    }
    let server: String = key.get_value("ProxyServer").ok()?;
    let trimmed = server.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod conflict_detection_tests {
    use super::{
        classify_process_conflicts, normalize_windows_driver_path, should_retry_winws_start,
        windivert_error_hint, windivert_reset_reason,
    };
    use std::path::Path;

    #[test]
    fn detects_third_party_vpn_and_dpi_without_flagging_zhub_owned_processes() {
        let procs = vec![
            ("amneziawg.exe".to_string(), Some(101)),
            ("warp-svc.exe".to_string(), Some(102)),
            ("goodbyedpi.exe".to_string(), Some(103)),
            ("v2rayn.exe".to_string(), Some(104)),
            ("hiddify.exe".to_string(), Some(105)),
            ("winws2.exe".to_string(), Some(106)),
            ("KillerNetworkService.exe".to_string(), Some(107)),
            ("spd.exe".to_string(), Some(108)),
            ("faceitservice.exe".to_string(), Some(109)),
            ("faceitclient.exe".to_string(), Some(110)),
            ("vgc.exe".to_string(), Some(111)),
            ("vgtray.exe".to_string(), Some(112)),
            ("BEService.exe".to_string(), Some(113)),
            ("EasyAntiCheat.exe".to_string(), Some(114)),
            ("zhub.exe".to_string(), Some(200)),
            ("zhub.exe".to_string(), Some(201)),
        ];
        let res = classify_process_conflicts(&procs, false, None, &[200]);
        assert!(res.dpi.contains(&"GoodbyeDPI".to_string()));
        assert!(res.dpi.contains(&"Zapret / winws (1)".to_string()));
        assert!(res.vpn.contains(&"AmneziaWG".to_string()));
        assert!(res.vpn.contains(&"Cloudflare WARP".to_string()));
        assert!(res.vpn.contains(&"v2rayN / Xray".to_string()));
        assert!(res.vpn.contains(&"Hiddify".to_string()));
        assert!(res.accelerators.contains(&"Killer Network".to_string()));
        assert!(res.accelerators.contains(&"cFosSpeed / LAN Manager".to_string()));
        // Anti-cheats must NEVER be reported as conflicts.
        assert!(res.drivers.is_empty(), "unexpected driver/anticheat conflict: {:?}", res.drivers);
        assert!(res.driver_targets.is_empty());
        assert_eq!(res.stuck_zhub_count, 2);
        // Only the foreign ZHub PID (201) may appear in stuck_zhub_targets, never own PID (200).
        assert_eq!(res.stuck_zhub_targets.len(), 1);
        assert_eq!(res.stuck_zhub_targets[0].pid, Some(201));
        assert!(res.vpn_targets.iter().any(|t| t.pid == Some(102) && t.service.as_deref() == Some("CloudflareWARP")));
        assert!(res.dpi_targets.iter().any(|t| t.pid == Some(103)));

        // ZHub's own running processes must NOT produce false positives.
        let owned = vec![
            ("winws2.exe".to_string(), Some(301)),
            ("sing-box.exe".to_string(), Some(302)),
            ("zhub.exe".to_string(), Some(300)),
        ];
        let ok = classify_process_conflicts(&owned, true, Some("sing-box"), &[300, 301, 302]);
        assert!(ok.dpi.is_empty(), "unexpected DPI conflict: {:?}", ok.dpi);
        assert!(ok.vpn.is_empty(), "unexpected VPN conflict: {:?}", ok.vpn);
        assert_eq!(ok.stuck_zhub_count, 1);
        assert!(ok.stuck_zhub_targets.is_empty());

        // Duplicate sing-box or winws2 MUST still be flagged (without own PIDs in targets).
        let dup = vec![
            ("winws2.exe".to_string(), Some(401)),
            ("winws.exe".to_string(), Some(402)),
            ("sing-box.exe".to_string(), Some(403)),
            ("sing-box.exe".to_string(), Some(404)),
        ];
        let dup_res = classify_process_conflicts(&dup, true, Some("sing-box"), &[401, 403]);
        assert_eq!(dup_res.dpi, vec!["Zapret / winws (2)"]);
        assert_eq!(dup_res.vpn, vec!["sing-box"]);
        assert_eq!(dup_res.dpi_targets.len(), 1);
        assert_eq!(dup_res.dpi_targets[0].pid, Some(402));
        assert_eq!(dup_res.vpn_targets.len(), 1);
        assert_eq!(dup_res.vpn_targets[0].pid, Some(404));

        // Native AmneziaWG owned by ZHub must not trigger false positive; OpenVPN is always third-party.
        let o = classify_process_conflicts(&[("openvpn.exe".to_string(), Some(501))], false, None, &[]);
        assert!(o.dpi.is_empty() && o.vpn == vec!["OpenVPN".to_string()]);
        let a = classify_process_conflicts(&[("amneziawg.exe".to_string(), Some(502))], false, Some("amneziawg"), &[502]);
        assert!(a.dpi.is_empty() && a.vpn.is_empty());
    }

    #[test]
    fn linux_conflict_identity_rejects_arbitrary_and_mismatched_processes() {
        use super::verify_linux_conflict_process_identity;
        assert!(verify_linux_conflict_process_identity("sing-box", Some("sing-box"), Some("sing-box")));
        assert!(verify_linux_conflict_process_identity("openvpn", Some("openvpn"), None));
        assert!(verify_linux_conflict_process_identity("", Some("nfqws2"), Some("nfqws2")));
        // Arbitrary system processes must always be rejected even if requested.
        assert!(!verify_linux_conflict_process_identity("systemd", Some("systemd"), Some("systemd")));
        assert!(!verify_linux_conflict_process_identity("sshd", Some("sshd"), Some("sshd")));
        // PID reuse mismatch: target expected openvpn, actual process is sing-box or bash.
        assert!(!verify_linux_conflict_process_identity("openvpn", Some("sing-box"), Some("sing-box")));
        assert!(!verify_linux_conflict_process_identity("openvpn", Some("bash"), Some("bash")));
        // Missing /proc identity must never pass.
        assert!(!verify_linux_conflict_process_identity("sing-box", None, None));
    }

    #[test]
    fn singbox_conflicts_depend_on_verified_live_owner_not_runtime_name() {
        let own = vec![("sing-box.exe".to_string(), Some(300))];
        let foreign = vec![("sing-box.exe".to_string(), Some(301))];
        let unknown = vec![("sing-box.exe".to_string(), None)];
        let mixed = [own.clone(), foreign.clone()].concat();
        for runtime in [None, Some("sing-box")] {
            let owned = classify_process_conflicts(&own, false, runtime, &[300]);
            assert!(owned.vpn.is_empty() && owned.vpn_targets.is_empty(),
                "a verified own child is not a conflict even before runtime state commits");
            let unowned = classify_process_conflicts(&foreign, false, runtime, &[300]);
            assert_eq!(unowned.vpn, vec!["sing-box"]);
            assert_eq!(unowned.vpn_targets[0].pid, Some(301));
            let unverified = classify_process_conflicts(&unknown, false, runtime, &[300]);
            assert_eq!(unverified.vpn, vec!["sing-box"]);
            let both = classify_process_conflicts(&mixed, false, runtime, &[300]);
            assert_eq!(both.vpn_targets.len(), 1);
            assert_eq!(both.vpn_targets[0].pid, Some(301));
        }
    }

    #[test]
    fn windivert_path_normalization_and_reset_decisions_work() {
        let expected = Path::new(r"C:\Users\Test\AppData\Local\Programs\ZHub\data\zapret2\WinDivert64.sys");
        assert_eq!(
            normalize_windows_driver_path(r"\??\C:\Users\Test\AppData\Local\Programs\ZHub\data\zapret2\WinDivert64.sys"),
            normalize_windows_driver_path(&expected.to_string_lossy())
        );
        assert_eq!(windivert_reset_reason(false, 0, None, expected, false), None);
        assert_eq!(
            windivert_reset_reason(true, 3, Some(r"C:\Users\Test\AppData\Local\Programs\ZHub\data\zapret2\WinDivert64.sys"), expected, true),
            Some("stuck in STOP_PENDING")
        );
        assert_eq!(
            windivert_reset_reason(true, 1, Some(r"C:\Old\WinDivert64.sys"), expected, false),
            Some("driver binary missing on disk")
        );
        assert_eq!(
            windivert_reset_reason(true, 1, Some(r"C:\Other\WinDivert64.sys"), expected, true),
            Some("points to another WinDivert64.sys")
        );
        // Healthy service matching expected path must not be reset.
        assert_eq!(
            windivert_reset_reason(
                true,
                4,
                Some(r"\??\C:\Users\Test\AppData\Local\Programs\ZHub\data\zapret2\WinDivert64.sys"),
                expected,
                true,
            ),
            None
        );

        assert!(should_retry_winws_start(Some(3), "", false));
        assert!(should_retry_winws_start(Some(1), "The system cannot find the path specified.", false));
        assert!(!should_retry_winws_start(Some(3), "", true));
        assert!(windivert_error_hint(Some(577), "").is_some());
        assert!(windivert_error_hint(Some(3), "").is_some());
        assert!(windivert_error_hint(Some(1062), "").is_some());
    }
}

pub(super) fn detect_system_doh_dot() -> bool {
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        use winreg::RegKey;
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        if let Ok(key) = hklm.open_subkey(r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters") {
            if let Ok(val) = key.get_value::<u32, _>("EnableAutoDoh") {
                return val > 0;
            }
        }
        false
    }
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string("/etc/systemd/resolved.conf")
            .map(|txt| {
                txt.lines().any(|l| {
                    let t = l.trim();
                    !t.starts_with('#')
                        && t.replace(' ', "")
                            .eq_ignore_ascii_case("DNSOverTLS=yes")
                })
            })
            .unwrap_or(false)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        false
    }
}

/// Parses ICMP ping RTT (ms) from Windows (EN/RU/localized, IPv4 & IPv6) or Linux `ping` output.
/// Rejects unreachable/timeout lines and summary stats lines.
pub fn parse_icmp_ping_ms(output: &str) -> Option<u32> {
    let re = regex::Regex::new(r"(?i)(?:time|время|zeit|temps)\s*([=<])\s*(\d+(?:\.\d+)?)\s*(?:ms|мс)").ok()?;
    for line in output.lines() {
        let low = line.to_ascii_lowercase();
        let line_low = line.to_lowercase();
        if low.contains("unreachable")
            || low.contains("timed out")
            || low.contains("general failure")
            || low.contains("minimum")
            || low.contains("maximum")
            || low.contains("average")
            || low.contains("rtt min/avg")
            || line_low.contains("недоступен")
            || line_low.contains("превышен")
            || line_low.contains("минимум")
            || line_low.contains("максимум")
            || line_low.contains("среднее")
        {
            continue;
        }
        let Some(caps) = re.captures(line) else {
            continue;
        };
        let cmp = caps.get(1)?.as_str();
        if cmp == "<" {
            return Some(1);
        }
        let num: f64 = caps.get(2)?.as_str().parse().ok()?;
        return Some((num.round() as u32).max(1));
    }
    None
}

// Use IP Helper for IPv4: localized ping.exe output often uses an OEM codepage.
// Bind the physical default NIC's source IP (via IcmpSendEcho2Ex) for non-local
// destinations so Windows Strong Host Send bypasses `zh-tun` and avoids fake
// <1ms local replies from sing-box's gVisor stack.
#[cfg(windows)]
pub(super) fn windows_echo(ip: std::net::Ipv4Addr, timeout_ms: u32) -> Result<u32, String> {
    use windows_sys::Win32::{
        Foundation::{HANDLE, INVALID_HANDLE_VALUE},
        NetworkManagement::IpHelper::{
            IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY,
        },
    };
    #[link(name = "iphlpapi")]
    extern "system" {
        fn IcmpSendEcho2Ex(
            icmp_handle: HANDLE,
            event: HANDLE,
            apc_routine: *const std::ffi::c_void,
            apc_context: *const std::ffi::c_void,
            source_address: u32,
            destination_address: u32,
            request_data: *const std::ffi::c_void,
            request_size: u16,
            request_options: *const std::ffi::c_void,
            reply_buffer: *mut std::ffi::c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
    }
    let addr = u32::from_ne_bytes(ip.octets());
    let src_addr = if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() {
        match crate::direct_relay::physical_default_source_ip(true) {
            Ok(std::net::IpAddr::V4(src)) => Some(u32::from_ne_bytes(src.octets())),
            _ => None,
        }
    } else {
        None
    };
    let payload = [0x5au8; 32];
    // Naturally aligned storage for the reply header, payload and ICMP error data.
    let mut buffer = [0usize; 64];
    // SAFETY: the synchronous call borrows both buffers only for the duration
    // of the call. Inspect the first reply only when the API reports one.
    unsafe {
        let handle = IcmpCreateFile();
        if handle == INVALID_HANDLE_VALUE { return Err(std::io::Error::last_os_error().to_string()); }
        let count = if let Some(src) = src_addr {
            IcmpSendEcho2Ex(
                handle,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                src,
                addr,
                payload.as_ptr().cast(),
                payload.len() as u16,
                std::ptr::null(),
                buffer.as_mut_ptr().cast(),
                std::mem::size_of_val(&buffer) as u32,
                timeout_ms,
            )
        } else {
            IcmpSendEcho(
                handle,
                addr,
                payload.as_ptr().cast(),
                payload.len() as u16,
                std::ptr::null(),
                buffer.as_mut_ptr().cast(),
                std::mem::size_of_val(&buffer) as u32,
                timeout_ms,
            )
        };
        let error = std::io::Error::last_os_error();
        IcmpCloseHandle(handle);
        if count == 0 { return Err(format!("ICMP {ip}: {error}")); }
        let reply = &*buffer.as_ptr().cast::<ICMP_ECHO_REPLY>();
        if reply.Status != 0 || reply.Address != addr {
            return Err(format!("ICMP {ip}: status {}", reply.Status));
        }
        Ok(reply.RoundTripTime)
    }
}

/// Sends a single ICMP echo request to a validated `IpAddr` and returns the measured RTT in ms.
pub async fn icmp_ping_ip(ip: std::net::IpAddr, timeout_ms: u32) -> Result<u32, String> {
    #[cfg(windows)]
    if let std::net::IpAddr::V4(addr) = ip {
        return tokio::task::spawn_blocking(move || windows_echo(addr, timeout_ms))
            .await.map_err(|e| e.to_string())?;
    }
    let ip_str = ip.to_string();
    let wall_timeout = Duration::from_millis(timeout_ms as u64 + 1500);

    #[cfg(windows)]
    let out = {
        let ping_exe = std::env::var_os("SystemRoot")
            .map(|root| PathBuf::from(root).join("System32").join("PING.EXE"))
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\PING.EXE"));
        let mut cmd = tokio::process::Command::new(ping_exe);
        cmd.args([
            "-n",
            "1",
            "-w",
            &timeout_ms.to_string(),
            if ip.is_ipv6() { "-6" } else { "-4" },
        ]);
        if !ip.is_loopback() && !ip.is_unspecified() {
            if let Ok(src) = crate::direct_relay::physical_default_source_ip(ip.is_ipv4()) {
                cmd.args(["-S", &src.to_string()]);
            }
        }
        cmd.arg(&ip_str);
        cmd.kill_on_drop(true);
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        tokio::time::timeout(wall_timeout, cmd.output())
            .await
            .map_err(|_| format!("ICMP timeout after {}ms", timeout_ms))?
            .map_err(|e| format!("failed to run ping: {e}"))?
    };

    #[cfg(not(windows))]
    let out = {
        let secs = timeout_ms.div_ceil(1000).max(1);
        let mut cmd = tokio::process::Command::new("ping");
        cmd.env("LC_ALL", "C").args([
            "-c",
            "1",
            "-W",
            &secs.to_string(),
            if ip.is_ipv6() { "-6" } else { "-4" },
        ]);
        #[cfg(target_os = "linux")]
        if !ip.is_loopback() && !ip.is_unspecified() {
            if let Some(iface) = crate::combined::linux_physical_default_iface_for(ip.is_ipv6()) {
                cmd.args(["-I", &iface]);
            }
        }
        cmd.arg(&ip_str);
        cmd.kill_on_drop(true);
        tokio::time::timeout(wall_timeout, cmd.output())
            .await
            .map_err(|_| format!("ICMP timeout after {}ms", timeout_ms))?
            .map_err(|e| format!("failed to run ping: {e}"))?
    };

    #[cfg(windows)]
    let stdout = decode_windows_oem(&out.stdout);
    #[cfg(not(windows))]
    let stdout = String::from_utf8_lossy(&out.stdout);
    if out.status.success() {
        if let Some(ms) = parse_icmp_ping_ms(&stdout) {
            return Ok(ms);
        }
    }
    Err("ICMP timeout or unreachable".to_string())
}

#[cfg(test)]
mod process_detection_tests {
    use super::*;

    #[test]
    fn parse_icmp_ping_ms_handles_en_ru_linux_and_rejects_unreachable() {
        assert_eq!(
            parse_icmp_ping_ms("Reply from 162.159.192.1: bytes=32 time=37ms TTL=54"),
            Some(37)
        );
        assert_eq!(
            parse_icmp_ping_ms("Reply from 2606:4700::1: time=14ms"),
            Some(14)
        );
        assert_eq!(
            parse_icmp_ping_ms("Reply from 127.0.0.1: bytes=32 time<1ms TTL=128"),
            Some(1)
        );
        assert_eq!(
            parse_icmp_ping_ms("Ответ от 188.114.96.1: число байт=32 время=11мс TTL=54"),
            Some(11)
        );
        assert_eq!(
            parse_icmp_ping_ms("Ответ от 127.0.0.1: число байт=32 время<1мс TTL=128"),
            Some(1)
        );
        assert_eq!(
            parse_icmp_ping_ms("64 bytes from 188.114.96.1: icmp_seq=1 ttl=54 time=11.4 ms"),
            Some(11)
        );
        assert_eq!(
            parse_icmp_ping_ms("Minimum = 11ms, Maximum = 11ms, Average = 11ms"),
            None
        );
        assert_eq!(
            parse_icmp_ping_ms("Reply from 192.168.1.1: Destination host unreachable."),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_echo_and_physical_source_ip_work_without_tun() {
        let lo = windows_echo(std::net::Ipv4Addr::LOCALHOST, 1000).expect("loopback ICMP echo");
        assert!(lo < 500, "unexpected loopback RTT: {lo}ms");
        if let Ok(src) = crate::direct_relay::physical_default_source_ip(true) {
            assert!(src.is_ipv4() && !src.is_loopback() && !src.is_unspecified());
        }
    }

    #[test]
    fn parse_desktop_entry_exec_unwraps_game_wrappers() {
        let desktop = "[Desktop Entry]\nType=Application\nName=CS2\nExec=gamemoderun mangohud /usr/bin/cs2 -steam\n";
        assert_eq!(parse_desktop_entry_exec(desktop).as_deref(), Some("/usr/bin/cs2"));
    }

    #[cfg(windows)]
    #[test]
    fn pick_exe_handles_squirrel_unreal_and_multi_exe_layouts() {
        // 1. Squirrel layout (Update.exe + app-1.0.9178\Discord.exe)
        let dir1 = tempfile::tempdir().unwrap();
        fs::write(dir1.path().join("Update.exe"), b"x").unwrap();
        let app_sub = dir1.path().join("app-1.0.9178");
        fs::create_dir_all(&app_sub).unwrap();
        let discord_exe = app_sub.join("Discord.exe");
        fs::write(&discord_exe, b"xx").unwrap();
        let picked1 = pick_exe_from_install_location(&dir1.path().to_string_lossy(), "Discord");
        assert!(picked1.as_deref().unwrap_or("").ends_with("Discord.exe"));

        // 2. Unreal Engine layout (CrashReportClient.exe + PioneerGame\Binaries\Win64\PioneerGame-Win64-Shipping.exe)
        let dir2 = tempfile::tempdir().unwrap();
        fs::write(dir2.path().join("CrashReportClient.exe"), b"x").unwrap();
        let ue_dir = dir2.path().join("PioneerGame").join("Binaries").join("Win64");
        fs::create_dir_all(&ue_dir).unwrap();
        fs::write(ue_dir.join("PioneerGame-Win64-Shipping.exe"), vec![0u8; 2048]).unwrap();
        let picked2 = pick_exe_from_install_location(&dir2.path().to_string_lossy(), "ARC Raiders");
        assert!(picked2
            .as_deref()
            .unwrap_or("")
            .ends_with("PioneerGame-Win64-Shipping.exe"));

        // 3. Multi-exe layout (AppName.exe + AppNameHelper.exe + unins000.exe)
        let dir3 = tempfile::tempdir().unwrap();
        fs::write(dir3.path().join("unins000.exe"), b"x").unwrap();
        fs::write(dir3.path().join("AppNameHelper.exe"), b"x").unwrap();
        fs::write(dir3.path().join("AppName.exe"), vec![0u8; 2048]).unwrap();
        let picked3 = pick_exe_from_install_location(&dir3.path().to_string_lossy(), "AppName");
        assert!(picked3.as_deref().unwrap_or("").ends_with("AppName.exe"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_native_conflict_queries_work_without_cli_helpers() {
        let my_pid = std::process::id();
        let procs = super::super::enumerate_windows_processes()
            .expect("ToolHelp snapshot should succeed");
        assert!(
            procs.iter().any(|(_, pid)| *pid == my_pid),
            "process snapshot should include current test process"
        );

        let active_svcs = super::enumerate_active_windows_services();
        assert!(
            !active_svcs.is_empty(),
            "SCM should enumerate at least one active Windows service"
        );

        let (dpi, vpn, accel) = super::classify_conflicting_windows_services([
            "zapret",
            "GoodbyeDPI",
            "AmneziaWGTunnel$zhub-awg",
            "AmneziaWGTunnel$other",
            "CloudflareWARP",
            "nlsvc",
        ]);
        assert!(dpi.iter().any(|(_, s)| s == "zapret"));
        assert!(dpi.iter().any(|(_, s)| s == "GoodbyeDPI"));
        assert!(vpn.iter().any(|(_, s)| s == "AmneziaWGTunnel$other"));
        assert!(!vpn.iter().any(|(_, s)| s == "AmneziaWGTunnel$zhub-awg"));
        assert!(vpn.iter().any(|(_, s)| s == "CloudflareWARP"));
        assert!(accel.iter().any(|(_, s)| s == "nlsvc"));

        let _ = super::detect_windows_system_proxy();
    }
}

#[cfg(test)]
mod verus_spots {
    use super::*;
    use vstd::pervasive::runtime_assert;
    use vstd::prelude::*;
    verus! {
    /// pdd_spot: healthy WinDivert service matching the expected path is never reset.
    #[test]
    fn spot_healthy_windivert_not_reset() {
        runtime_assert(windivert_reset_action(true, 4, true, true, true) == 0);
        runtime_assert(windivert_reset_action(false, 0, false, false, false) == 0);
        runtime_assert(windivert_reset_action(true, 3, true, true, true) == 1);
    }
    /// pdd_spot: WinDivert launch retry is strictly bounded to a single retry.
    #[test]
    fn spot_retry_bounded_to_once() {
        runtime_assert(is_windivert_retry_code(Some(3), false));
        runtime_assert(!is_windivert_retry_code(Some(3), true));
        runtime_assert(retry_winws2_start(Some(34), false));
        runtime_assert(!retry_winws2_start(Some(34), true));
    }
    /// pdd_refute: a second retry must never be allowed.
    #[cfg(pdd_refute = "second_retry_allowed")]
    #[test]
    fn refute_second_retry_allowed() {
        runtime_assert(is_windivert_retry_code(Some(3), true));
    }
    } // verus!
}
