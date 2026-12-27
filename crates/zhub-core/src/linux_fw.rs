use crate::error::{ZhubError, ZhubResult};
use std::collections::HashSet;
use std::fmt::Write as _;
#[cfg(not(windows))]
use std::path::PathBuf;
#[cfg(not(windows))]
use std::io::Write as _;
#[cfg(not(windows))]
use std::process::{Command, Stdio};

pub(crate) const COMBINED_MARK: u32 = 0x2000_0000;
pub const DEFAULT_NFQUEUE_NUM: u16 = 200;
pub const DEFAULT_DESYNC_FWMARK: u32 = 0x4000_0000;

/// Return the netlink port ID bound to an NFQUEUE, when the kernel
/// exposes it. The second proc column is a port ID, not a guaranteed PID,
/// so it is never reported to the user as one.
///
/// A queue number can be served by exactly one userspace process. If another
/// process already holds the queue ZHub is about to use, starting nfqws or
/// nfqws2 would either die with a misleading `Operation not permitted` or,
/// if ZHub silently moved to another queue, run a second Zapret alongside
/// the first. ZHub therefore treats an occupied queue as a hard conflict.
///
/// Fail closed: a missing proc file means the queue subsystem has no bound
/// queues, but an unreadable one means occupancy cannot be verified, and
/// starting anyway could put a second Zapret on the wire.
#[allow(unreachable_code)]
fn nfqueue_holder_checked(qnum: u16) -> ZhubResult<Option<u32>> {
    #[cfg(test)]
    {
        let _ = qnum;
        return Ok(None);
    }
    #[cfg(not(windows))]
    {
        return match std::fs::read_to_string("/proc/net/netfilter/nfnetlink_queue") {
            Ok(proc_text) => Ok(parse_nfqueue_holder(&proc_text, qnum)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ZhubError::ZapretConflict(format!(
                "Cannot verify whether NFQUEUE {qnum} is free ({err}); refusing to start Zapret in ZHub because another Zapret may already be running."
            ))),
        };
    }
    let _ = qnum;
    Ok(None)
}

#[cfg(any(not(windows), test))]
fn parse_nfqueue_holder(proc_text: &str, qnum: u16) -> Option<u32> {
    // /proc/net/netfilter/nfnetlink_queue: one bound queue per line,
    // queue number in the first column, holder netlink port ID second.
    proc_text.lines().find_map(|line| {
        let mut columns = line.split_whitespace();
        let queue = columns.next()?.parse::<u16>().ok()?;
        let port_id = columns.next()?.parse::<u32>().ok()?;
        (queue == qnum).then_some(port_id)
    })
}

pub fn ensure_nfqueue_free(qnum: u16) -> ZhubResult<()> {
    if let Some(port_id) = nfqueue_holder_checked(qnum)? {
        return Err(ZhubError::ZapretConflict(format!(
            "NFQUEUE {qnum} is already bound by another process (netlink port ID {port_id}); stop the other Zapret service/process before enabling Zapret in ZHub. ZHub will not run a second copy."
        )));
    }
    Ok(())
}

pub fn ensure_nfqueue_owned_by(qnum: u16, owner_pid: u32) -> ZhubResult<()> {
    if let Some(port_id) = nfqueue_holder_checked(qnum)? {
        if port_id != owner_pid {
            return Err(ZhubError::ZapretConflict(format!(
                "NFQUEUE {qnum} is bound by another process (netlink port ID {port_id}), not by ZHub's Zapret; stop the other Zapret service/process before enabling Zapret in ZHub. ZHub will not run a second copy."
            )));
        }
    }
    Ok(())
}

const NFT_TABLE_NAME: &str = "zhub_zapret";
const IPT_CHAIN_RAW: &str = "ZHUB_ZAPRET_RAW";
const IPT_CHAIN_OUT: &str = "ZHUB_ZAPRET_OUT";
const IPT_CHAIN_IN: &str = "ZHUB_ZAPRET_IN";
#[cfg(not(any(windows, test)))]
const SYSCTL_TCP_BE_LIBERAL: &str = "/proc/sys/net/netfilter/nf_conntrack_tcp_be_liberal";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxFirewallSpec {
    pub qnum: u16,
    pub fwmark: u32,
    pub tcp_out_ports: Vec<String>,
    pub udp_out_ports: Vec<String>,
    pub tcp_in_ports: Vec<String>,
    pub udp_in_ports: Vec<String>,
    pub tcp_pkt_out: u32,
    pub tcp_pkt_in: u32,
    pub udp_pkt_out: u32,
    pub udp_pkt_in: u32,
    pub queue_empty_tcp: bool,
    pub disable_ipv6: bool,
    pub prefer_iptables: bool,
    pub combined: bool,
}

impl Default for LinuxFirewallSpec {
    fn default() -> Self {
        Self {
            qnum: DEFAULT_NFQUEUE_NUM,
            fwmark: DEFAULT_DESYNC_FWMARK,
            tcp_out_ports: vec!["80".to_string(), "443".to_string()],
            udp_out_ports: vec!["443".to_string()],
            tcp_in_ports: vec!["80".to_string(), "443".to_string()],
            udp_in_ports: Vec::new(),
            tcp_pkt_out: 9,
            tcp_pkt_in: 3,
            udp_pkt_out: 9,
            udp_pkt_in: 0,
            queue_empty_tcp: false,
            disable_ipv6: false,
            prefer_iptables: false,
            combined: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    fn format_nft(self) -> String {
        if self.start == self.end {
            self.start.to_string()
        } else {
            format!("{}-{}", self.start, self.end)
        }
    }

    fn format_iptables(self) -> String {
        if self.start == self.end {
            self.start.to_string()
        } else {
            format!("{}:{}", self.start, self.end)
        }
    }

    fn multiport_weight(self) -> usize {
        if self.start == self.end { 1 } else { 2 }
    }
}

fn parse_single_port_range(raw: &str, field: &str) -> ZhubResult<PortRange> {
    if raw.is_empty() || raw.len() > 11 {
        return Err(ZhubError::validation(
            field,
            format!("invalid port specification: {raw:?}"),
        ));
    }
    if !raw.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
        return Err(ZhubError::validation(
            field,
            format!("port specification contains forbidden characters: {raw:?}"),
        ));
    }
    if let Some((a, b)) = raw.split_once('-') {
        if a.is_empty() || b.is_empty() || b.contains('-') {
            return Err(ZhubError::validation(
                field,
                format!("malformed port range: {raw:?}"),
            ));
        }
        let start: u16 = a.parse().map_err(|_| {
            ZhubError::validation(field, format!("port start out of range 1..=65535: {raw:?}"))
        })?;
        let end: u16 = b.parse().map_err(|_| {
            ZhubError::validation(field, format!("port end out of range 1..=65535: {raw:?}"))
        })?;
        if start == 0 || end == 0 || start > end {
            return Err(ZhubError::validation(
                field,
                format!("invalid port range 1..=65535 with start <= end: {raw:?}"),
            ));
        }
        Ok(PortRange { start, end })
    } else {
        let port: u16 = raw.parse().map_err(|_| {
            ZhubError::validation(field, format!("port out of range 1..=65535: {raw:?}"))
        })?;
        if port == 0 {
            return Err(ZhubError::validation(
                field,
                "port 0 is not allowed; valid range is 1..=65535",
            ));
        }
        Ok(PortRange {
            start: port,
            end: port,
        })
    }
}

fn validate_port_list(ports: &[String], field: &str) -> ZhubResult<Vec<PortRange>> {
    let mut out = Vec::with_capacity(ports.len());
    let mut seen: HashSet<(u16, u16)> = HashSet::new();
    for entry in ports {
        if entry.is_empty() {
            return Err(ZhubError::validation(
                field,
                "empty port specification is not allowed",
            ));
        }
        for part in entry.split(',') {
            let range = parse_single_port_range(part, field)?;
            if seen.insert((range.start, range.end)) {
                out.push(range);
            }
        }
    }
    // Sort and coalesce overlapping or adjacent ranges so `nft -f -` never aborts
    // with "Error: interval overlaps with previous one" (e.g., GameFilter 1024-65535
    // combined with 2053, 8443, or 19294-19344).
    out.sort_unstable_by_key(|r| (r.start, r.end));
    let mut merged: Vec<PortRange> = Vec::with_capacity(out.len());
    for r in out {
        if let Some(last) = merged.last_mut() {
            if r.start <= last.end.saturating_add(1) {
                last.end = last.end.max(r.end);
                continue;
            }
        }
        merged.push(r);
    }
    Ok(merged)
}

type ValidatedFirewallPorts = (
    Vec<PortRange>,
    Vec<PortRange>,
    Vec<PortRange>,
    Vec<PortRange>,
);

fn validate_spec(spec: &LinuxFirewallSpec) -> ZhubResult<ValidatedFirewallPorts> {
    if spec.fwmark == 0 {
        return Err(ZhubError::validation(
            "fwmark",
            "desync fwmark must be non-zero to avoid packet re-queue loops",
        ));
    }
    if spec.combined && (spec.fwmark & COMBINED_MARK) != 0 {
        return Err(ZhubError::validation(
            "fwmark",
            format!("desync fwmark {:#x} collides with combined routing mark {COMBINED_MARK:#x}", spec.fwmark),
        ));
    }
    let tcp_out = validate_port_list(&spec.tcp_out_ports, "tcp_out_ports")?;
    let udp_out = validate_port_list(&spec.udp_out_ports, "udp_out_ports")?;
    let tcp_in = validate_port_list(&spec.tcp_in_ports, "tcp_in_ports")?;
    let udp_in = validate_port_list(&spec.udp_in_ports, "udp_in_ports")?;
    Ok((tcp_out, udp_out, tcp_in, udp_in))
}

fn format_nft_port_set(ports: &[PortRange]) -> String {
    let items: Vec<String> = ports.iter().map(|p| p.format_nft()).collect();
    format!("{{ {} }}", items.join(", "))
}

fn format_nft_pkt_range(max_pkts: u32) -> String {
    if max_pkts <= 1 {
        "1".to_string()
    } else {
        format!("1-{max_pkts}")
    }
}

fn chunk_iptables_multiport(ports: &[PortRange]) -> Vec<String> {
    // iptables `-m multiport` allows up to 15 port entries per rule, where a range counts as 2.
    const MAX_WEIGHT: usize = 15;
    let mut chunks = Vec::new();
    let mut current: Vec<String> = Vec::new();
    let mut weight = 0usize;

    for &range in ports {
        let w = range.multiport_weight();
        if !current.is_empty() && weight + w > MAX_WEIGHT {
            chunks.push(current.join(","));
            current.clear();
            weight = 0;
        }
        current.push(range.format_iptables());
        weight += w;
    }
    if !current.is_empty() {
        chunks.push(current.join(","));
    }
    chunks
}

#[cfg(not(windows))]
fn is_executable_binary(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_file() && (meta.permissions().mode() & 0o111) != 0,
        Err(_) => false,
    }
}

#[cfg(not(windows))]
fn find_fw_binary(name: &str, fixed_candidates: &[&str]) -> Option<PathBuf> {
    for candidate in fixed_candidates {
        let p = PathBuf::from(candidate);
        if is_executable_binary(&p) {
            return Some(p);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join(name);
            if is_executable_binary(&p) {
                return Some(p);
            }
        }
    }
    None
}

pub fn detect_firewall_backend() -> Option<String> {
    #[cfg(windows)]
    {
        Some("windivert".to_string())
    }
    #[cfg(not(windows))]
    {
        if find_fw_binary("nft", &["/usr/bin/nft", "/usr/sbin/nft", "/sbin/nft"]).is_some() {
            return Some("nftables".to_string());
        }
        if find_fw_binary(
            "iptables",
            &["/usr/bin/iptables", "/usr/sbin/iptables", "/sbin/iptables"],
        )
        .is_some()
        {
            return Some("iptables".to_string());
        }
        None
    }
}

pub fn render_nftables_script(spec: &LinuxFirewallSpec) -> ZhubResult<String> {
    let (tcp_out, udp_out, tcp_in, udp_in) = validate_spec(spec)?;
    let mark_hex = format!("0x{:x}", spec.fwmark);
    let qnum = spec.qnum;
    let nfproto_prefix = if spec.disable_ipv6 {
        "meta nfproto ipv4 "
    } else {
        ""
    };

    let mut script = String::with_capacity(1024);
    // Atomic idempotent table replace: creates empty table if missing, deletes it, then recreates.
    let _ = writeln!(script, "table inet {NFT_TABLE_NAME}");
    let _ = writeln!(script, "delete table inet {NFT_TABLE_NAME}");
    let _ = writeln!(script, "table inet {NFT_TABLE_NAME} {{");

    // 1. Predefrag/raw output hook: bypass conntrack for desync-marked packets injected by nfqws/nfqws2.
    let _ = writeln!(script, "    chain predefrag {{");
    let _ = writeln!(
        script,
        "        type filter hook output priority raw - 1; policy accept;"
    );
    let _ = writeln!(
        script,
        "        meta mark and {mark_hex} != 0 notrack"
    );
    let _ = writeln!(script, "    }}");
    let _ = writeln!(script);

    // 2. Postrouting mangle hook: queue outgoing initial packets (never loopback, never desync-marked).
    let _ = writeln!(script, "    chain post {{");
    let _ = writeln!(
        script,
        "        type filter hook postrouting priority mangle + 1; policy accept;"
    );
    let _ = writeln!(script, "        oifname \"lo\" accept");
    let _ = writeln!(
        script,
        "        meta mark and {mark_hex} != 0 accept"
    );

    if spec.combined {
        let _ = writeln!(script, "        meta mark and {COMBINED_MARK:#x} == 0 accept");
        let _ = writeln!(script, "        ct mark set ct mark or {COMBINED_MARK:#x}");
    }

    if !tcp_out.is_empty() && spec.tcp_pkt_out > 0 {
        let ports = format_nft_port_set(&tcp_out);
        let pkts = format_nft_pkt_range(spec.tcp_pkt_out);
        let _ = writeln!(
            script,
            "        {nfproto_prefix}tcp dport {ports} ct original packets {pkts} queue num {qnum} bypass"
        );
    }

    if spec.queue_empty_tcp && !tcp_out.is_empty() {
        let ports = format_nft_port_set(&tcp_out);
        let empty_cap = format_nft_pkt_range(spec.tcp_pkt_out.max(30));
        let _ = writeln!(
            script,
            "        {nfproto_prefix}tcp dport {ports} tcp flags & (syn | ack) == syn queue num {qnum} bypass"
        );
        let _ = writeln!(
            script,
            "        {nfproto_prefix}tcp dport {ports} tcp flags & (fin | syn | rst | psh | ack) == ack ct original packets {empty_cap} queue num {qnum} bypass"
        );
    }

    if !udp_out.is_empty() && spec.udp_pkt_out > 0 {
        let ports = format_nft_port_set(&udp_out);
        let pkts = format_nft_pkt_range(spec.udp_pkt_out);
        let _ = writeln!(
            script,
            "        {nfproto_prefix}udp dport {ports} ct original packets {pkts} queue num {qnum} bypass"
        );
    }

    let _ = writeln!(script, "    }}");
    let _ = writeln!(script);

    // 3. Prerouting mangle hook: queue incoming reply packets for ip_autottl, autohostlist, and wssize-retry.
    let _ = writeln!(script, "    chain pre {{");
    let _ = writeln!(
        script,
        "        type filter hook prerouting priority mangle + 1; policy accept;"
    );
    let _ = writeln!(script, "        iifname \"lo\" accept");

    if spec.combined {
        let _ = writeln!(script, "        ct mark and {COMBINED_MARK:#x} == 0 accept");
    }

    if !tcp_in.is_empty() && spec.tcp_pkt_in > 0 {
        let ports = format_nft_port_set(&tcp_in);
        let pkts = format_nft_pkt_range(spec.tcp_pkt_in);
        let _ = writeln!(
            script,
            "        {nfproto_prefix}tcp sport {ports} ct reply packets {pkts} queue num {qnum} bypass"
        );
    }

    if !udp_in.is_empty() && spec.udp_pkt_in > 0 {
        let ports = format_nft_port_set(&udp_in);
        let pkts = format_nft_pkt_range(spec.udp_pkt_in);
        let _ = writeln!(
            script,
            "        {nfproto_prefix}udp sport {ports} ct reply packets {pkts} queue num {qnum} bypass"
        );
    }

    let _ = writeln!(script, "    }}");
    let _ = writeln!(script, "}}");

    Ok(script)
}

pub fn render_iptables_commands(spec: &LinuxFirewallSpec) -> ZhubResult<Vec<Vec<String>>> {
    let (tcp_out, udp_out, tcp_in, udp_in) = validate_spec(spec)?;
    let mark_mask = format!("0x{:x}/0x{:x}", spec.fwmark, spec.fwmark);
    let qnum_str = spec.qnum.to_string();

    let combined_mark = format!("{COMBINED_MARK:#x}");
    let mut cmds: Vec<Vec<String>> = Vec::new();
    let push_cmd = |cmds: &mut Vec<Vec<String>>, args: &[&str]| {
        cmds.push(args.iter().map(|s| (*s).to_string()).collect());
    };

    // Raw table: NOTRACK for marked desync packets.
    push_cmd(&mut cmds, &["-t", "raw", "-N", IPT_CHAIN_RAW]);
    push_cmd(&mut cmds, &["-t", "raw", "-F", IPT_CHAIN_RAW]);
    push_cmd(
        &mut cmds,
        &[
            "-t",
            "raw",
            "-A",
            IPT_CHAIN_RAW,
            "-m",
            "mark",
            "--mark",
            &mark_mask,
            "-j",
            "NOTRACK",
        ],
    );
    push_cmd(
        &mut cmds,
        &["-t", "raw", "-I", "OUTPUT", "1", "-j", IPT_CHAIN_RAW],
    );

    // Mangle POSTROUTING chain: outgoing packets.
    push_cmd(&mut cmds, &["-t", "mangle", "-N", IPT_CHAIN_OUT]);
    push_cmd(&mut cmds, &["-t", "mangle", "-F", IPT_CHAIN_OUT]);
    push_cmd(
        &mut cmds,
        &["-t", "mangle", "-A", IPT_CHAIN_OUT, "-o", "lo", "-j", "RETURN"],
    );
    push_cmd(
        &mut cmds,
        &[
            "-t",
            "mangle",
            "-A",
            IPT_CHAIN_OUT,
            "-m",
            "mark",
            "--mark",
            &mark_mask,
            "-j",
            "RETURN",
        ],
    );

    if spec.combined {
        let mask = format!("{combined_mark}/{combined_mark}");
        push_cmd(&mut cmds, &["-t", "mangle", "-A", IPT_CHAIN_OUT, "-m", "mark", "!", "--mark", &mask, "-j", "RETURN"]);
        push_cmd(&mut cmds, &["-t", "mangle", "-A", IPT_CHAIN_OUT, "-j", "CONNMARK", "--or-mark", &combined_mark]);
    }

    if !tcp_out.is_empty() && spec.tcp_pkt_out > 0 {
        let connbytes = format!("1:{}", spec.tcp_pkt_out);
        for chunk in chunk_iptables_multiport(&tcp_out) {
            push_cmd(
                &mut cmds,
                &[
                    "-t",
                    "mangle",
                    "-A",
                    IPT_CHAIN_OUT,
                    "-p",
                    "tcp",
                    "-m",
                    "multiport",
                    "--dports",
                    &chunk,
                    "-m",
                    "mark",
                    "!",
                    "--mark",
                    &mark_mask,
                    "-m",
                    "connbytes",
                    "--connbytes-dir=original",
                    "--connbytes-mode=packets",
                    "--connbytes",
                    &connbytes,
                    "-j",
                    "NFQUEUE",
                    "--queue-num",
                    &qnum_str,
                    "--queue-bypass",
                ],
            );
        }
    }

    if spec.queue_empty_tcp && !tcp_out.is_empty() {
        let empty_connbytes = format!("1:{}", spec.tcp_pkt_out.max(30));
        for chunk in chunk_iptables_multiport(&tcp_out) {
            push_cmd(
                &mut cmds,
                &[
                    "-t",
                    "mangle",
                    "-A",
                    IPT_CHAIN_OUT,
                    "-p",
                    "tcp",
                    "-m",
                    "multiport",
                    "--dports",
                    &chunk,
                    "--tcp-flags",
                    "SYN,ACK",
                    "SYN",
                    "-m",
                    "mark",
                    "!",
                    "--mark",
                    &mark_mask,
                    "-j",
                    "NFQUEUE",
                    "--queue-num",
                    &qnum_str,
                    "--queue-bypass",
                ],
            );
            push_cmd(
                &mut cmds,
                &[
                    "-t",
                    "mangle",
                    "-A",
                    IPT_CHAIN_OUT,
                    "-p",
                    "tcp",
                    "-m",
                    "multiport",
                    "--dports",
                    &chunk,
                    "--tcp-flags",
                    "FIN,SYN,RST,PSH,ACK",
                    "ACK",
                    "-m",
                    "mark",
                    "!",
                    "--mark",
                    &mark_mask,
                    "-m",
                    "connbytes",
                    "--connbytes-dir=original",
                    "--connbytes-mode=packets",
                    "--connbytes",
                    &empty_connbytes,
                    "-j",
                    "NFQUEUE",
                    "--queue-num",
                    &qnum_str,
                    "--queue-bypass",
                ],
            );
        }
    }

    if !udp_out.is_empty() && spec.udp_pkt_out > 0 {
        let connbytes = format!("1:{}", spec.udp_pkt_out);
        for chunk in chunk_iptables_multiport(&udp_out) {
            push_cmd(
                &mut cmds,
                &[
                    "-t",
                    "mangle",
                    "-A",
                    IPT_CHAIN_OUT,
                    "-p",
                    "udp",
                    "-m",
                    "multiport",
                    "--dports",
                    &chunk,
                    "-m",
                    "mark",
                    "!",
                    "--mark",
                    &mark_mask,
                    "-m",
                    "connbytes",
                    "--connbytes-dir=original",
                    "--connbytes-mode=packets",
                    "--connbytes",
                    &connbytes,
                    "-j",
                    "NFQUEUE",
                    "--queue-num",
                    &qnum_str,
                    "--queue-bypass",
                ],
            );
        }
    }

    push_cmd(
        &mut cmds,
        &[
            "-t",
            "mangle",
            "-I",
            "POSTROUTING",
            "1",
            "-j",
            IPT_CHAIN_OUT,
        ],
    );

    // Mangle PREROUTING chain: incoming reply packets.
    let has_in_tcp = !tcp_in.is_empty() && spec.tcp_pkt_in > 0;
    let has_in_udp = !udp_in.is_empty() && spec.udp_pkt_in > 0;
    if has_in_tcp || has_in_udp {
        push_cmd(&mut cmds, &["-t", "mangle", "-N", IPT_CHAIN_IN]);
        push_cmd(&mut cmds, &["-t", "mangle", "-F", IPT_CHAIN_IN]);
        push_cmd(
            &mut cmds,
            &["-t", "mangle", "-A", IPT_CHAIN_IN, "-i", "lo", "-j", "RETURN"],
        );

        if spec.combined {
            let mask = format!("{combined_mark}/{combined_mark}");
            push_cmd(&mut cmds, &["-t", "mangle", "-A", IPT_CHAIN_IN, "-m", "connmark", "!", "--mark", &mask, "-j", "RETURN"]);
        }

        if has_in_tcp {
            let connbytes = format!("1:{}", spec.tcp_pkt_in);
            for chunk in chunk_iptables_multiport(&tcp_in) {
                push_cmd(
                    &mut cmds,
                    &[
                        "-t",
                        "mangle",
                        "-A",
                        IPT_CHAIN_IN,
                        "-p",
                        "tcp",
                        "-m",
                        "multiport",
                        "--sports",
                        &chunk,
                        "-m",
                        "connbytes",
                        "--connbytes-dir=reply",
                        "--connbytes-mode=packets",
                        "--connbytes",
                        &connbytes,
                        "-j",
                        "NFQUEUE",
                        "--queue-num",
                        &qnum_str,
                        "--queue-bypass",
                    ],
                );
            }
        }

        if has_in_udp {
            let connbytes = format!("1:{}", spec.udp_pkt_in);
            for chunk in chunk_iptables_multiport(&udp_in) {
                push_cmd(
                    &mut cmds,
                    &[
                        "-t",
                        "mangle",
                        "-A",
                        IPT_CHAIN_IN,
                        "-p",
                        "udp",
                        "-m",
                        "multiport",
                        "--sports",
                        &chunk,
                        "-m",
                        "connbytes",
                        "--connbytes-dir=reply",
                        "--connbytes-mode=packets",
                        "--connbytes",
                        &connbytes,
                        "-j",
                        "NFQUEUE",
                        "--queue-num",
                        &qnum_str,
                        "--queue-bypass",
                    ],
                );
            }
        }

        push_cmd(
            &mut cmds,
            &[
                "-t",
                "mangle",
                "-I",
                "PREROUTING",
                "1",
                "-j",
                IPT_CHAIN_IN,
            ],
        );
    }

    Ok(cmds)
}

#[cfg(not(windows))]
fn cleanup_iptables_binary(bin: &std::path::Path) {
    let delete_jumps: &[&[&str]] = &[
        &["-t", "raw", "-D", "OUTPUT", "-j", IPT_CHAIN_RAW],
        &["-t", "mangle", "-D", "POSTROUTING", "-j", IPT_CHAIN_OUT],
        &["-t", "mangle", "-D", "PREROUTING", "-j", IPT_CHAIN_IN],
    ];
    for jump in delete_jumps {
        for _ in 0..16 {
            let status = Command::new(bin)
                .args(*jump)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            match status {
                Ok(s) if s.success() => continue,
                _ => break,
            }
        }
    }

    let teardown_chains: &[&[&str]] = &[
        &["-t", "raw", "-F", IPT_CHAIN_RAW],
        &["-t", "raw", "-X", IPT_CHAIN_RAW],
        &["-t", "mangle", "-F", IPT_CHAIN_OUT],
        &["-t", "mangle", "-X", IPT_CHAIN_OUT],
        &["-t", "mangle", "-F", IPT_CHAIN_IN],
        &["-t", "mangle", "-X", IPT_CHAIN_IN],
    ];
    for args in teardown_chains {
        let _ = Command::new(bin)
            .args(*args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

pub fn cleanup_stale_firewall() {
    #[cfg(not(windows))]
    {
        if let Some(nft) = find_fw_binary("nft", &["/usr/bin/nft", "/usr/sbin/nft", "/sbin/nft"]) {
            let _ = Command::new(&nft)
                .args(["delete", "table", "inet", NFT_TABLE_NAME])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        if let Some(ipt) = find_fw_binary(
            "iptables",
            &["/usr/bin/iptables", "/usr/sbin/iptables", "/sbin/iptables"],
        ) {
            cleanup_iptables_binary(&ipt);
        }
        if let Some(ip6t) = find_fw_binary(
            "ip6tables",
            &[
                "/usr/bin/ip6tables",
                "/usr/sbin/ip6tables",
                "/sbin/ip6tables",
            ],
        ) {
            cleanup_iptables_binary(&ip6t);
        }
    }
}

#[cfg(not(windows))]
fn apply_nftables_script(nft_bin: &std::path::Path, script: &str) -> ZhubResult<()> {
    let mut child = Command::new(nft_bin)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| ZhubError::Platform(format!("failed to spawn nft: {e}")))?;

    // Close stdin before waiting. Even an early exit (EPIPE) needs a wait
    // so the daemon does not accumulate unreaped children.
    let written = child.stdin.take().map(|mut stdin| stdin.write_all(script.as_bytes()));
    let output = child
        .wait_with_output()
        .map_err(|e| ZhubError::Platform(format!("failed waiting for nft: {e}")))?;
    if let Some(Err(e)) = written {
        return Err(ZhubError::Platform(format!("failed to write nftables script: {e}")));
    }
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(ZhubError::Platform(format!(
            "nftables apply failed ({}): {}",
            output.status,
            if stderr.is_empty() {
                "unknown nft error"
            } else {
                &stderr
            }
        )));
    }
    Ok(())
}

#[cfg(not(any(windows, test)))]
fn apply_iptables_commands(bin: &std::path::Path, commands: &[Vec<String>]) -> ZhubResult<()> {
    for args in commands {
        let output = Command::new(bin)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| {
                ZhubError::Platform(format!("failed to execute {}: {e}", bin.display()))
            })?;
        if !output.status.success() {
            // `-N <chain>` may fail with "Chain already exists" on race; flush follows immediately.
            let is_new_chain = args.get(2).map(String::as_str) == Some("-N");
            if is_new_chain {
                continue;
            }
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(ZhubError::Platform(format!(
                "{} {:?} failed ({}): {}",
                bin.display(),
                args,
                output.status,
                stderr
            )));
        }
    }
    Ok(())
}

#[cfg(not(any(windows, test)))]
fn read_sysctl_tcp_be_liberal() -> Option<String> {
    std::fs::read_to_string(SYSCTL_TCP_BE_LIBERAL)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(not(any(windows, test)))]
fn write_sysctl_tcp_be_liberal(val: &str) {
    if let Err(e) = std::fs::write(SYSCTL_TCP_BE_LIBERAL, format!("{val}\n")) {
        tracing::warn!(
            path = SYSCTL_TCP_BE_LIBERAL,
            value = val,
            error = %e,
            "failed to set nf_conntrack_tcp_be_liberal"
        );
    }
}

#[derive(Debug)]
pub struct LinuxFirewallGuard {
    active: bool,
    #[allow(dead_code)]
    backend: Option<&'static str>,
    #[allow(dead_code)]
    prev_tcp_be_liberal: Option<String>,
}

impl LinuxFirewallGuard {
    pub fn install(spec: &LinuxFirewallSpec) -> ZhubResult<Self> {
        let nft_script = render_nftables_script(spec)?;
        let ipt_commands = render_iptables_commands(spec)?;

        #[cfg(any(windows, test))]
        {
            let _ = (&nft_script, &ipt_commands);
            Ok(Self {
                active: false,
                backend: None,
                prev_tcp_be_liberal: None,
            })
        }

        #[cfg(not(any(windows, test)))]
        {
            cleanup_stale_firewall();

            let mut prev_liberal = read_sysctl_tcp_be_liberal();
            if prev_liberal.is_some() {
                write_sysctl_tcp_be_liberal("1");
            }

            let nft_bin = find_fw_binary("nft", &["/usr/bin/nft", "/usr/sbin/nft", "/sbin/nft"]);
            let ipt_bin = find_fw_binary(
                "iptables",
                &["/usr/bin/iptables", "/usr/sbin/iptables", "/sbin/iptables"],
            );

            let install_result: ZhubResult<&'static str> = if !spec.prefer_iptables {
                if let Some(nft) = nft_bin.as_deref() {
                    apply_nftables_script(nft, &nft_script).map(|()| "nftables")
                } else if let Some(ipt) = ipt_bin.as_deref() {
                    apply_iptables_commands(ipt, &ipt_commands).and_then(|()| {
                        if !spec.disable_ipv6 {
                            if let Some(ip6t) = find_fw_binary(
                                "ip6tables",
                                &[
                                    "/usr/bin/ip6tables",
                                    "/usr/sbin/ip6tables",
                                    "/sbin/ip6tables",
                                ],
                            ) {
                                if let Err(e) = apply_iptables_commands(&ip6t, &ipt_commands) {
                                    tracing::warn!(error = %e, "ip6tables install failed; continuing with IPv4 iptables");
                                }
                            }
                        }
                        Ok("iptables")
                    })
                } else {
                    Err(ZhubError::Platform(
                        "Neither nftables (`nft`) nor `iptables` was found; install nftables (e.g. `pacman -S nftables`).".to_string(),
                    ))
                }
            } else if let Some(ipt) = ipt_bin.as_deref() {
                apply_iptables_commands(ipt, &ipt_commands).and_then(|()| {
                    if !spec.disable_ipv6 {
                        if let Some(ip6t) = find_fw_binary(
                            "ip6tables",
                            &[
                                "/usr/bin/ip6tables",
                                "/usr/sbin/ip6tables",
                                "/sbin/ip6tables",
                            ],
                        ) {
                            if let Err(e) = apply_iptables_commands(&ip6t, &ipt_commands) {
                                tracing::warn!(error = %e, "ip6tables install failed; continuing with IPv4 iptables");
                            }
                        }
                    }
                    Ok("iptables")
                })
            } else if let Some(nft) = nft_bin.as_deref() {
                apply_nftables_script(nft, &nft_script).map(|()| "nftables")
            } else {
                Err(ZhubError::Platform(
                    "Neither `iptables` nor nftables (`nft`) was found; install nftables or iptables.".to_string(),
                ))
            };

            match install_result {
                Ok(backend) => {
                    // Installing `ct` rules may have just loaded nf_conntrack; ensure tcp_be_liberal=1 now.
                    if prev_liberal.is_none() {
                        prev_liberal = read_sysctl_tcp_be_liberal();
                        if prev_liberal.is_some() {
                            write_sysctl_tcp_be_liberal("1");
                        }
                    }
                    tracing::info!(
                        backend,
                        qnum = spec.qnum,
                        fwmark = format_args!("0x{:x}", spec.fwmark),
                        disable_ipv6 = spec.disable_ipv6,
                        "installed Linux NFQUEUE firewall rules"
                    );
                    Ok(Self {
                        active: true,
                        backend: Some(backend),
                        prev_tcp_be_liberal: prev_liberal,
                    })
                }
                Err(err) => {
                    cleanup_stale_firewall();
                    if let Some(ref prev) = prev_liberal {
                        write_sysctl_tcp_be_liberal(prev);
                    }
                    Err(err)
                }
            }
        }
    }

    pub fn teardown(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        cleanup_stale_firewall();
        #[cfg(not(any(windows, test)))]
        if let Some(prev) = self.prev_tcp_be_liberal.take() {
            write_sysctl_tcp_be_liberal(&prev);
        }
    }
}

impl Drop for LinuxFirewallGuard {
    fn drop(&mut self) {
        self.teardown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> LinuxFirewallSpec {
        LinuxFirewallSpec {
            qnum: DEFAULT_NFQUEUE_NUM,
            fwmark: DEFAULT_DESYNC_FWMARK,
            tcp_out_ports: vec!["80".into(), "443".into(), "2053".into()],
            udp_out_ports: vec!["443".into(), "19294-19344".into(), "50000-50100".into()],
            tcp_in_ports: vec!["80".into(), "443".into()],
            udp_in_ports: vec!["443".into()],
            tcp_pkt_out: 9,
            tcp_pkt_in: 3,
            udp_pkt_out: 9,
            udp_pkt_in: 2,
            queue_empty_tcp: false,
            disable_ipv6: false,
            prefer_iptables: false,
            combined: false,
        }
    }

    #[test]
    fn render_nftables_script_contains_all_required_chains_marks_and_bypass() {
        let spec = sample_spec();
        let script = render_nftables_script(&spec).expect("valid nft script");

        assert!(script.contains("table inet zhub_zapret"));
        assert!(script.contains("delete table inet zhub_zapret"));
        assert!(script.contains("chain predefrag {"));
        assert!(script.contains("type filter hook output priority raw - 1; policy accept;"));
        assert!(script.contains("meta mark and 0x40000000 != 0 notrack"));

        assert!(script.contains("chain post {"));
        assert!(script.contains("type filter hook postrouting priority mangle + 1; policy accept;"));
        assert!(script.contains("oifname \"lo\" accept"));
        assert!(script.contains("meta mark and 0x40000000 != 0 accept"));
        assert!(script.contains("tcp dport { 80, 443, 2053 } ct original packets 1-9 queue num 200 bypass"));
        assert!(script.contains("udp dport { 443, 19294-19344, 50000-50100 } ct original packets 1-9 queue num 200 bypass"));

        assert!(script.contains("chain pre {"));
        assert!(script.contains("type filter hook prerouting priority mangle + 1; policy accept;"));
        assert!(script.contains("iifname \"lo\" accept"));
        assert!(script.contains("tcp sport { 80, 443 } ct reply packets 1-3 queue num 200 bypass"));
        assert!(script.contains("udp sport { 443 } ct reply packets 1-2 queue num 200 bypass"));

        // Every queue line must include `bypass` so a daemon crash never blackholes traffic.
        let queue_lines: Vec<&str> = script
            .lines()
            .filter(|l| l.contains("queue num"))
            .collect();
        assert_eq!(queue_lines.len(), 4);
        for line in queue_lines {
            assert!(
                line.trim_end().ends_with("bypass"),
                "queue rule missing bypass: {line}"
            );
        }

        // IPv6 enabled by default -> no `meta nfproto ipv4` restriction.
        assert!(!script.contains("meta nfproto ipv4"));
    }

    #[test]
    fn render_nftables_script_disable_ipv6_restricts_to_ipv4() {
        let mut spec = sample_spec();
        spec.disable_ipv6 = true;
        let script = render_nftables_script(&spec).expect("valid ipv4-only nft script");

        let queue_lines: Vec<&str> = script
            .lines()
            .filter(|l| l.contains("queue num"))
            .collect();
        assert!(!queue_lines.is_empty());
        for line in queue_lines {
            assert!(
                line.contains("meta nfproto ipv4"),
                "expected ipv4 filter when disable_ipv6=true: {line}"
            );
            assert!(line.trim_end().ends_with("bypass"));
        }
    }

    #[test]
    fn render_nftables_script_queue_empty_tcp_emits_syn_and_ack_rules() {
        let mut spec = sample_spec();
        spec.queue_empty_tcp = true;
        let script = render_nftables_script(&spec).expect("valid wssize nft script");

        assert!(script.contains("tcp flags & (syn | ack) == syn queue num 200 bypass"));
        assert!(script.contains("tcp flags & (fin | syn | rst | psh | ack) == ack ct original packets 1-30 queue num 200 bypass"));
        for line in script.lines().filter(|l| l.contains("queue num")) {
            assert!(line.trim_end().ends_with("bypass"));
        }
    }

    #[test]
    fn render_nftables_script_omits_zero_pkt_rules() {
        let mut spec = sample_spec();
        spec.udp_pkt_in = 0;
        spec.tcp_pkt_in = 0;
        let script = render_nftables_script(&spec).expect("valid nft script");

        assert!(!script.contains("tcp sport"));
        assert!(!script.contains("udp sport"));
    }

    #[test]
    fn render_iptables_commands_emits_notrack_fwmark_connbytes_and_bypass() {
        let mut spec = sample_spec();
        spec.queue_empty_tcp = true;
        let cmds = render_iptables_commands(&spec).expect("valid iptables commands");

        assert!(cmds.iter().any(|c| {
            c.contains(&"raw".to_string())
                && c.contains(&"ZHUB_ZAPRET_RAW".to_string())
                && c.contains(&"NOTRACK".to_string())
                && c.contains(&"0x40000000/0x40000000".to_string())
        }));

        assert!(cmds.iter().any(|c| {
            c.contains(&"ZHUB_ZAPRET_OUT".to_string())
                && c.contains(&"80,443,2053".to_string())
                && c.contains(&"--queue-num".to_string())
                && c.contains(&"200".to_string())
                && c.contains(&"--queue-bypass".to_string())
                && c.contains(&"!".to_string())
                && c.contains(&"--connbytes-dir=original".to_string())
        }));

        // iptables uses `:` for port ranges, never `-`
        assert!(cmds.iter().any(|c| {
            c.contains(&"ZHUB_ZAPRET_OUT".to_string())
                && c.contains(&"443,19294:19344,50000:50100".to_string())
        }));

        // SYN / ACK rules for queue_empty_tcp
        assert!(cmds.iter().any(|c| c.contains(&"--tcp-flags".to_string()) && c.contains(&"SYN".to_string())));
        assert!(cmds.iter().any(|c| c.contains(&"--tcp-flags".to_string()) && c.contains(&"ACK".to_string())));

        // Incoming PREROUTING chain
        assert!(cmds.iter().any(|c| {
            c.contains(&"ZHUB_ZAPRET_IN".to_string())
                && c.contains(&"--sports".to_string())
                && c.contains(&"--connbytes-dir=reply".to_string())
                && c.contains(&"--queue-bypass".to_string())
        }));

        // Every NFQUEUE rule must carry --queue-bypass
        for cmd in cmds.iter().filter(|c| c.contains(&"NFQUEUE".to_string())) {
            assert!(
                cmd.contains(&"--queue-bypass".to_string()),
                "NFQUEUE rule missing --queue-bypass: {cmd:?}"
            );
        }
    }

    #[test]
    fn iptables_multiport_chunks_large_port_lists() {
        let mut spec = sample_spec();
        spec.tcp_out_ports = (1..=20).map(|p| (8000 + p * 2).to_string()).collect();
        let cmds = render_iptables_commands(&spec).expect("valid chunked iptables");
        let tcp_rules: Vec<_> = cmds
            .iter()
            .filter(|c| {
                c.contains(&"ZHUB_ZAPRET_OUT".to_string())
                    && c.contains(&"tcp".to_string())
                    && c.contains(&"--dports".to_string())
            })
            .collect();
        assert_eq!(tcp_rules.len(), 2, "20 ports should split into two multiport rules");
    }

    #[test]
    fn rejects_invalid_ports_and_injection_attempts() {
        let bad_ports = [
            "",
            "0",
            "65536",
            "0-443",
            "443-65536",
            "500-400",
            "-443",
            "443-",
            "443-444-445",
            "443; drop",
            "443\nadd rule",
            "443} accept",
            "80 443",
            "http",
            "80,",
            ",80",
        ];

        for bad in bad_ports {
            let mut spec = sample_spec();
            spec.tcp_out_ports = vec![bad.to_string()];
            assert!(
                render_nftables_script(&spec).is_err(),
                "expected render_nftables_script to reject port {bad:?}"
            );
            assert!(
                render_iptables_commands(&spec).is_err(),
                "expected render_iptables_commands to reject port {bad:?}"
            );
        }

        let mut zero_mark = sample_spec();
        zero_mark.fwmark = 0;
        assert!(render_nftables_script(&zero_mark).is_err());
        assert!(render_iptables_commands(&zero_mark).is_err());
    }

    #[test]
    fn guard_install_validates_and_is_noop_in_tests() {
        let spec = sample_spec();
        let mut guard = LinuxFirewallGuard::install(&spec).expect("test install succeeds");
        guard.teardown();
        drop(guard);

        let mut bad = sample_spec();
        bad.udp_out_ports = vec!["99999".into()];
        assert!(LinuxFirewallGuard::install(&bad).is_err());
    }

    #[test]
    fn coalesces_overlapping_gamefilter_port_ranges() {
        let mut spec = sample_spec();
        spec.tcp_out_ports = vec!["80,443,2053,2083,2087,2096,8443,1024-65535".into()];
        spec.udp_out_ports = vec!["443,19294-19344,50000-50100,1024-65535".into()];
        let script = render_nftables_script(&spec).expect("overlapping ranges should coalesce");
        assert!(
            script.contains("tcp dport { 80, 443, 1024-65535 }"),
            "TCP set not coalesced:\n{script}"
        );
        assert!(
            script.contains("udp dport { 443, 1024-65535 }"),
            "UDP set not coalesced:\n{script}"
        );
    }

    #[test]
    fn parse_nfqueue_holder_reads_queue_and_pid_columns() {
        let proc_text = "  200     1083     0 2 65535     0     0        1  1\n  201     4242     0 2 65535     0     0        1  1\ngarbage line\n";
        assert_eq!(parse_nfqueue_holder(proc_text, 200), Some(1083));
        assert_eq!(parse_nfqueue_holder(proc_text, 201), Some(4242));
        assert_eq!(parse_nfqueue_holder(proc_text, 202), None);
    }

    #[test]
    fn detect_firewall_backend_returns_windivert_on_windows() {
        let backend = detect_firewall_backend();
        #[cfg(windows)]
        assert_eq!(backend.as_deref(), Some("windivert"));
        #[cfg(not(windows))]
        assert!(matches!(
            backend.as_deref(),
            Some("nftables") | Some("iptables") | None
        ));
    }
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn nft_early_exit_is_reaped() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("exit-early");
    let pid_path = dir.path().join("pid");
    std::fs::write(&script, format!("#!/bin/sh\necho $$ > '{}'\nexit 1\n", pid_path.display())).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let error = apply_nftables_script(&script, &"x".repeat(1024 * 1024)).unwrap_err();
    assert!(error.to_string().contains("failed to write"), "{error}");
    let pid = std::fs::read_to_string(pid_path).unwrap();
    assert!(!std::path::Path::new(&format!("/proc/{}", pid.trim())).exists());
}
