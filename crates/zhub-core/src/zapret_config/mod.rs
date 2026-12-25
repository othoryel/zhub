use crate::error::{ZhubError, ZhubResult};
use crate::types::{ZapretConfig, ZapretRule};
use base64::Engine as _;
use regex::Regex;
use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

const MAX_IMPORT_STRATEGY_BYTES: usize = 256 * 1024;

const VALID_FWTYPE: &[&str] = &["nftables", "iptables"];
const VALID_MODE_FILTER: &[&str] = &["none", "ipset", "hostlist", "autohostlist"];
const VALID_DESYNC_METHODS: &[&str] = &[
    "fake",
    "split",
    "split2",
    "multisplit",
    "disorder",
    "disorder2",
    "multidisorder",
    "fakedsplit",
    "fakeddisorder",
    "hostfakesplit",
    "syndata",
    "tamper",
];
const VALID_FOOLING_MODES: &[&str] = &[
    "md5sig",
    "badsum",
    "badseq",
    "datanoack",
    "hopbyhop",
    "hopbyhop2",
    "ts",
];
const VALID_HOSTLIST_MODES: &[&str] = &[
    "none",
    "user_hostlist",
    "auto_hostlist",
    "custom_domains",
    "ipset",
    "hostlist_placeholder",
    "hostlist_noauto_placeholder",
];
const VALID_IP_ID: &[&str] = &["", "seq", "seqgroup", "rnd", "zero"];
const VALID_PROTOCOLS: &[&str] = &["tcp", "udp", "l7"];

const FORBIDDEN_OPT_CHARS: &[char] = &[
    '\'', '"', '\\', '$', '`', '*', '?', '[', ']', '\0', '\r', '\n',
];

static SAFE_BASENAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$").expect("valid basename regex")
});
static FAKE_HEX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^0x[0-9A-Fa-f]{2,64}$").expect("valid fake hex regex"));
static SAFE_ROOT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/[A-Za-z0-9._/-]+$").expect("valid safe root regex"));
static HOSTNAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
        .expect("valid hostname regex")
});
static L7_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9_]{1,24}$").expect("valid l7 token regex"));
static SPLIT_POS_TERM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\d{1,5}|(?:midsld|sniext|host|endhost|method|sld|extlen)(?:[+-]\d{1,5})?)$")
        .expect("valid split pos regex")
});
static AUTOTTL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:auto|-?\d{1,2}(?:[:,]\d{1,3}-\d{1,3})?)$").expect("valid autottl regex")
});
static CUTOFF_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[nds]\d{1,4}$").expect("valid cutoff regex"));
static SLUG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9][a-z0-9_-]{0,63}$").expect("valid slug regex"));
static PORT_ITEM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d{1,5})(?:-(\d{1,5}))?$").expect("valid port item regex"));
static TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""[^"]*"|'[^']*'|\S+"#).expect("valid token regex"));
static SCALAR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Z0-9_]+)=(.*)$").expect("valid scalar regex"));
static ARITH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\$\(\(\s*(\d+)\s*\+\s*\$AUTOHOSTLIST_RETRANS_THRESHOLD\s*\)\)$")
        .expect("valid arith regex")
});
static ENV_PREFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^%(?:~[A-Za-z0-9]+|[A-Za-z0-9_]+)%").expect("valid env prefix regex"));
static WS_RUN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s+").expect("valid whitespace regex"));
static DASH_RUN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-{2,}").expect("valid dash run regex"));
static RENDERED_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:--new|<HOSTLIST>|<HOSTLIST_NOAUTO>|--[a-z0-9-]+(?:=[A-Za-z0-9._/:,+!-]+)?)$")
        .expect("valid rendered token regex")
});

fn rule_field(field: &str, rule_index: Option<usize>) -> String {
    match rule_index {
        Some(idx) => format!("rules[{idx}].{field}"),
        None => field.to_string(),
    }
}

fn validate_range(
    value: u32,
    lo: u32,
    hi: u32,
    field: &str,
    rule_index: Option<usize>,
) -> ZhubResult<()> {
    if value < lo || value > hi {
        return Err(ZhubError::validation(
            rule_field(field, rule_index),
            format!("must be between {lo} and {hi}"),
        ));
    }
    Ok(())
}

fn validate_ports(
    value: &str,
    field: &str,
    rule_index: Option<usize>,
    allow_empty: bool,
) -> ZhubResult<()> {
    if value.is_empty() {
        if allow_empty {
            return Ok(());
        }
        return Err(ZhubError::validation(
            rule_field(field, rule_index),
            "cannot be empty",
        ));
    }
    for part in value.split(',') {
        let Some(caps) = PORT_ITEM_RE.captures(part) else {
            return Err(ZhubError::validation(
                rule_field(field, rule_index),
                format!("invalid port or range: {part:?}"),
            ));
        };
        let start: u32 = caps[1].parse().map_err(|_| {
            ZhubError::validation(rule_field(field, rule_index), format!("invalid port: {part:?}"))
        })?;
        let end: u32 = match caps.get(2) {
            Some(m) => m.as_str().parse().map_err(|_| {
                ZhubError::validation(
                    rule_field(field, rule_index),
                    format!("invalid port range end: {part:?}"),
                )
            })?,
            None => start,
        };
        if !(1..=65535).contains(&start) || !(1..=65535).contains(&end) || start > end {
            return Err(ZhubError::validation(
                rule_field(field, rule_index),
                format!("port out of range 1..=65535: {part:?}"),
            ));
        }
    }
    Ok(())
}

fn validate_safe_basename(
    value: &str,
    field: &str,
    rule_index: Option<usize>,
    require_bin: bool,
    allow_fake_special: bool,
) -> ZhubResult<()> {
    if value.is_empty() {
        return Ok(());
    }
    if allow_fake_special && (value == "!" || FAKE_HEX_RE.is_match(value)) {
        return Ok(());
    }
    if value.contains('/')
        || value.contains('\\')
        || value.contains("..")
        || !SAFE_BASENAME_RE.is_match(value)
    {
        return Err(ZhubError::validation(
            rule_field(field, rule_index),
            format!("unsafe filename: {value:?}"),
        ));
    }
    if require_bin && !value.to_ascii_lowercase().ends_with(".bin") {
        return Err(ZhubError::validation(
            rule_field(field, rule_index),
            format!("file must have .bin extension: {value:?}"),
        ));
    }
    Ok(())
}

fn validate_csv_enum(
    value: &str,
    allowed: &[&str],
    field: &str,
    rule_index: usize,
    allow_empty: bool,
) -> ZhubResult<()> {
    if value.is_empty() {
        if allow_empty {
            return Ok(());
        }
        return Err(ZhubError::validation(
            rule_field(field, Some(rule_index)),
            "cannot be empty",
        ));
    }
    for item in value.split(',') {
        if !allowed.contains(&item) {
            return Err(ZhubError::validation(
                rule_field(field, Some(rule_index)),
                format!("disallowed value: {item:?}"),
            ));
        }
    }
    Ok(())
}

fn validate_domains(value: &str, field: &str, rule_index: usize) -> ZhubResult<()> {
    if value.is_empty() {
        return Ok(());
    }
    for item in value.split(',') {
        let clean = item.to_ascii_lowercase();
        if clean.len() > 253 || !HOSTNAME_RE.is_match(&clean) {
            return Err(ZhubError::validation(
                rule_field(field, Some(rule_index)),
                format!("invalid domain: {item:?}"),
            ));
        }
    }
    Ok(())
}

fn validate_rendered_token(token: &str) -> ZhubResult<()> {
    if token.chars().any(|ch| FORBIDDEN_OPT_CHARS.contains(&ch)) {
        return Err(ZhubError::validation(
            "rules",
            format!("rendered token contains forbidden character: {token:?}"),
        ));
    }
    if !RENDERED_TOKEN_RE.is_match(token) {
        return Err(ZhubError::validation(
            "rules",
            format!("rendered token rejected by allowlist: {token:?}"),
        ));
    }
    Ok(())
}

pub fn validate_strategy_slug(name: &str) -> ZhubResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(ZhubError::validation("name", "strategy name cannot be empty"));
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') || name.contains("..") {
        return Err(ZhubError::validation(
            "name",
            "strategy name contains disallowed characters",
        ));
    }
    let lowered = trimmed.to_ascii_lowercase();
    let hyphenated = WS_RUN_RE.replace_all(&lowered, "-");
    let collapsed = DASH_RUN_RE.replace_all(&hyphenated, "-");
    let slug = collapsed.trim_matches('-').to_string();
    if !SLUG_RE.is_match(&slug) {
        return Err(ZhubError::validation(
            "name",
            "use lowercase ASCII letters, digits, '-' or '_' (max 64 chars)",
        ));
    }
    Ok(slug)
}

fn transliterate_char(ch: char) -> &'static str {
    match ch {
        'а' | 'А' => "a",
        'б' | 'Б' => "b",
        'в' | 'В' => "v",
        'г' | 'Г' | 'ґ' | 'Ґ' => "g",
        'д' | 'Д' => "d",
        'е' | 'Е' | 'є' | 'Є' => "e",
        'ё' | 'Ё' => "yo",
        'ж' | 'Ж' => "zh",
        'з' | 'З' => "z",
        'и' | 'И' | 'і' | 'І' | 'ї' | 'Ї' => "i",
        'й' | 'Й' => "y",
        'к' | 'К' => "k",
        'л' | 'Л' => "l",
        'м' | 'М' => "m",
        'н' | 'Н' => "n",
        'о' | 'О' => "o",
        'п' | 'П' => "p",
        'р' | 'Р' => "r",
        'с' | 'С' => "s",
        'т' | 'Т' => "t",
        'у' | 'У' => "u",
        'ф' | 'Ф' => "f",
        'х' | 'Х' => "kh",
        'ц' | 'Ц' => "ts",
        'ч' | 'Ч' => "ch",
        'ш' | 'Ш' => "sh",
        'щ' | 'Щ' => "shch",
        'ъ' | 'Ъ' | 'ь' | 'Ь' => "",
        'ы' | 'Ы' => "y",
        'э' | 'Э' => "e",
        'ю' | 'Ю' => "yu",
        'я' | 'Я' => "ya",
        _ => "",
    }
}

fn fnv1a_32(input: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for b in input.as_bytes() {
        hash ^= *b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Converts an arbitrary user-facing strategy name (including Cyrillic/Unicode)
/// into a safe lowercase ASCII strategy slug suitable for filenames and IDs.
pub fn slugify_strategy_name(name: &str) -> ZhubResult<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(ZhubError::validation("name", "strategy name cannot be empty"));
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') || name.contains("..") {
        return Err(ZhubError::validation(
            "name",
            "strategy name contains disallowed characters",
        ));
    }
    if let Ok(slug) = validate_strategy_slug(trimmed) {
        return Ok(slug);
    }

    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '_' {
            out.push('_');
        } else if ch.is_whitespace() || ch == '-' || ch == '.' || ch == '+' {
            out.push('-');
        } else {
            let tr = transliterate_char(ch);
            if !tr.is_empty() {
                out.push_str(tr);
            } else {
                out.push('-');
            }
        }
    }

    let collapsed = DASH_RUN_RE.replace_all(&out, "-");
    let mut slug = collapsed
        .trim_matches(|c| c == '-' || c == '_')
        .to_string();
    if slug.len() > 64 {
        slug.truncate(64);
        slug = slug.trim_end_matches(['-', '_']).to_string();
    }
    if !SLUG_RE.is_match(&slug) {
        slug = format!("my-strategy-{:08x}", fnv1a_32(trimmed));
    }
    validate_strategy_slug(&slug)
}

pub fn validate_config(cfg: &ZapretConfig) -> ZhubResult<()> {
    if !VALID_FWTYPE.contains(&cfg.fwtype.as_str()) {
        return Err(ZhubError::validation(
            "fwtype",
            format!("invalid FWTYPE: {:?}", cfg.fwtype),
        ));
    }
    if !VALID_MODE_FILTER.contains(&cfg.mode_filter.as_str()) {
        return Err(ZhubError::validation(
            "mode_filter",
            format!("invalid MODE_FILTER: {:?}", cfg.mode_filter),
        ));
    }

    validate_ports(&cfg.nfqws_ports_tcp, "nfqws_ports_tcp", None, true)?;
    validate_ports(&cfg.nfqws_ports_udp, "nfqws_ports_udp", None, true)?;
    validate_range(cfg.nfqws_tcp_pkt_out, 0, 1000, "nfqws_tcp_pkt_out", None)?;
    validate_range(cfg.nfqws_tcp_pkt_in, 0, 1000, "nfqws_tcp_pkt_in", None)?;
    validate_range(cfg.nfqws_udp_pkt_out, 0, 1000, "nfqws_udp_pkt_out", None)?;
    validate_range(cfg.nfqws_udp_pkt_in, 0, 1000, "nfqws_udp_pkt_in", None)?;
    validate_range(
        cfg.autohostlist_retrans_threshold,
        1,
        100,
        "autohostlist_retrans_threshold",
        None,
    )?;
    validate_range(
        cfg.autohostlist_fail_threshold,
        1,
        100,
        "autohostlist_fail_threshold",
        None,
    )?;
    validate_range(
        cfg.autohostlist_fail_time,
        1,
        86400,
        "autohostlist_fail_time",
        None,
    )?;

    if cfg.rules.len() > 100 {
        return Err(ZhubError::validation("rules", "at most 100 rules allowed"));
    }

    for (idx, rule) in cfg.rules.iter().enumerate() {
        if !VALID_PROTOCOLS.contains(&rule.protocol.as_str()) {
            return Err(ZhubError::validation(
                rule_field("protocol", Some(idx)),
                format!("invalid protocol: {:?}", rule.protocol),
            ));
        }
        validate_ports(&rule.ports, "ports", Some(idx), rule.protocol == "l7")?;
        if !rule.filter_l7.is_empty() {
            for item in rule.filter_l7.split(',') {
                if !L7_TOKEN_RE.is_match(item) {
                    return Err(ZhubError::validation(
                        rule_field("filter_l7", Some(idx)),
                        format!("invalid L7 filter: {item:?}"),
                    ));
                }
            }
        }
        if !VALID_HOSTLIST_MODES.contains(&rule.hostlist_mode.as_str()) {
            return Err(ZhubError::validation(
                rule_field("hostlist_mode", Some(idx)),
                format!("invalid hostlist_mode: {:?}", rule.hostlist_mode),
            ));
        }
        validate_domains(&rule.hostlist_domains, "hostlist_domains", idx)?;
        validate_safe_basename(&rule.hostlist_file, "hostlist_file", Some(idx), false, false)?;
        validate_safe_basename(
            &rule.hostlist_exclude,
            "hostlist_exclude",
            Some(idx),
            false,
            false,
        )?;
        validate_safe_basename(&rule.ipset_file, "ipset_file", Some(idx), false, false)?;

        if rule.enabled && rule.hostlist_mode == "custom_domains" && rule.hostlist_domains.is_empty()
        {
            return Err(ZhubError::validation(
                rule_field("hostlist_domains", Some(idx)),
                "domains required for custom_domains mode",
            ));
        }
        if rule.enabled && rule.hostlist_mode == "ipset" && rule.ipset_file.is_empty() {
            return Err(ZhubError::validation(
                rule_field("ipset_file", Some(idx)),
                "ipset file required for ipset mode",
            ));
        }

        validate_csv_enum(
            &rule.dpi_desync,
            VALID_DESYNC_METHODS,
            "dpi_desync",
            idx,
            !rule.enabled,
        )?;
        if !rule.split_pos.is_empty() {
            for term in rule.split_pos.split(',') {
                if !SPLIT_POS_TERM_RE.is_match(term) {
                    return Err(ZhubError::validation(
                        rule_field("split_pos", Some(idx)),
                        format!("invalid split_pos: {term:?}"),
                    ));
                }
            }
        }
        if let Some(seqovl) = rule.split_seqovl {
            validate_range(seqovl, 1, 65535, "split_seqovl", Some(idx))?;
        }
        validate_safe_basename(
            &rule.split_seqovl_pattern,
            "split_seqovl_pattern",
            Some(idx),
            true,
            false,
        )?;
        validate_csv_enum(&rule.fooling, VALID_FOOLING_MODES, "fooling", idx, true)?;
        if let Some(repeats) = rule.repeats {
            validate_range(repeats, 1, 20, "repeats", Some(idx))?;
        }
        if let Some(ttl) = rule.ttl {
            validate_range(ttl, 1, 255, "ttl", Some(idx))?;
        }
        if !rule.autottl.is_empty() && !AUTOTTL_RE.is_match(&rule.autottl) {
            return Err(ZhubError::validation(
                rule_field("autottl", Some(idx)),
                format!("invalid autottl: {:?}", rule.autottl),
            ));
        }

        for (bin_field, val) in [
            ("fake_tls", &rule.fake_tls),
            ("fake_quic", &rule.fake_quic),
            ("fake_unknown_udp", &rule.fake_unknown_udp),
            ("fake_discord", &rule.fake_discord),
            ("fake_stun", &rule.fake_stun),
        ] {
            validate_safe_basename(val, bin_field, Some(idx), true, true)?;
        }

        if !VALID_IP_ID.contains(&rule.ip_id.as_str()) {
            return Err(ZhubError::validation(
                rule_field("ip_id", Some(idx)),
                format!("invalid ip_id: {:?}", rule.ip_id),
            ));
        }
        if !rule.cutoff.is_empty() && !CUTOFF_RE.is_match(&rule.cutoff) {
            return Err(ZhubError::validation(
                rule_field("cutoff", Some(idx)),
                format!("invalid cutoff: {:?}", rule.cutoff),
            ));
        }
    }
    Ok(())
}

fn strip_quotes(value: &str) -> &str {
    let trimmed = value.trim();
    if trimmed.len() >= 2 {
        let bytes = trimmed.as_bytes();
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if (first == b'"' || first == b'\'') && first == last {
            return &trimmed[1..trimmed.len() - 1];
        }
    }
    trimmed
}

fn basename(value: &str) -> String {
    let clean = strip_quotes(value);
    let clean = ENV_PREFIX_RE.replace(clean, "");
    let normalized = clean.replace('\\', "/");
    normalized
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string()
}

fn parse_int_scalar(raw: &str, default: u32, retrans: u32) -> u32 {
    let clean = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if !clean.is_empty() && clean.bytes().all(|b| b.is_ascii_digit()) {
        return clean.parse::<u32>().unwrap_or(default);
    }
    if let Some(caps) = ARITH_RE.captures(clean) {
        if let Ok(offset) = caps[1].parse::<u32>() {
            return offset.saturating_add(retrans);
        }
    }
    default
}

fn extract_nfqws_opt(text: &str) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    for (i, line) in lines.iter().enumerate() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("NFQWS_OPT=\"") {
            if rest.trim() == "\"" {
                return String::new();
            }
            if !rest.is_empty() && rest.ends_with('"') && rest.matches('"').count() % 2 == 1 {
                return rest[..rest.len() - 1].to_string();
            }
            let mut collected = Vec::new();
            if !rest.trim().is_empty() {
                collected.push(rest);
            }
            for (j, cur) in lines.iter().enumerate().skip(i + 1) {
                let stripped = cur.trim();
                if stripped == "\"" {
                    break;
                }
                if stripped.starts_with('#') {
                    continue;
                }
                let tail = cur.trim_end();
                if let Some(without_quote) = tail.strip_suffix('"') {
                    if tail.matches('"').count() % 2 == 1 {
                        collected.push(without_quote);
                        break;
                    }
                    let nxt = lines.get(j + 1).map(|s| s.trim()).unwrap_or("");
                    if nxt.is_empty() || nxt.starts_with('#') || SCALAR_RE.is_match(nxt) {
                        collected.push(without_quote);
                        break;
                    }
                }
                collected.push(*cur);
            }
            return collected.join("\n");
        }
        if let Some(rest) = line.strip_prefix("NFQWS_OPT='") {
            if let Some(pos) = rest.find('\'') {
                return rest[..pos].to_string();
            }
            let mut collected = Vec::new();
            if !rest.is_empty() {
                collected.push(rest);
            }
            for cur in lines.iter().skip(i + 1) {
                if let Some(pos) = cur.find('\'') {
                    if pos > 0 {
                        collected.push(&cur[..pos]);
                    }
                    break;
                }
                collected.push(*cur);
            }
            return collected.join("\n");
        }
    }
    String::new()
}

fn strip_trailing_caret(line: &str) -> &str {
    let trimmed = line.trim_end_matches([' ', '\t']);
    if let Some(before) = trimmed.strip_suffix('^') {
        if before.ends_with(' ') || before.ends_with('\t') {
            return before.trim_end_matches([' ', '\t']);
        }
    }
    line
}

fn tokenize_opt_body(body: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for raw_line in body.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = strip_trailing_caret(line).trim();
        if line == "^" || line.is_empty() {
            continue;
        }
        for m in TOKEN_RE.find_iter(line) {
            let tok = m.as_str();
            if tok == "^" {
                continue;
            }
            tokens.push(tok.to_string());
        }
    }
    tokens
}

fn split_flag(token: &str) -> (&str, Option<&str>) {
    match token.split_once('=') {
        Some((k, v)) => (k, Some(strip_quotes(v))),
        None => (token, None),
    }
}

fn parse_rule_tokens(tokens: &[String], unknown: &mut Vec<String>, seen_unknown: &mut HashSet<String>) -> ZapretRule {
    let mut rule = ZapretRule {
        enabled: true,
        protocol: "l7".to_string(),
        ports: String::new(),
        filter_l7: String::new(),
        hostlist_mode: "none".to_string(),
        hostlist_domains: String::new(),
        hostlist_file: String::new(),
        hostlist_exclude: String::new(),
        ipset_file: String::new(),
        dpi_desync: String::new(),
        split_pos: String::new(),
        split_seqovl: None,
        split_seqovl_pattern: String::new(),
        fooling: String::new(),
        repeats: None,
        ttl: None,
        autottl: String::new(),
        fake_tls: String::new(),
        fake_quic: String::new(),
        fake_unknown_udp: String::new(),
        fake_discord: String::new(),
        fake_stun: String::new(),
        ip_id: String::new(),
        any_protocol: false,
        cutoff: String::new(),
    };
    let mut has_proto = false;

    for tok in tokens {
        if tok == "<HOSTLIST>" {
            rule.hostlist_mode = "hostlist_placeholder".to_string();
            continue;
        }
        if tok == "<HOSTLIST_NOAUTO>" {
            rule.hostlist_mode = "hostlist_noauto_placeholder".to_string();
            continue;
        }
        let (key, val) = split_flag(tok);
        match (key, val) {
            ("--filter-tcp", Some(v)) => {
                rule.protocol = "tcp".to_string();
                rule.ports = v.to_string();
                has_proto = true;
            }
            ("--filter-udp", Some(v)) => {
                rule.protocol = "udp".to_string();
                rule.ports = v.to_string();
                has_proto = true;
            }
            ("--filter-l7", Some(v)) => {
                rule.filter_l7 = v.to_string();
                if !has_proto {
                    rule.protocol = "l7".to_string();
                }
            }
            ("--hostlist-domains", Some(v)) => {
                rule.hostlist_mode = "custom_domains".to_string();
                rule.hostlist_domains = v.to_string();
            }
            ("--hostlist-auto", Some(v)) => {
                rule.hostlist_mode = "auto_hostlist".to_string();
                rule.hostlist_file = basename(v);
            }
            ("--hostlist", Some(v)) => {
                rule.hostlist_mode = "user_hostlist".to_string();
                rule.hostlist_file = basename(v);
            }
            ("--hostlist-exclude", Some(v)) => {
                rule.hostlist_exclude = basename(v);
            }
            ("--ipset", Some(v)) => {
                rule.hostlist_mode = "ipset".to_string();
                rule.ipset_file = basename(v);
            }
            ("--dpi-desync", Some(v)) => {
                rule.dpi_desync = v.to_string();
            }
            ("--dpi-desync-split-pos", Some(v)) => {
                rule.split_pos = v.to_string();
            }
            ("--dpi-desync-split-seqovl", Some(v)) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
                rule.split_seqovl = v.parse::<u32>().ok();
            }
            ("--dpi-desync-split-seqovl-pattern", Some(v)) => {
                rule.split_seqovl_pattern = basename(v);
            }
            ("--dpi-desync-fooling", Some(v)) => {
                rule.fooling = v.to_string();
            }
            ("--dpi-desync-repeats", Some(v)) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
                rule.repeats = v.parse::<u32>().ok();
            }
            ("--dpi-desync-ttl", Some(v)) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
                rule.ttl = v.parse::<u32>().ok();
            }
            ("--dpi-desync-autottl", v_opt) => {
                rule.autottl = match v_opt {
                    Some(v) if !v.is_empty() => v.to_string(),
                    _ => "auto".to_string(),
                };
            }
            ("--dpi-desync-fake-tls", Some(v)) => {
                rule.fake_tls = basename(v);
            }
            ("--dpi-desync-fake-quic", Some(v)) => {
                rule.fake_quic = basename(v);
            }
            ("--dpi-desync-fake-unknown-udp", Some(v)) => {
                rule.fake_unknown_udp = basename(v);
            }
            ("--dpi-desync-fake-discord", Some(v)) => {
                rule.fake_discord = basename(v);
            }
            ("--dpi-desync-fake-stun", Some(v)) => {
                rule.fake_stun = basename(v);
            }
            ("--ip-id", Some(v)) => {
                rule.ip_id = v.to_string();
            }
            ("--dpi-desync-any-protocol", v_opt) => {
                rule.any_protocol = match v_opt {
                    Some(v) => v != "0",
                    None => true,
                };
            }
            ("--dpi-desync-cutoff", Some(v)) => {
                rule.cutoff = v.to_string();
            }
            _ => {
                let label = key.to_string();
                if seen_unknown.insert(label.clone()) {
                    unknown.push(label);
                }
            }
        }
    }
    rule
}

pub fn parse_config(text: &str) -> ZhubResult<(ZapretConfig, String)> {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut cfg = ZapretConfig::default();
    let mut scalars = std::collections::HashMap::new();

    for line in normalized.split('\n') {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        let Some(caps) = SCALAR_RE.captures(stripped) else {
            continue;
        };
        let key = &caps[1];
        if matches!(key, "NFQWS_OPT" | "TPWS_OPT" | "TPWS_SOCKS_OPT") {
            continue;
        }
        scalars.insert(key.to_string(), strip_quotes(&caps[2]).to_string());
    }

    let retrans = scalars
        .get("AUTOHOSTLIST_RETRANS_THRESHOLD")
        .map(|v| parse_int_scalar(v, 3, 3))
        .unwrap_or(3);
    cfg.autohostlist_retrans_threshold = retrans;
    cfg.autohostlist_fail_threshold = scalars
        .get("AUTOHOSTLIST_FAIL_THRESHOLD")
        .map(|v| parse_int_scalar(v, 3, retrans))
        .unwrap_or(3);
    cfg.autohostlist_fail_time = scalars
        .get("AUTOHOSTLIST_FAIL_TIME")
        .map(|v| parse_int_scalar(v, 60, retrans))
        .unwrap_or(60);

    if let Some(fw) = scalars.get("FWTYPE") {
        if VALID_FWTYPE.contains(&fw.as_str()) {
            cfg.fwtype = fw.clone();
        }
    }
    if let Some(mf) = scalars.get("MODE_FILTER") {
        if VALID_MODE_FILTER.contains(&mf.as_str()) {
            cfg.mode_filter = mf.clone();
        }
    }
    if let Some(v) = scalars.get("DISABLE_IPV6") {
        cfg.disable_ipv6 = v != "0";
    }
    if let Some(v) = scalars.get("NFQWS_ENABLE") {
        cfg.nfqws_enable = v != "0";
    }
    if let Some(v) = scalars.get("NFQWS_PORTS_TCP") {
        cfg.nfqws_ports_tcp = v.clone();
    }
    if let Some(v) = scalars.get("NFQWS_PORTS_UDP") {
        cfg.nfqws_ports_udp = v.clone();
    }

    cfg.nfqws_tcp_pkt_out = scalars
        .get("NFQWS_TCP_PKT_OUT")
        .map(|v| parse_int_scalar(v, 9, retrans))
        .unwrap_or(9);
    cfg.nfqws_tcp_pkt_in = scalars
        .get("NFQWS_TCP_PKT_IN")
        .map(|v| parse_int_scalar(v, 3, retrans))
        .unwrap_or(3);
    cfg.nfqws_udp_pkt_out = scalars
        .get("NFQWS_UDP_PKT_OUT")
        .map(|v| parse_int_scalar(v, 9, retrans))
        .unwrap_or(9);
    cfg.nfqws_udp_pkt_in = scalars
        .get("NFQWS_UDP_PKT_IN")
        .map(|v| parse_int_scalar(v, 0, retrans))
        .unwrap_or(0);

    let opt_body = extract_nfqws_opt(&normalized);
    let tokens = tokenize_opt_body(&opt_body);
    let mut groups: Vec<Vec<String>> = Vec::new();
    let mut current: Vec<String> = Vec::new();
    for tok in tokens {
        if tok == "--new" {
            if !current.is_empty() {
                groups.push(std::mem::take(&mut current));
            }
        } else {
            current.push(tok);
        }
    }
    if !current.is_empty() {
        groups.push(current);
    }

    let mut unknown = Vec::new();
    let mut seen_unknown = HashSet::new();
    let mut parsed_rules: Vec<ZapretRule> = Vec::new();

    for group in groups {
        let rule = parse_rule_tokens(&group, &mut unknown, &mut seen_unknown);
        // Some upstream presets (e.g. fix_v2) place a stray --hostlist-exclude after the final --new.
        if !parsed_rules.is_empty()
            && rule.dpi_desync.is_empty()
            && rule.ports.is_empty()
            && rule.filter_l7.is_empty()
        {
            if !rule.hostlist_exclude.is_empty() {
                if let Some(last) = parsed_rules.last_mut() {
                    if last.hostlist_exclude.is_empty() {
                        last.hostlist_exclude = rule.hostlist_exclude;
                    }
                }
            }
            continue;
        }
        parsed_rules.push(rule);
    }

    cfg.rules = parsed_rules;
    let warning = if unknown.is_empty() {
        String::new()
    } else {
        format!("unsupported options ignored: {}", unknown.join(", "))
    };
    Ok((cfg, warning))
}

fn format_fake_value<F>(value: &str, fake_path: &F) -> String
where
    F: Fn(&str) -> String,
{
    if value == "!" || FAKE_HEX_RE.is_match(value) {
        value.to_string()
    } else {
        fake_path(value)
    }
}

fn build_rule_tokens<FF, FL>(
    rule: &ZapretRule,
    cfg: &ZapretConfig,
    fake_path: &FF,
    list_path: &FL,
    expand_placeholders: bool,
) -> Vec<String>
where
    FF: Fn(&str) -> String,
    FL: Fn(&str) -> String,
{
    let mut tokens = Vec::new();
    match rule.protocol.as_str() {
        "tcp" => tokens.push(format!("--filter-tcp={}", rule.ports)),
        "udp" => tokens.push(format!("--filter-udp={}", rule.ports)),
        _ => {}
    }
    if !rule.filter_l7.is_empty() {
        tokens.push(format!("--filter-l7={}", rule.filter_l7));
    }

    match rule.hostlist_mode.as_str() {
        "hostlist_placeholder" => {
            if expand_placeholders {
                tokens.push(format!("--hostlist={}", list_path("zapret-hosts-user.txt")));
                tokens.push(format!(
                    "--hostlist-exclude={}",
                    list_path("zapret-hosts-user-exclude.txt")
                ));
                if cfg.mode_filter == "autohostlist" {
                    tokens.push(format!(
                        "--hostlist-auto={}",
                        list_path("zapret-hosts-auto.txt")
                    ));
                    tokens.push(format!(
                        "--hostlist-auto-fail-threshold={}",
                        cfg.autohostlist_fail_threshold
                    ));
                    tokens.push(format!(
                        "--hostlist-auto-fail-time={}",
                        cfg.autohostlist_fail_time
                    ));
                    tokens.push(format!(
                        "--hostlist-auto-retrans-threshold={}",
                        cfg.autohostlist_retrans_threshold
                    ));
                }
            } else {
                tokens.push("<HOSTLIST>".to_string());
            }
        }
        "hostlist_noauto_placeholder" => {
            if expand_placeholders {
                tokens.push(format!("--hostlist={}", list_path("zapret-hosts-user.txt")));
                tokens.push(format!(
                    "--hostlist-exclude={}",
                    list_path("zapret-hosts-user-exclude.txt")
                ));
                if cfg.mode_filter == "autohostlist" {
                    tokens.push(format!("--hostlist={}", list_path("zapret-hosts-auto.txt")));
                }
            } else {
                tokens.push("<HOSTLIST_NOAUTO>".to_string());
            }
        }
        "user_hostlist" => {
            let name = if rule.hostlist_file.is_empty() {
                "zapret-hosts-user.txt"
            } else {
                rule.hostlist_file.as_str()
            };
            if expand_placeholders && name == ALT_GENERAL {
                tokens.push(format!("--hostlist={}", list_path("list-general.txt")));
                tokens.push(format!("--hostlist={}", list_path("zapret-hosts-user.txt")));
            } else {
                tokens.push(format!("--hostlist={}", list_path(name)));
            }
        }
        "auto_hostlist" => {
            let name = if rule.hostlist_file.is_empty() {
                "zapret-hosts-auto.txt"
            } else {
                rule.hostlist_file.as_str()
            };
            tokens.push(format!("--hostlist-auto={}", list_path(name)));
        }
        "custom_domains" => {
            tokens.push(format!("--hostlist-domains={}", rule.hostlist_domains));
        }
        "ipset" => {
            tokens.push(format!("--ipset={}", list_path(&rule.ipset_file)));
        }
        _ => {}
    }

    if !rule.ip_id.is_empty() {
        tokens.push(format!("--ip-id={}", rule.ip_id));
    }
    if !rule.dpi_desync.is_empty() {
        tokens.push(format!("--dpi-desync={}", rule.dpi_desync));
    }
    if !rule.split_pos.is_empty() {
        tokens.push(format!("--dpi-desync-split-pos={}", rule.split_pos));
    }
    if let Some(seqovl) = rule.split_seqovl {
        tokens.push(format!("--dpi-desync-split-seqovl={seqovl}"));
    }
    if !rule.split_seqovl_pattern.is_empty() {
        tokens.push(format!(
            "--dpi-desync-split-seqovl-pattern={}",
            fake_path(&rule.split_seqovl_pattern)
        ));
    }
    if !rule.fooling.is_empty() {
        tokens.push(format!("--dpi-desync-fooling={}", rule.fooling));
    }
    if rule.autottl == "auto" {
        tokens.push("--dpi-desync-autottl".to_string());
    } else if !rule.autottl.is_empty() {
        tokens.push(format!("--dpi-desync-autottl={}", rule.autottl));
    }
    if let Some(ttl) = rule.ttl {
        tokens.push(format!("--dpi-desync-ttl={ttl}"));
    }
    if let Some(repeats) = rule.repeats {
        tokens.push(format!("--dpi-desync-repeats={repeats}"));
    }
    if rule.any_protocol {
        tokens.push("--dpi-desync-any-protocol=1".to_string());
    }
    if !rule.fake_tls.is_empty() {
        tokens.push(format!(
            "--dpi-desync-fake-tls={}",
            format_fake_value(&rule.fake_tls, fake_path)
        ));
    }
    if !rule.fake_quic.is_empty() {
        tokens.push(format!(
            "--dpi-desync-fake-quic={}",
            format_fake_value(&rule.fake_quic, fake_path)
        ));
    }
    if !rule.fake_unknown_udp.is_empty() {
        tokens.push(format!(
            "--dpi-desync-fake-unknown-udp={}",
            format_fake_value(&rule.fake_unknown_udp, fake_path)
        ));
    }
    if !rule.fake_discord.is_empty() {
        tokens.push(format!(
            "--dpi-desync-fake-discord={}",
            format_fake_value(&rule.fake_discord, fake_path)
        ));
    }
    if !rule.fake_stun.is_empty() {
        tokens.push(format!(
            "--dpi-desync-fake-stun={}",
            format_fake_value(&rule.fake_stun, fake_path)
        ));
    }
    if !rule.cutoff.is_empty() {
        tokens.push(format!("--dpi-desync-cutoff={}", rule.cutoff));
    }
    if !rule.hostlist_exclude.is_empty()
        && !(expand_placeholders
            && matches!(
                rule.hostlist_mode.as_str(),
                "hostlist_placeholder" | "hostlist_noauto_placeholder"
            ))
    {
        tokens.push(format!(
            "--hostlist-exclude={}",
            list_path(&rule.hostlist_exclude)
        ));
    }
    tokens
}

pub fn render_linux_config(cfg: &ZapretConfig, zapret_root: &str) -> ZhubResult<String> {
    validate_config(cfg)?;
    let trimmed = zapret_root.trim_end_matches('/');
    let root = if trimmed.is_empty() {
        "/opt/zapret"
    } else {
        trimmed
    };
    if root.contains("..") || !SAFE_ROOT_RE.is_match(root) {
        return Err(ZhubError::validation(
            "zapret_root",
            format!("unsafe zapret_root path: {zapret_root:?}"),
        ));
    }

    let enabled_rules: Vec<&ZapretRule> = cfg.rules.iter().filter(|r| r.enabled).collect();
    let fake_path = |name: &str| format!("{root}/files/fake/{name}");
    let list_path = |name: &str| format!("{root}/ipset/{name}");

    let mut rule_lines = Vec::with_capacity(enabled_rules.len());
    for (index, rule) in enabled_rules.iter().enumerate() {
        let mut tokens = build_rule_tokens(rule, cfg, &fake_path, &list_path, false);
        if index + 1 < enabled_rules.len() {
            tokens.push("--new".to_string());
        }
        for token in &tokens {
            validate_rendered_token(token)?;
        }
        rule_lines.push(tokens.join(" "));
    }

    let body = rule_lines.join("\n");
    let opt_block = if body.is_empty() {
        "NFQWS_OPT=''".to_string()
    } else {
        format!("NFQWS_OPT='\n{body}\n'")
    };

    let lines = [
        "# Generated by zhub".to_string(),
        format!("FWTYPE={}", cfg.fwtype),
        format!("MODE_FILTER={}", cfg.mode_filter),
        format!("DISABLE_IPV6={}", if cfg.disable_ipv6 { 1 } else { 0 }),
        format!("NFQWS_ENABLE={}", if cfg.nfqws_enable { 1 } else { 0 }),
        format!("NFQWS_PORTS_TCP={}", cfg.nfqws_ports_tcp),
        format!("NFQWS_PORTS_UDP={}", cfg.nfqws_ports_udp),
        format!("NFQWS_TCP_PKT_OUT={}", cfg.nfqws_tcp_pkt_out),
        format!("NFQWS_TCP_PKT_IN={}", cfg.nfqws_tcp_pkt_in),
        format!("NFQWS_UDP_PKT_OUT={}", cfg.nfqws_udp_pkt_out),
        format!("NFQWS_UDP_PKT_IN={}", cfg.nfqws_udp_pkt_in),
        format!(
            "AUTOHOSTLIST_RETRANS_THRESHOLD={}",
            cfg.autohostlist_retrans_threshold
        ),
        format!(
            "AUTOHOSTLIST_FAIL_THRESHOLD={}",
            cfg.autohostlist_fail_threshold
        ),
        format!("AUTOHOSTLIST_FAIL_TIME={}", cfg.autohostlist_fail_time),
        "INIT_APPLY_FW=1".to_string(),
        opt_block,
        String::new(),
    ];
    Ok(lines.join("\n"))
}

// V1 persists a single filename per rule. Expand this internal marker only
// when building runtime arguments, so saving cannot discard either list.
pub(crate) const ALT_GENERAL: &str = "zhub-alt-general.txt";

pub fn compile_winws_args(
    cfg: &ZapretConfig,
    _zapret_dir: &Path,
    lists_dir: &Path,
    fake_dir: &Path,
) -> ZhubResult<Vec<String>> {
    validate_config(cfg)?;
    let tcp_ports = if cfg.nfqws_ports_tcp.is_empty() {
        "80,443"
    } else {
        &cfg.nfqws_ports_tcp
    };
    let udp_ports = if cfg.nfqws_ports_udp.is_empty() {
        "443"
    } else {
        &cfg.nfqws_ports_udp
    };
    let mut args = vec![
        format!("--wf-tcp={tcp_ports}"),
        format!("--wf-udp={udp_ports}"),
    ];

    let fake_path = |name: &str| fake_dir.join(name).to_string_lossy().into_owned();
    let list_path = |name: &str| lists_dir.join(name).to_string_lossy().into_owned();

    let enabled_rules: Vec<&ZapretRule> = cfg.rules.iter().filter(|r| r.enabled).collect();
    for (index, rule) in enabled_rules.iter().enumerate() {
        let tokens = build_rule_tokens(rule, cfg, &fake_path, &list_path, true);
        args.extend(tokens);
        if index + 1 < enabled_rules.len() {
            args.push("--new".to_string());
        }
    }
    Ok(args)
}

pub fn compile_nfqws_args(
    cfg: &ZapretConfig,
    lists_dir: &Path,
    fake_dir: &Path,
    qnum: u16,
    fwmark: u32,
) -> ZhubResult<Vec<String>> {
    validate_config(cfg)?;
    if fwmark == 0 {
        return Err(ZhubError::validation(
            "fwmark",
            "desync fwmark must be non-zero",
        ));
    }

    let mut args = vec![
        format!("--qnum={qnum}"),
        format!("--dpi-desync-fwmark=0x{fwmark:x}"),
    ];

    let fake_path = |name: &str| fake_dir.join(name).to_string_lossy().replace('\\', "/");
    let list_path = |name: &str| lists_dir.join(name).to_string_lossy().replace('\\', "/");

    let enabled_rules: Vec<&ZapretRule> = cfg.rules.iter().filter(|r| r.enabled).collect();
    for (index, rule) in enabled_rules.iter().enumerate() {
        let tokens = build_rule_tokens(rule, cfg, &fake_path, &list_path, true);
        args.extend(tokens);
        if index + 1 < enabled_rules.len() {
            args.push("--new".to_string());
        }
    }
    Ok(args)
}

pub fn shell_quote_opt_arg(arg: &str) -> String {
    if !arg.is_empty()
        && arg.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '-' | '_' | '.' | '/' | ':' | '=' | ',' | '+' | '@' | '!')
        })
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '\\' | '"' | '$' | '`' => {
                out.push('\\');
                out.push(ch);
            }
            '\n' | '\r' | '\0' => {}
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn quote_win_arg(arg: &str) -> String {
    let needquote = arg.is_empty() || arg.contains([' ', '\t']);
    let mut out = String::with_capacity(arg.len() + 2);
    if needquote {
        out.push('"');
    }
    let mut bs_buf = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => bs_buf += 1,
            '"' => {
                for _ in 0..(bs_buf * 2 + 1) {
                    out.push('\\');
                }
                bs_buf = 0;
                out.push('"');
            }
            _ => {
                for _ in 0..bs_buf {
                    out.push('\\');
                }
                bs_buf = 0;
                out.push(ch);
            }
        }
    }
    if needquote {
        for _ in 0..(bs_buf * 2) {
            out.push('\\');
        }
        out.push('"');
    } else {
        for _ in 0..bs_buf {
            out.push('\\');
        }
    }
    out
}

pub fn preview_winws_command(
    cfg: &ZapretConfig,
    zapret_dir: &Path,
    lists_dir: &Path,
    fake_dir: &Path,
) -> ZhubResult<String> {
    let args = compile_winws_args(cfg, zapret_dir, lists_dir, fake_dir)?;
    Ok(format_winws_command(&args))
}

pub(crate) fn format_winws_command(args: &[String]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(quote_win_arg("winws.exe"));
    for arg in args {
        parts.push(quote_win_arg(arg));
    }
    parts.join(" ")
}

pub fn encode_strategy_link(name: &str, cfg: &ZapretConfig) -> ZhubResult<String> {
    validate_config(cfg)?;
    let payload = serde_json::json!({
        "v": 1,
        "name": name.trim(),
        "config": cfg,
    });
    let bytes = serde_json::to_vec(&payload)?;
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    Ok(format!("zhub://strategy/{encoded}"))
}

fn pick_strategy_name(fallback_name: &str, embedded_name: Option<&str>) -> String {
    let fb = fallback_name.trim();
    if !fb.is_empty() {
        return fb.to_string();
    }
    if let Some(emb) = embedded_name.map(str::trim).filter(|s| !s.is_empty()) {
        return emb.to_string();
    }
    "imported".to_string()
}

fn check_no_injection_or_traversal(raw: &str, context: &str) -> ZhubResult<()> {
    if raw.contains("..")
        || raw.contains("$(")
        || raw.contains('`')
        || raw.contains(';')
        || raw.contains('|')
        || raw.contains('&')
        || raw.contains('\0')
    {
        return Err(ZhubError::validation(
            "content",
            format!("rejected unsafe characters or path traversal in {context}"),
        ));
    }
    Ok(())
}

fn strip_batch_env_prefixes(value: &str) -> String {
    let mut cur = value.trim().to_string();
    loop {
        let next = ENV_PREFIX_RE.replace(&cur, "").into_owned();
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

fn is_path_flag(key: &str) -> bool {
    matches!(
        key,
        "--hostlist"
            | "--hostlist-auto"
            | "--hostlist-exclude"
            | "--ipset"
            | "--ipset-exclude"
            | "--dpi-desync-split-seqovl-pattern"
            | "--dpi-desync-fake-tls"
            | "--dpi-desync-fake-quic"
            | "--dpi-desync-fake-unknown-udp"
            | "--dpi-desync-fake-discord"
            | "--dpi-desync-fake-stun"
    )
}

fn tokenize_winws_args(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;

    for ch in input.chars() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            None => match ch {
                '"' | '\'' => quote = Some(ch),
                c if c.is_whitespace() => {
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                }
                _ => current.push(ch),
            },
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn join_bat_continuations(text: &str) -> Vec<String> {
    let mut logical_lines = Vec::new();
    let mut acc = String::new();

    for raw_line in text.split('\n') {
        let trimmed_end = raw_line.trim_end_matches([' ', '\t']);
        let is_continued = trimmed_end.ends_with('^');
        let piece = if is_continued {
            trimmed_end[..trimmed_end.len() - 1].trim()
        } else {
            trimmed_end.trim()
        };

        if !piece.is_empty() {
            if !acc.is_empty() {
                acc.push(' ');
            }
            acc.push_str(piece);
        }

        if !is_continued && !acc.is_empty() {
            logical_lines.push(std::mem::take(&mut acc));
        }
    }
    if !acc.is_empty() {
        logical_lines.push(acc);
    }
    logical_lines
}

fn is_bat_boilerplate_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("::")
        || trimmed.starts_with('#')
        || trimmed.starts_with(':')
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    let first_word = lower
        .trim_start_matches('@')
        .split_whitespace()
        .next()
        .unwrap_or("");
    matches!(
        first_word,
        "echo"
            | "rem"
            | "chcp"
            | "set"
            | "cd"
            | "pushd"
            | "popd"
            | "title"
            | "call"
            | "if"
            | "goto"
            | "pause"
            | "exit"
            | "cls"
            | "setlocal"
            | "endlocal"
            | "net"
            | "sc"
            | "taskkill"
    )
}

fn parse_winws_bat_strategy(normalized: &str) -> ZhubResult<ZapretConfig> {
    let logical_lines = join_bat_continuations(normalized);
    let mut arg_chunks = Vec::new();

    for line in logical_lines {
        let lower = line.to_ascii_lowercase();
        if let Some(pos) = lower.find("winws.exe") {
            let mut rest = &line[pos + "winws.exe".len()..];
            if let Some(after_quote) = rest.strip_prefix('"') {
                rest = after_quote;
            }
            let rest = rest.trim();
            if !rest.is_empty() {
                arg_chunks.push(rest.to_string());
            }
        } else if !is_bat_boilerplate_line(&line)
            && (lower.contains("--filter-tcp")
                || lower.contains("--filter-udp")
                || lower.contains("--dpi-desync")
                || lower.contains("--wf-tcp")
                || lower.contains("--wf-udp")
                || lower.contains("--new"))
        {
            arg_chunks.push(line);
        }
    }

    if arg_chunks.is_empty() {
        return Err(ZhubError::validation(
            "content",
            "no winws.exe command or Zapret flags found",
        ));
    }

    let combined = arg_chunks.join(" ");
    let raw_tokens = tokenize_winws_args(&combined);

    let mut wf_tcp: Option<String> = None;
    let mut wf_udp: Option<String> = None;
    let mut opt_tokens: Vec<String> = Vec::new();

    for tok in raw_tokens {
        if tok == "^" || tok.is_empty() {
            continue;
        }
        check_no_injection_or_traversal(&tok, "winws argument")?;

        if tok == "<HOSTLIST>" || tok == "<HOSTLIST_NOAUTO>" || tok == "--new" {
            opt_tokens.push(tok);
            continue;
        }

        if !tok.starts_with("--") {
            return Err(ZhubError::validation(
                "content",
                format!("unexpected non-flag token in winws command: {tok:?}"),
            ));
        }

        let (key, val_opt) = split_flag(&tok);
        match (key, val_opt) {
            ("--wf-tcp", Some(v)) => {
                wf_tcp = Some(v.to_string());
            }
            ("--wf-udp", Some(v)) => {
                wf_udp = Some(v.to_string());
            }
            (k, Some(v)) if is_path_flag(k) => {
                if v == "!" || FAKE_HEX_RE.is_match(v) {
                    opt_tokens.push(format!("{k}={v}"));
                } else {
                    let stripped = strip_batch_env_prefixes(v);
                    let base = stripped
                        .replace('\\', "/")
                        .rsplit('/')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    if base.is_empty() {
                        return Err(ZhubError::validation(
                            "content",
                            format!("empty filename for flag {k}"),
                        ));
                    }
                    opt_tokens.push(format!("{k}={base}"));
                }
            }
            (k, Some(v)) => {
                if v.contains('$') || v.contains('\\') {
                    return Err(ZhubError::validation(
                        "content",
                        format!("disallowed characters in flag {k}"),
                    ));
                }
                opt_tokens.push(format!("{k}={v}"));
            }
            (k, None) => {
                opt_tokens.push(k.to_string());
            }
        }
    }

    if opt_tokens.is_empty() {
        return Err(ZhubError::validation(
            "content",
            "no Zapret rules extracted from winws command",
        ));
    }

    let mut synth = String::new();
    if let Some(tcp) = wf_tcp {
        synth.push_str(&format!("NFQWS_PORTS_TCP={tcp}\n"));
    }
    if let Some(udp) = wf_udp {
        synth.push_str(&format!("NFQWS_PORTS_UDP={udp}\n"));
    }
    synth.push_str("NFQWS_OPT='\n");
    synth.push_str(&opt_tokens.join(" "));
    synth.push_str("\n'\n");

    let (cfg, _warn) = parse_config(&synth)?;
    if cfg.rules.is_empty() {
        return Err(ZhubError::validation(
            "content",
            "imported winws command produced no valid rules",
        ));
    }
    validate_config(&cfg)?;
    Ok(cfg)
}

pub fn parse_import_strategy(
    content: &str,
    fallback_name: &str,
) -> ZhubResult<(String, ZapretConfig)> {
    if content.len() > MAX_IMPORT_STRATEGY_BYTES {
        return Err(ZhubError::validation(
            "content",
            "strategy import exceeds 256 KiB size limit",
        ));
    }

    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err(ZhubError::validation(
            "content",
            "strategy import content cannot be empty",
        ));
    }

    // Format A: zhub://strategy/<base64url>
    const LINK_PREFIX: &str = "zhub://strategy/";
    if trimmed.get(..LINK_PREFIX.len()).is_some_and(|s| s.eq_ignore_ascii_case(LINK_PREFIX))
    {
        let encoded = trimmed[LINK_PREFIX.len()..].trim();
        if encoded.is_empty() {
            return Err(ZhubError::validation(
                "content",
                "zhub://strategy/ link payload is empty",
            ));
        }
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(encoded))
            .map_err(|e| {
                ZhubError::validation(
                    "content",
                    format!("invalid base64url in zhub://strategy/ link: {e}"),
                )
            })?;
        let val: serde_json::Value = serde_json::from_slice(&decoded).map_err(|e| {
            ZhubError::validation(
                "content",
                format!("invalid JSON in zhub://strategy/ link: {e}"),
            )
        })?;
        let obj = val.as_object().ok_or_else(|| {
            ZhubError::validation("content", "strategy link payload must be a JSON object")
        })?;
        let version = obj.get("v").and_then(|v| v.as_u64()).unwrap_or(0);
        if version != 1 {
            return Err(ZhubError::validation(
                "content",
                format!("unsupported strategy link version: {version}"),
            ));
        }
        let embedded_name = obj.get("name").and_then(|v| v.as_str());
        let cfg_val = obj.get("config").cloned().ok_or_else(|| {
            ZhubError::validation("content", "strategy link missing 'config' field")
        })?;
        let cfg: ZapretConfig = serde_json::from_value(cfg_val).map_err(|e| {
            ZhubError::validation(
                "content",
                format!("invalid ZapretConfig in strategy link: {e}"),
            )
        })?;
        validate_config(&cfg)?;
        return Ok((pick_strategy_name(fallback_name, embedded_name), cfg));
    }

    let normalized = trimmed.replace("\r\n", "\n").replace('\r', "\n");
    let lower = normalized.to_ascii_lowercase();
    let has_nfqws_opt = normalized.contains("NFQWS_OPT=");

    // Format B: Windows .bat / winws.exe command line
    if !has_nfqws_opt
        && (lower.contains("winws.exe")
            || lower.contains("--filter-tcp")
            || lower.contains("--filter-udp")
            || lower.contains("--dpi-desync"))
    {
        let cfg = parse_winws_bat_strategy(&normalized)?;
        return Ok((pick_strategy_name(fallback_name, None), cfg));
    }

    // Format C: Standard Linux Zapret config
    let opt_body = extract_nfqws_opt(&normalized);
    if opt_body.trim().is_empty() {
        return Err(ZhubError::validation(
            "content",
            "unrecognized strategy format (expected zhub://strategy/ link, winws .bat, or Zapret config with NFQWS_OPT)",
        ));
    }
    check_no_injection_or_traversal(&opt_body, "NFQWS_OPT")?;

    let (cfg, _warn) = parse_config(&normalized)?;
    if cfg.rules.is_empty() {
        return Err(ZhubError::validation(
            "content",
            "Zapret config contains no valid rules",
        ));
    }
    validate_config(&cfg)?;
    Ok((pick_strategy_name(fallback_name, None), cfg))
}

vstd::prelude::verus! {

pub(crate) fn is_forbidden_zapret2_char(ch: char) -> (r: bool)
    ensures
        r <==> (
            ch == '`'
            || ch == '$'
            || ch == ';'
            || ch == '|'
            || ch == '&'
            || ch == '<'
            || ch == '>'
            || ch == '\0'
            || ch == '\r'
            || ch == '\n'
        ),
{
    ch == '`'
        || ch == '$'
        || ch == ';'
        || ch == '|'
        || ch == '&'
        || ch == '<'
        || ch == '>'
        || ch == '\0'
        || ch == '\r'
        || ch == '\n'
}

pub(crate) fn is_valid_port_range(start: u32, end: u32) -> (r: bool)
    ensures
        r <==> (1u32 <= start && start <= end && end <= 65535u32),
{
    start >= 1 && start <= end && end <= 65535
}

} // verus!


mod zapret2;
pub use zapret2::*;

#[cfg(test)]
mod tests_mod;
