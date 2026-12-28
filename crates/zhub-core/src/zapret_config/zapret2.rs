use super::*;

const ZAPRET2_ALLOWED_FLAGS: &[&str] = &[
    "--wf-tcp-out",
    "--wf-udp-out",
    "--wf-tcp-in",
    "--wf-udp-in",
    "--wf-tcp",
    "--wf-udp",
    "--wf-tcp-empty",
    "--wf-raw-part",
    "--wf-raw-filter",
    "--qnum",
    "--fwmark",
    "--lua-init",
    "--lua-desync",
    "--blob",
    "--template",
    "--import",
    "--name",
    "--filter-tcp",
    "--filter-udp",
    "--filter-l7",
    "--filter-l3",
    "--filter-ssid",
    "--hostlist",
    "--hostlist-domains",
    "--hostlist-exclude",
    "--hostlist-exclude-domains",
    "--hostlist-auto",
    "--hostlist-auto-fail-threshold",
    "--hostlist-auto-fail-time",
    "--hostlist-auto-retrans-threshold",
    "--ipset",
    "--ipset-ip",
    "--ipset-exclude",
    "--ipset-exclude-ip",
    "--ipcache-hostname",
    "--ipcache-lifetime",
    "--payload",
    "--out-range",
    "--in-range",
    "--dpi-desync",
    "--new",
    "--debug",
    "--wssize",
    "--wssize-forced-cutoff",
    "--orig-ttl",
    "--orig-autottl",
    "--dup",
    "--dup-ttl",
    "--dup-autottl",
    "--dup-fooling",
    "--dup-repeats",
    "--dup-cutoff",
];

pub fn is_zapret2_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("--lua-desync")
        || lower.contains("--lua-init")
        || lower.contains("winws2.exe")
        || lower.contains("nfqws2")
}

pub(super) fn dir_with_trailing_sep(dir: &Path, for_windows: bool) -> String {
    let mut s = dir.to_string_lossy().into_owned();
    // A Windows preview on Unix still reads assets from local absolute paths.
    // Keep Windows separators for Windows paths, including cross-platform previews.
    let sep = if for_windows && !(cfg!(unix) && dir.is_absolute()) {
        '\\'
    } else {
        '/'
    };
    if !s.ends_with('/') && !s.ends_with('\\') {
        s.push(sep);
    }
    s
}

fn replace_case_insensitive_var(input: &str, needle: &str, replacement: &str) -> String {
    let lower_in = input.to_ascii_lowercase();
    let lower_needle = needle.to_ascii_lowercase();
    if !lower_in.contains(&lower_needle) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut start = 0usize;
    while let Some(rel) = lower_in[start..].find(&lower_needle) {
        let pos = start + rel;
        out.push_str(&input[start..pos]);
        out.push_str(replacement);
        start = pos + needle.len();
    }
    out.push_str(&input[start..]);
    out
}

fn is_z2_bat_preamble(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("::")
        || trimmed.starts_with('#')
        || trimmed.starts_with(':')
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    let without_at = lower.trim_start_matches('@');
    let first_word = without_at.split_whitespace().next().unwrap_or("");
    if first_word.starts_with("echo")
        && (first_word == "echo"
            || first_word.starts_with("echo:")
            || first_word.starts_with("echo.")
            || first_word.starts_with("echo/"))
    {
        return true;
    }
    matches!(
        first_word,
        "rem"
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

fn find_first_flag_offset(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match in_quote {
            Some(q) => {
                if b == q {
                    in_quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    in_quote = Some(b);
                } else if b == b'-'
                    && i + 1 < bytes.len()
                    && bytes[i + 1] == b'-'
                    && (i == 0 || bytes[i - 1].is_ascii_whitespace())
                {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

fn extract_z2_command_slice(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(pos) = lower.find("winws2.exe") {
        let mut rest = &trimmed[pos + "winws2.exe".len()..];
        if let Some(after) = rest.strip_prefix('"') {
            rest = after;
        }
        return Some(rest.trim());
    }
    if lower.starts_with("start ") || lower.starts_with("start\t") {
        return find_first_flag_offset(trimmed).map(|idx| trimmed[idx..].trim());
    }
    if let Some(pos) = lower.find("nfqws2") {
        let after_pos = pos + "nfqws2".len();
        let rest = &trimmed[after_pos..];
        let rest = rest.strip_prefix('"').unwrap_or(rest);
        if rest.is_empty() || rest.starts_with(char::is_whitespace) {
            return Some(rest.trim());
        }
    }
    Some(trimmed)
}

fn tokenize_z2_args(input: &str) -> ZhubResult<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_double_quote = false;

    for ch in input.chars() {
        if in_double_quote {
            if ch == '"' {
                in_double_quote = false;
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                '"' => in_double_quote = true,
                c if c.is_whitespace() => {
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                }
                _ => current.push(ch),
            }
        }
    }
    if in_double_quote {
        return Err(ZhubError::validation(
            "preset",
            "unclosed double quote in zapret2 preset",
        ));
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Ok(tokens)
}

fn normalize_lexical_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut out = String::with_capacity(replaced.len());
    let mut prev_slash = false;
    for ch in replaced.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
                prev_slash = true;
            }
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    out
}

pub(super) fn validate_path_inside_dir(raw_path: &str, allowed_dir: &Path, flag: &str) -> ZhubResult<()> {
    if raw_path.is_empty() {
        return Err(ZhubError::validation(
            flag,
            format!("empty file path in {flag}"),
        ));
    }
    if raw_path.contains("..") || raw_path.contains('\0') {
        return Err(ZhubError::validation(
            flag,
            format!("path traversal rejected in {flag}: {raw_path:?}"),
        ));
    }
    for comp in Path::new(raw_path).components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(ZhubError::validation(
                flag,
                format!("parent directory component rejected in {flag}: {raw_path:?}"),
            ));
        }
    }

    let norm_allowed = normalize_lexical_path(&allowed_dir.to_string_lossy());
    let norm_target = normalize_lexical_path(raw_path);

    let prefix_with_slash = if norm_allowed.ends_with('/') {
        norm_allowed.clone()
    } else {
        format!("{norm_allowed}/")
    };

    let within_lexically = if cfg!(windows) {
        norm_target
            .to_ascii_lowercase()
            .starts_with(&prefix_with_slash.to_ascii_lowercase())
    } else {
        norm_target.starts_with(&prefix_with_slash)
    };

    if !within_lexically || norm_target.len() <= prefix_with_slash.len() {
        return Err(ZhubError::validation(
            flag,
            format!(
                "path in {flag} must resolve inside {}: got {raw_path:?}",
                allowed_dir.display()
            ),
        ));
    }

    // Windows presets use backslash separators even when preview-compiled on
    // Linux. Normalize only for host filesystem checks; the emitted token
    // keeps the target-OS form.
    #[cfg(windows)]
    let target_for_fs = raw_path.to_string();
    #[cfg(not(windows))]
    let target_for_fs = raw_path.replace('\\', "/");

    // Check canonical containment when both target (or its parent) and allowed_dir exist on disk
    if let Ok(canon_dir) = std::fs::canonicalize(allowed_dir) {
        let target_path = Path::new(&target_for_fs);
        if let Ok(meta) = std::fs::symlink_metadata(target_path) {
            if meta.file_type().is_symlink() {
                return Err(ZhubError::Security(format!(
                    "symlink file rejected in {flag}: {raw_path:?}"
                )));
            }
            if !meta.file_type().is_file() {
                return Err(ZhubError::Security(format!(
                    "non-regular file rejected in {flag}: {raw_path:?}"
                )));
            }
            if let Ok(canon_target) = std::fs::canonicalize(target_path) {
                if !canon_target.starts_with(&canon_dir) {
                    return Err(ZhubError::Security(format!(
                        "resolved path escapes allowed directory in {flag}: {raw_path:?}"
                    )));
                }
            }
        } else if let Some(parent) = target_path.parent() {
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                if !canon_parent.starts_with(&canon_dir) {
                    return Err(ZhubError::Security(format!(
                        "resolved parent escapes allowed directory in {flag}: {raw_path:?}"
                    )));
                }
            }
        }
    }

    Ok(())
}

fn is_windows_only_wf_flag(flag: &str) -> bool {
    flag.starts_with("--wf-")
}

#[derive(Debug, Clone)]
pub struct CompiledZapret2 {
    pub args: Vec<String>,
    pub tcp_out_ports: Vec<String>,
    pub udp_out_ports: Vec<String>,
    pub tcp_in_ports: Vec<String>,
    pub udp_in_ports: Vec<String>,
    pub queue_empty_tcp: bool,
}

fn collect_valid_port_items(csv: &str, out: &mut Vec<String>) {
    for raw in csv.split(',') {
        let part = raw.trim();
        let Some(caps) = PORT_ITEM_RE.captures(part) else {
            continue;
        };
        let Ok(start) = caps[1].parse::<u32>() else {
            continue;
        };
        let end = match caps.get(2) {
            Some(m) => match m.as_str().parse::<u32>() {
                Ok(v) => v,
                Err(_) => continue,
            },
            None => start,
        };
        if is_valid_port_range(start, end) {
            let normalized = if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            };
            push_unique(out, &normalized);
        }
    }
}

fn extract_nfqws2_opt(text: &str) -> Option<String> {
    let lines: Vec<&str> = text.split('\n').collect();
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        for quote in ['\'', '"'] {
            let prefix = format!("NFQWS2_OPT={quote}");
            if let Some(rest) = trimmed.strip_prefix(&prefix) {
                if let Some(pos) = rest.find(quote) {
                    return Some(rest[..pos].to_string());
                }
                let mut collected = Vec::new();
                if !rest.trim().is_empty() {
                    collected.push(rest);
                }
                for cur in lines.iter().skip(i + 1) {
                    if let Some(pos) = cur.find(quote) {
                        if pos > 0 {
                            collected.push(&cur[..pos]);
                        }
                        break;
                    }
                    collected.push(*cur);
                }
                return Some(collected.join("\n"));
            }
        }
    }
    None
}

pub fn compile_zapret2_args(
    raw_preset: &str,
    lua_dir: &Path,
    lists_dir: &Path,
    fake_dir: &Path,
    for_windows: bool,
) -> ZhubResult<Vec<String>> {
    compile_zapret2_args_with_options(
        raw_preset,
        lua_dir,
        lists_dir,
        fake_dir,
        for_windows,
        &crate::types::GameSettings::default(),
    )
}

pub fn compile_zapret2_args_with_options(
    raw_preset: &str,
    lua_dir: &Path,
    lists_dir: &Path,
    fake_dir: &Path,
    for_windows: bool,
    game_settings: &crate::types::GameSettings,
) -> ZhubResult<Vec<String>> {
    compile_zapret2_plan(
        raw_preset,
        lua_dir,
        lists_dir,
        fake_dir,
        for_windows,
        game_settings,
    )
    .map(|plan| plan.args)
}

pub fn compile_zapret2_plan(
    raw_preset: &str,
    lua_dir: &Path,
    lists_dir: &Path,
    fake_dir: &Path,
    for_windows: bool,
    game_settings: &crate::types::GameSettings,
) -> ZhubResult<CompiledZapret2> {
    let normalized = raw_preset.replace("\r\n", "\n").replace('\r', "\n");
    let source_body = extract_nfqws2_opt(&normalized).unwrap_or(normalized);

    let lua_prefix = dir_with_trailing_sep(lua_dir, for_windows);
    let lists_prefix = dir_with_trailing_sep(lists_dir, for_windows);
    let fake_prefix = dir_with_trailing_sep(fake_dir, for_windows);
    let (gf_tcp, gf_udp, gf_any) = crate::game_fixes::resolve_game_filter_ports(game_settings);
    let (yt_ws_opts, yt_ws_profile) =
        crate::game_fixes::resolve_youtube_ws_vars(&game_settings.youtube_ws_mode, "%LUA%");

    let mut chunks: Vec<String> = Vec::new();
    let mut started_command = false;

    for raw_line in source_body.split('\n') {
        let trimmed_end = raw_line.trim_end_matches([' ', '\t']);
        let without_cont = if let Some(before) = trimmed_end.strip_suffix('^') {
            before.trim()
        } else if let Some(before) = trimmed_end.strip_suffix('\\') {
            if before.ends_with(' ') || before.ends_with('\t') {
                before.trim()
            } else {
                trimmed_end.trim()
            }
        } else {
            trimmed_end.trim()
        };

        if without_cont.is_empty() || without_cont == "^" {
            continue;
        }
        if !started_command && is_z2_bat_preamble(without_cont) {
            continue;
        }
        if started_command && (without_cont.starts_with("::") || without_cont.starts_with('#')) {
            continue;
        }

        let piece = if !started_command {
            let Some(extracted) = extract_z2_command_slice(without_cont) else {
                continue;
            };
            started_command = true;
            extracted
        } else {
            without_cont
        };

        if !piece.is_empty() {
            chunks.push(piece.to_string());
        }
    }

    if chunks.is_empty() {
        return Err(ZhubError::validation(
            "preset",
            "zapret2 preset produced no arguments",
        ));
    }

    let mut combined = chunks.join(" ");
    for (var, val) in [
        ("%GameFilterTCP%", gf_tcp.as_str()),
        ("%GameFilterUDP%", gf_udp.as_str()),
        ("%GameFilter%", gf_any.as_str()),
        ("%YoutubeWSOptions%", yt_ws_opts.as_str()),
        ("%YoutubeWSProfile%", yt_ws_profile.as_str()),
    ] {
        combined = replace_case_insensitive_var(&combined, var, val);
    }

    let raw_tokens = tokenize_z2_args(&combined)?;
    let mut compiled: Vec<String> = Vec::with_capacity(raw_tokens.len());
    let mut wf_tcp_out: Vec<String> = Vec::new();
    let mut wf_udp_out: Vec<String> = Vec::new();
    let mut wf_tcp_in: Vec<String> = Vec::new();
    let mut wf_udp_in: Vec<String> = Vec::new();
    let mut filter_tcp: Vec<String> = Vec::new();
    let mut filter_udp: Vec<String> = Vec::new();
    let mut queue_empty_tcp = false;

    for mut token in raw_tokens {
        if token.is_empty() || token == "^" {
            continue;
        }

        // Check forbidden shell metacharacters on the preset text BEFORE expanding
        // local filesystem paths, so Windows usernames containing '&', '$', ';', or
        // spaces never break compilation while preset injection stays blocked.
        if token.chars().any(is_forbidden_zapret2_char) {
            return Err(ZhubError::validation(
                "preset",
                format!("zapret2 argument contains forbidden shell metacharacter: {token:?}"),
            ));
        }

        for (var, val) in [
            ("%~dp0lua\\", lua_prefix.as_str()),
            ("%~dp0lua/", lua_prefix.as_str()),
            ("%~dp0lists\\", lists_prefix.as_str()),
            ("%~dp0lists/", lists_prefix.as_str()),
            ("%~dp0bin\\", fake_prefix.as_str()),
            ("%~dp0bin/", fake_prefix.as_str()),
            ("%LUA%", lua_prefix.as_str()),
            ("%LISTS%", lists_prefix.as_str()),
            ("%BIN%", fake_prefix.as_str()),
        ] {
            token = replace_case_insensitive_var(&token, var, val);
        }

        if !token.starts_with("--") {
            return Err(ZhubError::validation(
                "preset",
                format!("zapret2 argument must start with '--': {token:?}"),
            ));
        }

        let mut normalized_token: Option<String> = None;
        let strip_for_linux: bool;
        {
            let (flag_name, val_opt) = match token.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (token.as_str(), None),
            };

            if !ZAPRET2_ALLOWED_FLAGS.contains(&flag_name) {
                return Err(ZhubError::validation(
                    "preset",
                    format!("disallowed zapret2 flag: {flag_name:?}"),
                ));
            }

            // Capture WinDivert & filter port metadata before stripping `--wf-*` on Linux.
            match (flag_name, val_opt) {
                ("--wf-tcp-out" | "--wf-tcp", Some(v)) => {
                    collect_valid_port_items(v, &mut wf_tcp_out);
                }
                ("--wf-udp-out" | "--wf-udp", Some(v)) => {
                    collect_valid_port_items(v, &mut wf_udp_out);
                }
                ("--wf-tcp-in", Some(v)) => {
                    collect_valid_port_items(v, &mut wf_tcp_in);
                }
                ("--wf-udp-in", Some(v)) => {
                    collect_valid_port_items(v, &mut wf_udp_in);
                }
                ("--wf-tcp-empty", v_opt) => {
                    queue_empty_tcp = v_opt.map(|v| v != "0").unwrap_or(true);
                }
                ("--filter-tcp", Some(v)) => {
                    collect_valid_port_items(v, &mut filter_tcp);
                }
                ("--filter-udp", Some(v)) => {
                    collect_valid_port_items(v, &mut filter_udp);
                }
                _ => {}
            }

            // Strict file-path containment & complete ban on inline Lua code in `--lua-init`.
            match (flag_name, val_opt) {
                ("--lua-init", Some(v)) => {
                    let Some(raw_path_part) = v.strip_prefix('@') else {
                        return Err(ZhubError::Security(
                            "inline Lua code in --lua-init is forbidden; only --lua-init=@<file>.lua inside lua_dir is allowed".to_string(),
                        ));
                    };
                    let path_part = if !for_windows {
                        raw_path_part.replace('\\', "/")
                    } else {
                        raw_path_part.to_string()
                    };
                    validate_path_inside_dir(&path_part, lua_dir, "--lua-init")?;
                    if !path_part.to_ascii_lowercase().ends_with(".lua") {
                        return Err(ZhubError::Security(format!(
                            "--lua-init must reference a .lua file inside lua_dir: {path_part:?}"
                        )));
                    }
                    if !for_windows {
                        normalized_token = Some(format!("--lua-init=@{path_part}"));
                    }
                }
                ("--lua-init", None) => {
                    return Err(ZhubError::Security(
                        "inline or empty --lua-init is forbidden; only --lua-init=@<file>.lua inside lua_dir is allowed".to_string(),
                    ));
                }
                (
                    "--hostlist"
                    | "--hostlist-exclude"
                    | "--hostlist-auto"
                    | "--ipset"
                    | "--ipset-exclude",
                    Some(v),
                ) => {
                    let path_part = if !for_windows {
                        v.replace('\\', "/")
                    } else {
                        v.to_string()
                    };
                    validate_path_inside_dir(&path_part, lists_dir, flag_name)?;
                    if !for_windows {
                        normalized_token = Some(format!("{flag_name}={path_part}"));
                    }
                }
                ("--blob", None) => {
                    return Err(ZhubError::Security(
                        "empty --blob argument is forbidden".to_string(),
                    ));
                }
                ("--blob", Some(v)) => {
                    let Some((blob_name, spec)) = v.split_once(':') else {
                        return Err(ZhubError::Security(format!(
                            "malformed --blob argument (expected name:spec): {v:?}"
                        )));
                    };
                    if blob_name.is_empty()
                        || !blob_name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    {
                        return Err(ZhubError::Security(format!(
                            "invalid --blob name: {blob_name:?}"
                        )));
                    }
                    let is_hex_literal = spec
                        .strip_prefix("0x")
                        .or_else(|| spec.strip_prefix("0X"))
                        .is_some_and(|hex| {
                            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
                        });
                    if !is_hex_literal {
                        let (offset_prefix, raw_path_part) =
                            if let Some(raw_path) = spec.strip_prefix('@') {
                                ("", raw_path)
                            } else if let Some(after_plus) = spec.strip_prefix('+') {
                                let Some((ofs, raw_path)) = after_plus.split_once('@') else {
                                    return Err(ZhubError::Security(format!(
                                        "invalid --blob specification: {spec:?}"
                                    )));
                                };
                                if ofs.is_empty() || !ofs.bytes().all(|b| b.is_ascii_digit()) {
                                    return Err(ZhubError::Security(format!(
                                        "invalid --blob offset: {spec:?}"
                                    )));
                                }
                                (&spec[..1 + ofs.len()], raw_path)
                            } else {
                                return Err(ZhubError::Security(format!(
                                    "unsupported --blob specification (only 0xHEX or [+offset]@<file> inside fake_dir is allowed): {spec:?}"
                                )));
                            };
                        let path_part = if !for_windows {
                            raw_path_part.replace('\\', "/")
                        } else {
                            raw_path_part.to_string()
                        };
                        validate_path_inside_dir(&path_part, fake_dir, "--blob")?;
                        if !for_windows {
                            normalized_token = Some(format!(
                                "--blob={blob_name}:{offset_prefix}@{path_part}"
                            ));
                        }
                    }
                }
                ("--debug", Some(v)) => {
                    let clean = v.trim();
                    if clean.starts_with('@')
                        || clean.contains('/')
                        || clean.contains('\\')
                        || clean.contains(':')
                        || !matches!(clean, "0" | "1" | "syslog" | "none")
                    {
                        return Err(ZhubError::Security(format!(
                            "unsafe --debug value is forbidden: {clean:?}"
                        )));
                    }
                }
                ("--wf-raw-part" | "--wf-raw-filter", Some(v)) if for_windows => {
                    if let Some(raw_path_part) = v.strip_prefix('@') {
                        validate_path_inside_dir(raw_path_part, lists_dir, flag_name)?;
                    }
                }
                _ => {}
            }

            strip_for_linux = !for_windows && is_windows_only_wf_flag(flag_name);
        }

        if strip_for_linux {
            continue;
        }

        if let Some(norm) = normalized_token {
            token = norm;
        }
        compiled.push(token);
    }

    if let Some((repeats, _)) = crate::game_fixes::game_profile_spec(&game_settings.game_profile) {
        let mut in_game_profile = false;
        for arg in &mut compiled {
            if arg == "--new"
                || arg.contains("Discord Voice")
                || arg.contains("Discord Stream")
                || arg.contains("ACTIVE_DISCORD")
                || arg.starts_with("--filter-udp=19294-")
            {
                in_game_profile = false;
            } else if arg.contains("GameFilter UDP")
                || arg.contains("ACTIVE_GAME")
                || arg.contains("ipset-game.txt")
                || (arg.starts_with("--filter-udp=")
                    && !arg.contains("443")
                    && !arg.contains("19294"))
            {
                in_game_profile = true;
            }
            if in_game_profile
                && arg.starts_with("--lua-desync=fake:")
                && !arg.contains(":repeats=")
            {
                arg.push_str(&format!(":repeats={repeats}"));
            } else if in_game_profile
                && arg.starts_with("--lua-desync=fake:")
                && arg.contains(":repeats=")
            {
                let mut parts: Vec<String> = arg.split(':').map(str::to_string).collect();
                for p in &mut parts {
                    if p.starts_with("repeats=") {
                        *p = format!("repeats={repeats}");
                    }
                }
                *arg = parts.join(":");
            }
        }
    }

    if compiled.is_empty() {
        return Err(ZhubError::validation(
            "preset",
            "zapret2 preset produced no runnable arguments",
        ));
    }

    let tcp_out_ports = if !wf_tcp_out.is_empty() {
        wf_tcp_out
    } else if !filter_tcp.is_empty() {
        filter_tcp
    } else {
        vec!["80".to_string(), "443".to_string()]
    };

    let udp_out_ports = if !wf_udp_out.is_empty() {
        wf_udp_out
    } else if !filter_udp.is_empty() {
        filter_udp
    } else {
        vec!["443".to_string()]
    };

    let tcp_in_ports = if !wf_tcp_in.is_empty() {
        wf_tcp_in
    } else {
        tcp_out_ports.clone()
    };

    let udp_in_ports = wf_udp_in;

    Ok(CompiledZapret2 {
        args: compiled,
        tcp_out_ports,
        udp_out_ports,
        tcp_in_ports,
        udp_in_ports,
        queue_empty_tcp,
    })
}

pub fn encode_zapret2_strategy_link(name: &str, raw_preset: &str) -> ZhubResult<String> {
    let payload = serde_json::json!({
        "v": 2,
        "name": name.trim(),
        "preset": raw_preset,
    });
    let bytes = serde_json::to_vec(&payload)?;
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    Ok(format!("zhub://strategy/{encoded}"))
}

const Z2_BLOB_MAP: &[(&str, &str)] = &[
    ("ACTIVE_DISCORD", "ACTIVE_DISCORD_UDP.bin"),
    ("ACTIVE_GAME", "ACTIVE_GAME_UDP.bin"),
    ("quic_4pda", "quic_initial_4pda_to.bin"),
    ("quic_5ka", "quic_initial_5ka_ru.bin"),
    ("quic_lemana", "quic_initial_lemana_pro.bin"),
    ("quic_rutube", "quic_initial_rutube_ru.bin"),
    ("quic_steam_chat", "quic_initial_steam_chat_com.bin"),
    ("quic_steamcomm", "quic_initial_steamcommunity_com.bin"),
    ("quic_steamstatic", "quic_initial_steamstatic_com.bin"),
    ("quic_tencent", "quic_initial_tencent_com.bin"),
    ("quic_google", "quic_initial_www_google_com.bin"),
    ("quic_google2", "quic_initial_www_google_com_2.bin"),
    ("quic_google3", "quic_initial_www_google_com_3.bin"),
    ("stun", "stun.bin"),
    ("stun2", "stun2.bin"),
    ("tls_4pda", "tls_clienthello_4pda_to.bin"),
    ("tls_5ka", "tls_clienthello_5ka_ru.bin"),
    ("tls_awswaf", "tls_clienthello_awswaf_com.bin"),
    ("tls_onetrust", "tls_clienthello_max_ru.bin"),
    ("tls_sochi_park", "tls_clienthello_sochi_park.bin"),
    ("tls_steam_chat", "tls_clienthello_steam_chat_com.bin"),
    ("tls_steamstatic", "tls_clienthello_steamstatic_com.bin"),
    ("tls_teamspeak", "tls_clienthello_teamspeak_com.bin"),
    ("tls_google", "tls_clienthello_www_google_com.bin"),
    ("tls_google2", "tls_clienthello_www_google_com_2.bin"),
    ("tls_google3", "tls_clienthello_www_google_com_3.bin"),
    ("tls_sferum", "tls_clienthello_www_sferum_ru.bin"),
];

fn z2_blob_to_bin(blob: &str) -> String {
    let trimmed = strip_quotes(blob).trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed == "!" || FAKE_HEX_RE.is_match(trimmed) {
        return trimmed.to_string();
    }
    for (name, bin) in Z2_BLOB_MAP {
        if name.eq_ignore_ascii_case(trimmed) {
            return (*bin).to_string();
        }
    }
    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "fake_default_tls" => return "tls_clienthello_www_google_com.bin".to_string(),
        "fake_default_quic" => return "quic_initial_www_google_com.bin".to_string(),
        "zero4" => return "0x00000000".to_string(),
        _ => {}
    }
    let base = basename(trimmed);
    if base.is_empty() {
        return String::new();
    }
    if base.to_ascii_lowercase().ends_with(".bin") && SAFE_BASENAME_RE.is_match(&base) {
        return base;
    }
    if SAFE_BASENAME_RE.is_match(&base) {
        return format!("{base}.bin");
    }
    String::new()
}

fn clean_port_csv(raw: &str) -> String {
    raw.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty() && PORT_ITEM_RE.is_match(part))
        .collect::<Vec<_>>()
        .join(",")
}

fn push_unique(vec: &mut Vec<String>, item: &str) {
    if !item.is_empty() && !vec.iter().any(|existing| existing == item) {
        vec.push(item.to_string());
    }
}

/// Parses a Zapret 2 `.bat` / `.z2` / `NFQWS2_OPT` preset into a structured
/// `ZapretConfig` with one `ZapretRule` per real profile (skipping `--template=`
/// definitions).
pub fn parse_zapret2_rules(raw: &str) -> ZapretConfig {
    let mut cfg = ZapretConfig::default();
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let source_body = extract_nfqws2_opt(&normalized).unwrap_or(normalized);

    let mut chunks: Vec<String> = Vec::new();
    let mut started_command = false;

    for raw_line in source_body.split('\n') {
        let trimmed_end = raw_line.trim_end_matches([' ', '\t']);
        let without_cont = if let Some(before) = trimmed_end.strip_suffix('^') {
            before.trim()
        } else if let Some(before) = trimmed_end.strip_suffix('\\') {
            if before.ends_with(' ') || before.ends_with('\t') {
                before.trim()
            } else {
                trimmed_end.trim()
            }
        } else {
            trimmed_end.trim()
        };

        if without_cont.is_empty() || without_cont == "^" {
            continue;
        }
        if !started_command && is_z2_bat_preamble(without_cont) {
            continue;
        }
        if started_command && (without_cont.starts_with("::") || without_cont.starts_with('#')) {
            continue;
        }

        let piece = if !started_command {
            let Some(extracted) = extract_z2_command_slice(without_cont) else {
                continue;
            };
            started_command = true;
            extracted
        } else {
            without_cont
        };

        if !piece.is_empty() {
            chunks.push(piece.to_string());
        }
    }

    if chunks.is_empty() {
        return cfg;
    }

    let mut combined = chunks.join(" ");
    for (var, val) in [
        ("%GameFilterTCP%", "1024-65535"),
        ("%GameFilterUDP%", "1024-65535"),
        ("%GameFilter%", "1024-65535"),
        ("%YoutubeWSOptions%", ""),
        ("%YoutubeWSProfile%", ""),
    ] {
        combined = replace_case_insensitive_var(&combined, var, val);
    }

    let tokens = tokenize_z2_args(&combined).unwrap_or_else(|_| tokenize_winws_args(&combined));

    // Extract global --wf-tcp-out / --wf-udp-out before splitting into profile groups
    for tok in &tokens {
        let (key, val_opt) = split_flag(tok);
        match (key, val_opt) {
            ("--wf-tcp-out" | "--wf-tcp", Some(v)) => {
                let cleaned = clean_port_csv(v);
                if !cleaned.is_empty() {
                    cfg.nfqws_ports_tcp = cleaned;
                }
            }
            ("--wf-udp-out" | "--wf-udp", Some(v)) => {
                let cleaned = clean_port_csv(v);
                if !cleaned.is_empty() {
                    cfg.nfqws_ports_udp = cleaned;
                }
            }
            _ => {}
        }
    }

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

    let mut templates: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut non_template_groups: Vec<Vec<String>> = Vec::new();

    for group in groups {
        let mut template_name: Option<String> = None;
        let mut body_tokens: Vec<String> = Vec::with_capacity(group.len());
        for tok in group {
            let (key, val_opt) = split_flag(&tok);
            if key == "--template" {
                template_name = Some(val_opt.unwrap_or("").to_string());
            } else if !matches!(
                key,
                "--wf-tcp-out"
                    | "--wf-udp-out"
                    | "--wf-tcp-in"
                    | "--wf-udp-in"
                    | "--wf-tcp"
                    | "--wf-udp"
                    | "--wf-tcp-empty"
                    | "--lua-init"
                    | "--blob"
            ) {
                body_tokens.push(tok);
            }
        }
        if let Some(tpl) = template_name {
            if !tpl.is_empty() {
                templates.insert(tpl, body_tokens);
            }
        } else {
            non_template_groups.push(body_tokens);
        }
    }

    fn expand_z2_imports(
        tokens: &[String],
        templates: &std::collections::HashMap<String, Vec<String>>,
        visited: &mut HashSet<String>,
        out: &mut Vec<String>,
    ) {
        for tok in tokens {
            let (key, val_opt) = split_flag(tok);
            if key == "--import" {
                if let Some(tpl_name) = val_opt {
                    if !tpl_name.is_empty() && visited.insert(tpl_name.to_string()) {
                        if let Some(tpl_tokens) = templates.get(tpl_name) {
                            expand_z2_imports(tpl_tokens, templates, visited, out);
                        }
                    }
                }
            } else {
                out.push(tok.clone());
            }
        }
    }

    let mut parsed_rules: Vec<ZapretRule> = Vec::new();

    for group in non_template_groups {
        let mut expanded_group: Vec<String> = Vec::with_capacity(group.len());
        let mut visited: HashSet<String> = HashSet::new();
        expand_z2_imports(&group, &templates, &mut visited, &mut expanded_group);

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

        let mut has_rule_signal = false;
        let mut explicit_l7: Option<String> = None;
        let mut payload_tokens: Vec<String> = Vec::new();
        let mut desync_methods: Vec<String> = Vec::new();
        let mut raw_methods: Vec<String> = Vec::new();
        let mut fooling_list: Vec<String> = Vec::new();

        for tok in &expanded_group {
            let (key, val_opt) = split_flag(tok);
            match (key, val_opt) {
                ("--filter-tcp", Some(v)) => {
                    rule.protocol = "tcp".to_string();
                    rule.ports = clean_port_csv(v);
                    has_rule_signal = true;
                }
                ("--filter-udp", Some(v)) => {
                    rule.protocol = "udp".to_string();
                    rule.ports = clean_port_csv(v);
                    has_rule_signal = true;
                }
                ("--filter-l7", Some(v)) => {
                    let valid_csv = v
                        .split(',')
                        .map(str::trim)
                        .filter(|t| L7_TOKEN_RE.is_match(t))
                        .collect::<Vec<_>>()
                        .join(",");
                    if !valid_csv.is_empty() {
                        explicit_l7 = Some(valid_csv);
                    }
                    has_rule_signal = true;
                }
                ("--payload", Some(v)) => {
                    for part in v.split(',').map(str::trim) {
                        if part == "all" {
                            rule.any_protocol = true;
                        }
                        if L7_TOKEN_RE.is_match(part) {
                            push_unique(&mut payload_tokens, part);
                        }
                    }
                    has_rule_signal = true;
                }
                ("--hostlist-domains", Some(v)) => {
                    rule.hostlist_mode = "custom_domains".to_string();
                    rule.hostlist_domains = v.to_string();
                }
                ("--hostlist-auto", Some(v)) => {
                    rule.hostlist_mode = "auto_hostlist".to_string();
                    if rule.hostlist_file.is_empty() {
                        rule.hostlist_file = basename(v);
                    }
                }
                ("--hostlist", Some(v)) => {
                    rule.hostlist_mode = "user_hostlist".to_string();
                    if rule.hostlist_file.is_empty() {
                        rule.hostlist_file = basename(v);
                    }
                }
                ("--hostlist-exclude", Some(v)) => {
                    if rule.hostlist_exclude.is_empty() {
                        rule.hostlist_exclude = basename(v);
                    }
                }
                ("--ipset", Some(v)) => {
                    rule.hostlist_mode = "ipset".to_string();
                    if rule.ipset_file.is_empty() {
                        rule.ipset_file = basename(v);
                    }
                }
                ("--out-range", Some(v)) => {
                    let candidate = v.trim().trim_start_matches(['-', '<', '>']);
                    if CUTOFF_RE.is_match(candidate) {
                        rule.cutoff = candidate.to_string();
                    }
                }
                ("--dpi-desync", Some(v)) => {
                    has_rule_signal = true;
                    for m in v.split(',').map(str::trim) {
                        if VALID_DESYNC_METHODS.contains(&m) {
                            push_unique(&mut desync_methods, m);
                        } else if !m.is_empty() {
                            push_unique(&mut raw_methods, m);
                        }
                    }
                }
                ("--lua-desync", Some(spec)) => {
                    has_rule_signal = true;
                    let mut parts = spec.split(':');
                    if let Some(method) = parts.next().map(str::trim).filter(|m| !m.is_empty()) {
                        if VALID_DESYNC_METHODS.contains(&method) {
                            push_unique(&mut desync_methods, method);
                        } else {
                            push_unique(&mut raw_methods, method);
                        }
                    }
                    for kv in parts {
                        let (k, v_opt) = match kv.split_once('=') {
                            Some((k, v)) => (k.trim(), Some(v.trim())),
                            None => (kv.trim(), None),
                        };
                        match (k, v_opt) {
                            ("pos", Some(v)) if rule.split_pos.is_empty() => {
                                let valid_pos = v
                                    .split(',')
                                    .map(str::trim)
                                    .filter(|t| SPLIT_POS_TERM_RE.is_match(t))
                                    .collect::<Vec<_>>()
                                    .join(",");
                                if !valid_pos.is_empty() {
                                    rule.split_pos = valid_pos;
                                }
                            }
                            ("seqovl", Some(v)) if rule.split_seqovl.is_none() => {
                                if let Ok(n) = v.parse::<u32>() {
                                    if (1..=65535).contains(&n) {
                                        rule.split_seqovl = Some(n);
                                    }
                                }
                            }
                            ("seqovl_pattern", Some(v)) if rule.split_seqovl_pattern.is_empty() => {
                                let bin = z2_blob_to_bin(v);
                                if bin.to_ascii_lowercase().ends_with(".bin") {
                                    rule.split_seqovl_pattern = bin;
                                }
                            }
                            ("repeats", Some(v)) if rule.repeats.is_none() => {
                                if let Ok(n) = v.parse::<u32>() {
                                    if (1..=20).contains(&n) {
                                        rule.repeats = Some(n);
                                    }
                                }
                            }
                            ("ip_id", Some(v)) if rule.ip_id.is_empty() => {
                                if VALID_IP_ID.contains(&v) {
                                    rule.ip_id = v.to_string();
                                }
                            }
                            ("ttl" | "ip_ttl", Some(v)) if rule.ttl.is_none() => {
                                if let Ok(n) = v.parse::<u32>() {
                                    if (1..=255).contains(&n) {
                                        rule.ttl = Some(n);
                                    }
                                }
                            }
                            ("autottl" | "ip_autottl", v_opt) if rule.autottl.is_empty() => {
                                let candidate = v_opt.filter(|s| !s.is_empty()).unwrap_or("auto");
                                if AUTOTTL_RE.is_match(candidate) {
                                    rule.autottl = candidate.to_string();
                                }
                            }
                            ("tcp_ts" | "tcp_ts_up", _) => {
                                push_unique(&mut fooling_list, "ts");
                            }
                            ("tcp_seq" | "tcp_ack", _) => {
                                push_unique(&mut fooling_list, "badseq");
                            }
                            ("tcp_md5", _) => {
                                push_unique(&mut fooling_list, "md5sig");
                            }
                            ("badsum", _) => {
                                push_unique(&mut fooling_list, "badsum");
                            }
                            ("datanoack", _) => {
                                push_unique(&mut fooling_list, "datanoack");
                            }
                            ("payload", Some("all")) => {
                                rule.any_protocol = true;
                            }
                            ("blob", Some(v)) => {
                                let bin = z2_blob_to_bin(v);
                                if !bin.is_empty() {
                                    let lower_b = v.to_ascii_lowercase();
                                    if lower_b.contains("quic") {
                                        if rule.fake_quic.is_empty() {
                                            rule.fake_quic = bin;
                                        }
                                    } else if lower_b.contains("discord") {
                                        if rule.fake_discord.is_empty() {
                                            rule.fake_discord = bin;
                                        }
                                    } else if lower_b.contains("stun") {
                                        if rule.fake_stun.is_empty() {
                                            rule.fake_stun = bin;
                                        }
                                    } else if lower_b.contains("game")
                                        || lower_b.contains("unknown")
                                    {
                                        if rule.fake_unknown_udp.is_empty() {
                                            rule.fake_unknown_udp = bin;
                                        }
                                    } else if lower_b.contains("tls") {
                                        if rule.fake_tls.is_empty() {
                                            rule.fake_tls = bin;
                                        }
                                    } else if rule.protocol == "udp" {
                                        if rule.fake_unknown_udp.is_empty() {
                                            rule.fake_unknown_udp = bin;
                                        }
                                    } else if rule.fake_tls.is_empty() {
                                        rule.fake_tls = bin;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }

        if !has_rule_signal {
            continue;
        }

        rule.filter_l7 = match explicit_l7 {
            Some(l7) => l7,
            None => payload_tokens.join(","),
        };
        rule.dpi_desync = if !desync_methods.is_empty() {
            desync_methods.join(",")
        } else {
            raw_methods.join(",")
        };
        rule.fooling = fooling_list.join(",");

        parsed_rules.push(rule);
    }

    cfg.rules = parsed_rules;
    cfg
}

fn map_l7_to_z2_payload(rule: &ZapretRule) -> String {
    if !rule.filter_l7.is_empty() {
        let mut mapped: Vec<String> = Vec::new();
        for tok in rule.filter_l7.split(',').map(str::trim) {
            let p = match tok {
                "tls" => "tls_client_hello",
                "http" => "http_req",
                "quic" => "quic_initial",
                "discord" => "discord_ip_discovery",
                other => other,
            };
            push_unique(&mut mapped, p);
        }
        if !mapped.is_empty() {
            return mapped.join(",");
        }
    }
    if rule.any_protocol {
        return "all".to_string();
    }
    match rule.protocol.as_str() {
        "udp" => "quic_initial".to_string(),
        "tcp" => {
            let ports: Vec<&str> = rule.ports.split(',').map(str::trim).collect();
            let has_80 = ports.contains(&"80");
            let has_443 = ports.contains(&"443");
            if has_80 && has_443 {
                "tls_client_hello,http_req".to_string()
            } else if has_80 && ports.len() == 1 {
                "http_req".to_string()
            } else {
                "tls_client_hello".to_string()
            }
        }
        _ => "all".to_string(),
    }
}

fn append_z2_fooling_params(params: &mut Vec<String>, fooling: &str) {
    for mode in fooling.split(',').map(str::trim) {
        match mode {
            "ts" => params.push("tcp_ts=-600000".to_string()),
            "badseq" => {
                params.push("tcp_seq=-10000".to_string());
                params.push("tcp_ack=-66000".to_string());
            }
            "md5sig" => params.push("tcp_md5".to_string()),
            "badsum" => params.push("badsum".to_string()),
            "datanoack" => params.push("datanoack".to_string()),
            _ => {}
        }
    }
}

fn resolve_or_register_z2_blob(
    value: &str,
    default_blob: &str,
    custom_blobs: &mut Vec<(String, String)>,
) -> String {
    let trimmed = strip_quotes(value).trim();
    if trimmed.is_empty() || trimmed == "!" {
        return default_blob.to_string();
    }
    if FAKE_HEX_RE.is_match(trimmed) {
        if let Some((alias, _)) = custom_blobs.iter().find(|(_, spec)| spec == trimmed) {
            return alias.clone();
        }
        let alias = format!("custom_blob_{}", custom_blobs.len() + 1);
        custom_blobs.push((alias.clone(), trimmed.to_string()));
        return alias;
    }
    let base = basename(trimmed);
    for (name, bin) in Z2_BLOB_MAP {
        if bin.eq_ignore_ascii_case(&base) || name.eq_ignore_ascii_case(&base) {
            return (*name).to_string();
        }
    }
    if base.to_ascii_lowercase().ends_with(".bin") && SAFE_BASENAME_RE.is_match(&base) {
        let spec = format!(r#"@"%BIN%{base}""#);
        if let Some((alias, _)) = custom_blobs.iter().find(|(_, existing)| existing == &spec) {
            return alias.clone();
        }
        let alias = format!("custom_blob_{}", custom_blobs.len() + 1);
        custom_blobs.push((alias.clone(), spec));
        return alias;
    }
    default_blob.to_string()
}

/// Renders a validated `ZapretConfig` into a native Zapret 2 `.z2` Lua preset string
/// that passes `is_zapret2_text` and `compile_zapret2_args_with_options`.
pub fn render_zapret2_custom(cfg: &ZapretConfig) -> ZhubResult<String> {
    validate_config(cfg)?;
    let enabled_rules: Vec<&ZapretRule> = cfg.rules.iter().filter(|r| r.enabled).collect();
    if enabled_rules.is_empty() {
        return Err(ZhubError::validation(
            "rules",
            "at least one enabled rule is required for Zapret 2 preset",
        ));
    }

    let tcp_ports = if cfg.nfqws_ports_tcp.is_empty() {
        "80,443"
    } else {
        cfg.nfqws_ports_tcp.as_str()
    };
    let udp_ports = if cfg.nfqws_ports_udp.is_empty() {
        "443"
    } else {
        cfg.nfqws_ports_udp.as_str()
    };

    let mut custom_blobs: Vec<(String, String)> = Vec::new();
    let mut profile_lines: Vec<String> = Vec::with_capacity(enabled_rules.len() * 2);

    for (idx, rule) in enabled_rules.iter().enumerate() {
        let mut prof: Vec<String> = Vec::new();
        let proto_label = rule.protocol.to_ascii_uppercase();
        let name = if rule.ports.is_empty() {
            format!("Rule {} {}", idx + 1, proto_label)
        } else {
            format!("Rule {} {} {}", idx + 1, proto_label, rule.ports)
        };
        prof.push(format!(r#"--name="{name}""#));

        match rule.protocol.as_str() {
            "tcp" => prof.push(format!("--filter-tcp={}", rule.ports)),
            "udp" => prof.push(format!("--filter-udp={}", rule.ports)),
            _ => {}
        }

        // Emit --filter-l7 if explicit L7 protocol names (e.g. discord, stun) are set
        if !rule.filter_l7.is_empty() {
            let l7_only: Vec<&str> = rule
                .filter_l7
                .split(',')
                .map(str::trim)
                .filter(|t| matches!(*t, "discord" | "stun" | "wireguard" | "dht" | "bt"))
                .collect();
            if !l7_only.is_empty() {
                prof.push(format!("--filter-l7={}", l7_only.join(",")));
            }
        }

        match rule.hostlist_mode.as_str() {
            "user_hostlist" | "hostlist_placeholder" | "hostlist_noauto_placeholder" => {
                let file = if rule.hostlist_file.is_empty()
                    || rule.hostlist_file.eq_ignore_ascii_case("zapret-hosts-user.txt")
                {
                    "list-general.txt"
                } else {
                    rule.hostlist_file.as_str()
                };
                prof.push(format!(r#"--hostlist="%LISTS%{file}""#));
            }
            "auto_hostlist" => {
                let file = if rule.hostlist_file.is_empty() {
                    "list-general-user.txt"
                } else {
                    rule.hostlist_file.as_str()
                };
                prof.push(format!(r#"--hostlist-auto="%LISTS%{file}""#));
            }
            "custom_domains" => {
                prof.push(format!("--hostlist-domains={}", rule.hostlist_domains));
            }
            "ipset" => {
                let file = if rule.ipset_file.is_empty() {
                    "ipset-all.txt"
                } else {
                    rule.ipset_file.as_str()
                };
                prof.push(format!(r#"--ipset="%LISTS%{file}""#));
            }
            _ => {}
        }

        if !rule.hostlist_exclude.is_empty()
            && !rule.hostlist_exclude.eq_ignore_ascii_case("list-exclude.txt")
            && !rule
                .hostlist_exclude
                .eq_ignore_ascii_case("zapret-hosts-user-exclude.txt")
        {
            prof.push(format!(
                r#"--hostlist-exclude="%LISTS%{}""#,
                rule.hostlist_exclude
            ));
            prof.push("--import=i".to_string());
        } else if rule.hostlist_mode == "ipset" {
            prof.push("--import=i".to_string());
        } else if rule.hostlist_mode != "none" {
            prof.push("--import=h".to_string());
        }

        if !rule.cutoff.is_empty() {
            prof.push(format!("--out-range=-{}", rule.cutoff));
        }

        let payload = map_l7_to_z2_payload(rule);
        prof.push(format!("--payload={payload}"));

        let methods: Vec<&str> = rule
            .dpi_desync
            .split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .collect();
        let has_fake = methods.contains(&"fake");

        for raw_method in &methods {
            let z2_method = match *raw_method {
                "split" | "split2" => "multisplit",
                "disorder" | "disorder2" => "multidisorder",
                "fakeddisorder" => "fakedsplit",
                other => other,
            };

            let mut params: Vec<String> = Vec::new();
            if z2_method == "fake" {
                let blob = if !rule.fake_quic.is_empty() {
                    resolve_or_register_z2_blob(&rule.fake_quic, "quic_google", &mut custom_blobs)
                } else if !rule.fake_discord.is_empty() {
                    resolve_or_register_z2_blob(
                        &rule.fake_discord,
                        "ACTIVE_DISCORD",
                        &mut custom_blobs,
                    )
                } else if !rule.fake_stun.is_empty() {
                    resolve_or_register_z2_blob(&rule.fake_stun, "stun", &mut custom_blobs)
                } else if !rule.fake_unknown_udp.is_empty() {
                    resolve_or_register_z2_blob(
                        &rule.fake_unknown_udp,
                        "ACTIVE_GAME",
                        &mut custom_blobs,
                    )
                } else if !rule.fake_tls.is_empty() {
                    resolve_or_register_z2_blob(&rule.fake_tls, "tls_google", &mut custom_blobs)
                } else if rule.protocol == "udp" {
                    "quic_google".to_string()
                } else {
                    "tls_google".to_string()
                };
                params.push(format!("blob={blob}"));
                append_z2_fooling_params(&mut params, &rule.fooling);
                if let Some(ttl) = rule.ttl {
                    params.push(format!("ip_ttl={ttl}"));
                }
                if !rule.autottl.is_empty() {
                    let autottl_val = if rule.autottl == "auto" {
                        "1,3-20"
                    } else {
                        rule.autottl.as_str()
                    };
                    params.push(format!("ip_autottl={autottl_val}"));
                }
                if !rule.ip_id.is_empty() {
                    params.push(format!("ip_id={}", rule.ip_id));
                }
                if let Some(repeats) = rule.repeats {
                    params.push(format!("repeats={repeats}"));
                }
                if rule.any_protocol {
                    params.push("payload=all".to_string());
                }
            } else {
                if !rule.split_pos.is_empty() {
                    params.push(format!("pos={}", rule.split_pos));
                }
                if let Some(seqovl) = rule.split_seqovl {
                    params.push(format!("seqovl={seqovl}"));
                }
                if !rule.split_seqovl_pattern.is_empty() {
                    let pat = resolve_or_register_z2_blob(
                        &rule.split_seqovl_pattern,
                        "tls_google",
                        &mut custom_blobs,
                    );
                    params.push(format!("seqovl_pattern={pat}"));
                }
                if matches!(z2_method, "fakedsplit" | "hostfakesplit") || !has_fake {
                    append_z2_fooling_params(&mut params, &rule.fooling);
                    if let Some(ttl) = rule.ttl {
                        params.push(format!("ip_ttl={ttl}"));
                    }
                    if let Some(repeats) = rule.repeats {
                        params.push(format!("repeats={repeats}"));
                    }
                }
                if !rule.ip_id.is_empty() {
                    params.push(format!("ip_id={}", rule.ip_id));
                }
                if rule.any_protocol {
                    params.push("payload=all".to_string());
                }
            }

            if params.is_empty() {
                prof.push(format!("--lua-desync={z2_method}"));
            } else {
                prof.push(format!("--lua-desync={z2_method}:{}", params.join(":")));
            }
        }

        profile_lines.push(prof.join(" "));
        if idx + 1 < enabled_rules.len() {
            profile_lines.push("--new".to_string());
        }
    }

    let mut lines: Vec<String> = vec![
        "# Generated by zhub (Zapret 2 Lua preset)".to_string(),
        format!("--wf-tcp-out={tcp_ports}"),
        format!("--wf-udp-out={udp_ports}"),
        r#"--lua-init=@"%LUA%blobs.lua""#.to_string(),
        r#"--lua-init=@"%LUA%zapret-lib.lua""#.to_string(),
        r#"--lua-init=@"%LUA%zapret-antidpi.lua""#.to_string(),
    ];
    for (alias, spec) in custom_blobs {
        lines.push(format!("--blob={alias}:{spec}"));
    }
    lines.extend([
        "--template=i".to_string(),
        r#"--ipset-exclude="%LISTS%ipset-exclude.txt" --ipset-exclude="%LISTS%ipset-exclude-user.txt""#.to_string(),
        "--new".to_string(),
        "--template=h".to_string(),
        r#"--hostlist-exclude="%LISTS%list-exclude.txt" --hostlist-exclude="%LISTS%list-exclude-user.txt""#.to_string(),
        "--import=i".to_string(),
        "--new".to_string(),
    ]);
    lines.extend(profile_lines);
    lines.push(String::new());
    Ok(lines.join("\n"))
}

#[derive(Debug, Clone)]
pub enum ImportedStrategy {
    Zapret1 { name: String, config: ZapretConfig },
    Zapret2 { name: String, raw_preset: String },
}

pub fn parse_import_strategy_any(
    content: &str,
    fallback_name: &str,
    lua_dir: &Path,
    lists_dir: &Path,
    fake_dir: &Path,
) -> ZhubResult<ImportedStrategy> {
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

    // Check zhub://strategy/ link first (supports both v1 ZapretConfig and v2 Zapret2 preset)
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
        let version = val.get("v").and_then(|v| v.as_u64()).unwrap_or(0);
        if version == 2 {
            let embedded_name = val.get("name").and_then(|v| v.as_str());
            let preset = val
                .get("preset")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ZhubError::validation("content", "v2 strategy link missing 'preset' field")
                })?;
            compile_zapret2_args(preset, lua_dir, lists_dir, fake_dir, cfg!(windows))?;
            return Ok(ImportedStrategy::Zapret2 {
                name: pick_strategy_name(fallback_name, embedded_name),
                raw_preset: preset.replace("\r\n", "\n").replace('\r', "\n"),
            });
        }
        let (name, config) = parse_import_strategy(content, fallback_name)?;
        return Ok(ImportedStrategy::Zapret1 { name, config });
    }

    if is_zapret2_text(trimmed) {
        let normalized = trimmed.replace("\r\n", "\n").replace('\r', "\n");
        compile_zapret2_args(&normalized, lua_dir, lists_dir, fake_dir, cfg!(windows))?;
        return Ok(ImportedStrategy::Zapret2 {
            name: pick_strategy_name(fallback_name, None),
            raw_preset: normalized,
        });
    }

    let (name, config) = parse_import_strategy(content, fallback_name)?;
    Ok(ImportedStrategy::Zapret1 { name, config })
}

