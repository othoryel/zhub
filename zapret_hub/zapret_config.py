"""Structured, validated parser/serializer/compiler for zapret Linux and Windows winws configs."""
from dataclasses import asdict, dataclass, field
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import subprocess

from . import platform_compat


class ConfigValidationError(ValueError):
    def __init__(self, message: str, *, field: str = '', rule_index: int | None = None):
        super().__init__(message)
        self.field = field
        self.rule_index = rule_index


VALID_FWTYPE = ('nftables', 'iptables')
VALID_MODE_FILTER = ('none', 'ipset', 'hostlist', 'autohostlist')
VALID_DESYNC_METHODS = (
    'fake',
    'split',
    'split2',
    'multisplit',
    'disorder',
    'disorder2',
    'multidisorder',
    'fakedsplit',
    'fakeddisorder',
    'hostfakesplit',
    'syndata',
    'tamper',
)
VALID_FOOLING_MODES = ('md5sig', 'badsum', 'badseq', 'datanoack', 'hopbyhop', 'hopbyhop2', 'ts')
VALID_HOSTLIST_MODES = (
    'none',
    'user_hostlist',
    'auto_hostlist',
    'custom_domains',
    'ipset',
    'hostlist_placeholder',
    'hostlist_noauto_placeholder',
)
VALID_IP_ID = ('', 'seq', 'seqgroup', 'rnd', 'zero')
VALID_PROTOCOLS = ('tcp', 'udp', 'l7')

_FORBIDDEN_OPT_CHARS = "'\"\\$`*?[]\x00"
_SAFE_BASENAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
_FAKE_HEX_RE = re.compile(r'^0x[0-9A-Fa-f]{2,64}$')
_SAFE_ROOT_RE = re.compile(r'^/[A-Za-z0-9._/-]+$')
_HOSTNAME_RE = re.compile(r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$')
_L7_TOKEN_RE = re.compile(r'^[a-z0-9_]{1,24}$')
_SPLIT_POS_TERM_RE = re.compile(r'^(?:\d{1,5}|(?:midsld|sniext|host|endhost|method|sld|extlen)(?:[+-]\d{1,5})?)$')
_AUTOTTL_RE = re.compile(r'^(?:auto|-?\d{1,2}(?:[:,]\d{1,3}-\d{1,3})?)$')
_CUTOFF_RE = re.compile(r'^[nds]\d{1,4}$')
_SLUG_RE = re.compile(r'^[a-z0-9][a-z0-9_-]{0,63}$')
_PORT_ITEM_RE = re.compile(r'^(\d{1,5})(?:-(\d{1,5}))?$')
_TOKEN_RE = re.compile(r'"[^"]*"|\'[^\']*\'|\S+')


@dataclass
class ZapretRule:
    enabled: bool = True
    protocol: str = 'tcp'
    ports: str = '443'
    filter_l7: str = ''
    hostlist_mode: str = 'user_hostlist'
    hostlist_domains: str = ''
    hostlist_file: str = ''
    hostlist_exclude: str = 'zapret-hosts-user-exclude.txt'
    ipset_file: str = ''
    dpi_desync: str = 'multisplit'
    split_pos: str = ''
    split_seqovl: int | None = None
    split_seqovl_pattern: str = ''
    fooling: str = ''
    repeats: int | None = None
    ttl: int | None = None
    autottl: str = ''
    fake_tls: str = ''
    fake_quic: str = ''
    fake_unknown_udp: str = ''
    fake_discord: str = ''
    fake_stun: str = ''
    ip_id: str = ''
    any_protocol: bool = False
    cutoff: str = ''

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> 'ZapretRule':
        if not isinstance(data, dict):
            raise ConfigValidationError('Правило должно быть словарём.', field='rules')
        defaults = cls()
        kwargs = {}
        for name in defaults.__dataclass_fields__:
            if name in data:
                kwargs[name] = data[name]
        return cls(**kwargs)


@dataclass
class ZapretConfig:
    fwtype: str = 'nftables'
    mode_filter: str = 'autohostlist'
    disable_ipv6: bool = True
    nfqws_enable: bool = True
    nfqws_ports_tcp: str = '80,443'
    nfqws_ports_udp: str = '443'
    nfqws_tcp_pkt_out: int = 9
    nfqws_tcp_pkt_in: int = 3
    nfqws_udp_pkt_out: int = 9
    nfqws_udp_pkt_in: int = 0
    autohostlist_retrans_threshold: int = 3
    autohostlist_fail_threshold: int = 3
    autohostlist_fail_time: int = 60
    rules: list[ZapretRule] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> 'ZapretConfig':
        if not isinstance(data, dict):
            raise ConfigValidationError('Конфигурация должна быть словарём.', field='config')
        raw_rules = data.get('rules', [])
        if not isinstance(raw_rules, list):
            raise ConfigValidationError('Поле rules должно быть списком.', field='rules')
        defaults = cls()
        kwargs = {}
        for name in defaults.__dataclass_fields__:
            if name == 'rules':
                kwargs['rules'] = [ZapretRule.from_dict(item) for item in raw_rules]
            elif name in data:
                kwargs[name] = data[name]
        return cls(**kwargs)


def _validate_int_range(value, lo: int, hi: int, field_name: str, rule_index: int | None = None, *, allow_none: bool = False) -> None:
    if value is None and allow_none:
        return
    if type(value) is not int or not (lo <= value <= hi):
        raise ConfigValidationError(
            f'Поле {field_name} должно быть целым числом от {lo} до {hi}.',
            field=field_name,
            rule_index=rule_index,
        )


def _validate_ports(value: str, field_name: str, rule_index: int | None = None, *, allow_empty: bool = False) -> None:
    if not isinstance(value, str):
        raise ConfigValidationError(f'Поле {field_name} должно быть строкой портов.', field=field_name, rule_index=rule_index)
    if not value:
        if allow_empty:
            return
        raise ConfigValidationError(f'Поле {field_name} не может быть пустым.', field=field_name, rule_index=rule_index)
    for part in value.split(','):
        match = _PORT_ITEM_RE.fullmatch(part)
        if not match:
            raise ConfigValidationError(f'Некорректный порт или диапазон в {field_name}: {part!r}.', field=field_name, rule_index=rule_index)
        start = int(match.group(1))
        end = int(match.group(2)) if match.group(2) is not None else start
        if not (1 <= start <= 65535 and 1 <= end <= 65535 and start <= end):
            raise ConfigValidationError(f'Порт вне диапазона 1..65535 в {field_name}: {part!r}.', field=field_name, rule_index=rule_index)


def _validate_safe_basename(
    value: str,
    field_name: str,
    rule_index: int | None = None,
    *,
    require_bin: bool = False,
    allow_empty: bool = True,
    allow_fake_special: bool = False,
) -> None:
    if not isinstance(value, str):
        raise ConfigValidationError(f'Поле {field_name} должно быть строкой.', field=field_name, rule_index=rule_index)
    if not value:
        if allow_empty:
            return
        raise ConfigValidationError(f'Поле {field_name} не может быть пустым.', field=field_name, rule_index=rule_index)
    if allow_fake_special and (value == '!' or _FAKE_HEX_RE.fullmatch(value)):
        return
    if '/' in value or '\\' in value or '..' in value or not _SAFE_BASENAME_RE.fullmatch(value):
        raise ConfigValidationError(f'Небезопасное имя файла в {field_name}: {value!r}.', field=field_name, rule_index=rule_index)
    if require_bin and not value.lower().endswith('.bin'):
        raise ConfigValidationError(f'Файл в {field_name} должен иметь расширение .bin: {value!r}.', field=field_name, rule_index=rule_index)


def _validate_csv_enum(value: str, allowed: tuple[str, ...], field_name: str, rule_index: int, *, allow_empty: bool = False) -> None:
    if not isinstance(value, str):
        raise ConfigValidationError(f'Поле {field_name} должно быть строкой.', field=field_name, rule_index=rule_index)
    if not value:
        if allow_empty:
            return
        raise ConfigValidationError(f'Поле {field_name} не может быть пустым.', field=field_name, rule_index=rule_index)
    allowed_set = set(allowed)
    for item in value.split(','):
        if item not in allowed_set:
            raise ConfigValidationError(f'Недопустимое значение в {field_name}: {item!r}.', field=field_name, rule_index=rule_index)


def _validate_domains(value: str, field_name: str, rule_index: int) -> None:
    if not isinstance(value, str):
        raise ConfigValidationError(f'Поле {field_name} должно быть строкой.', field=field_name, rule_index=rule_index)
    if not value:
        return
    for item in value.split(','):
        clean = item.lower()
        if len(clean) > 253 or not _HOSTNAME_RE.fullmatch(clean):
            raise ConfigValidationError(f'Некорректный домен в {field_name}: {item!r}.', field=field_name, rule_index=rule_index)


def validate_strategy_slug(name: str) -> str:
    if not isinstance(name, str) or not name.strip():
        raise ConfigValidationError('Имя стратегии не может быть пустым.', field='name')
    if any(ch in name for ch in ('/', '\\', '\x00')) or '..' in name:
        raise ConfigValidationError('Имя стратегии содержит недопустимые символы.', field='name')
    slug = re.sub(r'[\s]+', '-', name.strip().lower())
    slug = re.sub(r'-{2,}', '-', slug).strip('-')
    if not _SLUG_RE.fullmatch(slug):
        raise ConfigValidationError('Используй латиницу, цифры, дефис или подчёркивание (до 64 символов).', field='name')
    return slug


def validate_config(cfg: ZapretConfig) -> None:
    if not isinstance(cfg, ZapretConfig):
        raise ConfigValidationError('Ожидается объект ZapretConfig.', field='config')
    if cfg.fwtype not in VALID_FWTYPE:
        raise ConfigValidationError(f'Некорректный FWTYPE: {cfg.fwtype!r}.', field='fwtype')
    if cfg.mode_filter not in VALID_MODE_FILTER:
        raise ConfigValidationError(f'Некорректный MODE_FILTER: {cfg.mode_filter!r}.', field='mode_filter')
    for flag_name in ('disable_ipv6', 'nfqws_enable'):
        if type(getattr(cfg, flag_name)) is not bool:
            raise ConfigValidationError(f'Поле {flag_name} должно быть булевым.', field=flag_name)

    _validate_ports(cfg.nfqws_ports_tcp, 'nfqws_ports_tcp', allow_empty=True)
    _validate_ports(cfg.nfqws_ports_udp, 'nfqws_ports_udp', allow_empty=True)
    _validate_int_range(cfg.nfqws_tcp_pkt_out, 0, 1000, 'nfqws_tcp_pkt_out')
    _validate_int_range(cfg.nfqws_tcp_pkt_in, 0, 1000, 'nfqws_tcp_pkt_in')
    _validate_int_range(cfg.nfqws_udp_pkt_out, 0, 1000, 'nfqws_udp_pkt_out')
    _validate_int_range(cfg.nfqws_udp_pkt_in, 0, 1000, 'nfqws_udp_pkt_in')
    _validate_int_range(cfg.autohostlist_retrans_threshold, 1, 100, 'autohostlist_retrans_threshold')
    _validate_int_range(cfg.autohostlist_fail_threshold, 1, 100, 'autohostlist_fail_threshold')
    _validate_int_range(cfg.autohostlist_fail_time, 1, 86400, 'autohostlist_fail_time')

    if not isinstance(cfg.rules, list) or len(cfg.rules) > 100:
        raise ConfigValidationError('Допускается не более 100 правил.', field='rules')

    for idx, rule in enumerate(cfg.rules):
        if not isinstance(rule, ZapretRule):
            raise ConfigValidationError('Некорректный объект правила.', field='rules', rule_index=idx)
        if type(rule.enabled) is not bool:
            raise ConfigValidationError('Поле enabled должно быть булевым.', field='enabled', rule_index=idx)
        if rule.protocol not in VALID_PROTOCOLS:
            raise ConfigValidationError(f'Некорректный протокол: {rule.protocol!r}.', field='protocol', rule_index=idx)
        _validate_ports(rule.ports, 'ports', idx, allow_empty=(rule.protocol == 'l7'))
        if not isinstance(rule.filter_l7, str):
            raise ConfigValidationError('Поле filter_l7 должно быть строкой.', field='filter_l7', rule_index=idx)
        if rule.filter_l7:
            for item in rule.filter_l7.split(','):
                if not _L7_TOKEN_RE.fullmatch(item):
                    raise ConfigValidationError(f'Некорректный L7-фильтр: {item!r}.', field='filter_l7', rule_index=idx)
        if rule.hostlist_mode not in VALID_HOSTLIST_MODES:
            raise ConfigValidationError(f'Некорректный hostlist_mode: {rule.hostlist_mode!r}.', field='hostlist_mode', rule_index=idx)
        _validate_domains(rule.hostlist_domains, 'hostlist_domains', idx)
        _validate_safe_basename(rule.hostlist_file, 'hostlist_file', idx)
        _validate_safe_basename(rule.hostlist_exclude, 'hostlist_exclude', idx)
        _validate_safe_basename(rule.ipset_file, 'ipset_file', idx)
        if rule.enabled and rule.hostlist_mode == 'custom_domains' and not rule.hostlist_domains:
            raise ConfigValidationError('Укажи домены для режима custom_domains.', field='hostlist_domains', rule_index=idx)
        if rule.enabled and rule.hostlist_mode == 'ipset' and not rule.ipset_file:
            raise ConfigValidationError('Укажи имя файла ipset.', field='ipset_file', rule_index=idx)
        _validate_csv_enum(rule.dpi_desync, VALID_DESYNC_METHODS, 'dpi_desync', idx, allow_empty=not rule.enabled)
        if not isinstance(rule.split_pos, str):
            raise ConfigValidationError('Поле split_pos должно быть строкой.', field='split_pos', rule_index=idx)
        if rule.split_pos:
            for term in rule.split_pos.split(','):
                if not _SPLIT_POS_TERM_RE.fullmatch(term):
                    raise ConfigValidationError(f'Некорректный split_pos: {term!r}.', field='split_pos', rule_index=idx)
        _validate_int_range(rule.split_seqovl, 1, 65535, 'split_seqovl', idx, allow_none=True)
        _validate_safe_basename(rule.split_seqovl_pattern, 'split_seqovl_pattern', idx, require_bin=True)
        _validate_csv_enum(rule.fooling, VALID_FOOLING_MODES, 'fooling', idx, allow_empty=True)
        _validate_int_range(rule.repeats, 1, 20, 'repeats', idx, allow_none=True)
        _validate_int_range(rule.ttl, 1, 255, 'ttl', idx, allow_none=True)
        if not isinstance(rule.autottl, str):
            raise ConfigValidationError('Поле autottl должно быть строкой.', field='autottl', rule_index=idx)
        if rule.autottl and not _AUTOTTL_RE.fullmatch(rule.autottl):
            raise ConfigValidationError(f'Некорректный autottl: {rule.autottl!r}.', field='autottl', rule_index=idx)
        for bin_field in ('fake_tls', 'fake_quic', 'fake_unknown_udp', 'fake_discord', 'fake_stun'):
            _validate_safe_basename(getattr(rule, bin_field), bin_field, idx, require_bin=True, allow_fake_special=True)
        if rule.ip_id not in VALID_IP_ID:
            raise ConfigValidationError(f'Некорректный ip_id: {rule.ip_id!r}.', field='ip_id', rule_index=idx)
        if type(rule.any_protocol) is not bool:
            raise ConfigValidationError('Поле any_protocol должно быть булевым.', field='any_protocol', rule_index=idx)
        if not isinstance(rule.cutoff, str):
            raise ConfigValidationError('Поле cutoff должно быть строкой.', field='cutoff', rule_index=idx)
        if rule.cutoff and not _CUTOFF_RE.fullmatch(rule.cutoff):
            raise ConfigValidationError(f'Некорректный cutoff: {rule.cutoff!r}.', field='cutoff', rule_index=idx)


def _strip_quotes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[1:-1]
    return value


def _basename(value: str) -> str:
    clean = _strip_quotes(value)
    clean = re.sub(r'^%[A-Za-z_]+%', '', clean)
    return PurePosixPath(clean.replace('\\', '/')).name


def _parse_int_scalar(raw: str, default: int, retrans: int) -> int:
    clean = raw.strip().strip('"\'')
    if clean.isdigit():
        return int(clean)
    arith = re.fullmatch(r'\$\(\(\s*(\d+)\s*\+\s*\$AUTOHOSTLIST_RETRANS_THRESHOLD\s*\)\)', clean)
    if arith:
        return int(arith.group(1)) + retrans
    return default


def _extract_nfqws_opt(text: str) -> str:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.lstrip().startswith('#'):
            continue
        if line.startswith('NFQWS_OPT="'):
            rest = line[len('NFQWS_OPT="'):]
            collected: list[str] = []
            if rest.strip() == '"':
                return ''
            # Single-line double-quoted NFQWS_OPT="..." (e.g. ends with quote and no continuation).
            if rest and rest.endswith('"') and (rest.count('"') % 2 == 1):
                return rest[:-1]
            if rest.strip():
                collected.append(rest)
            for j in range(i + 1, len(lines)):
                cur = lines[j]
                stripped = cur.strip()
                if stripped == '"':
                    break
                if stripped.startswith('#'):
                    continue
                if cur.rstrip().endswith('"'):
                    tail = cur.rstrip()
                    # Closing quote on the last rule line: odd quote count (e.g. `...txt""` or `...cutoff=n2"`).
                    if tail.count('"') % 2 == 1:
                        collected.append(tail[:-1])
                        break
                    # Check if the next non-empty line is another assignment or comment header after NFQWS_OPT.
                    nxt = lines[j + 1].strip() if j + 1 < len(lines) else ''
                    if nxt == '' or nxt.startswith('#') or re.match(r'^[A-Z0-9_]+=', nxt):
                        collected.append(tail[:-1])
                        break
                collected.append(cur)
            return '\n'.join(collected)
        if line.startswith("NFQWS_OPT='"):
            rest = line[len("NFQWS_OPT='"):]
            if "'" in rest:
                return rest.split("'", 1)[0]
            collected = [rest] if rest else []
            for j in range(i + 1, len(lines)):
                cur = lines[j]
                if "'" in cur:
                    before = cur.split("'", 1)[0]
                    if before:
                        collected.append(before)
                    break
                collected.append(cur)
            return '\n'.join(collected)
    return ''


def _tokenize_opt_body(body: str) -> list[str]:
    tokens: list[str] = []
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        line = re.sub(r'\s+\^\s*$', '', line).strip()
        if line == '^' or not line:
            continue
        for match in _TOKEN_RE.finditer(line):
            tok = match.group(0)
            if tok == '^':
                continue
            tokens.append(tok)
    return tokens


def _split_flag(token: str) -> tuple[str, str | None]:
    if '=' not in token:
        return token, None
    key, raw_val = token.split('=', 1)
    return key, _strip_quotes(raw_val)


def _parse_rule_tokens(tokens: list[str]) -> ZapretRule:
    rule = ZapretRule(
        enabled=True,
        protocol='l7',
        ports='',
        hostlist_mode='none',
        hostlist_exclude='',
        dpi_desync='',
    )
    has_proto = False
    for tok in tokens:
        if tok == '<HOSTLIST>':
            rule.hostlist_mode = 'hostlist_placeholder'
            continue
        if tok == '<HOSTLIST_NOAUTO>':
            rule.hostlist_mode = 'hostlist_noauto_placeholder'
            continue
        key, val = _split_flag(tok)
        if key == '--filter-tcp' and val is not None:
            rule.protocol = 'tcp'
            rule.ports = val
            has_proto = True
        elif key == '--filter-udp' and val is not None:
            rule.protocol = 'udp'
            rule.ports = val
            has_proto = True
        elif key == '--filter-l7' and val is not None:
            rule.filter_l7 = val
            if not has_proto:
                rule.protocol = 'l7'
        elif key == '--hostlist-domains' and val is not None:
            rule.hostlist_mode = 'custom_domains'
            rule.hostlist_domains = val
        elif key == '--hostlist-auto' and val is not None:
            rule.hostlist_mode = 'auto_hostlist'
            rule.hostlist_file = _basename(val)
        elif key == '--hostlist' and val is not None:
            rule.hostlist_mode = 'user_hostlist'
            rule.hostlist_file = _basename(val)
        elif key == '--hostlist-exclude' and val is not None:
            rule.hostlist_exclude = _basename(val)
        elif key == '--ipset' and val is not None:
            rule.hostlist_mode = 'ipset'
            rule.ipset_file = _basename(val)
        elif key == '--dpi-desync' and val is not None:
            rule.dpi_desync = val
        elif key == '--dpi-desync-split-pos' and val is not None:
            rule.split_pos = val
        elif key == '--dpi-desync-split-seqovl' and val is not None and val.isdigit():
            rule.split_seqovl = int(val)
        elif key == '--dpi-desync-split-seqovl-pattern' and val is not None:
            rule.split_seqovl_pattern = _basename(val)
        elif key == '--dpi-desync-fooling' and val is not None:
            rule.fooling = val
        elif key == '--dpi-desync-repeats' and val is not None and val.isdigit():
            rule.repeats = int(val)
        elif key == '--dpi-desync-ttl' and val is not None and val.isdigit():
            rule.ttl = int(val)
        elif key == '--dpi-desync-autottl':
            rule.autottl = val if val else 'auto'
        elif key == '--dpi-desync-fake-tls' and val is not None:
            rule.fake_tls = _basename(val)
        elif key == '--dpi-desync-fake-quic' and val is not None:
            rule.fake_quic = _basename(val)
        elif key == '--dpi-desync-fake-unknown-udp' and val is not None:
            rule.fake_unknown_udp = _basename(val)
        elif key == '--dpi-desync-fake-discord' and val is not None:
            rule.fake_discord = _basename(val)
        elif key == '--dpi-desync-fake-stun' and val is not None:
            rule.fake_stun = _basename(val)
        elif key == '--ip-id' and val is not None:
            rule.ip_id = val
        elif key == '--dpi-desync-any-protocol':
            rule.any_protocol = (val != '0') if val is not None else True
        elif key == '--dpi-desync-cutoff' and val is not None:
            rule.cutoff = val
    return rule


def parse_linux_config(text: str) -> ZapretConfig:
    normalized = (text or '').replace('\r\n', '\n').replace('\r', '\n')
    cfg = ZapretConfig()
    scalars: dict[str, str] = {}
    for line in normalized.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        match = re.match(r'^([A-Z0-9_]+)=(.*)$', stripped)
        if not match:
            continue
        key, raw = match.group(1), match.group(2)
        if key in {'NFQWS_OPT', 'TPWS_OPT', 'TPWS_SOCKS_OPT'}:
            continue
        scalars[key] = _strip_quotes(raw)

    retrans = _parse_int_scalar(scalars.get('AUTOHOSTLIST_RETRANS_THRESHOLD', '3'), 3, 3)
    cfg.autohostlist_retrans_threshold = retrans
    cfg.autohostlist_fail_threshold = _parse_int_scalar(scalars.get('AUTOHOSTLIST_FAIL_THRESHOLD', '3'), 3, retrans)
    cfg.autohostlist_fail_time = _parse_int_scalar(scalars.get('AUTOHOSTLIST_FAIL_TIME', '60'), 60, retrans)
    if scalars.get('FWTYPE') in VALID_FWTYPE:
        cfg.fwtype = scalars['FWTYPE']
    if scalars.get('MODE_FILTER') in VALID_MODE_FILTER:
        cfg.mode_filter = scalars['MODE_FILTER']
    if 'DISABLE_IPV6' in scalars:
        cfg.disable_ipv6 = scalars['DISABLE_IPV6'] != '0'
    if 'NFQWS_ENABLE' in scalars:
        cfg.nfqws_enable = scalars['NFQWS_ENABLE'] != '0'
    if 'NFQWS_PORTS_TCP' in scalars:
        cfg.nfqws_ports_tcp = scalars['NFQWS_PORTS_TCP']
    if 'NFQWS_PORTS_UDP' in scalars:
        cfg.nfqws_ports_udp = scalars['NFQWS_PORTS_UDP']
    cfg.nfqws_tcp_pkt_out = _parse_int_scalar(scalars.get('NFQWS_TCP_PKT_OUT', '9'), 9, retrans)
    cfg.nfqws_tcp_pkt_in = _parse_int_scalar(scalars.get('NFQWS_TCP_PKT_IN', '3'), 3, retrans)
    cfg.nfqws_udp_pkt_out = _parse_int_scalar(scalars.get('NFQWS_UDP_PKT_OUT', '9'), 9, retrans)
    cfg.nfqws_udp_pkt_in = _parse_int_scalar(scalars.get('NFQWS_UDP_PKT_IN', '0'), 0, retrans)

    opt_body = _extract_nfqws_opt(normalized)
    tokens = _tokenize_opt_body(opt_body)
    groups: list[list[str]] = []
    current: list[str] = []
    for tok in tokens:
        if tok == '--new':
            if current:
                groups.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        groups.append(current)
    parsed_rules: list[ZapretRule] = []
    for group in groups:
        rule = _parse_rule_tokens(group)
        # Some upstream presets (e.g. fix_v2) place a stray --hostlist-exclude after the final --new.
        if parsed_rules and not rule.dpi_desync and not rule.ports and not rule.filter_l7:
            if rule.hostlist_exclude and not parsed_rules[-1].hostlist_exclude:
                parsed_rules[-1].hostlist_exclude = rule.hostlist_exclude
            continue
        parsed_rules.append(rule)
    cfg.rules = parsed_rules
    return cfg


def _format_fake_value(value: str, fake_path) -> str:
    if value == '!' or _FAKE_HEX_RE.fullmatch(value):
        return value
    return fake_path(value)


def _build_rule_tokens(
    rule: ZapretRule,
    *,
    mode_filter: str,
    retrans_threshold: int,
    fail_threshold: int,
    fail_time: int,
    fake_path,
    list_path,
    expand_placeholders: bool,
) -> list[str]:
    tokens: list[str] = []
    if rule.protocol == 'tcp':
        tokens.append(f'--filter-tcp={rule.ports}')
    elif rule.protocol == 'udp':
        tokens.append(f'--filter-udp={rule.ports}')
    if rule.filter_l7:
        tokens.append(f'--filter-l7={rule.filter_l7}')

    if rule.hostlist_mode == 'hostlist_placeholder':
        if expand_placeholders:
            tokens.append(f'--hostlist={list_path("zapret-hosts-user.txt")}')
            tokens.append(f'--hostlist-exclude={list_path("zapret-hosts-user-exclude.txt")}')
            if mode_filter == 'autohostlist':
                tokens.append(f'--hostlist-auto={list_path("zapret-hosts-auto.txt")}')
                tokens.append(f'--hostlist-auto-fail-threshold={fail_threshold}')
                tokens.append(f'--hostlist-auto-fail-time={fail_time}')
                tokens.append(f'--hostlist-auto-retrans-threshold={retrans_threshold}')
        else:
            tokens.append('<HOSTLIST>')
    elif rule.hostlist_mode == 'hostlist_noauto_placeholder':
        if expand_placeholders:
            tokens.append(f'--hostlist={list_path("zapret-hosts-user.txt")}')
            tokens.append(f'--hostlist-exclude={list_path("zapret-hosts-user-exclude.txt")}')
            if mode_filter == 'autohostlist':
                tokens.append(f'--hostlist={list_path("zapret-hosts-auto.txt")}')
        else:
            tokens.append('<HOSTLIST_NOAUTO>')
    elif rule.hostlist_mode == 'user_hostlist':
        tokens.append(f'--hostlist={list_path(rule.hostlist_file or "zapret-hosts-user.txt")}')
    elif rule.hostlist_mode == 'auto_hostlist':
        tokens.append(f'--hostlist-auto={list_path(rule.hostlist_file or "zapret-hosts-auto.txt")}')
    elif rule.hostlist_mode == 'custom_domains':
        tokens.append(f'--hostlist-domains={rule.hostlist_domains}')
    elif rule.hostlist_mode == 'ipset':
        tokens.append(f'--ipset={list_path(rule.ipset_file)}')

    if rule.ip_id:
        tokens.append(f'--ip-id={rule.ip_id}')
    if rule.dpi_desync:
        tokens.append(f'--dpi-desync={rule.dpi_desync}')
    if rule.split_pos:
        tokens.append(f'--dpi-desync-split-pos={rule.split_pos}')
    if rule.split_seqovl is not None:
        tokens.append(f'--dpi-desync-split-seqovl={rule.split_seqovl}')
    if rule.split_seqovl_pattern:
        tokens.append(f'--dpi-desync-split-seqovl-pattern={fake_path(rule.split_seqovl_pattern)}')
    if rule.fooling:
        tokens.append(f'--dpi-desync-fooling={rule.fooling}')
    if rule.autottl == 'auto':
        tokens.append('--dpi-desync-autottl')
    elif rule.autottl:
        tokens.append(f'--dpi-desync-autottl={rule.autottl}')
    if rule.ttl is not None:
        tokens.append(f'--dpi-desync-ttl={rule.ttl}')
    if rule.repeats is not None:
        tokens.append(f'--dpi-desync-repeats={rule.repeats}')
    if rule.any_protocol:
        tokens.append('--dpi-desync-any-protocol=1')
    if rule.fake_tls:
        tokens.append(f'--dpi-desync-fake-tls={_format_fake_value(rule.fake_tls, fake_path)}')
    if rule.fake_quic:
        tokens.append(f'--dpi-desync-fake-quic={_format_fake_value(rule.fake_quic, fake_path)}')
    if rule.fake_unknown_udp:
        tokens.append(f'--dpi-desync-fake-unknown-udp={_format_fake_value(rule.fake_unknown_udp, fake_path)}')
    if rule.fake_discord:
        tokens.append(f'--dpi-desync-fake-discord={_format_fake_value(rule.fake_discord, fake_path)}')
    if rule.fake_stun:
        tokens.append(f'--dpi-desync-fake-stun={_format_fake_value(rule.fake_stun, fake_path)}')
    if rule.cutoff:
        tokens.append(f'--dpi-desync-cutoff={rule.cutoff}')
    if rule.hostlist_exclude and not (expand_placeholders and rule.hostlist_mode in {'hostlist_placeholder', 'hostlist_noauto_placeholder'}):
        tokens.append(f'--hostlist-exclude={list_path(rule.hostlist_exclude)}')
    return tokens


def render_linux_config(cfg: ZapretConfig, *, zapret_root: str = '/opt/zapret') -> str:
    validate_config(cfg)
    root = zapret_root.rstrip('/') or '/opt/zapret'
    if '..' in root or not _SAFE_ROOT_RE.fullmatch(root):
        raise ConfigValidationError(f'Небезопасный путь zapret_root: {zapret_root!r}.', field='zapret_root')

    enabled_rules = [rule for rule in cfg.rules if rule.enabled]
    rule_lines: list[str] = []
    for index, rule in enumerate(enabled_rules):
        tokens = _build_rule_tokens(
            rule,
            mode_filter=cfg.mode_filter,
            retrans_threshold=cfg.autohostlist_retrans_threshold,
            fail_threshold=cfg.autohostlist_fail_threshold,
            fail_time=cfg.autohostlist_fail_time,
            fake_path=lambda name: f'{root}/files/fake/{name}',
            list_path=lambda name: f'{root}/ipset/{name}',
            expand_placeholders=False,
        )
        if index < len(enabled_rules) - 1:
            tokens.append('--new')
        rule_lines.append(' '.join(tokens))

    body = '\n'.join(rule_lines)
    if any(ch in body for ch in _FORBIDDEN_OPT_CHARS):
        raise ConfigValidationError('Сформированный NFQWS_OPT содержит запрещённые спецсимволы.', field='rules')

    opt_block = f"NFQWS_OPT='\n{body}\n'" if body else "NFQWS_OPT=''"
    lines = [
        '# Generated by zhub',
        f'FWTYPE={cfg.fwtype}',
        f'MODE_FILTER={cfg.mode_filter}',
        f'DISABLE_IPV6={1 if cfg.disable_ipv6 else 0}',
        f'NFQWS_ENABLE={1 if cfg.nfqws_enable else 0}',
        f'NFQWS_PORTS_TCP={cfg.nfqws_ports_tcp}',
        f'NFQWS_PORTS_UDP={cfg.nfqws_ports_udp}',
        f'NFQWS_TCP_PKT_OUT={cfg.nfqws_tcp_pkt_out}',
        f'NFQWS_TCP_PKT_IN={cfg.nfqws_tcp_pkt_in}',
        f'NFQWS_UDP_PKT_OUT={cfg.nfqws_udp_pkt_out}',
        f'NFQWS_UDP_PKT_IN={cfg.nfqws_udp_pkt_in}',
        f'AUTOHOSTLIST_RETRANS_THRESHOLD={cfg.autohostlist_retrans_threshold}',
        f'AUTOHOSTLIST_FAIL_THRESHOLD={cfg.autohostlist_fail_threshold}',
        f'AUTOHOSTLIST_FAIL_TIME={cfg.autohostlist_fail_time}',
        'INIT_APPLY_FW=1',
        opt_block,
        '',
    ]
    return '\n'.join(lines)


def compile_winws_args(cfg: ZapretConfig, *, zapret_dir: Path | None = None) -> list[str]:
    validate_config(cfg)
    explicit_dir = zapret_dir is not None
    base = Path(zapret_dir) if explicit_dir else platform_compat.zapret_dir()
    fake_dir = base / 'files' / 'fake'
    lists_dir = base / 'lists'
    assets_fake_dir = platform_compat.assets_dir() / 'imported' / 'files' / 'fake'

    def windows_path(path: Path) -> str:
        # Windows command lines must use Windows separators even when the
        # configuration preview or its tests run on Linux.
        value = str(path)
        windows = PureWindowsPath(value)
        if os.name == 'nt' or windows.drive or value.startswith('\\\\'):
            return str(windows)
        return value

    def resolve_fake(name: str) -> str:
        candidate = fake_dir / name
        if explicit_dir or candidate.exists():
            return windows_path(candidate)
        asset_candidate = assets_fake_dir / name
        if asset_candidate.exists():
            return windows_path(asset_candidate)
        return windows_path(candidate)

    args: list[str] = [
        f'--wf-tcp={cfg.nfqws_ports_tcp or "80,443"}',
        f'--wf-udp={cfg.nfqws_ports_udp or "443"}',
    ]
    enabled_rules = [rule for rule in cfg.rules if rule.enabled]
    for index, rule in enumerate(enabled_rules):
        tokens = _build_rule_tokens(
            rule,
            mode_filter=cfg.mode_filter,
            retrans_threshold=cfg.autohostlist_retrans_threshold,
            fail_threshold=cfg.autohostlist_fail_threshold,
            fail_time=cfg.autohostlist_fail_time,
            fake_path=resolve_fake,
            list_path=lambda name: windows_path(lists_dir / name),
            expand_placeholders=True,
        )
        args.extend(tokens)
        if index < len(enabled_rules) - 1:
            args.append('--new')
    return args


def render_winws_command(cfg: ZapretConfig, *, winws_exe: str = 'winws.exe', zapret_dir: Path | None = None) -> str:
    args = [winws_exe, *compile_winws_args(cfg, zapret_dir=zapret_dir)]
    return subprocess.list2cmdline(args)


def list_fake_bins() -> list[str]:
    assets = platform_compat.assets_dir()
    search_dirs = (
        assets / 'imported' / 'files' / 'fake',
        assets / 'imported' / 'zapret.cfgs' / 'bin',
        platform_compat.zapret_dir() / 'files' / 'fake',
        platform_compat.zapret_dir() / 'bin',
    )
    found: set[str] = set()
    for directory in search_dirs:
        if not directory.is_dir():
            continue
        for entry in directory.glob('*.bin'):
            if entry.is_file() and _SAFE_BASENAME_RE.fullmatch(entry.name):
                found.add(entry.name)
    return sorted(found)
