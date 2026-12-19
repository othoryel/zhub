"""Pure import/configuration logic. Never execute imported shell or VPN hooks."""
from functools import lru_cache
import base64
import configparser
import copy
import hashlib
import ipaddress
import json
import re
import shlex
import uuid
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, unquote
from .platform_compat import assets_dir, custom_strategies_dir, is_abs_process_path

ROOT = Path(__file__).resolve().parent.parent
ASSETS = assets_dir()
MAX_PROFILES = 1000


def decode64(text):
    return base64.urlsafe_b64decode(text.strip() + '=' * (-len(text.strip()) % 4)).decode()


def hostname(value):
    value = value.strip().lower().removeprefix('*.').rstrip('.')
    try:
        ipaddress.ip_network(value, strict=False)
        return None
    except ValueError:
        pass
    if len(value) <= 253 and re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}', value):
        return value
    return None


def domains(text):
    return sorted({h for line in text.splitlines() if (h := hostname(line.split('#')[0]))})


@lru_cache(maxsize=1)
def catalog():
    directory = assets_dir() / 'imported/zapret.cfgs/lists'
    result = []
    titles = {'youtube': 'YouTube', 'discord': 'Discord', 'steam': 'Steam', 'google': 'Google',
              'github': 'GitHub', 'reddit': 'Reddit', 'spotify': 'Spotify', 'twitch': 'Twitch'}
    checks = {
        'youtube': ['https://www.youtube.com/generate_204', 'https://i.ytimg.com/generate_204'],
        'discord': ['https://discord.com/api/v10/gateway', 'https://cdn.discordapp.com/embed/avatars/0.png'],
        'steam': ['https://store.steampowered.com/', 'https://steamcommunity.com/'],
        'google': ['https://www.google.com/generate_204', 'https://www.gstatic.com/generate_204'],
        'github': ['https://github.com/', 'https://api.github.com/'],
        'reddit': ['https://www.reddit.com/', 'https://www.redditstatic.com/'],
    }
    for path in sorted(directory.glob('list-*.txt')):
        key = path.stem.removeprefix('list-')
        hosts = domains(path.read_text(encoding='utf-8', errors='replace'))
        result.append({'id': key, 'name': titles.get(key, key.replace('-', ' ').title()),
                       'domains': hosts, 'checks': checks.get(key, ['https://' + h + '/' for h in hosts[:2]]),
                       'source': 'Установленный zapret', 'monitor': key in {'youtube', 'discord', 'steam'}})
    for key, hosts in {'google': ['google.com', 'googleapis.com', 'gstatic.com', 'googleusercontent.com'],
                       'github': ['github.com', 'githubusercontent.com', 'githubassets.com'],
                       'reddit': ['reddit.com', 'redd.it', 'redditstatic.com', 'redditmedia.com']}.items():
        result.append({'id': key, 'name': titles[key], 'domains': hosts, 'checks': checks[key],
                       'source': 'Добавлено в Hub', 'monitor': key == 'google'})
    return result


@lru_cache(maxsize=1)
def _builtin_strategies():
    base = assets_dir() / 'imported'
    files = [base / 'config'] + sorted((base / 'zapret.cfgs/configurations').iterdir())
    files += sorted(base.glob('config.bak.*'))
    return tuple({'id': hashlib.sha256(p.read_bytes()).hexdigest()[:16],
                  'name': 'Текущая конфигурация' if p.name == 'config' else p.name,
                  'path': str(p), 'original': p.name == 'config', 'custom': False} for p in files if p.is_file())


def strategies(custom_dir: Path | None = None):
    items = [dict(entry) for entry in _builtin_strategies()]
    seen_ids = {entry['id'] for entry in items}
    target_dir = Path(custom_dir) if custom_dir is not None else custom_strategies_dir()
    if target_dir.is_dir():
        for path in sorted(target_dir.glob('*.config')):
            if not path.is_file() or path.is_symlink():
                continue
            sid = 'custom-' + path.stem
            if sid in seen_ids:
                continue
            seen_ids.add(sid)
            items.append({'id': sid, 'name': path.stem, 'path': str(path), 'original': False, 'custom': True})
    return items


def prepare_strategy(text, live_config):
    """Keep the host's firewall choice; presets are installed as trusted root-owned assets."""
    fw = re.search(r'^FWTYPE=(\w+)', live_config, re.M)
    if fw:
        text = re.sub(r'^FWTYPE=.*$', 'FWTYPE=' + fw[1], text, flags=re.M)
    # Windows BAT continuation markers are present in imported presets.
    text = re.sub(r'\s+\^\s*$', '', text, flags=re.M)
    return text


def _transport(out, q):
    kind = q.get('type', q.get('net', 'tcp'))
    if kind in ('tcp', 'raw', 'none', ''):
        return
    if kind == 'ws':
        out['transport'] = {'type': 'ws', 'path': q.get('path', '/')}
        if q.get('host'):
            out['transport']['headers'] = {'Host': q['host']}
    elif kind == 'grpc':
        out['transport'] = {'type': 'grpc', 'service_name': q.get('serviceName', q.get('path', ''))}
    elif kind == 'httpupgrade':
        out['transport'] = {'type': kind, 'path': q.get('path', '/'), 'host': q.get('host', '')}
    else:
        raise ValueError(f'Транспорт {kind} пока не поддерживается. Нужен tcp / ws / grpc / httpupgrade.')


def parse_link(link):
    link = link.strip()
    u = urlsplit(link)
    kind = u.scheme
    q = {k: v[-1] for k, v in parse_qs(u.query).items()}
    if kind == 'vmess':
        v = json.loads(decode64(link[8:]))
        out = {'type': kind, 'server': v['add'], 'server_port': int(v['port']),
               'uuid': str(uuid.UUID(v['id'])), 'security': v.get('scy', 'auto'), 'alter_id': int(v.get('aid', 0))}
        q = dict(v); q['type'] = v.get('net', 'tcp')
        tls = v.get('tls') == 'tls'
        name = v.get('ps', v['add'])
    elif kind in {'vless', 'trojan', 'ss', 'hysteria2'}:
        if kind == 'ss' and '@' not in u.netloc:
            u = urlsplit('ss://' + decode64(link[5:].split('#')[0]) + ('#' + u.fragment if u.fragment else ''))
        if not u.hostname or not u.port:
            raise ValueError('В ссылке нужны сервер и порт.')
        out = {'type': 'shadowsocks' if kind == 'ss' else kind, 'server': u.hostname, 'server_port': u.port}
        if kind == 'hysteria2':
            password = unquote(u.username or '')
            if not password:
                raise ValueError('Для Hysteria2 нужен пароль.')
            out['password'] = password
            obfs = q.get('obfs', '')
            obfs_password = q.get('obfs-password', '')
            if obfs:
                if obfs != 'salamander':
                    raise ValueError('Поддерживается Hysteria2 obfs salamander.')
                if not obfs_password:
                    raise ValueError('Для Hysteria2 salamander нужен пароль obfs.')
                out['obfs'] = {'type': 'salamander', 'password': obfs_password}
            elif obfs_password:
                raise ValueError('Для пароля Hysteria2 укажи obfs=salamander.')
            tls = True
            name = unquote(u.fragment) or u.hostname
        elif kind == 'vless':
            out['uuid'] = str(uuid.UUID(unquote(u.username or '')))
            if q.get('flow'): out['flow'] = q['flow']
            if q.get('encryption', 'none') != 'none': raise ValueError('Этот VLESS encryption не поддерживается.')
            name = unquote(u.fragment) or u.hostname
            tls = q.get('security', '') in {'tls', 'reality'}
        elif kind == 'trojan':
            out['password'] = unquote(u.username or '')
            name = unquote(u.fragment) or u.hostname
            tls = q.get('security', 'tls') in {'tls', 'reality'}
        else:
            if q.get('plugin'): raise ValueError('Shadowsocks plugins не поддерживаются.')
            credentials = unquote(u.netloc.rsplit('@', 1)[0])
            if ':' not in credentials: credentials = decode64(credentials)
            out['method'], out['password'] = credentials.split(':', 1)
            name = unquote(u.fragment) or u.hostname
            tls = q.get('security', '') in {'tls', 'reality'}
    else:
        raise ValueError('Поддерживаются vless:// vmess:// trojan:// ss:// hysteria2://')
    if not 1 <= out['server_port'] <= 65535: raise ValueError('Некорректный порт')
    if tls:
        out['tls'] = {'enabled': True, 'server_name': q.get('sni', q.get('serverName', out['server']))}
        if q.get('alpn'): out['tls']['alpn'] = q['alpn'].split(',')
        if q.get('fp'): out['tls']['utls'] = {'enabled': True, 'fingerprint': q['fp']}
        if q.get('security') == 'reality':
            if not q.get('pbk'): raise ValueError('Для Reality нужен public key (pbk).')
            out['tls']['reality'] = {'enabled': True, 'public_key': q['pbk'], 'short_id': q.get('sid', '')}
    if q.get('allowInsecure', '').lower() in {'1', 'true', 'yes'} or q.get('insecure', '').lower() in {'1', 'true', 'yes'}:
        raise ValueError('Ссылка отключает проверку TLS. Исправь сертификат или SNI.')
    _transport(out, q)
    return {'id': uuid.uuid4().hex, 'name': name[:100], 'kind': out['type'], 'outbound': out}


def parse_wireguard(text, name='WireGuard'):
    # ConfigParser supports a single peer; reject ambiguity rather than dropping peers.
    if text.lower().count('[peer]') != 1: raise ValueError('Нужен WireGuard конфиг с одним Peer.')
    c = configparser.ConfigParser(interpolation=None, strict=True)
    c.read_string(text)
    i, p = c['Interface'], c['Peer']
    forbidden = {'preup', 'postup', 'predown', 'postdown', 'saveconfig'}
    if forbidden.intersection(i): raise ValueError('WireGuard hooks / SaveConfig не разрешены.')
    host = urlsplit('udp://' + p['Endpoint'])
    if not host.hostname or not host.port: raise ValueError('Некорректный Endpoint')
    for key in [i['PrivateKey'], p['PublicKey']] + ([p['PresharedKey']] if 'PresharedKey' in p else []):
        if len(base64.b64decode(key, validate=True)) != 32: raise ValueError('Некорректный WireGuard ключ')
    addresses = [str(ipaddress.ip_interface(x.strip())) for x in i['Address'].split(',')]
    peer = {'address': host.hostname, 'port': host.port, 'public_key': p['PublicKey'],
            'allowed_ips': [str(ipaddress.ip_network(x.strip(), strict=False)) for x in p.get('AllowedIPs', '0.0.0.0/0,::/0').split(',')]}
    if 'PresharedKey' in p: peer['pre_shared_key'] = p['PresharedKey']
    if 'PersistentKeepalive' in p: peer['persistent_keepalive_interval'] = int(p['PersistentKeepalive'])
    endpoint = {'type': 'wireguard', 'tag': 'vpn', 'system': False, 'address': addresses,
                'private_key': i['PrivateKey'], 'mtu': int(i.get('MTU', '1408')), 'peers': [peer]}
    return {'id': uuid.uuid4().hex, 'name': name[:100], 'kind': 'wireguard', 'endpoint': endpoint}


OVPN_ALLOWED = {'client', 'dev', 'dev-type', 'proto', 'remote', 'remote-random', 'resolv-retry', 'nobind',
 'persist-key', 'persist-tun', 'remote-cert-tls', 'verify-x509-name', 'cipher', 'data-ciphers',
 'data-ciphers-fallback', 'auth', 'auth-nocache', 'auth-user-pass', 'verb', 'mute', 'connect-retry',
 'connect-retry-max', 'connect-timeout', 'tls-client', 'tls-version-min', 'tls-cipher',
 'tls-ciphersuites', 'key-direction', 'reneg-sec', 'explicit-exit-notify', 'tun-mtu', 'mssfix',
 'sndbuf', 'rcvbuf', 'ping', 'ping-restart', 'pull', 'setenv', 'route', 'route-ipv6',
 'redirect-gateway', 'dhcp-option', 'ignore-unknown-option'}


def sanitize_openvpn(text):
    result, block = [], None
    for raw in text.splitlines():
        line = raw.strip()
        if block:
            result.append(raw)
            if line == f'</{block}>': block = None
            continue
        if not line or line.startswith(('#', ';')): continue
        if line.startswith('<'):
            if line not in {'<ca>', '<cert>', '<key>', '<tls-auth>', '<tls-crypt>', '<tls-crypt-v2>', '<auth-user-pass>'}:
                raise ValueError('Неподдерживаемый inline-блок OpenVPN')
            block = line[1:-1]; result.append(raw); continue
        parts = shlex.split(line)
        key = parts[0].removeprefix('--')
        if key not in OVPN_ALLOWED: raise ValueError(f'OpenVPN: директива {key} не разрешена. Используй конфиг с inline сертификатами.')
        if key == 'auth-user-pass' and len(parts) != 1: raise ValueError('Используй inline <auth-user-pass> с логином и паролем.')
        if key in {'route', 'route-ipv6', 'redirect-gateway', 'dhcp-option', 'dev', 'dev-type', 'setenv', 'ignore-unknown-option'}: continue
        result.append(line)
    if block: raise ValueError('Незакрытый inline-блок')
    clean = '\n'.join(result) + '\n'
    if not re.search(r'^remote\s+', clean, re.M): raise ValueError('В OpenVPN конфиге нет remote')
    if re.search(r'^auth-user-pass\s*$', clean, re.M) and '<auth-user-pass>' not in clean:
        raise ValueError('Добавь inline <auth-user-pass> с логином и паролем. Интерактивный ввод пока не поддерживается.')
    return clean


def import_profiles_report(text, name='VPN'):
    text = text.strip()
    if '[Interface]' in text: return [parse_wireguard(text, name)], []
    if re.search(r'^\s*(client|remote\s)', text, re.M):
        return [{'id': uuid.uuid4().hex, 'name': name[:100], 'kind': 'openvpn', 'config': sanitize_openvpn(text)}], []
    if not re.search(r'^(vless|vmess|trojan|ss|hysteria2)://', text):
        try: text = decode64(text)
        except Exception as e: raise ValueError('Не распознан формат. Нужны VPN-ссылки / подписка / .conf / .ovpn.') from e
    lines = [x.strip() for x in text.splitlines() if x.strip() and not x.startswith('#')]
    if not lines or len(lines) > MAX_PROFILES: raise ValueError(f'Нужно от 1 до {MAX_PROFILES} профилей.')
    profiles, rejected = [], []
    for index, line in enumerate(lines, 1):
        try:
            profiles.append(parse_link(line))
        except (ValueError, KeyError, TypeError, IndexError, OverflowError) as error:
            rejected.append((index, error))
    return profiles, rejected


def import_profiles(text, name='VPN'):
    profiles, rejected = import_profiles_report(text, name)
    if rejected:
        raise rejected[0][1]
    return profiles


def singbox_config(profile, rules, interface, default_route='vpn'):
    if default_route not in {'vpn','direct'}:raise ValueError('Invalid default route')
    direct = {'type': 'direct', 'tag': 'direct'}
    if interface:
        direct['bind_interface'] = interface
    route_rules = [{'inbound':['hub-check'],'action':'route','outbound':'vpn'}, {'action': 'sniff'}, {'protocol': 'dns', 'action': 'hijack-dns'},
                   {'ip_is_private': True, 'action': 'route', 'outbound': 'direct'}]
    for rule in rules:
        if rule['route'] not in {'vpn', 'direct'}: raise ValueError('Некорректный маршрут приложения')
        key = 'process_path' if is_abs_process_path(rule['process']) else 'process_name'
        route_rules.append({key: [rule['process']], 'action': 'route', 'outbound': rule['route']})
    route = {'rules': route_rules, 'final': default_route, 'default_domain_resolver': 'bootstrap'}
    if interface:
        route['default_interface'] = interface
    c = {'log': {'level': 'warn', 'timestamp': True},
         'dns': {'servers': [{'type': 'udp', 'tag': 'dns', 'server': '1.1.1.1', 'detour': 'vpn'}], 'final': 'dns'},
         'inbounds': [{'type':'mixed','tag':'hub-check','listen':'127.0.0.1','listen_port':19876}, {'type': 'tun', 'tag': 'tun', 'interface_name': 'zh-tun',
                       'address': ['172.29.209.1/30', 'fd77:7a68:7562::1/126'],
                       'auto_route': True, 'strict_route': True}],
         'outbounds': [direct],
         'route': route,
         }
    c['dns']['servers'].append({'type': 'udp', 'tag': 'bootstrap', 'server': '1.1.1.1', 'detour': 'direct'})
    if profile['kind'] == 'wireguard':
        c['endpoints'] = [copy.deepcopy(profile['endpoint'])]
    elif profile['kind'] == 'openvpn':
        c['outbounds'].append({'type': 'direct', 'tag': 'vpn', 'bind_interface': 'zh-ovpn', 'routing_mark': 51988})
    else:
        out = copy.deepcopy(profile['outbound']); out['tag'] = 'vpn'
        c['outbounds'].append(out)
    return c
