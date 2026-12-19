import base64
import concurrent.futures
import copy
import json
import os
import re
import shlex
import subprocess
import threading
import time
import uuid
from pathlib import Path

from .backup import decrypt_backup, encrypt_backup, snapshot_settings
from .core import (
    MAX_PROFILES,
    catalog,
    hostname,
    import_profiles_report,
    prepare_strategy,
    sanitize_openvpn,
    singbox_config,
    strategies,
)
from .engine import StrategyEngine, healthy
from .ipc import RpcServer
from .platform_compat import (
    IS_LINUX,
    IS_WINDOWS,
    PLATFORM_NAME,
    atomic_write,
    build_ping_command,
    custom_strategies_dir,
    data_dir,
    parse_ping_output,
    zapret_config_path,
    zapret_dir,
    zapret_exclude_path,
    zapret_hostlist_path,
)
from .probe import DEFAULT_CONTROL_URLS, probe, probe_control_parallel
from .win_zapret import WinZapretController, compile_winws_args
from .youtube_probe import probe_youtube_video
from .zapret_config import (
    ZapretConfig,
    list_fake_bins,
    parse_linux_config,
    render_linux_config,
    validate_config,
    validate_strategy_slug,
)

DATA = data_dir()
SOCKET = '/run/zapret-hub/control.sock'
API_VERSION = 8
WRITE_LOCK = threading.RLock()
_DEFAULT_WIN_ZAPRET = None
_MAX_CUSTOM_DOMAINS = 2000


def _validate_domain_list(values, field_name):
    if not isinstance(values, list) or len(values) > _MAX_CUSTOM_DOMAINS:
        raise ValueError(f'Список доменов ({field_name}) некорректен.')
    cleaned = []
    for raw in values:
        if not isinstance(raw, str):
            raise ValueError(f'Домен в {field_name} должен быть строкой.')
        stripped = raw.strip()
        if not stripped:
            continue
        valid = hostname(stripped)
        if not valid:
            raise ValueError(f'Некорректный домен в {field_name}: {stripped!r}')
        if valid not in cleaned:
            cleaned.append(valid)
    return cleaned


def _read_domain_list(path):
    target = Path(path)
    if not target.is_file() or target.is_symlink():
        return []
    result = []
    try:
        for line in target.read_text(encoding='utf-8', errors='replace').splitlines():
            clean = line.split('#', 1)[0].strip()
            if not clean:
                continue
            valid = hostname(clean)
            if valid and valid not in result:
                result.append(valid)
    except OSError:
        return []
    return result


def validate_backup_payload(payload):
    legacy_required = {
        'schema', 'profiles', 'rules', 'default_route', 'services',
        'auto', 'favorites', 'favorite_services', 'notifications', 'simple_mode',
    }
    optional_keys = {'auto_strategy', 'check_interval_minutes', 'custom_domains'}
    if (
        not isinstance(payload, dict)
        or not legacy_required <= set(payload)
        or not set(payload) <= (legacy_required | optional_keys)
        or type(payload.get('schema')) is not int
        or payload.get('schema') != 1
    ):
        raise ValueError('Структура резервной копии некорректна.')
    services = {item['id'] for item in catalog()}
    strategy_ids = {item['id'] for item in strategies(custom_strategies_dir(DATA))}
    profiles = payload['profiles']
    if not isinstance(profiles, list) or len(profiles) > MAX_PROFILES:
        raise ValueError('Список VPN-профилей некорректен.')
    ids = set()
    clean_profiles = []
    kinds = {'vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'wireguard', 'openvpn'}
    for profile in profiles:
        if not isinstance(profile, dict) or set(profile) - {'id', 'name', 'kind', 'outbound', 'endpoint', 'config'}:
            raise ValueError('VPN-профиль в резервной копии некорректен.')
        pid = profile.get('id')
        name = profile.get('name')
        kind = profile.get('kind')
        if not isinstance(pid, str) or not re.fullmatch(r'[0-9a-f]{32}', pid) or pid in ids:
            raise ValueError('Идентификатор VPN-профиля некорректен.')
        if (
            not isinstance(name, str)
            or not 1 <= len(name) <= 100
            or any(ord(character) < 32 for character in name)
            or not isinstance(kind, str)
            or kind not in kinds
        ):
            raise ValueError('Название или тип VPN-профиля некорректен.')
        ids.add(pid)
        item = copy.deepcopy(profile)
        if kind == 'openvpn':
            if set(item) != {'id', 'name', 'kind', 'config'} or not isinstance(item['config'], str) or len(item['config']) > 500_000:
                raise ValueError('Конфигурация OpenVPN некорректна.')
            item['config'] = sanitize_openvpn(item['config'])
        elif kind == 'wireguard':
            if set(item) != {'id', 'name', 'kind', 'endpoint'} or not isinstance(item['endpoint'], dict) or item['endpoint'].get('type') != 'wireguard':
                raise ValueError('Конфигурация WireGuard некорректна.')
        else:
            outbound = item.get('outbound')
            if set(item) != {'id', 'name', 'kind', 'outbound'} or not isinstance(outbound, dict) or outbound.get('type') != kind:
                raise ValueError('Конфигурация VPN некорректна.')
            tls = outbound.get('tls')
            if tls is not None and not isinstance(tls, dict):
                raise ValueError('Конфигурация TLS VPN некорректна.')
            if isinstance(tls, dict) and tls.get('insecure'):
                raise ValueError('Небезопасная настройка TLS (insecure) в резервной копии не разрешена.')
            port = outbound.get('server_port')
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError('Порт VPN-сервера в резервной копии некорректен.')
        clean_profiles.append(item)
    rules = payload['rules']
    if not isinstance(rules, list) or len(rules) > 200:
        raise ValueError('Список маршрутов приложений некорректен.')
    clean_rules = []
    processes = set()
    for rule in rules:
        if not isinstance(rule, dict) or set(rule) != {'process', 'route'}:
            raise ValueError('Правило маршрутизации некорректно.')
        process = rule['process']
        route = rule['route']
        if (
            not isinstance(process, str)
            or not 1 <= len(process) <= 512
            or any(ord(character) < 32 for character in process)
            or not isinstance(route, str)
            or route not in {'vpn', 'direct'}
            or process in processes
        ):
            raise ValueError('Правило маршрутизации некорректно.')
        processes.add(process)
        clean_rules.append({'process': process, 'route': route})
    monitored = payload['services']
    favorites = payload['favorites']
    favorite_services = payload['favorite_services']
    if not isinstance(monitored, list) or not monitored or any(not isinstance(value, str) for value in monitored) or not set(monitored) <= services:
        raise ValueError('Список сервисов мониторинга некорректен.')
    if not isinstance(favorites, list) or any(not isinstance(value, str) for value in favorites):
        raise ValueError('Избранные стратегии в резервной копии некорректны.')
    clean_favorites = list(dict.fromkeys(value for value in favorites if value in strategy_ids))
    if not isinstance(favorite_services, list) or any(not isinstance(value, str) for value in favorite_services) or not set(favorite_services) <= set(monitored):
        raise ValueError('Избранные сервисы должны входить в список мониторинга.')
    if (
        not isinstance(payload['default_route'], str)
        or payload['default_route'] not in {'vpn', 'direct'}
        or any(type(payload.get(key, True)) is not bool for key in ('auto', 'auto_strategy'))
        or any(type(payload[key]) is not bool for key in ('notifications', 'simple_mode'))
    ):
        raise ValueError('Настройки резервной копии некорректны.')
    interval = payload['check_interval_minutes'] if 'check_interval_minutes' in payload else 60
    if type(interval) is not int or not 5 <= interval <= 1440:
        raise ValueError('Интервал проверки в резервной копии должен быть целым числом от 5 до 1440 минут.')
    custom_domains = _validate_domain_list(payload['custom_domains'], 'custom_domains') if 'custom_domains' in payload else []
    return {
        'profiles': clean_profiles,
        'rules': clean_rules,
        'default_route': payload['default_route'],
        'services': list(dict.fromkeys(monitored)),
        'auto': payload['auto'],
        'auto_strategy': payload.get('auto_strategy', True),
        'favorites': clean_favorites,
        'favorite_services': list(dict.fromkeys(favorite_services)),
        'notifications': payload['notifications'],
        'simple_mode': payload['simple_mode'],
        'check_interval_minutes': interval,
        'custom_domains': custom_domains,
    }


def run(args, timeout=30):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if p.returncode:
        raise RuntimeError(f'{args[0]}: {p.stderr[:250] or p.stdout[:250]}')
    return p.stdout


def _get_default_win_zapret():
    global _DEFAULT_WIN_ZAPRET
    if _DEFAULT_WIN_ZAPRET is None:
        _DEFAULT_WIN_ZAPRET = WinZapretController(data_dir=DATA, zapret_dir=zapret_dir())
    return _DEFAULT_WIN_ZAPRET


def control_zapret(action):
    if action not in {'start', 'stop', 'restart'}:
        raise ValueError('Некорректная команда службы Zapret')
    if IS_WINDOWS:
        _get_default_win_zapret().control(action)
        return
    if action in {'start', 'restart'}:
        run(['systemctl', 'reset-failed', 'zapret.service'])
    run(['systemctl', action, 'zapret.service'])


def atomic(path, text):
    with WRITE_LOCK:
        _atomic(path, text)


def _atomic(path, text):
    atomic_write(Path(path), text)


def ping_vpn_server(profile, interface=None):
    """Send one bounded ICMP echo to a saved profile's VPN server."""
    kind = profile.get('kind')
    if kind == 'wireguard':
        endpoint = profile.get('endpoint')
        peers = endpoint.get('peers', []) if isinstance(endpoint, dict) else []
        host = peers[0].get('address') if peers and isinstance(peers[0], dict) else None
    elif kind == 'openvpn':
        host = None
        for line in profile.get('config', '').splitlines():
            try:
                parts = shlex.split(line)
            except ValueError:
                continue
            if len(parts) >= 2 and parts[0].lstrip('-') == 'remote':
                host = parts[1]
                break
    else:
        outbound = profile.get('outbound')
        host = outbound.get('server') if isinstance(outbound, dict) else None
    if isinstance(host, str) and host.startswith('[') and host.endswith(']'):
        host = host[1:-1]
    if (
        not isinstance(host, str)
        or not host
        or len(host) > 253
        or any(ord(character) < 33 or ord(character) == 127 for character in host)
        or any(character in host for character in '/\\@?#[]')
    ):
        raise ValueError('В профиле не найден корректный адрес VPN-сервера.')
    try:
        command = build_ping_command(host, None if IS_WINDOWS else interface)
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=4,
            env={**os.environ, 'LC_ALL': 'C'},
        )
    except subprocess.TimeoutExpired:
        return {'ok': False, 'ms': None, 'detail': 'Истёк таймаут ICMP-пинга.'}
    except OSError:
        return {'ok': False, 'ms': None, 'detail': 'Не удалось запустить ping. Проверь наличие iputils.'}
    return parse_ping_output(result.stdout or '', result.returncode)


class Hub(StrategyEngine):
    def __init__(self):
        DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.busy = ''
        self.processes = []
        self.cancel = threading.Event()
        self.shutdown = threading.Event()
        self.config_path = zapret_config_path() if IS_WINDOWS else Path('/opt/zapret/config')
        self.win_zapret = WinZapretController(data_dir=DATA, zapret_dir=zapret_dir()) if IS_WINDOWS else None
        self.state = {
            'auto': True,
            'auto_strategy': True,
            'check_interval_minutes': 60,
            'custom_domains': [],
            'mode': 'zapret',
            'strategy': strategies()[0]['id'],
            'profiles': [],
            'rules': [],
            'default_route': 'vpn',
            'results': {},
            'history': [],
            'ratings': {},
            'next_check': time.time() + 3600,
            'favorites': [],
            'favorite_services': [],
            'notifications': True,
            'simple_mode': True,
            'last_manual_check_at': 0,
            'undo_snapshot': None,
            'undo_strategy': None,
            'undo_comparison': None,
            'services': [x['id'] for x in catalog() if x['monitor']],
        }
        if (DATA / 'state.json').exists():
            self.state.update(json.loads((DATA / 'state.json').read_text(encoding='utf-8')))
        if (DATA / 'transaction.json').exists():
            tx = json.loads((DATA / 'transaction.json').read_text(encoding='utf-8'))
            self.restore_config(tx['config'])
            self.state['strategy'] = tx['strategy']
            self.state['scan'] = {'running': False}
            if tx.get('consume_undo'):
                self.state['undo_snapshot'] = None
                self.state['undo_strategy'] = None
                self.state['undo_comparison'] = None
            self.save()
            self.clear_transaction()
            self.log('Восстановлен предыдущий откат' if tx.get('consume_undo') else 'Восстановлена стратегия после прерванного подбора')
        if (DATA / 'trial-backup').exists():
            atomic(self._config_path(), (DATA / 'trial-backup').read_text(encoding='utf-8'))
            self._control_zapret('restart')
            (DATA / 'trial-backup').unlink()
            self.log('Восстановлена конфигурация после прерванной проверки')
        if self.state.get('scan', {}).get('running'):
            self.state['scan']['running'] = False
        if self.state['mode'] == 'vpn':
            self.state['mode'] = 'off'
            self.log('VPN остановлен после перезапуска Hub. Подключи профиль заново.')
        try:
            self._control_zapret('start' if self.state['mode'] == 'zapret' else 'stop')
        except Exception as e:
            self.log('Не удалось восстановить состояние службы Zapret: ' + str(e)[:160])
        self.save()

    def _config_path(self):
        cfg = getattr(self, 'config_path', None)
        if cfg is not None:
            return Path(cfg)
        return zapret_config_path() if IS_WINDOWS else Path('/opt/zapret/config')

    def _zapret_dir(self):
        return self._config_path().parent

    def _hostlist_path(self):
        return zapret_hostlist_path() if IS_WINDOWS else Path('/opt/zapret/ipset/zapret-hosts-user.txt')

    def _exclude_path(self):
        return zapret_exclude_path() if IS_WINDOWS else Path('/opt/zapret/ipset/zapret-hosts-user-exclude.txt')

    def _win_zapret(self):
        controller = getattr(self, 'win_zapret', None)
        if controller is None:
            controller = WinZapretController(data_dir=DATA, zapret_dir=self._zapret_dir())
            self.win_zapret = controller
        return controller

    def _control_zapret(self, action):
        if IS_WINDOWS:
            if action not in {'start', 'stop', 'restart'}:
                raise ValueError('Некорректная команда службы Zapret')
            self._win_zapret().control(action, config_path=self._config_path())
            return
        control_zapret(action)

    def save(self):
        atomic(DATA / 'state.json', json.dumps(self.state, ensure_ascii=False))
        keep = self.state.get('undo_snapshot')
        for snapshot in DATA.glob('undo-*.config'):
            if snapshot.name != keep:
                snapshot.unlink(missing_ok=True)

    def log(self, message, comparison=None):
        entry = {'time': time.time(), 'message': message}
        if comparison:
            entry['comparison'] = comparison
        self.state['history'] = ([entry] + self.state['history'])[:200]
        self.save()

    def save_undo(self, config, strategy):
        name = 'undo-' + uuid.uuid4().hex + '.config'
        atomic(DATA / name, config)
        self.state['undo_snapshot'] = name
        self.state['undo_strategy'] = strategy

    def undo_last_strategy(self):
        if self.state.get('mode') != 'zapret' or not self.zapret_running():
            raise RuntimeError('Для отката включи службу Zapret.')
        name = self.state.get('undo_snapshot')
        previous = self.state.get('undo_strategy')
        if not name or Path(name).name != name or not name.startswith('undo-') or not previous:
            raise RuntimeError('Нет сохранённой предыдущей стратегии.')
        snapshot = DATA / name
        if not snapshot.is_file():
            raise RuntimeError('Файл предыдущей конфигурации не найден. Проверь установку.')
        current = self._config_path().read_text(encoding='utf-8')
        current_strategy = self.state.get('strategy')
        self.write_transaction({'config': current, 'strategy': current_strategy})
        target_config = snapshot.read_text(encoding='utf-8')
        self.restore_config(target_config)
        # After this journal update a crash completes the undo on next startup.
        self.write_transaction({'config': target_config, 'strategy': previous, 'consume_undo': True})
        comparison = self.state.get('undo_comparison') or {}
        reversed_comparison = {'before': comparison.get('after', {}), 'after': comparison.get('before', {})}
        self.state['strategy'] = previous
        previous_rating = self.state.get('ratings', {}).get(previous, {})
        if previous_rating.get('results'):
            self.state['results'] = previous_rating['results']
        self.state['undo_snapshot'] = None
        self.state['undo_strategy'] = None
        self.state['undo_comparison'] = None
        self.save()
        self.clear_transaction()
        snapshot.unlink(missing_ok=True)
        strategy_name = next((x['name'] for x in self.strategy_items() if x['id'] == previous), previous)
        self.log('Возвращена предыдущая стратегия: ' + strategy_name, comparison=reversed_comparison)

    def interface(self):
        if IS_WINDOWS:
            return None
        routes = json.loads(run(['ip', '-j', 'route', 'show', 'default']))
        for r in sorted(routes, key=lambda x: x.get('metric', 0)):
            dev = r.get('dev', '')
            if (Path('/sys/class/net') / dev / 'device').exists():
                return dev
        raise RuntimeError('Не найден физический интерфейс. Проверка не будет идти через сторонний VPN.')

    def status(self):
        snapshot = json.loads((DATA / 'state.json').read_text(encoding='utf-8'))
        public = {k: v for k, v in snapshot.items() if k not in {'profiles', 'undo_snapshot'}}
        public['profiles'] = [{k: p[k] for k in ('id', 'name', 'kind')} for p in snapshot['profiles']]
        public['api_version'] = API_VERSION
        public['platform'] = PLATFORM_NAME
        public['capabilities'] = {'zapret': True, 'vpn': IS_LINUX}
        public['check_interval_minutes'] = snapshot.get('check_interval_minutes', 60)
        public['custom_domains'] = list(snapshot.get('custom_domains', []))
        undo_snapshot = snapshot.get('undo_snapshot')
        public['undo_available'] = bool(undo_snapshot and (DATA / undo_snapshot).is_file())
        public.update(
            busy=self.busy,
            installed=True,
            catalog=[{k: v for k, v in c.items() if k != 'domains'} | {'domain_count': len(c['domains'])} for c in catalog()],
            strategies=self.strategy_items(),
        )
        if IS_WINDOWS:
            win_info = self._win_zapret().status().to_dict()
            public['winws_info'] = win_info
            public['zapret_active'] = bool(win_info['running'])
            public['external_vpn'] = False
        else:
            public['winws_info'] = None
            public['zapret_active'] = subprocess.run(['systemctl', 'is-active', '--quiet', 'zapret.service'], timeout=5).returncode == 0
            public['external_vpn'] = Path('/sys/class/net/happ-xray').exists()
        return public

    def diagnose(self):
        if IS_WINDOWS:
            checks = self._win_zapret().diagnostics(api_version=API_VERSION)
            return {'api_version': API_VERSION, 'checks': checks, 'ok': all(item['ok'] for item in checks)}

        def command(args):
            try:
                result = subprocess.run(args, capture_output=True, text=True, timeout=5)
                return result.returncode, (result.stdout or result.stderr).strip()
            except (OSError, subprocess.TimeoutExpired) as error:
                return 1, str(error)

        hub_unit_active = True  # Reaching this RPC proves that the Hub process is responding.
        zapret_active = command(['systemctl', 'is-active', 'zapret.service'])
        zapret_enabled = command(['systemctl', 'is-enabled', 'zapret.service'])
        zapret_loaded = command(['systemctl', 'show', '--property=LoadState', '--value', 'zapret.service'])
        config = Path('/opt/zapret/config')
        hostlist = Path('/opt/zapret/ipset/zapret-hosts-user.txt')

        def file_status(path, nonempty=False):
            try:
                info = path.stat()
                return path.is_file() and (not nonempty or info.st_size > 0)
            except OSError:
                return False

        config_ok = file_status(config, True)
        hostlist_ok = file_status(hostlist)
        checks = [
            {'id': 'hub', 'label': 'Служба Zhub отвечает', 'ok': hub_unit_active, 'detail': f'API {API_VERSION} доступен.'},
            {'id': 'zapret_unit', 'label': 'Служба Zapret установлена', 'ok': zapret_loaded[0] == 0 and zapret_loaded[1] == 'loaded',
             'detail': zapret_loaded[1] or 'Systemd не нашёл zapret.service.'},
            {'id': 'zapret_enabled', 'label': 'Автозапуск Zapret включён', 'ok': zapret_enabled[1] in {'enabled', 'static', 'indirect', 'generated', 'transient'},
             'detail': zapret_enabled[1] or 'Systemd не сообщил состояние автозапуска.'},
            {'id': 'zapret_active', 'label': 'Zapret сейчас работает', 'ok': zapret_active[1] == 'active',
             'detail': zapret_active[1] or 'Служба Zapret не запущена.'},
            {'id': 'config', 'label': 'Конфигурация найдена', 'ok': config_ok,
             'detail': 'Файл конфигурации найден.' if config_ok else 'Нет /opt/zapret/config или файл пуст.'},
            {'id': 'hostlist', 'label': 'Список сервисов найден', 'ok': hostlist_ok,
             'detail': 'Список доменов найден.' if hostlist_ok else 'Нет пользовательского hostlist-файла.'},
        ]
        return {'api_version': API_VERSION, 'checks': checks, 'ok': all(item['ok'] for item in checks)}

    def _write_hostlist(self, services, custom_domains):
        target = self._hostlist_path()
        backup = DATA / 'original' / 'ipset' / 'zapret-hosts-user.txt'
        if backup.exists():
            original = backup.read_text(encoding='utf-8', errors='replace')
        elif target.exists():
            original = target.read_text(encoding='utf-8', errors='replace')
        else:
            original = ''
        selected = set(services) | {'github', 'reddit', 'google'}
        merged_custom = {h for d in (custom_domains or []) if isinstance(d, str) and (h := hostname(d))}
        additions = sorted({h for c in catalog() if c['id'] in selected for h in c['domains']} | merged_custom)
        before = target.read_text(encoding='utf-8', errors='replace') if target.exists() else None
        base = original.split('\n# Zapret Hub additional domains\n', 1)[0].rstrip()
        content = (base + '\n' if base else '') + '# Zapret Hub additional domains\n' + '\n'.join(additions) + '\n'
        atomic(target, content)
        return before

    def update_hosts(self):
        target = self._hostlist_path()
        before = self._write_hostlist(self.state['services'], self.state.get('custom_domains', []))
        try:
            if self.state['mode'] == 'zapret':
                self._control_zapret('restart')
        except Exception:
            if before is not None:
                atomic(target, before)
            else:
                target.unlink(missing_ok=True)
            if self.state['mode'] == 'zapret':
                self._control_zapret('restart')
            raise

    def check(self, only=None):
        monitored = set(self.state['services'])
        if only is not None and (not isinstance(only, list) or any(not isinstance(item, str) for item in only)):
            raise ValueError('Список сервисов для проверки некорректен.')
        selected = monitored if only is None else set(only)
        if not selected <= monitored:
            raise ValueError('Перепроверять можно только выбранные для мониторинга сервисы.')
        if not selected:
            return self.state.get('results', {})
        interface = self.interface()
        services = [s for s in catalog() if s['id'] in selected]
        jobs = [(s['id'], u) for s in services for u in s['checks']]
        if 'youtube' in selected:
            jobs.append(('youtube', '__youtube_video_probe__'))
        results = {s['id']: [] for s in services}
        is_vpn = self.state.get('mode') == 'vpn'
        proxy = 'socks5h://127.0.0.1:19876' if is_vpn else None

        def one(job):
            if job[1] == '__youtube_video_probe__':
                return job[0], probe_youtube_video(interface, proxy)
            if is_vpn:
                return job[0], probe(job[1], None, proxy=proxy)
            return job[0], probe(job[1], interface)

        with concurrent.futures.ThreadPoolExecutor(12) as pool:
            for key, point in pool.map(one, jobs):
                results[key].append(point)
        combined = dict(self.state.get('results', {}))
        combined.update(results)
        self.state['results'] = combined
        self.state['checked_at'] = time.time()
        self.save()
        return combined

    def check_failed(self):
        existing = self.state.get('results', {})
        failed = [
            service for service in self.state.get('services', [])
            if existing.get(service) and not all(point.get('ok', False) for point in existing[service])
        ]
        return self.check(failed) if failed else existing

    healthy = staticmethod(healthy)

    def strategy_items(self):
        return strategies(custom_strategies_dir(DATA))

    def zapret_running(self):
        if IS_WINDOWS:
            return self._win_zapret().is_running()
        return subprocess.run(['systemctl', 'is-active', '--quiet', 'zapret.service'], timeout=5).returncode == 0

    def control_available(self):
        return probe_control_parallel(list(DEFAULT_CONTROL_URLS), self.interface(), probe_fn=probe)

    def write_transaction(self, tx):
        atomic(DATA / 'transaction.json', json.dumps(tx))

    def clear_transaction(self):
        (DATA / 'transaction.json').unlink(missing_ok=True)

    def restore_config(self, text):
        atomic(self._config_path(), text)
        self._control_zapret('restart')
        if not IS_WINDOWS:
            run(['systemctl', 'is-active', '--quiet', 'zapret.service'])

    def apply_strategy(self, item):
        live_cfg = self._config_path().read_text(encoding='utf-8') if self._config_path().exists() else ''
        text = prepare_strategy(Path(item['path']).read_text(encoding='utf-8'), live_cfg)
        self.restore_config(text)

    def _zapret_config_get(self, strategy_id=None):
        cfg_path = self._config_path()
        if strategy_id is not None:
            if not isinstance(strategy_id, str) or not strategy_id:
                raise ValueError('Идентификатор стратегии некорректен.')
            item = next((entry for entry in self.strategy_items() if entry['id'] == strategy_id), None)
            if item is None:
                raise ValueError('Стратегия не найдена.')
            text = Path(item['path']).read_text(encoding='utf-8', errors='replace')
        else:
            text = cfg_path.read_text(encoding='utf-8', errors='replace') if cfg_path.exists() else ''
        cfg = parse_linux_config(text)
        win_args = ['winws.exe', *compile_winws_args(cfg, zapret_dir=self._zapret_dir())]
        return {
            'config': cfg.to_dict(),
            'linux_preview': render_linux_config(cfg),
            'windows_preview': subprocess.list2cmdline(win_args),
            'custom_domains': list(self.state.get('custom_domains', [])),
            'exclude_domains': _read_domain_list(self._exclude_path()),
            'fake_bins': list_fake_bins(),
            'config_path': str(cfg_path),
            'platform': PLATFORM_NAME,
        }

    def stop_vpn(self):
        for p in reversed(self.processes):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        self.processes = []
        if IS_WINDOWS:
            return
        for family in ['-4', '-6']:
            subprocess.run(['ip', family, 'rule', 'del', 'fwmark', '51988', 'table', '51988'], capture_output=True)
            subprocess.run(['ip', family, 'route', 'flush', 'table', '51988'], capture_output=True)

    def start_vpn(self, profile):
        if IS_WINDOWS:
            raise RuntimeError('VPN-режим через tun/sing-box пока поддерживается только на Linux.')
        if Path('/sys/class/net/happ-xray').exists():
            raise RuntimeError('Отключи сторонний VPN перед включением VPN в Hub.')
        interface = self.interface()
        config = singbox_config(profile, self.state['rules'], interface, self.state.get('default_route', 'vpn'))
        atomic(DATA / 'sing-box.json', json.dumps(config))
        run(['sing-box', 'check', '-c', str(DATA / 'sing-box.json')])
        old = self.state['mode']
        try:
            self._control_zapret('stop')
            self.stop_vpn()
            if profile['kind'] == 'openvpn':
                atomic(DATA / 'openvpn.conf', profile['config'])
                log = open(DATA / 'openvpn.log', 'w', encoding='utf-8')
                p = subprocess.Popen(
                    ['openvpn', '--config', str(DATA / 'openvpn.conf'), '--dev', 'zh-ovpn', '--dev-type', 'tun',
                     '--route-nopull', '--script-security', '1', '--auth-nocache'],
                    stdout=log,
                    stderr=log,
                )
                log.close()
                self.processes.append(p)
                for _ in range(60):
                    if p.poll() is not None:
                        raise RuntimeError('OpenVPN завершился. Проверь конфиг и сертификаты.')
                    if Path('/sys/class/net/zh-ovpn').exists():
                        addresses = json.loads(run(['ip', '-j', 'address', 'show', 'dev', 'zh-ovpn']))
                        if addresses and addresses[0]['addr_info']:
                            break
                    time.sleep(.5)
                else:
                    raise RuntimeError('OpenVPN не поднял интерфейс за 30 секунд')
                run(['ip', 'route', 'replace', 'default', 'dev', 'zh-ovpn', 'table', '51988'])
                run(['ip', 'rule', 'add', 'priority', '5190', 'fwmark', '51988', 'table', '51988'])
            log = open(DATA / 'sing-box.log', 'w', encoding='utf-8')
            p = subprocess.Popen(['sing-box', 'run', '-c', str(DATA / 'sing-box.json')], stdout=log, stderr=log)
            log.close()
            self.processes.append(p)
            time.sleep(2)
            if p.poll() is not None:
                raise RuntimeError('sing-box завершился. Подробности в /var/lib/zapret-hub/sing-box.log')
            if not any(probe(u, proxy='socks5h://127.0.0.1:19876')['ok'] for u in ['https://www.google.com/generate_204', 'https://www.cloudflare.com/']):
                raise RuntimeError('VPN не прошёл проверку HTTPS')
            self.state.update(mode='vpn', active_profile=profile['id'])
            self.log('VPN подключён: ' + profile['name'])
        except Exception:
            self.stop_vpn()
            if old == 'zapret':
                self._control_zapret('start')
            self.state['mode'] = old if old != 'vpn' else 'off'
            self.save()
            raise

    def action(self, request):
        op = request['op']
        import_summary = None
        if op == 'status':
            return self.status()
        if op == 'diagnose':
            return self.diagnose()
        if op == 'cancel':
            self.cancel.set()
            return self.status()
        if op == 'zapret_config_get':
            return self._zapret_config_get(request.get('strategy_id'))
        if not self.lock.acquire(False):
            raise RuntimeError('Уже выполняется операция: ' + self.busy)
        self.busy = op
        try:
            if op == 'check':
                self.check(request.get('services'))
                self.state['last_manual_check_at'] = self.state.get('checked_at', 0)
            elif op == 'check_failed':
                self.check_failed()
                self.state['last_manual_check_at'] = self.state.get('checked_at', 0)
            elif op == 'failover':
                self.failover(request.get('id'), bool(request.get('force', False)), quick=bool(request.get('quick', False)))
            elif op == 'ping_vpn':
                profile_id = request.get('id')
                profile = next((item for item in self.state.get('profiles', []) if item.get('id') == profile_id), None)
                if profile is None:
                    raise ValueError('VPN-профиль не найден.')
                ping = ping_vpn_server(profile, self.interface()) | {'checked_at': time.time()}
                self.state.setdefault('vpn_pings', {})[profile_id] = ping
            elif op == 'undo_strategy':
                self.undo_last_strategy()
            elif op == 'backup_export':
                encrypted = encrypt_backup(snapshot_settings(self.state), request.get('passphrase'))
                return {'encrypted': base64.b64encode(encrypted).decode('ascii')}
            elif op == 'backup_import':
                if self.state.get('mode') == 'vpn':
                    raise RuntimeError('Сначала отключи VPN в Hub.')
                encoded = request.get('encrypted')
                if not isinstance(encoded, str) or len(encoded) > 1_500_000:
                    raise ValueError('Размер резервной копии некорректен.')
                try:
                    blob = base64.b64decode(encoded, validate=True)
                except (ValueError, base64.binascii.Error) as error:
                    raise ValueError('Файл резервной копии повреждён.') from error
                payload = decrypt_backup(blob, request.get('passphrase'))
                imported = validate_backup_payload(payload)
                previous = copy.deepcopy(self.state)
                hosts_changed = (
                    set(imported['services']) != set(self.state.get('services', []))
                    or imported['custom_domains'] != self.state.get('custom_domains', [])
                )
                self.state.update(imported)
                self.state['next_check'] = time.time() + imported['check_interval_minutes'] * 60
                try:
                    if hosts_changed:
                        self.update_hosts()
                    self.save()
                except Exception:
                    self.state = previous
                    if hosts_changed:
                        try:
                            self.update_hosts()
                        except Exception as rollback_error:
                            self.log('Не удалось вернуть hostlist после импорта настроек: ' + str(rollback_error)[:160])
                    self.save()
                    raise
                self.log('Импортированы настройки и VPN-профили')
                return self.status()
            elif op == 'preferences':
                favorites = request.get('favorites', [])
                valid = {item['id'] for item in self.strategy_items()}
                simple_mode = request.get('simple_mode', self.state.get('simple_mode', True))
                if not isinstance(favorites, list) or any(not isinstance(item, str) for item in favorites) or not set(favorites) <= valid:
                    raise ValueError('Список избранных стратегий некорректен.')
                if not isinstance(simple_mode, bool):
                    raise ValueError('Режим интерфейса должен быть логическим значением.')
                self.state['favorites'] = list(dict.fromkeys(favorites))
                self.state['simple_mode'] = simple_mode
            elif op == 'mode':
                mode = request['mode']
                if mode not in {'zapret', 'off'}:
                    raise ValueError('Некорректный режим')
                previous_mode = self.state['mode']
                self.stop_vpn()
                try:
                    self._control_zapret('start' if mode == 'zapret' else 'stop')
                except Exception:
                    # If VPN teardown completed, only report it gone; for other
                    # failures retain the previous mode because its services may
                    # still be running.
                    self.state['mode'] = 'off' if previous_mode == 'vpn' else previous_mode
                    self.save()
                    raise
                self.state['mode'] = mode
            elif op == 'import':
                profiles, rejected = import_profiles_report(request['text'], request.get('name', 'VPN'))
                if not profiles:
                    if rejected:
                        raise rejected[0][1]
                    raise ValueError('В подписке нет поддерживаемых VPN-профилей.')
                if len(self.state['profiles']) + len(profiles) > MAX_PROFILES:
                    raise ValueError(f'В Zhub можно хранить не больше {MAX_PROFILES} VPN-профилей. Удали старые профили и повтори импорт.')
                self.state['profiles'].extend(profiles)
                import_summary = {'accepted': len(profiles), 'skipped': len(rejected)}
                self.log(f"Импортировано VPN: {len(profiles)}; пропущено: {len(rejected)}")
            elif op == 'vpn':
                self.start_vpn(next(p for p in self.state['profiles'] if p['id'] == request['id']))
            elif op == 'delete_vpn':
                if self.state['mode'] == 'vpn' and self.state.get('active_profile') == request['id']:
                    raise RuntimeError('Сначала отключи профиль')
                self.state['profiles'] = [p for p in self.state['profiles'] if p['id'] != request['id']]
                self.state.get('vpn_pings', {}).pop(request['id'], None)
            elif op == 'settings':
                services = request.get('services')
                favorite_services = request.get('favorite_services', self.state.get('favorite_services', []))
                valid = {s['id'] for s in catalog()}
                notifications = request.get('notifications', self.state.get('notifications', True))
                auto = request.get('auto', self.state.get('auto', True))
                auto_strategy = request.get('auto_strategy', self.state.get('auto_strategy', True))
                has_interval = 'check_interval_minutes' in request
                previous_interval = self.state.get('check_interval_minutes', 60)
                interval = request['check_interval_minutes'] if has_interval else previous_interval
                if not isinstance(services, list) or not services or any(not isinstance(item, str) for item in services) or not set(services) <= valid:
                    raise ValueError('Выбери хотя бы один сервис')
                if not isinstance(favorite_services, list) or any(not isinstance(item, str) for item in favorite_services) or not set(favorite_services) <= valid:
                    raise ValueError('Список избранных сервисов некорректен.')
                if not set(favorite_services) <= set(services):
                    raise ValueError('Избранные сервисы должны входить в мониторинг.')
                if not isinstance(notifications, bool):
                    raise ValueError('Настройка уведомлений должна быть логическим значением.')
                if not isinstance(auto, bool) or not isinstance(auto_strategy, bool):
                    raise ValueError('Настройки автопроверки и выбора стратегии должны быть логическими значениями.')
                if type(interval) is not int or not 5 <= interval <= 1440:
                    raise ValueError('Интервал проверки должен быть целым числом от 5 до 1440 минут.')
                previous_services = self.state['services']
                previous_auto = self.state['auto']
                previous_auto_strategy = self.state.get('auto_strategy', True)
                previous_favorites = self.state.get('favorite_services', [])
                previous_notifications = self.state.get('notifications', True)
                previous_next_check = self.state.get('next_check')
                self.state['services'] = services
                self.state['auto'] = auto
                self.state['auto_strategy'] = auto_strategy
                self.state['favorite_services'] = list(dict.fromkeys(favorite_services))
                self.state['notifications'] = notifications
                self.state['check_interval_minutes'] = interval
                if (not previous_auto and auto) or (interval != previous_interval):
                    self.state['next_check'] = time.time() + interval * 60
                try:
                    if set(services) != set(previous_services):
                        self.update_hosts()
                except Exception:
                    self.state['services'] = previous_services
                    self.state['auto'] = previous_auto
                    self.state['auto_strategy'] = previous_auto_strategy
                    self.state['favorite_services'] = previous_favorites
                    self.state['notifications'] = previous_notifications
                    self.state['check_interval_minutes'] = previous_interval
                    if previous_next_check is not None:
                        self.state['next_check'] = previous_next_check
                    self.save()
                    raise
            elif op == 'zapret_config_save':
                cfg = ZapretConfig.from_dict(request.get('config'))
                validate_config(cfg)
                apply_now = request.get('apply', True)
                if type(apply_now) is not bool:
                    raise ValueError('Параметр apply должен быть логическим значением.')
                has_custom = 'custom_domains' in request
                has_exclude = 'exclude_domains' in request
                new_custom = _validate_domain_list(request['custom_domains'], 'custom_domains') if has_custom else None
                new_exclude = _validate_domain_list(request['exclude_domains'], 'exclude_domains') if has_exclude else None
                rendered = render_linux_config(cfg)
                cfg_path = self._config_path()
                hostlist_path = self._hostlist_path()
                exclude_path = self._exclude_path()
                before_cfg = cfg_path.read_text(encoding='utf-8', errors='replace') if cfg_path.exists() else None
                before_hostlist = hostlist_path.read_text(encoding='utf-8', errors='replace') if (has_custom and hostlist_path.exists()) else None
                before_exclude = exclude_path.read_text(encoding='utf-8', errors='replace') if (has_exclude and exclude_path.exists()) else None
                previous_custom = list(self.state.get('custom_domains', []))
                previous_strategy = self.state.get('strategy')
                previous_undo_snapshot = self.state.get('undo_snapshot')
                previous_undo_strategy = self.state.get('undo_strategy')
                if before_cfg is not None:
                    self.save_undo(before_cfg, previous_strategy)
                    self.write_transaction({'config': before_cfg, 'strategy': previous_strategy})
                try:
                    atomic(cfg_path, rendered)
                    if has_custom:
                        self.state['custom_domains'] = new_custom
                        self._write_hostlist(self.state['services'], new_custom)
                    if has_exclude:
                        atomic(exclude_path, ('\n'.join(new_exclude) + '\n') if new_exclude else '')
                    if apply_now and self.state.get('mode') == 'zapret':
                        self._control_zapret('restart')
                        if not IS_WINDOWS:
                            run(['systemctl', 'is-active', '--quiet', 'zapret.service'])
                except Exception:
                    if before_cfg is not None:
                        atomic(cfg_path, before_cfg)
                    else:
                        cfg_path.unlink(missing_ok=True)
                    if has_custom:
                        self.state['custom_domains'] = previous_custom
                        if before_hostlist is not None:
                            atomic(hostlist_path, before_hostlist)
                        else:
                            hostlist_path.unlink(missing_ok=True)
                    if has_exclude:
                        if before_exclude is not None:
                            atomic(exclude_path, before_exclude)
                        else:
                            exclude_path.unlink(missing_ok=True)
                    new_snap = self.state.get('undo_snapshot')
                    if new_snap and new_snap != previous_undo_snapshot:
                        (DATA / new_snap).unlink(missing_ok=True)
                    self.state['undo_snapshot'] = previous_undo_snapshot
                    self.state['undo_strategy'] = previous_undo_strategy
                    if apply_now and self.state.get('mode') == 'zapret' and before_cfg is not None:
                        try:
                            self._control_zapret('restart')
                        except Exception as rollback_error:
                            self.log('Не удалось перезапустить Zapret после отката конфига: ' + str(rollback_error)[:160])
                    self.clear_transaction()
                    self.save()
                    raise
                self.clear_transaction()
                self.log('Сохранена конфигурация Zapret')
            elif op == 'zapret_strategy_save':
                slug = validate_strategy_slug(request.get('name'))
                cfg = ZapretConfig.from_dict(request.get('config'))
                validate_config(cfg)
                rendered = render_linux_config(cfg)
                cdir = custom_strategies_dir(DATA)
                cdir.mkdir(mode=0o700, parents=True, exist_ok=True)
                atomic(cdir / f'{slug}.config', rendered)
                self.log('Сохранена пользовательская стратегия: ' + slug)
            elif op == 'zapret_strategy_delete':
                sid = request.get('id')
                if not isinstance(sid, str) or not sid.startswith('custom-'):
                    raise ValueError('Удалять можно только пользовательские стратегии.')
                slug = sid.removeprefix('custom-')
                if validate_strategy_slug(slug) != slug:
                    raise ValueError('Некорректный идентификатор пользовательской стратегии.')
                if self.state.get('strategy') == sid:
                    raise ValueError('Нельзя удалить активную стратегию.')
                target = custom_strategies_dir(DATA) / f'{slug}.config'
                if target.is_symlink() or not target.is_file():
                    raise ValueError('Пользовательская стратегия не найдена.')
                target.unlink()
                self.state['favorites'] = [item for item in self.state.get('favorites', []) if item != sid]
                self.state.get('ratings', {}).pop(sid, None)
                self.log('Удалена пользовательская стратегия: ' + slug)
            elif op == 'rules':
                rules = request['rules']
                if len(rules) > 200 or any(r['route'] not in {'vpn', 'direct'} or not isinstance(r['process'], str) or not 1 <= len(r['process']) <= 512 for r in rules):
                    raise ValueError('Некорректные правила')
                default_route = request.get('default_route', 'vpn')
                if default_route not in {'vpn', 'direct'}:
                    raise ValueError('Некорректный маршрут по умолчанию')
                old_rules = self.state['rules']
                old_default = self.state.get('default_route', 'vpn')
                active_profile = next((p for p in self.state['profiles'] if p['id'] == self.state.get('active_profile')), None)
                self.state['rules'] = rules
                self.state['default_route'] = default_route
                try:
                    if self.state['mode'] == 'vpn':
                        self.start_vpn(next(p for p in self.state['profiles'] if p['id'] == self.state['active_profile']))
                except Exception:
                    self.state['rules'] = old_rules
                    self.state['default_route'] = old_default
                    if active_profile:
                        try:
                            self.start_vpn(active_profile)
                        except Exception as rollback_error:
                            self.state['mode'] = 'off'
                            self.log('Не удалось восстановить VPN после отката правил: ' + str(rollback_error)[:180])
                    self.save()
                    raise
            else:
                raise ValueError('Неизвестная операция')
            self.save()
            result = self.status()
            if import_summary is not None:
                result['import_summary'] = import_summary
            return result
        finally:
            self.busy = ''
            self.lock.release()

    def tick(self, now=None):
        now = time.time() if now is None else now
        if self.lock.locked():
            return
        if now >= self.state['next_check'] and self.state['auto'] and self.state['mode'] == 'zapret':
            operation = 'failover' if self.state.get('auto_strategy', True) else 'check'
            try:
                self.action({'op': operation})
            except Exception as e:
                self.log('Автопроверка: ' + str(e)[:250])
            finally:
                step = max(300, int(self.state.get('check_interval_minutes', 60)) * 60)
                self.state['next_check'] = now + step * max(1, int((time.time() - now) // step) + 1)
                self.save()
        if self.state['mode'] == 'vpn' and self.processes and any(p.poll() is not None for p in self.processes):
            if self.lock.acquire(False):
                try:
                    self.stop_vpn()
                    self.state['mode'] = 'off'
                    self.log('VPN-процесс завершился. Туннель остановлен.')
                finally:
                    self.lock.release()

    def monitor(self):
        while not self.shutdown.wait(10):
            try:
                self.tick()
            except Exception as e:
                try:
                    self.log('Ошибка мониторинга: ' + str(e)[:200])
                except Exception:
                    pass


def main():
    if not IS_WINDOWS and hasattr(os, 'umask'):
        os.umask(0o077)
    hub = Hub()
    owner = None
    endpoint = None if IS_WINDOWS else SOCKET
    token_path = (DATA / 'rpc.token') if IS_WINDOWS else None
    if not IS_WINDOWS:
        owner = int(Path('/etc/zapret-hub-owner').read_text(encoding='utf-8').strip())
    server = RpcServer(hub.action, endpoint=endpoint, owner_uid=owner, token_path=token_path)
    threading.Thread(target=hub.monitor, daemon=True).start()
    try:
        server.serve_forever()
    finally:
        hub.shutdown.set()
        server.shutdown()


if __name__ == '__main__':
    main()
