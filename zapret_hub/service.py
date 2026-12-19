import concurrent.futures
import base64
import copy
import signal
import shlex
import json
import os
import re
import socket
import socketserver
import struct
import subprocess
import threading
import time
import uuid
from pathlib import Path
from .engine import StrategyEngine, healthy
from .core import catalog, strategies, prepare_strategy, import_profiles_report, singbox_config, sanitize_openvpn, MAX_PROFILES
from .backup import encrypt_backup, decrypt_backup, snapshot_settings
from .youtube_probe import probe_youtube_video

DATA = Path('/var/lib/zapret-hub')
SOCKET = '/run/zapret-hub/control.sock'
API_VERSION = 7
WRITE_LOCK=threading.RLock()


def validate_backup_payload(payload):
    legacy_required={'schema','profiles','rules','default_route','services','auto','favorites','favorite_services','notifications','simple_mode'}
    required=legacy_required|{'auto_strategy'}
    if not isinstance(payload,dict) or set(payload) not in (legacy_required,required) or type(payload.get('schema')) is not int or payload.get('schema')!=1:
        raise ValueError('Структура резервной копии некорректна.')
    services={item['id'] for item in catalog()};strategy_ids={item['id'] for item in strategies()}
    profiles=payload['profiles']
    if not isinstance(profiles,list) or len(profiles)>MAX_PROFILES:raise ValueError('Список VPN-профилей некорректен.')
    ids=set();clean_profiles=[]
    kinds={'vless','vmess','trojan','shadowsocks','hysteria2','wireguard','openvpn'}
    for profile in profiles:
        if not isinstance(profile,dict) or set(profile)-{'id','name','kind','outbound','endpoint','config'}:
            raise ValueError('VPN-профиль в резервной копии некорректен.')
        pid=profile.get('id');name=profile.get('name');kind=profile.get('kind')
        if not isinstance(pid,str) or not re.fullmatch(r'[0-9a-f]{32}',pid) or pid in ids:
            raise ValueError('Идентификатор VPN-профиля некорректен.')
        if not isinstance(name,str) or not 1<=len(name)<=100 or any(ord(character)<32 for character in name) or not isinstance(kind,str) or kind not in kinds:
            raise ValueError('Название или тип VPN-профиля некорректен.')
        ids.add(pid);item=copy.deepcopy(profile)
        if kind=='openvpn':
            if set(item)!={'id','name','kind','config'} or not isinstance(item['config'],str) or len(item['config'])>500_000:
                raise ValueError('Конфигурация OpenVPN некорректна.')
            item['config']=sanitize_openvpn(item['config'])
        elif kind=='wireguard':
            if set(item)!={'id','name','kind','endpoint'} or not isinstance(item['endpoint'],dict) or item['endpoint'].get('type')!='wireguard':
                raise ValueError('Конфигурация WireGuard некорректна.')
        else:
            if set(item)!={'id','name','kind','outbound'} or not isinstance(item['outbound'],dict) or item['outbound'].get('type')!=kind:
                raise ValueError('Конфигурация VPN некорректна.')
        clean_profiles.append(item)
    rules=payload['rules']
    if not isinstance(rules,list) or len(rules)>200:raise ValueError('Список маршрутов приложений некорректен.')
    clean_rules=[];processes=set()
    for rule in rules:
        if not isinstance(rule,dict) or set(rule)!={'process','route'}:
            raise ValueError('Правило маршрутизации некорректно.')
        process=rule['process'];route=rule['route']
        if not isinstance(process,str) or not 1<=len(process)<=512 or any(ord(character)<32 for character in process) or not isinstance(route,str) or route not in {'vpn','direct'} or process in processes:
            raise ValueError('Правило маршрутизации некорректно.')
        processes.add(process);clean_rules.append({'process':process,'route':route})
    monitored=payload['services'];favorites=payload['favorites'];favorite_services=payload['favorite_services']
    if not isinstance(monitored,list) or not monitored or any(not isinstance(value,str) for value in monitored) or not set(monitored)<=services:
        raise ValueError('Список сервисов мониторинга некорректен.')
    if not isinstance(favorites,list) or any(not isinstance(value,str) for value in favorites) or not set(favorites)<=strategy_ids:
        raise ValueError('Избранные стратегии в резервной копии некорректны.')
    if not isinstance(favorite_services,list) or any(not isinstance(value,str) for value in favorite_services) or not set(favorite_services)<=set(monitored):
        raise ValueError('Избранные сервисы должны входить в список мониторинга.')
    if not isinstance(payload['default_route'],str) or payload['default_route'] not in {'vpn','direct'} or any(type(payload.get(key,True)) is not bool for key in ('auto','auto_strategy')) or any(type(payload[key]) is not bool for key in ('notifications','simple_mode')):
        raise ValueError('Настройки резервной копии некорректны.')
    return {'profiles':clean_profiles,'rules':clean_rules,'default_route':payload['default_route'],
            'services':list(dict.fromkeys(monitored)),'auto':payload['auto'],'auto_strategy':payload.get('auto_strategy',True),'favorites':list(dict.fromkeys(favorites)),
            'favorite_services':list(dict.fromkeys(favorite_services)),'notifications':payload['notifications'],'simple_mode':payload['simple_mode']}


def run(args, timeout=30):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if p.returncode: raise RuntimeError(f'{args[0]}: {p.stderr[:250] or p.stdout[:250]}')
    return p.stdout


def control_zapret(action):
    if action not in {'start','stop','restart'}:raise ValueError('Некорректная команда службы Zapret')
    if action in {'start','restart'}:run(['systemctl','reset-failed','zapret.service'])
    run(['systemctl',action,'zapret.service'])


def atomic(path,text):
    with WRITE_LOCK:_atomic(path,text)

def _atomic(path, text):
    tmp = path.with_suffix(path.suffix + '.new')
    mode = (path.stat().st_mode & 0o777) if path.exists() else 0o600
    with tmp.open('w') as stream:
        stream.write(text); stream.flush(); os.fsync(stream.fileno())
    tmp.chmod(mode); tmp.replace(path)
    fd=os.open(path.parent,os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)


def probe(url, interface=None, proxy=None):
    args = ['curl', '--noproxy', '' if proxy else '*', '--silent', '--show-error', '--max-time', '8', '--connect-timeout', '5',
            '--output', '/dev/null', '--write-out', '%{http_code} %{time_total}']
    if interface: args += ['--interface', interface]
    if proxy:args += ['--proxy',proxy]
    try:p = subprocess.run(args + [url], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):return {'url':url,'ok':False,'reachable':False,'code':0,'ms':None}
    parts = p.stdout.split()
    code = int(parts[0]) if parts and parts[0].isdigit() else 0
    # 403/429 prove TLS connectivity but do not prove a usable service.
    return {'url': url, 'ok': p.returncode == 0 and (200 <= code < 400 or (code == 404 and url == 'https://cdn.discordapp.com/')),
            'reachable': p.returncode == 0 and code > 0, 'code': code,
            'ms': round(float(parts[1]) * 1000) if len(parts) == 2 else None}


def ping_vpn_server(profile,interface=None):
    """Send one bounded ICMP echo to a saved profile's VPN server."""
    kind=profile.get('kind')
    if kind=='wireguard':
        endpoint=profile.get('endpoint')
        peers=endpoint.get('peers',[]) if isinstance(endpoint,dict) else []
        host=peers[0].get('address') if peers and isinstance(peers[0],dict) else None
    elif kind=='openvpn':
        host=None
        for line in profile.get('config','').splitlines():
            try:parts=shlex.split(line)
            except ValueError:continue
            if len(parts)>=2 and parts[0].lstrip('-')=='remote':
                host=parts[1];break
    else:
        outbound=profile.get('outbound')
        host=outbound.get('server') if isinstance(outbound,dict) else None
    if isinstance(host,str) and host.startswith('[') and host.endswith(']'):
        host=host[1:-1]
    if not isinstance(host,str) or not host or len(host)>253 or any(ord(character)<33 or ord(character)==127 for character in host) or any(character in host for character in '/\\@?#[]'):
        raise ValueError('В профиле не найден корректный адрес VPN-сервера.')
    try:
        command=['ping','-n','-c','1','-W','2']
        if interface:command.extend(['-I',interface])
        command.extend(['--',host])
        result=subprocess.run(command,capture_output=True,text=True,timeout=4,env={**os.environ,'LC_ALL':'C'})
    except subprocess.TimeoutExpired:
        return {'ok':False,'ms':None,'detail':'Истёк таймаут ICMP-пинга.'}
    except OSError:
        return {'ok':False,'ms':None,'detail':'Не удалось запустить ping. Проверь наличие iputils.'}
    output=result.stdout or ''
    match=re.search(r'time([=<])\s*(\d+(?:\.\d+)?)\s*ms',output)
    if result.returncode==0:
        measured=float(match.group(2)) if match else None
        under_1ms=bool(match and ((match.group(1)=='<' and measured<=1) or (match.group(1)=='=' and measured<1)))
        return {'ok':True,'ms':round(measured,1) if measured is not None else None,'under_1ms':under_1ms,'detail':'ICMP-ответ получен.'}
    return {'ok':False,'ms':None,'detail':'Нет ICMP-ответа. Сервер может блокировать ping.'}


class Hub(StrategyEngine):
    def __init__(self):
        DATA.mkdir(mode=0o700, exist_ok=True)
        self.lock = threading.Lock(); self.busy = ''; self.processes = []
        self.cancel=threading.Event(); self.shutdown=threading.Event()
        self.config_path=Path('/opt/zapret/config')
        self.state = {'auto': True, 'auto_strategy': True, 'mode': 'zapret', 'strategy': strategies()[0]['id'], 'profiles': [],
                      'rules': [], 'default_route': 'vpn', 'results': {}, 'history': [], 'ratings': {}, 'next_check': time.time()+3600,
                      'favorites': [], 'favorite_services': [], 'notifications': True, 'simple_mode': True,
                      'last_manual_check_at': 0,
                      'undo_snapshot': None, 'undo_strategy': None, 'undo_comparison': None,
                      'services': [x['id'] for x in catalog() if x['monitor']]}
        if (DATA/'state.json').exists(): self.state.update(json.loads((DATA/'state.json').read_text()))
        if (DATA/'transaction.json').exists():
            tx=json.loads((DATA/'transaction.json').read_text()); self.restore_config(tx['config'])
            self.state['strategy']=tx['strategy']; self.state['scan']={'running':False}
            if tx.get('consume_undo'):
                self.state['undo_snapshot']=None;self.state['undo_strategy']=None;self.state['undo_comparison']=None
            self.save(); self.clear_transaction(); self.log('Восстановлен предыдущий откат' if tx.get('consume_undo') else 'Восстановлена стратегия после прерванного подбора')
        if (DATA/'trial-backup').exists():
            atomic(Path('/opt/zapret/config'), (DATA/'trial-backup').read_text())
            control_zapret('restart'); (DATA/'trial-backup').unlink()
            self.log('Восстановлена конфигурация после прерванной проверки')
        if self.state.get('scan',{}).get('running'):
            self.state['scan']['running']=False
        if self.state['mode'] == 'vpn':
            self.state['mode'] = 'off'; self.log('VPN остановлен после перезапуска Hub. Подключи профиль заново.')
        try:
            control_zapret('start' if self.state['mode'] == 'zapret' else 'stop')
        except Exception as e:
            self.log('Не удалось восстановить состояние службы Zapret: '+str(e)[:160])
        self.save()

    def save(self):
        atomic(DATA/'state.json', json.dumps(self.state, ensure_ascii=False))
        keep = self.state.get('undo_snapshot')
        for snapshot in DATA.glob('undo-*.config'):
            if snapshot.name != keep:
                snapshot.unlink(missing_ok=True)

    def log(self, message, comparison=None):
        entry = {'time': time.time(), 'message': message}
        if comparison: entry['comparison'] = comparison
        self.state['history'] = ([entry] + self.state['history'])[:200]; self.save()

    def save_undo(self, config, strategy):
        name = 'undo-' + uuid.uuid4().hex + '.config'
        atomic(DATA/name, config)
        self.state['undo_snapshot'] = name
        self.state['undo_strategy'] = strategy

    def undo_last_strategy(self):
        if self.state.get('mode') != 'zapret' or not self.zapret_running():
            raise RuntimeError('Для отката включи службу Zapret.')
        name = self.state.get('undo_snapshot')
        previous = self.state.get('undo_strategy')
        if not name or Path(name).name != name or not name.startswith('undo-') or not previous:
            raise RuntimeError('Нет сохранённой предыдущей стратегии.')
        snapshot = DATA/name
        if not snapshot.is_file():
            raise RuntimeError('Файл предыдущей конфигурации не найден. Проверь установку.')
        current = self.config_path.read_text()
        current_strategy = self.state.get('strategy')
        self.write_transaction({'config': current, 'strategy': current_strategy})
        target_config = snapshot.read_text()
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
        strategy_name = next((x['name'] for x in strategies() if x['id'] == previous), previous)
        self.log('Возвращена предыдущая стратегия: ' + strategy_name, comparison=reversed_comparison)

    def interface(self):
        routes = json.loads(run(['ip', '-j', 'route', 'show', 'default']))
        for r in sorted(routes, key=lambda x:x.get('metric', 0)):
            dev = r.get('dev', '')
            if (Path('/sys/class/net')/dev/'device').exists(): return dev
        raise RuntimeError('Не найден физический интерфейс. Проверка не будет идти через сторонний VPN.')

    def status(self):
        snapshot=json.loads((DATA/'state.json').read_text())
        public = {k:v for k,v in snapshot.items() if k not in {'profiles','undo_snapshot'}}
        public['profiles'] = [{k:p[k] for k in ('id','name','kind')} for p in snapshot['profiles']]
        public['api_version']=API_VERSION
        undo_snapshot = snapshot.get('undo_snapshot')
        public['undo_available'] = bool(undo_snapshot and (DATA/undo_snapshot).is_file())
        public.update(busy=self.busy, installed=True, catalog=[{k:v for k,v in c.items() if k != 'domains'} | {'domain_count':len(c['domains'])} for c in catalog()], strategies=strategies())
        public['zapret_active'] = subprocess.run(['systemctl','is-active','--quiet','zapret.service'],timeout=5).returncode == 0
        public['external_vpn'] = Path('/sys/class/net/happ-xray').exists()
        return public

    def diagnose(self):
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
                info=path.stat()
                return path.is_file() and (not nonempty or info.st_size > 0)
            except OSError:
                return False
        config_ok=file_status(config,True);hostlist_ok=file_status(hostlist)
        checks = [
            {'id':'hub', 'label':'Служба Zhub отвечает', 'ok':hub_unit_active, 'detail':f'API {API_VERSION} доступен.'},
            {'id':'zapret_unit', 'label':'Служба Zapret установлена', 'ok':zapret_loaded[0] == 0 and zapret_loaded[1] == 'loaded',
             'detail':zapret_loaded[1] or 'Systemd не нашёл zapret.service.'},
            {'id':'zapret_enabled', 'label':'Автозапуск Zapret включён', 'ok':zapret_enabled[1] in {'enabled','static','indirect','generated','transient'},
             'detail':zapret_enabled[1] or 'Systemd не сообщил состояние автозапуска.'},
            {'id':'zapret_active', 'label':'Zapret сейчас работает', 'ok':zapret_active[1] == 'active',
             'detail':zapret_active[1] or 'Служба Zapret не запущена.'},
            {'id':'config', 'label':'Конфигурация найдена', 'ok':config_ok,
             'detail':'Файл конфигурации найден.' if config_ok else 'Нет /opt/zapret/config или файл пуст.'},
            {'id':'hostlist', 'label':'Список сервисов найден', 'ok':hostlist_ok,
             'detail':'Список доменов найден.' if hostlist_ok else 'Нет пользовательского hostlist-файла.'},
        ]
        return {'api_version':API_VERSION, 'checks':checks, 'ok':all(item['ok'] for item in checks)}

    def update_hosts(self):
        target=Path('/opt/zapret/ipset/zapret-hosts-user.txt')
        backup=DATA/'original/ipset/zapret-hosts-user.txt'
        original=backup.read_text() if backup.exists() else target.read_text()
        selected=set(self.state['services']) | {'github','reddit','google'}
        additions=sorted({h for c in catalog() if c['id'] in selected for h in c['domains']})
        before=target.read_text()
        try:
            atomic(target,original.rstrip()+'\n# Zapret Hub additional domains\n'+'\n'.join(additions)+'\n')
            if self.state['mode']=='zapret':control_zapret('restart')
        except Exception:
            atomic(target,before)
            if self.state['mode']=='zapret':control_zapret('restart')
            raise

    def check(self, only=None):
        monitored = set(self.state['services'])
        if only is not None and (not isinstance(only,list) or any(not isinstance(item,str) for item in only)):
            raise ValueError('Список сервисов для проверки некорректен.')
        selected = monitored if only is None else set(only)
        if not selected <= monitored: raise ValueError('Перепроверять можно только выбранные для мониторинга сервисы.')
        if not selected:return self.state.get('results',{})
        interface = self.interface()
        services = [s for s in catalog() if s['id'] in selected]
        jobs=[(s['id'],u) for s in services for u in s['checks']]
        if 'youtube' in selected:jobs.append(('youtube','__youtube_video_probe__'))
        results={s['id']:[] for s in services}
        def one(job):
            if job[1]=='__youtube_video_probe__':
                proxy='socks5h://127.0.0.1:19876' if self.state.get('mode')=='vpn' else None
                return job[0],probe_youtube_video(interface,proxy)
            return job[0],probe(job[1],interface)
        with concurrent.futures.ThreadPoolExecutor(12) as pool:
            for key,point in pool.map(one,jobs):results[key].append(point)
        combined = dict(self.state.get('results', {})); combined.update(results)
        self.state['results'] = combined; self.state['checked_at'] = time.time(); self.save()
        return combined

    def check_failed(self):
        existing = self.state.get('results', {})
        failed = [service for service in self.state.get('services', [])
                  if existing.get(service) and not all(point.get('ok', False) for point in existing[service])]
        return self.check(failed) if failed else existing

    healthy=staticmethod(healthy)
    def strategy_items(self):return strategies()
    def zapret_running(self):
        return subprocess.run(['systemctl','is-active','--quiet','zapret.service'],timeout=5).returncode==0
    def control_available(self):
        return any(probe(u,self.interface())['ok'] for u in ['https://ya.ru/', 'https://www.wikipedia.org/'])
    def write_transaction(self,tx):atomic(DATA/'transaction.json',json.dumps(tx))
    def clear_transaction(self):(DATA/'transaction.json').unlink(missing_ok=True)
    def restore_config(self,text):
        atomic(self.config_path,text);control_zapret('restart');run(['systemctl','is-active','--quiet','zapret.service'])
    def apply_strategy(self,item):
        text=prepare_strategy(Path(item['path']).read_text(),self.config_path.read_text())
        self.restore_config(text)

    def stop_vpn(self):
        for p in reversed(self.processes):
            if p.poll() is None:
                p.terminate()
                try: p.wait(timeout=8)
                except subprocess.TimeoutExpired: p.kill(); p.wait()
        self.processes=[]
        for family in ['-4','-6']:
            subprocess.run(['ip',family,'rule','del','fwmark','51988','table','51988'],capture_output=True)
            subprocess.run(['ip',family,'route','flush','table','51988'],capture_output=True)

    def start_vpn(self, profile):
        if Path('/sys/class/net/happ-xray').exists(): raise RuntimeError('Отключи сторонний VPN перед включением VPN в Hub.')
        interface = self.interface()
        config = singbox_config(profile,self.state['rules'],interface,self.state.get('default_route','vpn'))
        atomic(DATA/'sing-box.json',json.dumps(config))
        run(['sing-box','check','-c',str(DATA/'sing-box.json')])
        old = self.state['mode']
        try:
            control_zapret('stop'); self.stop_vpn()
            if profile['kind'] == 'openvpn':
                atomic(DATA/'openvpn.conf',profile['config'])
                log = open(DATA/'openvpn.log','w')
                p = subprocess.Popen(['openvpn','--config',str(DATA/'openvpn.conf'),'--dev','zh-ovpn','--dev-type','tun',
                                      '--route-nopull','--script-security','1','--auth-nocache'],stdout=log,stderr=log);log.close();self.processes.append(p)
                for _ in range(60):
                    if p.poll() is not None: raise RuntimeError('OpenVPN завершился. Проверь конфиг и сертификаты.')
                    if Path('/sys/class/net/zh-ovpn').exists():
                        addresses = json.loads(run(['ip','-j','address','show','dev','zh-ovpn']))
                        if addresses and addresses[0]['addr_info']: break
                    time.sleep(.5)
                else: raise RuntimeError('OpenVPN не поднял интерфейс за 30 секунд')
                run(['ip','route','replace','default','dev','zh-ovpn','table','51988'])
                run(['ip','rule','add','priority','5190','fwmark','51988','table','51988'])
            log=open(DATA/'sing-box.log','w')
            p=subprocess.Popen(['sing-box','run','-c',str(DATA/'sing-box.json')],stdout=log,stderr=log);log.close();self.processes.append(p)
            time.sleep(2)
            if p.poll() is not None: raise RuntimeError('sing-box завершился. Подробности в /var/lib/zapret-hub/sing-box.log')
            if not any(probe(u,proxy='socks5h://127.0.0.1:19876')['ok'] for u in ['https://www.google.com/generate_204','https://www.cloudflare.com/']):
                raise RuntimeError('VPN не прошёл проверку HTTPS')
            self.state.update(mode='vpn',active_profile=profile['id']); self.log('VPN подключён: '+profile['name'])
        except Exception:
            self.stop_vpn()
            if old == 'zapret': control_zapret('start')
            self.state['mode'] = old if old != 'vpn' else 'off'; self.save(); raise

    def action(self, request):
        op=request['op']
        import_summary=None
        if op == 'status': return self.status()
        if op == 'diagnose': return self.diagnose()
        if op == 'cancel':
            self.cancel.set(); return self.status()
        if not self.lock.acquire(False): raise RuntimeError('Уже выполняется операция: '+self.busy)
        self.busy=op
        try:
            if op == 'check':
                self.check(request.get('services'))
                self.state['last_manual_check_at']=self.state.get('checked_at',0)
            elif op == 'check_failed':
                self.check_failed()
                self.state['last_manual_check_at']=self.state.get('checked_at',0)
            elif op == 'failover': self.failover(request.get('id'),bool(request.get('force',False)))
            elif op == 'ping_vpn':
                profile_id=request.get('id')
                profile=next((item for item in self.state.get('profiles',[]) if item.get('id')==profile_id),None)
                if profile is None:raise ValueError('VPN-профиль не найден.')
                ping=ping_vpn_server(profile,self.interface())|{'checked_at':time.time()}
                self.state.setdefault('vpn_pings',{})[profile_id]=ping
            elif op == 'undo_strategy': self.undo_last_strategy()
            elif op == 'backup_export':
                encrypted=encrypt_backup(snapshot_settings(self.state),request.get('passphrase'))
                return {'encrypted':base64.b64encode(encrypted).decode('ascii')}
            elif op == 'backup_import':
                if self.state.get('mode')=='vpn':raise RuntimeError('Сначала отключи VPN в Hub.')
                encoded=request.get('encrypted')
                if not isinstance(encoded,str) or len(encoded)>1_500_000:raise ValueError('Размер резервной копии некорректен.')
                try:blob=base64.b64decode(encoded,validate=True)
                except (ValueError,base64.binascii.Error) as error:raise ValueError('Файл резервной копии повреждён.') from error
                payload=decrypt_backup(blob,request.get('passphrase'));imported=validate_backup_payload(payload)
                previous=copy.deepcopy(self.state);services_changed=set(imported['services'])!=set(self.state.get('services',[]))
                self.state.update(imported)
                try:
                    if services_changed:self.update_hosts()
                    self.save()
                except Exception:
                    self.state=previous
                    if services_changed:
                        try:self.update_hosts()
                        except Exception as rollback_error:self.log('Не удалось вернуть hostlist после импорта настроек: '+str(rollback_error)[:160])
                    self.save();raise
                self.log('Импортированы настройки и VPN-профили')
                return self.status()
            elif op == 'preferences':
                favorites=request.get('favorites',[])
                valid={item['id'] for item in strategies()}
                simple_mode=request.get('simple_mode',self.state.get('simple_mode',True))
                if not isinstance(favorites,list) or any(not isinstance(item,str) for item in favorites) or not set(favorites)<=valid: raise ValueError('Список избранных стратегий некорректен.')
                if not isinstance(simple_mode,bool):raise ValueError('Режим интерфейса должен быть логическим значением.')
                self.state['favorites']=list(dict.fromkeys(favorites))
                self.state['simple_mode']=simple_mode
            elif op == 'mode':
                mode=request['mode']
                if mode not in {'zapret','off'}: raise ValueError('Некорректный режим')
                previous_mode=self.state['mode']
                self.stop_vpn()
                try:
                    control_zapret('start' if mode=='zapret' else 'stop')
                except Exception:
                    # If VPN teardown completed, only report it gone; for other
                    # failures retain the previous mode because its services may
                    # still be running.
                    self.state['mode']='off' if previous_mode=='vpn' else previous_mode
                    self.save()
                    raise
                self.state['mode']=mode
            elif op == 'import':
                profiles,rejected=import_profiles_report(request['text'],request.get('name','VPN'))
                if not profiles:
                    if rejected:raise rejected[0][1]
                    raise ValueError('В подписке нет поддерживаемых VPN-профилей.')
                if len(self.state['profiles'])+len(profiles)>MAX_PROFILES:
                    raise ValueError(f'В Zhub можно хранить не больше {MAX_PROFILES} VPN-профилей. Удали старые профили и повтори импорт.')
                self.state['profiles'].extend(profiles)
                import_summary={'accepted':len(profiles),'skipped':len(rejected)}
                self.log(f"Импортировано VPN: {len(profiles)}; пропущено: {len(rejected)}")
            elif op == 'vpn': self.start_vpn(next(p for p in self.state['profiles'] if p['id']==request['id']))
            elif op == 'delete_vpn':
                if self.state['mode']=='vpn' and self.state.get('active_profile')==request['id']:raise RuntimeError('Сначала отключи профиль')
                self.state['profiles']=[p for p in self.state['profiles'] if p['id']!=request['id']]
                self.state.get('vpn_pings',{}).pop(request['id'],None)
            elif op == 'settings':
                services=request.get('services');favorite_services=request.get('favorite_services',self.state.get('favorite_services',[]));valid={s['id'] for s in catalog()}
                notifications=request.get('notifications',self.state.get('notifications',True))
                auto=request.get('auto',self.state.get('auto',True));auto_strategy=request.get('auto_strategy',self.state.get('auto_strategy',True))
                if not isinstance(services,list) or not services or any(not isinstance(item,str) for item in services) or not set(services)<=valid:raise ValueError('Выбери хотя бы один сервис')
                if not isinstance(favorite_services,list) or any(not isinstance(item,str) for item in favorite_services) or not set(favorite_services)<=valid:raise ValueError('Список избранных сервисов некорректен.')
                if not set(favorite_services)<=set(services):raise ValueError('Избранные сервисы должны входить в мониторинг.')
                if not isinstance(notifications,bool):raise ValueError('Настройка уведомлений должна быть логическим значением.')
                if not isinstance(auto,bool) or not isinstance(auto_strategy,bool):raise ValueError('Настройки автопроверки и выбора стратегии должны быть логическими значениями.')
                previous_services=self.state['services'];previous_auto=self.state['auto'];previous_auto_strategy=self.state.get('auto_strategy',True)
                previous_favorites=self.state.get('favorite_services',[]);previous_notifications=self.state.get('notifications',True)
                self.state['services']=services;self.state['auto']=auto;self.state['auto_strategy']=auto_strategy
                self.state['favorite_services']=list(dict.fromkeys(favorite_services));self.state['notifications']=notifications
                try:
                    if set(services)!=set(previous_services):self.update_hosts()
                except Exception:
                    self.state['services']=previous_services;self.state['auto']=previous_auto;self.state['auto_strategy']=previous_auto_strategy
                    self.state['favorite_services']=previous_favorites;self.state['notifications']=previous_notifications
                    self.save();raise
            elif op == 'rules':
                rules=request['rules']
                if len(rules)>200 or any(r['route'] not in {'vpn','direct'} or not isinstance(r['process'],str) or not 1<=len(r['process'])<=512 for r in rules):raise ValueError('Некорректные правила')
                default_route=request.get('default_route','vpn')
                if default_route not in {'vpn','direct'}:raise ValueError('Некорректный маршрут по умолчанию')
                old_rules=self.state['rules'];old_default=self.state.get('default_route','vpn')
                active_profile=next((p for p in self.state['profiles'] if p['id']==self.state.get('active_profile')),None)
                self.state['rules']=rules;self.state['default_route']=default_route
                try:
                    if self.state['mode']=='vpn':self.start_vpn(next(p for p in self.state['profiles'] if p['id']==self.state['active_profile']))
                except Exception:
                    self.state['rules']=old_rules;self.state['default_route']=old_default
                    if active_profile:
                        try:self.start_vpn(active_profile)
                        except Exception as rollback_error:
                            self.state['mode']='off'
                            self.log('Не удалось восстановить VPN после отката правил: '+str(rollback_error)[:180])
                    self.save();raise
            else: raise ValueError('Неизвестная операция')
            self.save()
            result=self.status()
            if import_summary is not None:result['import_summary']=import_summary
            return result
        finally:self.busy='';self.lock.release()

    def tick(self,now=None):
        now=time.time() if now is None else now
        if self.lock.locked():return
        if now>=self.state['next_check'] and self.state['auto'] and self.state['mode']=='zapret':
            operation='failover' if self.state.get('auto_strategy',True) else 'check'
            try:self.action({'op':operation})
            except Exception as e:self.log('Автопроверка: '+str(e)[:250])
            finally:
                self.state['next_check']=now+3600*max(1,int((time.time()-now)//3600)+1);self.save()
        if self.state['mode']=='vpn' and self.processes and any(p.poll() is not None for p in self.processes):
            if self.lock.acquire(False):
                try:
                    self.stop_vpn();self.state['mode']='off';self.log('VPN-процесс завершился. Туннель остановлен.')
                finally:self.lock.release()

    def monitor(self):
        while not self.shutdown.wait(10):
            try:self.tick()
            except Exception as e:
                try:self.log('Ошибка мониторинга: '+str(e)[:200])
                except Exception:pass


def main():
    os.umask(0o077)
    hub=Hub()
    owner=int(Path('/etc/zapret-hub-owner').read_text())
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            _,uid,_=struct.unpack('3i',self.request.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            if uid not in {0,owner}:return
            self.request.settimeout(7200)
            try:
                line=self.rfile.readline(2_000_001)
                if len(line)>2_000_000:raise ValueError('Запрос слишком большой')
                reply={'ok':True,'data':hub.action(json.loads(line))}
            except Exception as e:reply={'ok':False,'error':str(e)[:400]}
            self.wfile.write(json.dumps(reply,ensure_ascii=False).encode()+b'\n')
    class Server(socketserver.ThreadingUnixStreamServer):daemon_threads=True
    Path(SOCKET).unlink(missing_ok=True)
    with Server(SOCKET,Handler) as server:
        os.chown(SOCKET,owner,-1);os.chmod(SOCKET,0o600)
        threading.Thread(target=hub.monitor,daemon=True).start();server.serve_forever()

if __name__=='__main__':main()
