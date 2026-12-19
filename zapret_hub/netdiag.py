"""Read-only snapshot of resolver configuration and kernel routes."""
import ipaddress
import json
import re
import subprocess
from pathlib import Path


def parse_resolvers(text):
    result=[]
    for line in text.splitlines():
        fields=line.split('#',1)[0].split()
        if len(fields)<2 or fields[0]!='nameserver':continue
        address=fields[1]
        raw,separator,scope=address.partition('%')
        try:ipaddress.ip_address(raw)
        except ValueError:continue
        if separator and not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',scope):continue
        if address not in result:result.append(address)
    return result[:8]


def build_network_report(mode,resolv_conf_text,route_lookup):
    resolvers=parse_resolvers(resolv_conf_text)
    return {
        'mode':mode if mode in {'zapret','vpn','off'} else 'unknown',
        'internet_route':route_lookup('1.1.1.1'),
        'ipv6_route':route_lookup('2606:4700:4700::1111'),
        'dns_servers':[{'address':address,'route':route_lookup(address)} for address in resolvers],
        'note':'Показывает системные DNS и выбранный ОС маршрут. Это снимок маршрутизации и он не доказывает отсутствие DNS-утечки. При VPN Zhub настраивает перехват DNS в sing-box.'
    }


def diagnose_network(mode='off',resolver_file='/etc/resolv.conf'):
    try:resolver_text=Path(resolver_file).read_text(errors='replace')
    except OSError:resolver_text=''
    def route_lookup(address):
        raw,separator,scope=address.partition('%')
        try:
            target=str(ipaddress.ip_address(raw))
            args=['ip','-j','route','get',target]
            if separator:
                if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',scope):raise ValueError('Некорректная зона DNS')
                args.extend(['oif',scope])
            result=subprocess.run(args,capture_output=True,text=True,timeout=4)
            routes=json.loads(result.stdout) if result.returncode==0 else []
            if not routes:return {'ok':False,'detail':(result.stderr or 'Маршрут не найден').strip()[:120]}
            route=routes[0]
            return {'ok':True,'device':route.get('dev','—'),'gateway':route.get('gateway'),'source':route.get('prefsrc') or route.get('src'),'table':route.get('table')}
        except (OSError,subprocess.TimeoutExpired,ValueError,json.JSONDecodeError) as error:
            return {'ok':False,'detail':str(error)[:120]}
    return build_network_report(mode,resolver_text,route_lookup)
