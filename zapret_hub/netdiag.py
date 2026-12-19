"""Read-only snapshot of resolver configuration and kernel routes."""
import ipaddress
import json
import re
import subprocess
from pathlib import Path

from . import platform_compat

_CREATE_NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0) if platform_compat.IS_WINDOWS else 0
_REPORT_NOTE = (
    'Показывает системные DNS и выбранный ОС маршрут. Это снимок маршрутизации и он не доказывает '
    'отсутствие DNS-утечки. При VPN Zhub настраивает перехват DNS в sing-box.'
)
_WINDOWS_DIAG_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$dns = @()
foreach ($entry in (Get-DnsClientServerAddress -AddressFamily IPv4,IPv6)) {
  foreach ($addr in $entry.ServerAddresses) {
    $raw = ($addr -split '%', 2)[0]
    $parsed = $null
    if ([System.Net.IPAddress]::TryParse($raw, [ref]$parsed)) {
      $clean = $addr.Trim()
      if ($dns -notcontains $clean) { $dns += $clean }
    }
  }
}
$dns = $dns | Select-Object -First 8
$targets = @('1.1.1.1', '2606:4700:4700::1111') + $dns
$routes = @{}
foreach ($t in $targets) {
  if ($routes.ContainsKey($t)) { continue }
  $raw = ($t -split '%', 2)[0]
  $parsed = $null
  if (-not [System.Net.IPAddress]::TryParse($raw, [ref]$parsed)) {
    $routes[$t] = @{ ok = $false; detail = 'Invalid IP' }
    continue
  }
  $res = Find-NetRoute -RemoteIPAddress $raw -ErrorAction SilentlyContinue
  if ($res) {
    $route = $res | Where-Object { $_.NextHop -ne $null } | Select-Object -First 1
    $ipObj = $res | Where-Object { $_.IPAddress -ne $null } | Select-Object -First 1
    if ($route) {
      $routes[$t] = @{
        ok = $true
        device = [string]$route.InterfaceAlias
        gateway = [string]$route.NextHop
        source = if ($ipObj) { [string]$ipObj.IPAddress } else { $null }
        table = [string]$route.InterfaceIndex
      }
      continue
    }
  }
  $routes[$t] = @{ ok = $false; detail = 'Route not found' }
}
@{ dns = $dns; routes = $routes } | ConvertTo-Json -Depth 4 -Compress
""".strip()
_IP_TOKEN_RE = re.compile(r'([0-9A-Fa-f:.]+(?:%[A-Za-z0-9_.-]{1,15})?)')


def _validate_ip_with_scope(address):
    if not isinstance(address, str):
        return None
    raw, separator, scope = address.strip().partition('%')
    try:
        normalized = str(ipaddress.ip_address(raw))
    except ValueError:
        return None
    if separator:
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', scope):
            return None
        return f'{normalized}%{scope}'
    return normalized


def _sanitize_route(entry):
    if not isinstance(entry, dict) or not entry.get('ok'):
        detail = str(entry.get('detail') if isinstance(entry, dict) else 'Маршрут не найден')[:120]
        return {'ok': False, 'detail': detail or 'Маршрут не найден'}
    gateway = entry.get('gateway')
    if gateway:
        gw_valid = _validate_ip_with_scope(str(gateway))
        gateway = gw_valid if gw_valid and gw_valid not in {'0.0.0.0', '::'} else None
    else:
        gateway = None
    source = entry.get('source')
    source = _validate_ip_with_scope(str(source)) if source else None
    device = str(entry.get('device') or '—')[:64]
    table = entry.get('table')
    table = str(table)[:32] if table not in (None, '') else None
    return {'ok': True, 'device': device, 'gateway': gateway, 'source': source, 'table': table}


def _parse_windows_fallback_dns(ipconfig_text):
    servers = []
    in_dns_section = False
    for line in (ipconfig_text or '').splitlines():
        if not line.strip():
            in_dns_section = False
            continue
        if 'DNS' in line.upper() and ':' in line:
            _, _, rest = line.partition(':')
            in_dns_section = True
            for candidate in _IP_TOKEN_RE.findall(rest):
                valid = _validate_ip_with_scope(candidate)
                if valid and valid not in servers:
                    servers.append(valid)
            continue
        if in_dns_section and line[:1].isspace() and ':' not in line.split('.')[0]:
            stripped = line.strip()
            valid = _validate_ip_with_scope(stripped)
            if valid and valid not in servers:
                servers.append(valid)
        else:
            in_dns_section = False
    return servers[:8]


def _parse_windows_fallback_routes(route_print_text):
    v4_route = {'ok': False, 'detail': 'Маршрут не найден'}
    v6_route = {'ok': False, 'detail': 'Маршрут не найден'}
    for line in (route_print_text or '').splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == '0.0.0.0' and parts[1] == '0.0.0.0':
            gw = _validate_ip_with_scope(parts[2])
            src = _validate_ip_with_scope(parts[3])
            if gw or src:
                v4_route = {'ok': True, 'device': src or '—', 'gateway': gw, 'source': src, 'table': None}
                break
    for line in (route_print_text or '').splitlines():
        parts = line.split()
        if '::/0' in parts:
            idx = parts.index('::/0')
            gw_raw = parts[idx + 1] if idx + 1 < len(parts) else ''
            gw = _validate_ip_with_scope(gw_raw)
            if_idx = parts[0] if idx >= 1 and parts[0].isdigit() else None
            if gw or if_idx:
                v6_route = {'ok': True, 'device': f'ifIndex {if_idx}' if if_idx else '—', 'gateway': gw, 'source': None, 'table': if_idx}
                break
    return v4_route, v6_route


def _diagnose_network_windows(mode='off'):
    mode_value = mode if mode in {'zapret', 'vpn', 'off'} else 'unknown'
    try:
        proc = subprocess.run(
            ['powershell', '-NoProfile', '-NonInteractive', '-Command', _WINDOWS_DIAG_SCRIPT],
            capture_output=True,
            text=True,
            timeout=6,
            creationflags=_CREATE_NO_WINDOW,
            check=False,
        )
        if proc.returncode == 0 and (proc.stdout or '').strip():
            data = json.loads(proc.stdout)
            if isinstance(data, dict):
                raw_dns = data.get('dns') or []
                if isinstance(raw_dns, str):
                    raw_dns = [raw_dns]
                dns_list = []
                for item in raw_dns:
                    valid = _validate_ip_with_scope(str(item))
                    if valid and valid not in dns_list:
                        dns_list.append(valid)
                dns_list = dns_list[:8]
                raw_routes = data.get('routes') if isinstance(data.get('routes'), dict) else {}

                def lookup(target):
                    entry = raw_routes.get(target)
                    if entry is None:
                        entry = raw_routes.get(target.partition('%')[0])
                    return _sanitize_route(entry)

                return {
                    'mode': mode_value,
                    'internet_route': lookup('1.1.1.1'),
                    'ipv6_route': lookup('2606:4700:4700::1111'),
                    'dns_servers': [{'address': addr, 'route': lookup(addr)} for addr in dns_list],
                    'note': _REPORT_NOTE,
                }
    except (OSError, subprocess.TimeoutExpired, ValueError, json.JSONDecodeError):
        pass

    dns_text = ''
    route_text = ''
    try:
        ipcfg = subprocess.run(
            ['ipconfig', '/all'],
            capture_output=True,
            text=True,
            errors='replace',
            timeout=4,
            creationflags=_CREATE_NO_WINDOW,
            check=False,
        )
        if ipcfg.returncode == 0:
            dns_text = ipcfg.stdout or ''
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        rt = subprocess.run(
            ['route', 'print'],
            capture_output=True,
            text=True,
            errors='replace',
            timeout=4,
            creationflags=_CREATE_NO_WINDOW,
            check=False,
        )
        if rt.returncode == 0:
            route_text = rt.stdout or ''
    except (OSError, subprocess.TimeoutExpired):
        pass
    dns_list = _parse_windows_fallback_dns(dns_text)
    v4_route, v6_route = _parse_windows_fallback_routes(route_text)
    return {
        'mode': mode_value,
        'internet_route': v4_route,
        'ipv6_route': v6_route,
        'dns_servers': [
            {'address': addr, 'route': v6_route if ':' in addr else v4_route}
            for addr in dns_list
        ],
        'note': _REPORT_NOTE,
    }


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
        'note':_REPORT_NOTE
    }


def diagnose_network(mode='off',resolver_file='/etc/resolv.conf'):
    if platform_compat.IS_WINDOWS:
        return _diagnose_network_windows(mode)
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
