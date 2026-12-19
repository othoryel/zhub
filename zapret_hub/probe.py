"""Cross-platform HTTP/TLS probe with failure classification and smart retries."""
import concurrent.futures
import ipaddress
import os
import subprocess
import time
from urllib.parse import urlsplit

from .platform_compat import devnull, find_curl

PROBE_REASONS = (
    'ok',
    'dns_error',
    'tcp_reset',
    'tls_dpi',
    'timeout',
    'isp_redirect',
    'http_denied',
    'http_error',
    'connect_error',
    'curl_missing',
    'throttled',
    'ytdlp_missing',
    'unknown',
)

DEFAULT_CONTROL_URLS = (
    'https://ya.ru/',
    'https://www.wikipedia.org/',
    'https://www.cloudflare.com/cdn-cgi/trace',
)

_ISP_BLOCK_MARKERS = (
    'warning.rt.ru',
    'zapret-info',
    'eais',
    'blocked',
    'rkn',
    'block.',
    'lawfilter',
)

_RETRYABLE_FAST_REASONS = frozenset({'dns_error', 'connect_error', 'tcp_reset', 'tls_dpi'})
_TLS_CURL_CODES = frozenset({35, 51, 58, 59, 60, 66, 77, 80, 83, 90, 91})
_CGNAT_NET = ipaddress.ip_network('100.64.0.0/10')
_MULTI_LABEL_SLDS = frozenset({'co', 'com', 'org', 'net', 'gov', 'ac', 'edu'})


def _registered_domain(host: str) -> str:
    clean = host.lower().rstrip('.')
    try:
        return str(ipaddress.ip_address(clean))
    except ValueError:
        pass
    labels = clean.split('.')
    if len(labels) <= 2:
        return clean
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _MULTI_LABEL_SLDS:
        return '.'.join(labels[-3:])
    return '.'.join(labels[-2:])


def classify_isp_redirect(http_code: int, redirect_url: str | None, target_url: str) -> bool:
    if http_code not in {301, 302, 303, 307, 308} or not redirect_url:
        return False
    target = urlsplit(target_url)
    redir = urlsplit(redirect_url.strip())
    if not redir.scheme and not redir.netloc:
        return False
    r_scheme = redir.scheme.lower()
    if r_scheme and r_scheme not in {'http', 'https'}:
        return False
    t_host = (target.hostname or '').lower().rstrip('.')
    r_host = (redir.hostname or '').lower().rstrip('.')
    if not r_host:
        return False
    same_domain = r_host == t_host or _registered_domain(r_host) == _registered_domain(t_host)
    if same_domain:
        return False
    if target.scheme.lower() == 'https' and r_scheme == 'http':
        return True
    try:
        ip = ipaddress.ip_address(r_host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip in _CGNAT_NET:
            return True
    except ValueError:
        pass
    host_and_path = f'{r_host}{redir.path.lower()}'
    return any(marker in host_and_path for marker in _ISP_BLOCK_MARKERS)


def _parse_ms(raw: str) -> int | None:
    try:
        value = float(raw.replace(',', '.'))
    except (ValueError, AttributeError):
        return None
    if value < 0:
        return None
    return round(value * 1000)


def _classify_reason(returncode: int, code: int, stderr: str, redirect_url: str, target_url: str) -> str:
    if returncode == 0:
        if classify_isp_redirect(code, redirect_url, target_url):
            return 'isp_redirect'
        if 200 <= code < 400 or (code == 404 and target_url == 'https://cdn.discordapp.com/'):
            return 'ok'
        if code in {403, 429}:
            return 'http_denied'
        if code >= 400:
            return 'http_error'
        return 'unknown'

    err = (stderr or '').lower()
    if returncode == 6:
        return 'dns_error'
    if returncode == 28:
        return 'timeout'
    if returncode in _TLS_CURL_CODES:
        return 'tls_dpi'
    if returncode in {52, 56}:
        return 'tcp_reset'
    if returncode in {7, 55}:
        return 'tcp_reset' if 'reset' in err else 'connect_error'
    if 'connection reset' in err or 'recv failure' in err or 'empty reply' in err:
        return 'tcp_reset'
    if 'ssl' in err or 'tls' in err or 'handshake' in err or 'certificate' in err:
        return 'tls_dpi'
    if 'could not resolve' in err:
        return 'dns_error'
    if 'timed out' in err or 'timeout' in err:
        return 'timeout'
    if 'failed to connect' in err or "couldn't connect" in err:
        return 'connect_error'
    return 'unknown'


def _empty_result(url: str, reason: str) -> dict:
    return {
        'url': url,
        'ok': False,
        'reachable': False,
        'code': 0,
        'ms': None,
        'dns_ms': None,
        'connect_ms': None,
        'tls_ms': None,
        'ttfb_ms': None,
        'reason': reason,
        'redirect': '',
    }


def _probe_once(url: str, interface: str | None, proxy: str | None, timeout: int) -> dict:
    write_out = '%{http_code} %{time_total} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{redirect_url}'
    args = [
        find_curl(),
        '--noproxy', '' if proxy else '*',
        '--silent',
        '--show-error',
        '--max-time', str(timeout),
        '--connect-timeout', str(min(5, timeout)),
        '--output', devnull(),
        '--write-out', write_out,
    ]
    if interface:
        args.extend(['--interface', interface])
    if proxy:
        args.extend(['--proxy', proxy])
    args.append(url)
    env = {**os.environ, 'LC_ALL': 'C'}
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout + 2, env=env)
    except FileNotFoundError:
        return _empty_result(url, 'curl_missing')
    except subprocess.TimeoutExpired:
        return _empty_result(url, 'timeout')
    except OSError:
        return _empty_result(url, 'connect_error')

    parts = (proc.stdout or '').split(None, 6)
    code = int(parts[0]) if parts and parts[0].isdigit() else 0
    ms = _parse_ms(parts[1]) if len(parts) > 1 else None
    dns_ms = _parse_ms(parts[2]) if len(parts) > 2 else None
    connect_ms = _parse_ms(parts[3]) if len(parts) > 3 else None
    tls_ms = _parse_ms(parts[4]) if len(parts) > 4 else None
    ttfb_ms = _parse_ms(parts[5]) if len(parts) > 5 else None
    redirect = parts[6].strip() if len(parts) > 6 else ''
    reason = _classify_reason(proc.returncode, code, proc.stderr, redirect, url)
    ok = reason == 'ok'
    reachable = proc.returncode == 0 and code > 0 and reason != 'isp_redirect'
    return {
        'url': url,
        'ok': ok,
        'reachable': reachable,
        'code': code,
        'ms': ms,
        'dns_ms': dns_ms,
        'connect_ms': connect_ms,
        'tls_ms': tls_ms,
        'ttfb_ms': ttfb_ms,
        'reason': reason,
        'redirect': redirect,
    }


def probe(
    url: str,
    interface: str | None = None,
    proxy: str | None = None,
    *,
    retries: int = 0,
    timeout: int = 8,
) -> dict:
    started = time.monotonic()
    result = _probe_once(url, interface, proxy, timeout)
    elapsed = time.monotonic() - started
    if retries > 0 and not result['ok'] and result['reason'] in _RETRYABLE_FAST_REASONS and elapsed < 3.0:
        result = _probe_once(url, interface, proxy, timeout)
    return result


def probe_control_parallel(urls=None, interface: str | None = None, probe_fn=None) -> bool:
    targets = list(urls) if urls is not None else list(DEFAULT_CONTROL_URLS)
    if not targets:
        return False
    fn = probe_fn or probe
    pool = concurrent.futures.ThreadPoolExecutor(3)
    try:
        futures = [pool.submit(fn, target, interface) for target in targets]
        for future in concurrent.futures.as_completed(futures):
            try:
                res = future.result()
            except Exception:
                continue
            if isinstance(res, dict) and res.get('ok'):
                return True
        return False
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
