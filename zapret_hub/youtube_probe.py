"""Bounded YouTube video-CDN probe that never stores signed media URLs."""
import os
import subprocess
import time
from urllib.parse import urlsplit
from .platform_compat import devnull, find_curl

VIDEO_ID='jNQXAC9IVRw'
RANGE_BYTES=262144
_cached_url=None
_cached_proxy=None
_cache_until=0.0


def extract_video_url(proxy=None):
    global _cached_url,_cached_proxy,_cache_until
    if proxy not in {None,'socks5h://127.0.0.1:19876'}:raise ValueError('Некорректный VPN-прокси')
    if _cached_url and _cached_proxy==proxy and time.monotonic()<_cache_until:return _cached_url
    args=['yt-dlp','--quiet','--no-warnings','--no-color','--no-cache-dir','--no-playlist',
          '--socket-timeout','4','--retries','0','--extractor-retries','0','--fragment-retries','0',
          '--format','best[height<=360][protocol^=https]/best[protocol^=https]','--get-url']
    if proxy:args.extend(['--proxy',proxy])
    args.append('https://www.youtube.com/watch?v='+VIDEO_ID)
    result=subprocess.run(args,capture_output=True,text=True,timeout=12)
    if result.returncode:raise ValueError('Тестовый видеопоток недоступен')
    url=next((line.strip() for line in result.stdout.splitlines() if line.startswith('https://') and '.googlevideo.com/' in line),'')
    parsed=urlsplit(url)
    if parsed.scheme!='https' or not parsed.hostname or not parsed.hostname.endswith('.googlevideo.com') or '\r' in url or '\n' in url:
        raise ValueError('Сервер видео не прошёл проверку адреса')
    _cached_url=url;_cached_proxy=proxy;_cache_until=time.monotonic()+900
    return url


def _curl_config_url(url):
    parsed=urlsplit(url)
    if parsed.scheme!='https' or not parsed.hostname or not parsed.hostname.endswith('.googlevideo.com') or '\r' in url or '\n' in url:
        raise ValueError('Сервер видео не прошёл проверку адреса')
    return 'url = "'+url.replace('\\','\\\\').replace('"','\\"')+'"\n'


def _classify_video_reason(returncode, code):
    if returncode == 28:
        return 'timeout'
    if returncode == 6:
        return 'dns_error'
    if returncode in {35, 51, 58, 59, 60, 66, 77, 80, 83, 90, 91}:
        return 'tls_dpi'
    if returncode in {52, 56}:
        return 'tcp_reset'
    if returncode == 7:
        return 'connect_error'
    if returncode == 0 and code in {403, 429}:
        return 'http_denied'
    if returncode == 0 and code >= 400:
        return 'http_error'
    return 'unknown'


def probe_youtube_video(interface, proxy=None):
    started = time.monotonic()
    point = {
        'url': 'YouTube video CDN',
        'ok': False,
        'reachable': False,
        'code': 0,
        'ms': None,
        'bytes': 0,
        'speed_kbps': None,
        'reason': 'unknown',
    }
    try:
        url = extract_video_url(proxy)
        config = _curl_config_url(url)
        args = [
            find_curl(),
            '--noproxy', '' if proxy else '*',
            '--silent', '--show-error', '--max-time', '10', '--connect-timeout', '5',
            '--user-agent', 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
            '--referer', 'https://www.youtube.com/',
            '--max-filesize', str(RANGE_BYTES),
            '--range', f'0-{RANGE_BYTES-1}',
            '--output', devnull(),
            '--write-out', '%{http_code} %{time_total} %{size_download} %{time_starttransfer}',
        ]
        if proxy:
            args.extend(['--proxy', proxy])
        elif interface:
            args.extend(['--interface', interface])
        args.extend(['--config', '-'])
        env = {**os.environ, 'LC_ALL': 'C'}
        try:
            result = subprocess.run(args, input=config, capture_output=True, text=True, timeout=12, env=env)
        except FileNotFoundError:
            point['ms'] = round((time.monotonic() - started) * 1000)
            point['reason'] = 'curl_missing'
            point['error'] = 'Не найден curl для проверки видеопотока YouTube'
            return point
        parts = (result.stdout or '').split()
        code = int(parts[0]) if parts and parts[0].isdigit() else 0
        elapsed = float(parts[1].replace(',', '.')) if len(parts) > 1 else None
        size = int(float(parts[2].replace(',', '.'))) if len(parts) > 2 else 0
        ttfb = float(parts[3].replace(',', '.')) if len(parts) > 3 else None
        if elapsed is not None:
            transfer_s = max(0.05, elapsed - ttfb) if ttfb is not None else max(0.05, elapsed)
            speed_kbps = round((size / 1024.0) / transfer_s, 1) if size > 0 else 0.0
        else:
            transfer_s = None
            speed_kbps = None
        if result.returncode == 0 and code in {200, 206} and size >= 65536:
            if transfer_s is not None and transfer_s >= 1.5 and speed_kbps is not None and speed_kbps < 64.0:
                ok = False
                reason = 'throttled'
            else:
                ok = True
                reason = 'ok'
        else:
            ok = False
            reason = _classify_video_reason(result.returncode, code)
        point.update(
            code=code,
            reachable=result.returncode == 0 and code > 0,
            ms=round(elapsed * 1000) if elapsed is not None else None,
            bytes=size,
            speed_kbps=speed_kbps,
            ok=ok,
            reason=reason,
        )
        return point
    except FileNotFoundError:
        point['ms'] = round((time.monotonic() - started) * 1000)
        point['reason'] = 'ytdlp_missing'
        point['error'] = 'yt-dlp не найден для проверки видеопотока YouTube'
        return point
    except Exception:
        point['ms'] = round((time.monotonic() - started) * 1000)
        point['reason'] = 'unknown'
        point['error'] = 'Не удалось проверить загрузку видеопотока YouTube'
        return point
