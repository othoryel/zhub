"""Bounded YouTube video-CDN probe that never stores signed media URLs."""
import subprocess
import time
from urllib.parse import urlsplit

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


def probe_youtube_video(interface,proxy=None):
    started=time.monotonic();point={'url':'YouTube video CDN','ok':False,'reachable':False,'code':0,'ms':None,'bytes':0}
    try:
        url=extract_video_url(proxy);config=_curl_config_url(url)
        args=['curl','--noproxy','' if proxy else '*','--silent','--show-error','--max-time','10','--connect-timeout','5',
                               '--user-agent','Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
                               '--referer','https://www.youtube.com/',
                               '--max-filesize',str(RANGE_BYTES),'--range',f'0-{RANGE_BYTES-1}','--output','/dev/null',
                               '--write-out','%{http_code} %{time_total} %{size_download}']
        if proxy:args.extend(['--proxy',proxy])
        else:args.extend(['--interface',interface])
        args.extend(['--config','-'])
        result=subprocess.run(args,input=config,capture_output=True,text=True,timeout=12)
        parts=result.stdout.split();code=int(parts[0]) if parts and parts[0].isdigit() else 0
        elapsed=float(parts[1]) if len(parts)>1 else None;size=int(float(parts[2])) if len(parts)>2 else 0
        point.update(code=code,reachable=result.returncode==0 and code>0,ms=round(elapsed*1000) if elapsed is not None else None,bytes=size)
        point['ok']=result.returncode==0 and code in {200,206} and size>=65536
        return point
    except Exception:
        point['ms']=round((time.monotonic()-started)*1000)
        point['error']='Не удалось проверить загрузку видеопотока YouTube'
        return point
