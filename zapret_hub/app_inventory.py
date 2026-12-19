"""Read desktop entries. Never execute Exec fields to discover applications."""
import configparser
import os
import re
import shlex
import shutil
from pathlib import Path


def executable(command):
    try:args=shlex.split(command)
    except ValueError:return None
    if not args:return None
    if any(x.startswith(('steam://rungameid','steam://run/','--app=')) for x in args):return None
    if Path(args[0]).name=='env':
        args=args[1:]
        while args and ('=' in args[0] or args[0]=='--'):args.pop(0)
    if not args or args[0].startswith('-'):return None
    if Path(args[0]).name in {'flatpak','snap','sh','bash','python','python3','electron','env'}:return None
    found=shutil.which(args[0])
    if not found:return None
    path=Path(found).resolve()
    if Path(args[0]).name=='steam':
        for candidate in [Path.home()/'.local/share/Steam/steamrt64/steam',Path.home()/'.steam/steam/ubuntu12_32/steam']:
            if candidate.is_file():return str(candidate.resolve())
    # Resolve simple shell wrappers via literal exec targets only; never run/eval a launcher.
    try:
        with path.open('rb') as stream:prefix=stream.read(8192)
        if prefix.startswith(b'#!'):
            for line in prefix.decode(errors='replace').splitlines():
                if not line.lstrip().startswith('exec '):continue
                words=shlex.split(line,comments=True)
                if words and words[0]=='exec' and len(words)>1:
                    candidate=words[1].strip('"').replace('${launcher_dir}',str(path.parent))
                    if '$' not in candidate and Path(candidate).is_absolute() and Path(candidate).is_file():
                        target=Path(candidate).resolve()
                        with target.open('rb') as stream:magic=stream.read(4)
                        if magic==b'\x7fELF' and not re.fullmatch(r'(python[0-9.]*|electron[0-9]*|node|java|bash|sh)',target.name):return str(target)
            return None
    except (OSError,ValueError):return None
    return str(path)


def installed_apps(roots=None):
    if roots is None:
        roots=[Path(os.environ.get('XDG_DATA_HOME',str(Path.home()/'.local/share')))/'applications']
        roots += [Path(x)/'applications' for x in os.environ.get('XDG_DATA_DIRS','/usr/local/share:/usr/share').split(':')]
        roots += [Path.home()/'.local/share/flatpak/exports/share/applications',Path('/var/lib/flatpak/exports/share/applications')]
    result=[];seen=set();paths=set()
    for root in roots:
        for path in sorted(Path(root).rglob('*.desktop')):
            ident=str(path.relative_to(root)).replace('/','-')
            if ident in seen:continue
            seen.add(ident)
            c=configparser.ConfigParser(interpolation=None,strict=False)
            try:
                c.read(path,encoding='utf-8');entry=c['Desktop Entry']
                if entry.get('Type')!='Application' or entry.get('Hidden','false').lower()=='true' or entry.get('NoDisplay','false').lower()=='true':continue
                if entry.get('Terminal','false').lower()=='true':continue
                process=executable(entry.get('Exec',''))
                if process and process in paths:continue
                if process:paths.add(process)
                targets=[process] if process else []
                if process and Path(process).name=='ChatGPT':
                    helper=Path(process).parent/'resources/codex'
                    if helper.is_file():targets.append(str(helper))
                if process and Path(process).name=='steam':
                    for helper in [Path.home()/'.local/share/Steam/ubuntu12_64/steamwebhelper',Path.home()/'.local/share/Steam/steamrt64/steamwebhelper']:
                        if helper.is_file():targets.append(str(helper.resolve()))
                result.append({'targets':sorted(set(targets)), 'id':ident,'name':entry.get('Name[ru]',entry.get('Name',path.stem)),
                               'icon':entry.get('Icon','application-x-executable'),'process':process,
                               'reason':'' if process else 'Общий launcher или sandbox: отдельный процесс не определён'})
            except (OSError,configparser.Error,KeyError):continue
    return sorted(result,key=lambda a:a['name'].casefold())
