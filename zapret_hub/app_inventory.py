"""Read desktop entries or Windows registry uninstall/App Paths. Never execute discovered binaries."""
import configparser
import os
import re
import shlex
import shutil
from pathlib import Path

from . import platform_compat

try:
    import winreg
except ImportError:  # pragma: no cover - POSIX
    winreg = None

_SKIP_EXE_PREFIXES = ('unins', 'uninstall', 'setup', 'update', 'updater', 'crash', 'helper', 'vc_redist')


def _clean_win_exe_path(raw):
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.startswith('"'):
        end = text.find('"', 1)
        if end > 1:
            text = text[1:end]
        else:
            text = text.strip('"')
    else:
        # Strip icon index like `,0` or `,-1` and trailing args after `.exe`.
        match = re.match(r'^(.+?\.exe)(?:\s|,|$)', text, re.IGNORECASE)
        if match:
            text = match.group(1)
        else:
            text = text.split(',', 1)[0].strip()
    text = os.path.expandvars(text).strip()
    if not text.lower().endswith('.exe'):
        return None
    if not platform_compat.is_abs_process_path(text):
        return None
    return text


def _pick_exe_from_install_location(install_loc, display_name):
    if not isinstance(install_loc, str) or not install_loc.strip():
        return None
    folder = Path(os.path.expandvars(install_loc.strip().strip('"')))
    try:
        if not folder.is_dir():
            return None
        candidates = []
        for entry in folder.iterdir():
            if entry.is_file() and entry.suffix.lower() == '.exe':
                low = entry.stem.lower()
                if low.startswith(_SKIP_EXE_PREFIXES):
                    continue
                candidates.append(entry)
    except OSError:
        return None
    if not candidates:
        return None
    normalized_name = re.sub(r'[^a-z0-9]+', '', (display_name or '').lower())
    for entry in candidates:
        if normalized_name and re.sub(r'[^a-z0-9]+', '', entry.stem.lower()) in normalized_name:
            return str(entry)
    if len(candidates) == 1:
        return str(candidates[0])
    return None


def _reg_query_value(reg, key, name):
    try:
        value, _ = reg.QueryValueEx(key, name)
        return value
    except OSError:
        return None


def _scan_windows_apps(reg=None):
    reg = winreg if reg is None else reg
    if reg is None:
        return []
    uninstall_roots = [
        (reg.HKEY_LOCAL_MACHINE, r'Software\Microsoft\Windows\CurrentVersion\Uninstall', 'hklm'),
        (reg.HKEY_LOCAL_MACHINE, r'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', 'hklm-wow64'),
        (reg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\Uninstall', 'hkcu'),
    ]
    app_paths_roots = [
        (reg.HKEY_LOCAL_MACHINE, r'Software\Microsoft\Windows\CurrentVersion\App Paths', 'apppath-hklm'),
        (reg.HKEY_CURRENT_USER, r'Software\Microsoft\Windows\CurrentVersion\App Paths', 'apppath-hkcu'),
    ]
    result = []
    seen_ids = set()
    seen_paths = set()

    for hive, subkey_path, prefix in uninstall_roots:
        try:
            root_key = reg.OpenKey(hive, subkey_path)
        except OSError:
            continue
        try:
            index = 0
            while True:
                try:
                    child_name = reg.EnumKey(root_key, index)
                except OSError:
                    break
                index += 1
                ident = f'{prefix}-{child_name}'
                if ident in seen_ids:
                    continue
                try:
                    child = reg.OpenKey(root_key, child_name)
                except OSError:
                    continue
                try:
                    name = _reg_query_value(reg, child, 'DisplayName')
                    if not isinstance(name, str) or not name.strip():
                        continue
                    sys_comp = _reg_query_value(reg, child, 'SystemComponent')
                    if sys_comp == 1:
                        continue
                    if _reg_query_value(reg, child, 'ParentKeyName'):
                        continue
                    release_type = str(_reg_query_value(reg, child, 'ReleaseType') or '').strip()
                    if release_type in {'Update', 'Hotfix', 'Security Update'}:
                        continue
                    display_icon = _reg_query_value(reg, child, 'DisplayIcon')
                    install_loc = _reg_query_value(reg, child, 'InstallLocation')
                    process = _clean_win_exe_path(display_icon)
                    if process and Path(process).name.lower().startswith(_SKIP_EXE_PREFIXES):
                        process = None
                    if not process:
                        process = _pick_exe_from_install_location(install_loc, name)
                    if process:
                        key_path = os.path.normcase(process)
                        if key_path in seen_paths:
                            continue
                        seen_paths.add(key_path)
                    seen_ids.add(ident)
                    icon = str(display_icon).split(',', 1)[0].strip().strip('"') if isinstance(display_icon, str) and display_icon.strip() else ''
                    result.append({
                        'id': ident,
                        'name': name.strip(),
                        'icon': icon or 'application-x-executable',
                        'process': process,
                        'targets': [process] if process else [],
                        'reason': '' if process else 'Исполняемый файл не найден в записи реестра',
                    })
                finally:
                    reg.CloseKey(child)
        finally:
            reg.CloseKey(root_key)

    for hive, subkey_path, prefix in app_paths_roots:
        try:
            root_key = reg.OpenKey(hive, subkey_path)
        except OSError:
            continue
        try:
            index = 0
            while True:
                try:
                    child_name = reg.EnumKey(root_key, index)
                except OSError:
                    break
                index += 1
                ident = f'{prefix}-{child_name}'
                if ident in seen_ids:
                    continue
                try:
                    child = reg.OpenKey(root_key, child_name)
                except OSError:
                    continue
                try:
                    default_val = _reg_query_value(reg, child, '')
                    process = _clean_win_exe_path(default_val)
                    if not process:
                        continue
                    key_path = os.path.normcase(process)
                    if key_path in seen_paths:
                        continue
                    seen_paths.add(key_path)
                    seen_ids.add(ident)
                    app_name = Path(child_name).stem or Path(process).stem
                    result.append({
                        'id': ident,
                        'name': app_name,
                        'icon': process,
                        'process': process,
                        'targets': [process],
                        'reason': '',
                    })
                finally:
                    reg.CloseKey(child)
        finally:
            reg.CloseKey(root_key)

    return sorted(result, key=lambda a: a['name'].casefold())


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
    if roots is None and platform_compat.IS_WINDOWS:
        return _scan_windows_apps()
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
