"""Cross-platform path, permission, atomic I/O, and ping compatibility helpers."""
from functools import lru_cache
import ctypes
import errno
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid

IS_WINDOWS: bool = sys.platform == 'win32'
IS_LINUX: bool = sys.platform.startswith('linux')
PLATFORM_NAME: str = 'windows' if IS_WINDOWS else 'linux'

_SID_RE = re.compile(r'S-1-\d+(?:-\d+)+')
_PING_TIME_RE = re.compile(r'(?:time|время)\s*([=<])\s*(\d+(?:[.,]\d+)?)\s*(?:ms|мс)', re.IGNORECASE)
_PING_FAIL_RE = re.compile(
    r'destination host unreachable|заданный узел недоступен|request timed out|превышен интервал ожидания|100%\s*loss|100%\s*потерь',
    re.IGNORECASE,
)


def project_root() -> Path:
    meipass = getattr(sys, '_MEIPASS', None)
    if meipass:
        return Path(meipass).resolve()
    return Path(__file__).resolve().parent.parent


def assets_dir() -> Path:
    return project_root() / 'assets'


def _dir_is_writable(path: Path) -> bool:
    if not path.is_dir():
        return False
    try:
        with tempfile.NamedTemporaryFile(dir=path, prefix='.zhub-wtest-', delete=True):
            return True
    except OSError:
        return False


def data_dir() -> Path:
    override = os.environ.get('ZHUB_DATA_DIR')
    if override:
        return Path(override)
    if IS_WINDOWS:
        program_data = Path(os.environ.get('ProgramData') or r'C:\ProgramData') / 'zhub'
        if _dir_is_writable(program_data) or (not program_data.exists() and is_admin()):
            return program_data
        local_app_data = os.environ.get('LOCALAPPDATA')
        base = Path(local_app_data) if local_app_data else Path.home() / 'AppData' / 'Local'
        return base / 'zhub'
    return Path('/var/lib/zapret-hub')


def custom_strategies_dir(base: Path | None = None) -> Path:
    return (Path(base) if base is not None else data_dir()) / 'custom_strategies'


def zapret_dir() -> Path:
    override = os.environ.get('ZHUB_ZAPRET_DIR')
    if override:
        return Path(override)
    if IS_WINDOWS:
        program_files = Path(os.environ.get('ProgramFiles') or r'C:\Program Files') / 'zhub' / 'zapret'
        if program_files.exists():
            return program_files
        return data_dir() / 'zapret'
    return Path('/opt/zapret')


def zapret_config_path() -> Path:
    return zapret_dir() / 'config'


def zapret_hostlist_path() -> Path:
    if IS_WINDOWS:
        return zapret_dir() / 'lists' / 'zapret-hosts-user.txt'
    return zapret_dir() / 'ipset' / 'zapret-hosts-user.txt'


def zapret_exclude_path() -> Path:
    if IS_WINDOWS:
        return zapret_dir() / 'lists' / 'zapret-hosts-user-exclude.txt'
    return zapret_dir() / 'ipset' / 'zapret-hosts-user-exclude.txt'


def devnull() -> str:
    return os.devnull


def is_admin() -> bool:
    if IS_WINDOWS:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, 'geteuid') and os.geteuid() == 0


def find_curl() -> str:
    if IS_WINDOWS:
        return shutil.which('curl.exe') or 'curl'
    return 'curl'


def atomic_write(path: Path, text: str, *, mode: int = 0o600) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    existing_mode = None
    if not IS_WINDOWS and target.exists():
        try:
            existing_mode = target.stat().st_mode & 0o777
        except OSError:
            existing_mode = None
    tmp = target.parent / f'.{target.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.new'
    try:
        with tmp.open('w', encoding='utf-8', newline='\n') as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        if not IS_WINDOWS:
            os.chmod(tmp, mode if existing_mode is None else existing_mode)
        last_error: OSError | None = None
        attempts = 5 if IS_WINDOWS else 1
        for attempt in range(attempts):
            try:
                os.replace(tmp, target)
                last_error = None
                break
            except PermissionError as exc:
                last_error = exc
                if not IS_WINDOWS or attempt == attempts - 1:
                    raise
                time.sleep(0.05 * (attempt + 1))
        if last_error is not None:
            raise last_error
        if not IS_WINDOWS and hasattr(os, 'O_DIRECTORY'):
            fd = os.open(target.parent, os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


@lru_cache(maxsize=1)
def _current_user_sid() -> str | None:
    if not IS_WINDOWS:
        return None
    try:
        proc = subprocess.run(
            ['whoami', '/user', '/fo', 'csv', '/nh'],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            match = _SID_RE.search(proc.stdout or '')
            if match:
                return match.group(0)
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        proc = subprocess.run(
            ['powershell', '-NoProfile', '-Command', '[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value'],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        if proc.returncode == 0:
            match = _SID_RE.search(proc.stdout or '')
            if match:
                return match.group(0)
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def harden_permissions(path: Path, *, owner_only: bool = True) -> None:
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(target)
    if IS_WINDOWS:
        is_dir = target.is_dir()
        inherit = '(OI)(CI)' if is_dir else ''
        grants = [
            f'*S-1-5-18:{inherit}F',
            f'*S-1-5-32-544:{inherit}F',
        ]
        user_sid = _current_user_sid()
        if user_sid and user_sid not in {'S-1-5-18'}:
            grants.append(f'*{user_sid}:{inherit}F')
        if not owner_only:
            grants.append(f'*S-1-5-32-545:{inherit}RX')
        cmd = ['icacls', str(target), '/inheritance:r', '/grant:r', *grants]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or '').strip()[:200]
            raise PermissionError(f'icacls failed for {target}: {detail}')
        return
    mode = (0o700 if target.is_dir() else 0o600) if owner_only else (0o755 if target.is_dir() else 0o644)
    os.chmod(target, mode)


def read_file_bounded(path: Path, max_bytes: int) -> bytes:
    if max_bytes < 0:
        raise ValueError('max_bytes must be non-negative')
    target = Path(path)
    if IS_WINDOWS or not hasattr(os, 'O_NOFOLLOW'):
        if target.is_symlink():
            raise OSError(errno.ELOOP, 'Symlinks are not allowed', str(target))
        lst = os.lstat(target)
        if stat.S_ISLNK(lst.st_mode):
            raise OSError(errno.ELOOP, 'Symlinks are not allowed', str(target))
        if not stat.S_ISREG(lst.st_mode):
            raise OSError(errno.EINVAL, 'Not a regular file', str(target))
        if lst.st_size > max_bytes:
            raise ValueError(f'File exceeds maximum size ({max_bytes} bytes)')
        with target.open('rb') as stream:
            data = stream.read(max_bytes + 1)
    else:
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0)
        fd = os.open(target, flags)
        with os.fdopen(fd, 'rb') as stream:
            fst = os.fstat(stream.fileno())
            if not stat.S_ISREG(fst.st_mode):
                raise OSError(errno.EINVAL, 'Not a regular file', str(target))
            if fst.st_size > max_bytes:
                raise ValueError(f'File exceeds maximum size ({max_bytes} bytes)')
            data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f'File exceeds maximum size ({max_bytes} bytes)')
    return data


def is_abs_process_path(value: str) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if value.startswith('/') or value.startswith('\\\\'):
        return True
    return re.match(r'^[A-Za-z]:[\\/]', value) is not None


def build_ping_command(host: str, interface: str | None = None) -> list[str]:
    if (
        not isinstance(host, str)
        or not host
        or len(host) > 253
        or host.startswith('-')
        or any(ord(ch) < 33 or ord(ch) == 127 for ch in host)
        or any(ch in host for ch in '/\\@?#[]')
    ):
        raise ValueError('Некорректный адрес узла для ping.')
    if IS_WINDOWS:
        return ['ping', '-n', '1', '-w', '2000', host]
    cmd = ['ping', '-n', '-c', '1', '-W', '2']
    if interface:
        cmd.extend(['-I', interface])
    cmd.extend(['--', host])
    return cmd


def parse_ping_output(output: str, returncode: int) -> dict:
    text = output or ''
    match = _PING_TIME_RE.search(text)
    if returncode == 0 and (match or not _PING_FAIL_RE.search(text)):
        if match:
            operator = match.group(1)
            measured = float(match.group(2).replace(',', '.'))
            under_1ms = (operator == '<' and measured <= 1) or (operator == '=' and measured < 1)
            return {
                'ok': True,
                'ms': round(measured, 1),
                'under_1ms': under_1ms,
                'detail': 'ICMP-ответ получен.',
            }
        return {'ok': True, 'ms': None, 'under_1ms': False, 'detail': 'ICMP-ответ получен.'}
    return {'ok': False, 'ms': None, 'detail': 'Нет ICMP-ответа. Сервер может блокировать ping.'}
