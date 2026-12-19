"""Windows winws.exe / WinDivert controller with Job Object lifecycle safety."""
from dataclasses import asdict, dataclass
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import re
import subprocess
import threading
import time

from . import platform_compat, zapret_config

WIN_SERVICE_NAME = 'zhub-zapret'
_CREATE_NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0) if platform_compat.IS_WINDOWS else 0
_ADMIN_ERROR = 'Administrator privileges required for WinDivert/winws.exe'
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
_PROCESS_SET_QUOTA = 0x0100
_PROCESS_TERMINATE = 0x0001
_MAX_CONFIG_BYTES = 512_000
_MAX_LOG_TAIL_BYTES = 2048
_SC_STATE_RUNNING_RE = re.compile(r':\s*4\b')
_SC_PID_RE = re.compile(r'\bPID\s*:\s*(\d+)', re.IGNORECASE)


@dataclass
class WinZapretStatus:
    running: bool
    mode: str
    pid: int | None
    winws_path: str | None
    windivert_found: bool
    is_admin: bool
    service_installed: bool
    config_exists: bool
    hostlist_exists: bool
    last_error: str = ''

    def to_dict(self) -> dict:
        return asdict(self)


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('PerProcessUserTimeLimit', ctypes.c_int64),
        ('PerJobUserTimeLimit', ctypes.c_int64),
        ('LimitFlags', wintypes.DWORD),
        ('MinimumWorkingSetSize', ctypes.c_size_t),
        ('MaximumWorkingSetSize', ctypes.c_size_t),
        ('ActiveProcessLimit', wintypes.DWORD),
        ('Affinity', ctypes.c_size_t),
        ('PriorityClass', wintypes.DWORD),
        ('SchedulingClass', wintypes.DWORD),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ('ReadOperationCount', ctypes.c_uint64),
        ('WriteOperationCount', ctypes.c_uint64),
        ('OtherOperationCount', ctypes.c_uint64),
        ('ReadTransferCount', ctypes.c_uint64),
        ('WriteTransferCount', ctypes.c_uint64),
        ('OtherTransferCount', ctypes.c_uint64),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('BasicLimitInformation', _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ('IoInfo', _IO_COUNTERS),
        ('ProcessMemoryLimit', ctypes.c_size_t),
        ('JobMemoryLimit', ctypes.c_size_t),
        ('PeakProcessMemoryUsed', ctypes.c_size_t),
        ('PeakJobMemoryUsed', ctypes.c_size_t),
    ]


class _WinJobObject:
    """Windows Job Object configured with KILL_ON_JOB_CLOSE to prevent orphan winws.exe."""

    def __init__(self) -> None:
        self._handle = None
        self._kernel32 = None
        if not platform_compat.IS_WINDOWS:
            return
        try:
            k32 = ctypes.windll.kernel32
            k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
            k32.CreateJobObjectW.restype = wintypes.HANDLE
            k32.SetInformationJobObject.argtypes = [
                wintypes.HANDLE,
                ctypes.c_int,
                ctypes.c_void_p,
                wintypes.DWORD,
            ]
            k32.SetInformationJobObject.restype = wintypes.BOOL
            k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
            k32.AssignProcessToJobObject.restype = wintypes.BOOL
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL

            handle = k32.CreateJobObjectW(None, None)
            if not handle:
                return
            info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            ok = k32.SetInformationJobObject(
                handle,
                _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
            if not ok:
                k32.CloseHandle(handle)
                return
            self._kernel32 = k32
            self._handle = handle
        except Exception:
            self._handle = None
            self._kernel32 = None

    @property
    def active(self) -> bool:
        return self._handle is not None

    def assign_pid(self, pid: int) -> bool:
        if not self._handle or not self._kernel32 or not pid or pid <= 0:
            return False
        proc_handle = None
        try:
            proc_handle = self._kernel32.OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, int(pid))
            if not proc_handle:
                return False
            return bool(self._kernel32.AssignProcessToJobObject(self._handle, proc_handle))
        except Exception:
            return False
        finally:
            if proc_handle:
                try:
                    self._kernel32.CloseHandle(proc_handle)
                except Exception:
                    pass

    def close(self) -> None:
        handle = self._handle
        k32 = self._kernel32
        self._handle = None
        self._kernel32 = None
        if handle and k32:
            try:
                k32.CloseHandle(handle)
            except Exception:
                pass


def compile_winws_args(cfg: zapret_config.ZapretConfig, *, zapret_dir: Path | None = None) -> list[str]:
    """Compile validated ZapretConfig into winws.exe CLI args using <zapret_dir>/files/fake and /lists."""
    return zapret_config.compile_winws_args(cfg, zapret_dir=zapret_dir)


def _is_regular_file(path: Path) -> bool:
    try:
        return not path.is_symlink() and path.is_file()
    except OSError:
        return False


def _read_log_tail(path: Path) -> str:
    try:
        if not _is_regular_file(path):
            return ''
        with path.open('rb') as stream:
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(max(0, size - _MAX_LOG_TAIL_BYTES))
            return stream.read(_MAX_LOG_TAIL_BYTES).decode('utf-8', errors='replace').strip()
    except OSError:
        return ''


class WinZapretController:
    """Manages pinned Windows winws.exe either via Windows Service or Job-Object subprocess."""

    def __init__(self, data_dir: Path | None = None, zapret_dir: Path | None = None) -> None:
        self.data_dir = Path(data_dir) if data_dir is not None else platform_compat.data_dir()
        self.zapret_dir = Path(zapret_dir) if zapret_dir is not None else platform_compat.zapret_dir()
        self.config_path = self.zapret_dir / 'config'
        self.hostlist_path = self.zapret_dir / 'lists' / 'zapret-hosts-user.txt'
        self._proc: subprocess.Popen | None = None
        self._job: _WinJobObject | None = None
        self._last_error: str = ''
        self._lock = threading.RLock()

    def _candidate_dirs(self) -> list[Path]:
        program_files = Path(os.environ.get('ProgramFiles') or r'C:\Program Files')
        candidates = [
            self.zapret_dir / 'bin',
            self.zapret_dir,
            program_files / 'zhub' / 'zapret' / 'bin',
        ]
        deduped: list[Path] = []
        seen: set[str] = set()
        for directory in candidates:
            key = os.path.normcase(str(directory))
            if key not in seen:
                seen.add(key)
                deduped.append(directory)
        return deduped

    def find_winws(self) -> tuple[Path | None, bool]:
        """Discover winws.exe + WinDivert driver files strictly from pinned directories."""
        any_driver_pair = False
        for directory in self._candidate_dirs():
            dll = directory / 'WinDivert.dll'
            sys_file = directory / 'WinDivert64.sys'
            has_drivers = _is_regular_file(dll) and _is_regular_file(sys_file)
            if has_drivers:
                any_driver_pair = True
            exe = directory / 'winws.exe'
            if _is_regular_file(exe):
                return exe, has_drivers
        return None, any_driver_pair

    def _run_sc(self, *args: str, timeout: int = 5) -> subprocess.CompletedProcess | None:
        if not platform_compat.IS_WINDOWS:
            return None
        try:
            return subprocess.run(
                ['sc.exe', *args],
                capture_output=True,
                text=True,
                timeout=timeout,
                creationflags=_CREATE_NO_WINDOW,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None

    def _query_service(self) -> tuple[bool, bool, int | None]:
        """Return (installed, running, pid)."""
        if not platform_compat.IS_WINDOWS:
            return False, False, None
        result = self._run_sc('queryex', WIN_SERVICE_NAME)
        if result is None or result.returncode != 0:
            return False, False, None
        output = result.stdout or ''
        running = bool(_SC_STATE_RUNNING_RE.search(output))
        pid_match = _SC_PID_RE.search(output)
        pid = int(pid_match.group(1)) if pid_match and int(pid_match.group(1)) > 0 else None
        return True, running, pid

    def service_installed(self) -> bool:
        installed, _, _ = self._query_service()
        return installed

    def _file_status(self, path: Path, *, nonempty: bool = False) -> bool:
        try:
            if not _is_regular_file(path):
                return False
            return (path.stat().st_size > 0) if nonempty else True
        except OSError:
            return False

    def is_running(self) -> bool:
        with self._lock:
            installed, svc_running, _ = self._query_service()
            if installed and svc_running:
                return True
            return self._proc is not None and self._proc.poll() is None

    def status(self) -> WinZapretStatus:
        with self._lock:
            winws_path, windivert_found = self.find_winws()
            admin = platform_compat.is_admin()
            svc_installed, svc_running, svc_pid = self._query_service()
            proc_running = self._proc is not None and self._proc.poll() is None
            if svc_installed and svc_running:
                running = True
                mode = 'service'
                pid = svc_pid
            elif proc_running:
                running = True
                mode = 'subprocess'
                pid = self._proc.pid if self._proc is not None else None
            else:
                running = False
                mode = 'stopped'
                pid = None
            return WinZapretStatus(
                running=running,
                mode=mode,
                pid=pid,
                winws_path=str(winws_path) if winws_path else None,
                windivert_found=windivert_found,
                is_admin=admin,
                service_installed=svc_installed,
                config_exists=self._file_status(self.config_path, nonempty=True),
                hostlist_exists=self._file_status(self.hostlist_path),
                last_error=self._last_error,
            )

    def _stop_subprocess_locked(self) -> None:
        proc = self._proc
        job = self._job
        self._proc = None
        self._job = None
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
        if job is not None:
            job.close()

    def start(self, config_path: Path | None = None) -> WinZapretStatus:
        with self._lock:
            self._last_error = ''
            if not platform_compat.is_admin():
                self._last_error = _ADMIN_ERROR
                raise RuntimeError(_ADMIN_ERROR)

            installed, svc_running, _ = self._query_service()
            if installed:
                if svc_running:
                    return self.status()
                res = self._run_sc('start', WIN_SERVICE_NAME, timeout=10)
                if res is None:
                    self._last_error = f'Failed to invoke sc.exe start {WIN_SERVICE_NAME}'
                    raise RuntimeError(self._last_error)
                if res.returncode == 5:
                    self._last_error = _ADMIN_ERROR
                    raise RuntimeError(_ADMIN_ERROR)
                if res.returncode != 0:
                    detail = (res.stderr or res.stdout or '').strip()[:240]
                    self._last_error = f'sc.exe start {WIN_SERVICE_NAME}: {detail}'
                    raise RuntimeError(self._last_error)
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    _, now_running, _ = self._query_service()
                    if now_running:
                        return self.status()
                    time.sleep(0.1)
                self._last_error = f'Windows service {WIN_SERVICE_NAME} did not enter RUNNING state'
                raise RuntimeError(self._last_error)

            winws_path, windivert_found = self.find_winws()
            if not winws_path:
                self._last_error = 'winws.exe not found in pinned zapret directory'
                raise RuntimeError(self._last_error)
            if not windivert_found:
                self._last_error = 'WinDivert.dll and WinDivert64.sys not found alongside winws.exe'
                raise RuntimeError(self._last_error)

            cfg_target = Path(config_path) if config_path is not None else self.config_path
            try:
                cfg_text = platform_compat.read_file_bounded(cfg_target, _MAX_CONFIG_BYTES).decode('utf-8', errors='replace')
            except (OSError, ValueError) as exc:
                self._last_error = f'Unable to read zapret config: {exc}'
                raise RuntimeError(self._last_error) from exc

            cfg = zapret_config.parse_linux_config(cfg_text)
            args = compile_winws_args(cfg, zapret_dir=self.zapret_dir)

            self._stop_subprocess_locked()
            self.data_dir.mkdir(parents=True, exist_ok=True)
            log_path = self.data_dir / 'winws.log'
            log_file = None
            job = _WinJobObject()
            try:
                log_file = log_path.open('w', encoding='utf-8', errors='replace')
                proc = subprocess.Popen(
                    [str(winws_path), *args],
                    shell=False,
                    cwd=str(winws_path.parent),
                    stdin=subprocess.DEVNULL,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                    creationflags=_CREATE_NO_WINDOW,
                )
            except OSError as exc:
                job.close()
                self._last_error = f'Failed to launch winws.exe: {exc}'
                raise RuntimeError(self._last_error) from exc
            finally:
                if log_file is not None:
                    log_file.close()

            job.assign_pid(proc.pid)

            # 500ms readiness check (poll every 50ms so immediate exits fail fast).
            deadline = time.monotonic() + 0.5
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                time.sleep(0.05)

            if proc.poll() is not None:
                exit_code = proc.returncode
                job.close()
                tail = _read_log_tail(log_path)
                detail = f': {tail[:240]}' if tail else ''
                self._last_error = f'winws.exe exited immediately with code {exit_code}{detail}'
                raise RuntimeError(self._last_error)

            self._proc = proc
            self._job = job
            return self.status()

    def stop(self) -> WinZapretStatus:
        with self._lock:
            installed, svc_running, _ = self._query_service()
            if installed and svc_running:
                if not platform_compat.is_admin():
                    self._last_error = _ADMIN_ERROR
                    raise RuntimeError(_ADMIN_ERROR)
                res = self._run_sc('stop', WIN_SERVICE_NAME, timeout=10)
                if res is not None and res.returncode not in {0, 1062}:
                    if res.returncode == 5:
                        self._last_error = _ADMIN_ERROR
                        raise RuntimeError(_ADMIN_ERROR)
                    detail = (res.stderr or res.stdout or '').strip()[:240]
                    self._last_error = f'sc.exe stop {WIN_SERVICE_NAME}: {detail}'
                    raise RuntimeError(self._last_error)
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    _, now_running, _ = self._query_service()
                    if not now_running:
                        break
                    time.sleep(0.1)
            self._stop_subprocess_locked()
            return self.status()

    def restart(self, config_path: Path | None = None) -> WinZapretStatus:
        with self._lock:
            self.stop()
            return self.start(config_path=config_path)

    def control(self, action: str, config_path: Path | None = None) -> WinZapretStatus:
        if action not in {'start', 'stop', 'restart'}:
            raise ValueError('Некорректная команда службы Zapret')
        if action == 'start':
            return self.start(config_path=config_path)
        if action == 'stop':
            return self.stop()
        return self.restart(config_path=config_path)

    def diagnostics(self, api_version: int = 8) -> list[dict]:
        info = self.status()
        if info.service_installed:
            active_detail = f'Служба {WIN_SERVICE_NAME} работает.' if info.running else f'Служба {WIN_SERVICE_NAME} остановлена.'
        else:
            active_detail = (
                f'winws.exe запущен (PID {info.pid}).' if info.running else (info.last_error or 'winws.exe не запущен.')
            )
        return [
            {
                'id': 'hub',
                'label': 'Служба Zhub отвечает',
                'ok': True,
                'detail': f'API {api_version} доступен.',
            },
            {
                'id': 'winws_binary',
                'label': 'winws.exe найден',
                'ok': bool(info.winws_path),
                'detail': info.winws_path or 'Не найден winws.exe в защищённой директории zapret.',
            },
            {
                'id': 'windivert_driver',
                'label': 'Драйвер WinDivert найден',
                'ok': info.windivert_found,
                'detail': 'WinDivert.dll и WinDivert64.sys найдены.' if info.windivert_found else 'Не найдены WinDivert.dll / WinDivert64.sys.',
            },
            {
                'id': 'admin_rights',
                'label': 'Права администратора',
                'ok': info.is_admin,
                'detail': 'Запуск с правами администратора.' if info.is_admin else _ADMIN_ERROR,
            },
            {
                'id': 'zapret_active',
                'label': 'Zapret сейчас работает',
                'ok': info.running,
                'detail': active_detail,
            },
            {
                'id': 'config',
                'label': 'Конфигурация найдена',
                'ok': info.config_exists,
                'detail': 'Файл конфигурации найден.' if info.config_exists else f'Нет {self.config_path} или файл пуст.',
            },
            {
                'id': 'hostlist',
                'label': 'Список сервисов найден',
                'ok': info.hostlist_exists,
                'detail': 'Список доменов найден.' if info.hostlist_exists else f'Нет {self.hostlist_path}.',
            },
        ]
