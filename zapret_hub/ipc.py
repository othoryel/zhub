"""Cross-platform local RPC transport (Linux AF_UNIX+SO_PEERCRED, Windows mutual HMAC loopback TCP)."""
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import socketserver
import struct
import threading

from .platform_compat import IS_WINDOWS, atomic_write, data_dir, harden_permissions, read_file_bounded

DEFAULT_WIN_HOST = '127.0.0.1'
DEFAULT_WIN_PORT = 19877
DEFAULT_LINUX_SOCKET = '/run/zapret-hub/control.sock'
MAX_MESSAGE_BYTES = 2_000_000
AUTH_TIMEOUT_SECONDS = 5.0
_AUTH_LINE_LIMIT = 4096
_HTTP_PREFIXES = (b'GET ', b'POST ', b'HEAD ', b'PUT ', b'OPTIONS ', b'DELETE ', b'PATCH ')
_HEX_TOKEN_RE = re.compile(r'^[0-9a-fA-F]{32,128}$')


def _resolve_endpoint(endpoint=None):
    if endpoint is not None:
        return endpoint
    if IS_WINDOWS:
        raw_port = os.environ.get('ZHUB_RPC_PORT', '').strip()
        port = int(raw_port) if raw_port else DEFAULT_WIN_PORT
        return (DEFAULT_WIN_HOST, port)
    return DEFAULT_LINUX_SOCKET


def _resolve_token_path(token_path: Path | None = None) -> Path:
    if token_path is not None:
        return Path(token_path)
    return data_dir() / 'rpc.token'


def _is_loopback_host(host: str) -> bool:
    if host == 'localhost':
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _hmac_hex(token: str, message: str) -> str:
    return hmac.new(token.encode('utf-8'), message.encode('utf-8'), hashlib.sha256).hexdigest()


def _read_line_bounded(rfile, max_bytes: int = MAX_MESSAGE_BYTES) -> bytes:
    line = rfile.readline(max_bytes + 1)
    if len(line) > max_bytes:
        raise ValueError('Запрос слишком большой')
    if any(line.startswith(prefix) for prefix in _HTTP_PREFIXES):
        raise ValueError('HTTP-запросы отклонены')
    return line


def ensure_rpc_token(path: Path | None = None) -> str:
    target = _resolve_token_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    # Harden the parent directory BEFORE creating or writing rpc.token.
    harden_permissions(target.parent, owner_only=True)
    if target.exists():
        try:
            existing = read_file_bounded(target, 512).decode('utf-8').strip()
        except (OSError, UnicodeDecodeError, ValueError):
            existing = ''
        if _HEX_TOKEN_RE.fullmatch(existing):
            harden_permissions(target, owner_only=True)
            return existing
    token = secrets.token_hex(32)
    atomic_write(target, token + '\n', mode=0o600)
    harden_permissions(target, owner_only=True)
    return token


def read_rpc_token(path: Path | None = None) -> str | None:
    candidates = [_resolve_token_path(path)]
    if path is None and IS_WINDOWS and not os.environ.get('ZHUB_DATA_DIR'):
        program_data = Path(os.environ.get('ProgramData') or r'C:\ProgramData') / 'zhub' / 'rpc.token'
        if program_data not in candidates:
            candidates.append(program_data)
    for candidate in candidates:
        if not candidate.exists():
            continue
        try:
            value = read_file_bounded(candidate, 512).decode('utf-8').strip()
        except (OSError, UnicodeDecodeError, ValueError):
            continue
        if _HEX_TOKEN_RE.fullmatch(value):
            return value
    return None


def _decode_reply(line: bytes) -> dict:
    if not line:
        raise ConnectionError('Служба Zhub закрыла соединение без ответа.')
    reply = json.loads(line)
    if not isinstance(reply, dict):
        raise RuntimeError('Некорректный ответ службы Zhub.')
    if not reply.get('ok'):
        raise RuntimeError(reply.get('error') or 'Ошибка службы Zhub.')
    return reply.get('data')


def rpc_call(request: dict, *, endpoint=None, token_path: Path | None = None, timeout: float = 7200.0) -> dict:
    if not isinstance(request, dict):
        raise ValueError('RPC-запрос должен быть словарём.')
    ep = _resolve_endpoint(endpoint)
    if isinstance(ep, tuple):
        token = read_rpc_token(token_path)
        if not token:
            raise ConnectionError('Не найден токен авторизации службы Zhub.')
        with socket.create_connection(ep, timeout=AUTH_TIMEOUT_SECONDS) as sock:
            sock.settimeout(AUTH_TIMEOUT_SECONDS)
            rfile = sock.makefile('rb')
            try:
                client_nonce = secrets.token_hex(16)
                hello = json.dumps({'hello': client_nonce}, ensure_ascii=False).encode('utf-8') + b'\n'
                sock.sendall(hello)
                challenge_line = _read_line_bounded(rfile, _AUTH_LINE_LIMIT)
                if not challenge_line:
                    raise ConnectionError('Служба Zhub отклонила рукопожатие.')
                challenge = json.loads(challenge_line)
                if not isinstance(challenge, dict):
                    raise PermissionError('Некорректный ответ рукопожатия RPC.')
                server_nonce = challenge.get('server_nonce')
                server_mac = challenge.get('server_mac')
                if not isinstance(server_nonce, str) or not isinstance(server_mac, str) or not server_nonce:
                    raise PermissionError('Неполное рукопожатие RPC.')
                expected_srv = _hmac_hex(token, f'srv:{client_nonce}:{server_nonce}')
                # Verify server identity BEFORE transmitting any request payload.
                if not hmac.compare_digest(server_mac, expected_srv):
                    raise PermissionError('Сервер RPC не прошёл взаимную аутентификацию.')
                client_mac = _hmac_hex(token, f'cli:{server_nonce}:{client_nonce}')
                frame = json.dumps(
                    {'client_mac': client_mac, 'request': request},
                    ensure_ascii=False,
                ).encode('utf-8') + b'\n'
                if len(frame) > MAX_MESSAGE_BYTES:
                    raise ValueError('Запрос слишком большой')
                sock.settimeout(timeout)
                sock.sendall(frame)
                return _decode_reply(_read_line_bounded(rfile, MAX_MESSAGE_BYTES))
            finally:
                rfile.close()

    frame = json.dumps(request, ensure_ascii=False).encode('utf-8') + b'\n'
    if len(frame) > MAX_MESSAGE_BYTES:
        raise ValueError('Запрос слишком большой')
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(ep))
        rfile = sock.makefile('rb')
        try:
            sock.sendall(frame)
            return _decode_reply(_read_line_bounded(rfile, MAX_MESSAGE_BYTES))
        finally:
            rfile.close()


class LocalRpcClient:
    """In-process RPC client wrapper for standalone mode."""

    def __init__(self, hub) -> None:
        self._hub = hub

    def call(self, request: dict) -> dict:
        return self._hub.action(request)


class _ExclusiveLoopbackTCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = False

    def server_bind(self):
        if IS_WINDOWS and hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        elif not IS_WINDOWS:
            self.allow_reuse_address = True
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        super().server_bind()


class RpcServer:
    def __init__(self, handler, *, endpoint=None, owner_uid: int | None = None, token_path: Path | None = None) -> None:
        self.handler = handler
        self.endpoint = _resolve_endpoint(endpoint)
        self.owner_uid = owner_uid
        self.token_path = token_path
        self._token: str | None = None
        self._closed = threading.Event()
        self._server = self._create_server()
        self.server_address = self._server.server_address

    def _send_json(self, wfile, payload: dict) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode('utf-8') + b'\n'
        wfile.write(raw)
        wfile.flush()

    def _create_tcp_server(self, host: str, port: int):
        if not _is_loopback_host(host):
            raise ValueError(f'RPC TCP server must bind to loopback only, got {host!r}')
        token = ensure_rpc_token(self.token_path)
        self._token = token
        outer = self

        class TcpHandler(socketserver.StreamRequestHandler):
            def handle(self):
                try:
                    self.request.settimeout(AUTH_TIMEOUT_SECONDS)
                    hello_line = _read_line_bounded(self.rfile, _AUTH_LINE_LIMIT)
                    if not hello_line:
                        return
                    hello = json.loads(hello_line)
                    if not isinstance(hello, dict):
                        return
                    client_nonce = hello.get('hello')
                    if not isinstance(client_nonce, str) or not 1 <= len(client_nonce) <= 128 or any(ord(ch) < 33 or ord(ch) > 126 for ch in client_nonce):
                        return
                    server_nonce = secrets.token_hex(16)
                    server_mac = _hmac_hex(token, f'srv:{client_nonce}:{server_nonce}')
                    outer._send_json(self.wfile, {'server_nonce': server_nonce, 'server_mac': server_mac})
                    payload_line = _read_line_bounded(self.rfile, MAX_MESSAGE_BYTES)
                    if not payload_line:
                        return
                    envelope = json.loads(payload_line)
                    if not isinstance(envelope, dict):
                        outer._send_json(self.wfile, {'ok': False, 'error': 'Некорректный формат запроса'})
                        return
                    client_mac = envelope.get('client_mac')
                    req = envelope.get('request')
                    expected_cli = _hmac_hex(token, f'cli:{server_nonce}:{client_nonce}')
                    if not isinstance(client_mac, str) or not hmac.compare_digest(client_mac, expected_cli):
                        outer._send_json(self.wfile, {'ok': False, 'error': 'Ошибка аутентификации RPC'})
                        return
                    if not isinstance(req, dict):
                        outer._send_json(self.wfile, {'ok': False, 'error': 'Некорректный RPC-запрос'})
                        return
                    self.request.settimeout(7200)
                    try:
                        reply = {'ok': True, 'data': outer.handler(req)}
                    except Exception as exc:
                        reply = {'ok': False, 'error': str(exc)[:400]}
                    outer._send_json(self.wfile, reply)
                except (OSError, ValueError, json.JSONDecodeError):
                    return

        return _ExclusiveLoopbackTCPServer((host, port), TcpHandler)

    def _create_unix_server(self, socket_path: str):
        path = Path(socket_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.unlink(missing_ok=True)
        owner = self.owner_uid
        outer = self

        class UnixHandler(socketserver.StreamRequestHandler):
            def handle(self):
                _, uid, _ = struct.unpack('3i', self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                allowed = {0} if owner is None else {0, owner}
                if uid not in allowed:
                    return
                self.request.settimeout(7200)
                try:
                    line = _read_line_bounded(self.rfile, MAX_MESSAGE_BYTES)
                    if not line:
                        return
                    reply = {'ok': True, 'data': outer.handler(json.loads(line))}
                except Exception as exc:
                    reply = {'ok': False, 'error': str(exc)[:400]}
                try:
                    outer._send_json(self.wfile, reply)
                except OSError:
                    return

        class UnixServer(socketserver.ThreadingUnixStreamServer):
            daemon_threads = True

        server = UnixServer(str(path), UnixHandler)
        if owner is not None and hasattr(os, 'chown'):
            os.chown(path, owner, -1)
        os.chmod(path, 0o600)
        return server

    def _create_server(self):
        if isinstance(self.endpoint, tuple):
            host, port = self.endpoint
            return self._create_tcp_server(host, port)
        return self._create_unix_server(str(self.endpoint))

    def serve_forever(self) -> None:
        try:
            self._server.serve_forever()
        finally:
            self._close_socket()

    def _close_socket(self) -> None:
        if not self._closed.is_set():
            self._closed.set()
            try:
                self._server.server_close()
            except OSError:
                pass

    def shutdown(self) -> None:
        try:
            self._server.shutdown()
        finally:
            self._close_socket()
