import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from zapret_hub.ipc import LocalRpcClient, RpcServer, ensure_rpc_token, rpc_call
from zapret_hub.probe import PROBE_REASONS, classify_isp_redirect, probe, probe_control_parallel


class ProbeTests(unittest.TestCase):
    def test_classify_isp_redirect_no_false_positives_on_same_family(self):
        self.assertFalse(classify_isp_redirect(301, 'https://github.com/login', 'https://github.com/'))
        self.assertFalse(classify_isp_redirect(302, 'https://old.reddit.com/', 'https://www.reddit.com/'))
        self.assertFalse(classify_isp_redirect(302, 'https://store.steampowered.com/agecheck', 'https://steampowered.com/'))
        self.assertFalse(classify_isp_redirect(302, '/relative/path', 'https://github.com/'))
        self.assertFalse(classify_isp_redirect(302, 'https://github.com/org/blocked', 'https://github.com/'))

    def test_classify_isp_redirect_flags_real_interception(self):
        self.assertTrue(classify_isp_redirect(302, 'http://warning.rt.ru/?id=123', 'https://youtube.com/'))
        self.assertTrue(classify_isp_redirect(302, 'http://other-isp.example/stub', 'https://discord.com/'))
        self.assertTrue(classify_isp_redirect(302, 'https://10.0.0.1/block', 'https://example.com/'))
        self.assertTrue(classify_isp_redirect(302, 'https://100.64.1.2/', 'https://example.com/'))
        self.assertTrue(classify_isp_redirect(302, 'https://isp.example/blocked', 'https://example.com/'))
        self.assertTrue(classify_isp_redirect(302, 'https://eais.rkn.gov.ru/', 'https://example.com/'))

    def test_probe_parses_comma_floats_and_timings(self):
        stdout = '200 0,345 0,012 0,045 0,120 0,250 '
        with patch('zapret_hub.probe.subprocess.run', return_value=SimpleNamespace(returncode=0, stdout=stdout, stderr='')):
            res = probe('https://example.com/')
        self.assertTrue(res['ok'])
        self.assertTrue(res['reachable'])
        self.assertEqual(res['reason'], 'ok')
        self.assertEqual(res['ms'], 345)
        self.assertEqual(res['dns_ms'], 12)
        self.assertEqual(res['connect_ms'], 45)
        self.assertEqual(res['tls_ms'], 120)
        self.assertEqual(res['ttfb_ms'], 250)

    def test_probe_classifies_reasons_and_handles_missing_curl(self):
        cases = [
            (6, '000 0.01 0 0 0 0 ', 'Could not resolve host', 'dns_error'),
            (28, '000 8.00 0 0 0 0 ', 'Operation timed out', 'timeout'),
            (35, '000 0.12 0 0 0 0 ', 'SSL connect error', 'tls_dpi'),
            (56, '000 0.05 0 0 0 0 ', 'Recv failure: Connection reset by peer', 'tcp_reset'),
            (7, '000 0.04 0 0 0 0 ', 'Failed to connect', 'connect_error'),
            (0, '403 0.20 0 0 0 0 ', '', 'http_denied'),
            (0, '502 0.20 0 0 0 0 ', '', 'http_error'),
            (0, '302 0.10 0 0 0 0 http://warning.rt.ru/', '', 'isp_redirect'),
        ]
        for rc, out, err, expected in cases:
            with self.subTest(expected=expected):
                self.assertIn(expected, PROBE_REASONS)
                with patch('zapret_hub.probe.subprocess.run', return_value=SimpleNamespace(returncode=rc, stdout=out, stderr=err)):
                    res = probe('https://example.com/')
                self.assertFalse(res['ok'])
                self.assertEqual(res['reason'], expected)

        with patch('zapret_hub.probe.subprocess.run', side_effect=FileNotFoundError()):
            res = probe('https://example.com/')
        self.assertEqual(res['reason'], 'curl_missing')

    def test_probe_retries_only_fast_transient_errors(self):
        responses = [
            SimpleNamespace(returncode=56, stdout='000 0.05 0 0 0 0 ', stderr='Connection reset'),
            SimpleNamespace(returncode=0, stdout='204 0.10 0 0 0 0 ', stderr=''),
        ]
        with patch('zapret_hub.probe.subprocess.run', side_effect=responses) as run:
            res = probe('https://example.com/', retries=1)
        self.assertTrue(res['ok'])
        self.assertEqual(run.call_count, 2)

        with patch('zapret_hub.probe.subprocess.run', return_value=SimpleNamespace(returncode=28, stdout='000 8.0 0 0 0 0 ', stderr='timed out')) as run:
            res = probe('https://example.com/', retries=1)
        self.assertEqual(res['reason'], 'timeout')
        self.assertEqual(run.call_count, 1)

    def test_probe_control_parallel_succeeds_if_any_passes(self):
        def fake_probe(url, interface=None):
            return {'ok': 'wikipedia' in url}

        self.assertTrue(probe_control_parallel(['https://a.invalid/', 'https://www.wikipedia.org/', 'https://b.invalid/'], probe_fn=fake_probe))
        self.assertFalse(probe_control_parallel(['https://a.invalid/', 'https://b.invalid/'], probe_fn=lambda u, i=None: {'ok': False}))


class IpcTests(unittest.TestCase):
    def test_mutual_hmac_tcp_rpc_roundtrip_and_rejections(self):
        with tempfile.TemporaryDirectory() as tmp:
            token_path = Path(tmp) / 'rpc.token'
            seen = []

            def handler(req):
                seen.append(req)
                if req.get('op') == 'fail':
                    raise ValueError('boom')
                return {'echo': req.get('op')}

            server = RpcServer(handler, endpoint=('127.0.0.1', 0), token_path=token_path)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                ep = server.server_address
                # Valid mutual-HMAC RPC call.
                self.assertEqual(rpc_call({'op': 'ping'}, endpoint=ep, token_path=token_path), {'echo': 'ping'})
                with self.assertRaisesRegex(RuntimeError, 'boom'):
                    rpc_call({'op': 'fail'}, endpoint=ep, token_path=token_path)

                # Wrong token MUST fail server MAC check BEFORE sending request payload.
                wrong_token_path = Path(tmp) / 'wrong.token'
                ensure_rpc_token(wrong_token_path)
                before_count = len(seen)
                with self.assertRaises(PermissionError):
                    rpc_call({'op': 'secret'}, endpoint=ep, token_path=wrong_token_path)
                self.assertEqual(len(seen), before_count)

                # HTTP verb probe MUST be rejected immediately.
                with socket.create_connection(ep, timeout=3) as sock:
                    sock.sendall(b'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n')
                    self.assertEqual(sock.recv(1024), b'')

                # LocalRpcClient delegates directly.
                fake_hub = SimpleNamespace(action=lambda r: {'local': r['op']})
                self.assertEqual(LocalRpcClient(fake_hub).call({'op': 'status'}), {'local': 'status'})
            finally:
                server.shutdown()
                thread.join(timeout=3)

    def test_rpc_server_refuses_non_loopback_bind(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                RpcServer(lambda r: {}, endpoint=('0.0.0.0', 0), token_path=Path(tmp) / 'rpc.token')


if __name__ == '__main__':
    unittest.main()
