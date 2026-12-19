import json
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from zapret_hub import app_inventory, netdiag, platform_compat, service, win_zapret
from zapret_hub.zapret_config import ZapretConfig, ZapretRule


class WinZapretControllerTests(unittest.TestCase):
    def _setup_zapret_dir(self, root: Path, *, with_winws=True, with_drivers=True):
        zdir = root / 'zapret'
        bdir = zdir / 'bin'
        fdir = zdir / 'files' / 'fake'
        ldir = zdir / 'lists'
        bdir.mkdir(parents=True)
        fdir.mkdir(parents=True)
        ldir.mkdir(parents=True)
        if with_winws:
            (bdir / 'winws.exe').write_bytes(b'MZ')
        if with_drivers:
            (bdir / 'WinDivert.dll').write_bytes(b'DLL')
            (bdir / 'WinDivert64.sys').write_bytes(b'SYS')
        (zdir / 'config').write_text("FWTYPE=nftables\nMODE_FILTER=autohostlist\nNFQWS_OPT='--filter-tcp=443 --dpi-desync=multisplit --dpi-desync-fake-tls=/opt/zapret/files/fake/tls_clienthello_www_google_com.bin'\n", encoding='utf-8')
        (ldir / 'zapret-hosts-user.txt').write_text('youtube.com\n', encoding='utf-8')
        (fdir / 'tls_clienthello_www_google_com.bin').write_bytes(b'\x16\x03')
        return zdir

    def test_compile_winws_args_uses_files_fake_and_lists(self):
        with tempfile.TemporaryDirectory() as temp:
            zdir = Path(temp) / 'zapret'
            cfg = ZapretConfig(
                nfqws_ports_tcp='80,443',
                nfqws_ports_udp='443',
                rules=[
                    ZapretRule(
                        protocol='tcp',
                        ports='443',
                        hostlist_mode='user_hostlist',
                        hostlist_file='zapret-hosts-user.txt',
                        dpi_desync='fake,multisplit',
                        fake_tls='tls_clienthello_www_google_com.bin',
                        fooling='badseq',
                    )
                ],
            )
            args = win_zapret.compile_winws_args(cfg, zapret_dir=zdir)
        self.assertIn(f'--dpi-desync-fake-tls={zdir / "files" / "fake" / "tls_clienthello_www_google_com.bin"}', args)
        self.assertIn(f'--hostlist={zdir / "lists" / "zapret-hosts-user.txt"}', args)
        self.assertIn('--wf-tcp=80,443', args)
        self.assertIn('--wf-udp=443', args)

    def test_unelevated_start_raises_without_spawning(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            zdir = self._setup_zapret_dir(root)
            ctrl = win_zapret.WinZapretController(data_dir=root / 'data', zapret_dir=zdir)
            with patch.object(platform_compat, 'IS_WINDOWS', True), \
                 patch.object(platform_compat, 'is_admin', return_value=False), \
                 patch.object(win_zapret.subprocess, 'Popen') as popen, \
                 patch.object(win_zapret.subprocess, 'run') as run_mock:
                with self.assertRaisesRegex(RuntimeError, 'Administrator privileges required for WinDivert/winws.exe'):
                    ctrl.start()
            popen.assert_not_called()
            run_mock.assert_not_called()

    def test_controller_does_not_accept_user_winws_path(self):
        with self.assertRaises(TypeError):
            win_zapret.WinZapretController(winws_path='C:/evil/winws.exe')

    def test_subprocess_start_uses_job_object_and_stop_cleans_up(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            zdir = self._setup_zapret_dir(root)
            ctrl = win_zapret.WinZapretController(data_dir=root / 'data', zapret_dir=zdir)
            fake_proc = MagicMock()
            fake_proc.pid = 4242
            fake_proc.poll.return_value = None
            fake_job = MagicMock()
            with patch.object(platform_compat, 'IS_WINDOWS', True), \
                 patch.object(platform_compat, 'is_admin', return_value=True), \
                 patch.object(ctrl, '_query_service', return_value=(False, False, None)), \
                 patch.object(win_zapret, '_WinJobObject', return_value=fake_job), \
                 patch.object(win_zapret.subprocess, 'Popen', return_value=fake_proc) as popen:
                st = ctrl.start()
                self.assertTrue(st.running)
                self.assertEqual(st.mode, 'subprocess')
                self.assertEqual(st.pid, 4242)
                self.assertFalse(popen.call_args.kwargs['shell'])
                self.assertEqual(popen.call_args.args[0][0], str(zdir / 'bin' / 'winws.exe'))
                fake_job.assign_pid.assert_called_once_with(4242)
                st_dict = st.to_dict()
                self.assertEqual(
                    set(st_dict),
                    {'running', 'mode', 'pid', 'winws_path', 'windivert_found', 'is_admin', 'service_installed', 'config_exists', 'hostlist_exists', 'last_error'},
                )
                stopped = ctrl.stop()
                self.assertFalse(stopped.running)
                self.assertEqual(stopped.mode, 'stopped')
                fake_proc.terminate.assert_called_once()
                fake_job.close.assert_called_once()

    def test_subprocess_early_exit_reports_log_and_closes_job(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            zdir = self._setup_zapret_dir(root)
            data = root / 'data'
            ctrl = win_zapret.WinZapretController(data_dir=data, zapret_dir=zdir)
            fake_proc = MagicMock()
            fake_proc.pid = 777
            fake_proc.poll.return_value = 2
            fake_proc.returncode = 2
            fake_job = MagicMock()

            def fake_popen(cmd, **kwargs):
                kwargs['stdout'].write('WinDivert load error\n')
                kwargs['stdout'].flush()
                return fake_proc

            with patch.object(platform_compat, 'IS_WINDOWS', True), \
                 patch.object(platform_compat, 'is_admin', return_value=True), \
                 patch.object(ctrl, '_query_service', return_value=(False, False, None)), \
                 patch.object(win_zapret, '_WinJobObject', return_value=fake_job), \
                 patch.object(win_zapret.subprocess, 'Popen', side_effect=fake_popen):
                with self.assertRaisesRegex(RuntimeError, 'WinDivert load error'):
                    ctrl.start()
            fake_job.close.assert_called_once()

    def test_service_mode_query_start_stop(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            zdir = self._setup_zapret_dir(root)
            ctrl = win_zapret.WinZapretController(data_dir=root / 'data', zapret_dir=zdir)
            responses = [
                SimpleNamespace(returncode=0, stdout='SERVICE_NAME: zhub-zapret\n        STATE              : 1  STOPPED\n        PID                : 0\n', stderr=''),
                SimpleNamespace(returncode=0, stdout='', stderr=''),
                SimpleNamespace(returncode=0, stdout='SERVICE_NAME: zhub-zapret\n        СОСТОЯНИЕ          : 4  РАБОТАЕТ\n        PID                : 9001\n', stderr=''),
                SimpleNamespace(returncode=0, stdout='SERVICE_NAME: zhub-zapret\n        СОСТОЯНИЕ          : 4  РАБОТАЕТ\n        PID                : 9001\n', stderr=''),
            ]
            with patch.object(platform_compat, 'IS_WINDOWS', True), \
                 patch.object(platform_compat, 'is_admin', return_value=True), \
                 patch.object(win_zapret.subprocess, 'run', side_effect=responses) as run_mock:
                st = ctrl.start()
            self.assertTrue(st.running)
            self.assertEqual(st.mode, 'service')
            self.assertEqual(st.pid, 9001)
            self.assertTrue(st.service_installed)
            self.assertEqual(run_mock.call_args_list[1].args[0], ['sc.exe', 'start', 'zhub-zapret'])

    def test_diagnostics_returns_expected_check_ids(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            zdir = self._setup_zapret_dir(root)
            ctrl = win_zapret.WinZapretController(data_dir=root / 'data', zapret_dir=zdir)
            with patch.object(platform_compat, 'IS_WINDOWS', True), \
                 patch.object(platform_compat, 'is_admin', return_value=True), \
                 patch.object(ctrl, '_query_service', return_value=(False, False, None)):
                checks = ctrl.diagnostics(api_version=8)
        self.assertEqual(
            [c['id'] for c in checks],
            ['hub', 'winws_binary', 'windivert_driver', 'admin_rights', 'zapret_active', 'config', 'hostlist'],
        )
        by_id = {c['id']: c for c in checks}
        self.assertTrue(by_id['winws_binary']['ok'])
        self.assertTrue(by_id['windivert_driver']['ok'])
        self.assertFalse(by_id['zapret_active']['ok'])


class WindowsNetdiagTests(unittest.TestCase):
    def test_windows_batched_powershell_json_report(self):
        payload = {
            'dns': ['192.168.1.1', 'not-an-ip', 'fe80::1%12'],
            'routes': {
                '1.1.1.1': {'ok': True, 'device': 'Ethernet', 'gateway': '192.168.1.1', 'source': '192.168.1.42', 'table': '12'},
                '2606:4700:4700::1111': {'ok': False, 'detail': 'Route not found'},
                '192.168.1.1': {'ok': True, 'device': 'Ethernet', 'gateway': '0.0.0.0', 'source': '192.168.1.42', 'table': '12'},
                'fe80::1%12': {'ok': True, 'device': 'Ethernet', 'gateway': '::', 'source': 'fe80::5%12', 'table': '12'},
            },
        }
        ps_res = SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr='')
        with patch.object(platform_compat, 'IS_WINDOWS', True), \
             patch.object(netdiag.subprocess, 'run', return_value=ps_res) as run_mock:
            report = netdiag.diagnose_network(mode='zapret')
        run_mock.assert_called_once()
        self.assertEqual(run_mock.call_args.args[0][0], 'powershell')
        self.assertEqual(report['mode'], 'zapret')
        self.assertEqual(report['internet_route'], {'ok': True, 'device': 'Ethernet', 'gateway': '192.168.1.1', 'source': '192.168.1.42', 'table': '12'})
        self.assertFalse(report['ipv6_route']['ok'])
        self.assertEqual([d['address'] for d in report['dns_servers']], ['192.168.1.1', 'fe80::1%12'])
        self.assertIsNone(report['dns_servers'][0]['route']['gateway'])

    def test_windows_fallback_ipconfig_and_route_print(self):
        ipconfig_out = (
            'Ethernet adapter Ethernet:\n'
            '   DNS-серверы. . . . . . . . . . . : 1.1.1.1\n'
            '                                       8.8.8.8\n\n'
        )
        route_out = (
            'IPv4 Route Table\n'
            'Network Destination        Netmask          Gateway       Interface  Metric\n'
            '          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.42     25\n'
            'IPv6 Route Table\n'
            ' 12    281 ::/0                     fe80::1\n'
        )
        side_effects = [
            SimpleNamespace(returncode=1, stdout='', stderr='blocked'),
            SimpleNamespace(returncode=0, stdout=ipconfig_out, stderr=''),
            SimpleNamespace(returncode=0, stdout=route_out, stderr=''),
        ]
        with patch.object(platform_compat, 'IS_WINDOWS', True), \
             patch.object(netdiag.subprocess, 'run', side_effect=side_effects):
            report = netdiag.diagnose_network(mode='off')
        self.assertEqual(report['mode'], 'off')
        self.assertTrue(report['internet_route']['ok'])
        self.assertEqual(report['internet_route']['gateway'], '192.168.1.1')
        self.assertTrue(report['ipv6_route']['ok'])
        self.assertEqual([d['address'] for d in report['dns_servers']], ['1.1.1.1', '8.8.8.8'])


class _FakeRegKey:
    def __init__(self, values=None, subkeys=None):
        self.values = values or {}
        self.subkeys = subkeys or {}


class _FakeWinreg:
    HKEY_LOCAL_MACHINE = 1
    HKEY_CURRENT_USER = 2

    def __init__(self, tree):
        self._tree = tree

    def OpenKey(self, hive, path):
        if isinstance(hive, _FakeRegKey):
            if path not in hive.subkeys:
                raise FileNotFoundError(path)
            return hive.subkeys[path]
        if (hive, path) not in self._tree:
            raise FileNotFoundError(path)
        return self._tree[(hive, path)]

    def EnumKey(self, key, index):
        names = list(key.subkeys.keys())
        if index >= len(names):
            raise OSError('no more keys')
        return names[index]

    def QueryValueEx(self, key, name):
        if name not in key.values:
            raise OSError('not found')
        return key.values[name], 1

    def CloseKey(self, key):
        pass


class WindowsInventoryTests(unittest.TestCase):
    def test_scan_windows_registry_extracts_dedupes_and_filters(self):
        with tempfile.TemporaryDirectory() as temp:
            app_dir = Path(temp) / 'MyTool'
            app_dir.mkdir()
            (app_dir / 'uninstall.exe').write_bytes(b'MZ')
            (app_dir / 'mytool.exe').write_bytes(b'MZ')
            fake_reg = _FakeWinreg({
                (_FakeWinreg.HKEY_LOCAL_MACHINE, r'Software\Microsoft\Windows\CurrentVersion\Uninstall'): _FakeRegKey(subkeys={
                    'Chrome': _FakeRegKey({'DisplayName': 'Google Chrome', 'DisplayIcon': r'"C:\Program Files\Google\Chrome\chrome.exe",0'}),
                    'SysComp': _FakeRegKey({'DisplayName': 'Hidden Component', 'SystemComponent': 1, 'DisplayIcon': r'C:\Windows\foo.exe'}),
                    'KBUpdate': _FakeRegKey({'DisplayName': 'KB1234', 'ReleaseType': 'Security Update'}),
                    'MyTool': _FakeRegKey({'DisplayName': 'My Tool', 'InstallLocation': str(app_dir)}),
                }),
                (_FakeWinreg.HKEY_LOCAL_MACHINE, r'Software\Microsoft\Windows\CurrentVersion\App Paths'): _FakeRegKey(subkeys={
                    'chrome.exe': _FakeRegKey({'': r'C:\Program Files\Google\Chrome\chrome.exe'}),
                    'notepad++.exe': _FakeRegKey({'': r'C:\Program Files\Notepad++\notepad++.exe'}),
                }),
            })
            apps = app_inventory._scan_windows_apps(reg=fake_reg)
        self.assertEqual([a['name'] for a in apps], ['Google Chrome', 'My Tool', 'notepad++'])
        by_name = {a['name']: a for a in apps}
        self.assertEqual(by_name['Google Chrome']['process'], r'C:\Program Files\Google\Chrome\chrome.exe')
        self.assertEqual(by_name['My Tool']['process'], str(app_dir / 'mytool.exe'))
        self.assertEqual(by_name['notepad++']['targets'], [r'C:\Program Files\Notepad++\notepad++.exe'])
        for entry in apps:
            self.assertEqual(set(entry), {'id', 'name', 'icon', 'process', 'targets', 'reason'})


class WindowsServiceTests(unittest.TestCase):
    def _hub(self, zdir: Path):
        h = object.__new__(service.Hub)
        h.lock = threading.Lock()
        h.busy = ''
        h.processes = []
        h.config_path = zdir / 'config'
        h.win_zapret = MagicMock()
        h.win_zapret.status.return_value = win_zapret.WinZapretStatus(
            running=True, mode='subprocess', pid=555,
            winws_path=str(zdir / 'bin' / 'winws.exe'),
            windivert_found=True, is_admin=True, service_installed=False,
            config_exists=True, hostlist_exists=True, last_error='',
        )
        h.win_zapret.diagnostics.return_value = [
            {'id': 'hub', 'label': 'Служба Zhub отвечает', 'ok': True, 'detail': 'API 8 доступен.'},
            {'id': 'winws_binary', 'label': 'winws.exe найден', 'ok': True, 'detail': 'ok'},
        ]
        h.state = {
            'mode': 'zapret', 'strategy': 'old', 'services': ['google'],
            'ratings': {}, 'history': [], 'favorites': [], 'favorite_services': [],
            'notifications': True, 'simple_mode': True, 'auto': True, 'auto_strategy': True,
            'check_interval_minutes': 60, 'custom_domains': ['win.example'], 'rules': [], 'profiles': [],
        }
        h.cancel = threading.Event()
        h.shutdown = threading.Event()
        h.save = lambda: None
        h.log = lambda msg, comparison=None: None
        return h

    def test_windows_status_interface_diagnose_and_vpn_guard(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = root / 'data'
            data.mkdir()
            zdir = root / 'zapret'
            zdir.mkdir()
            h = self._hub(zdir)
            (data / 'state.json').write_text(json.dumps(h.state), encoding='utf-8')
            with patch.object(service, 'DATA', data), \
                 patch.object(service, 'IS_WINDOWS', True), \
                 patch.object(service, 'IS_LINUX', False), \
                 patch.object(service, 'PLATFORM_NAME', 'windows'):
                self.assertIsNone(h.interface())
                st = h.status()
                self.assertEqual(st['platform'], 'windows')
                self.assertEqual(st['capabilities'], {'zapret': True, 'vpn': False})
                self.assertTrue(st['zapret_active'])
                self.assertFalse(st['external_vpn'])
                self.assertEqual(st['winws_info']['pid'], 555)
                diag = h.diagnose()
                self.assertTrue(diag['ok'])
                self.assertEqual(diag['api_version'], 8)
                with self.assertRaisesRegex(RuntimeError, 'только на Linux'):
                    h.start_vpn({'id': 'p1', 'kind': 'vless', 'name': 'Test'})
                with patch.object(service.subprocess, 'run') as run_mock:
                    h.stop_vpn()
                run_mock.assert_not_called()

    def test_windows_update_hosts_uses_lists_path(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = root / 'data'
            data.mkdir()
            zdir = root / 'zapret'
            (zdir / 'lists').mkdir(parents=True)
            h = self._hub(zdir)
            hostlist = zdir / 'lists' / 'zapret-hosts-user.txt'
            with patch.object(service, 'DATA', data), \
                 patch.object(service, 'IS_WINDOWS', True), \
                 patch.object(service, 'zapret_hostlist_path', return_value=hostlist), \
                 patch.object(service, 'catalog', return_value=[{'id': 'google', 'domains': ['google.com']}]):
                h.update_hosts()
            self.assertTrue(hostlist.is_file())
            content = hostlist.read_text(encoding='utf-8')
            self.assertIn('google.com', content)
            self.assertIn('win.example', content)
            h.win_zapret.control.assert_called_once_with('restart', config_path=zdir / 'config')


if __name__ == '__main__':
    unittest.main()
