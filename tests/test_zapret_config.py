import unittest
from pathlib import Path

from zapret_hub.platform_compat import assets_dir
from zapret_hub.zapret_config import (
    ConfigValidationError,
    ZapretConfig,
    ZapretRule,
    compile_winws_args,
    list_fake_bins,
    parse_linux_config,
    render_linux_config,
    render_winws_command,
    validate_config,
    validate_strategy_slug,
)


class ZapretConfigTests(unittest.TestCase):
    def test_parses_live_imported_config_accurately(self):
        cfg_path = assets_dir() / 'imported' / 'config'
        cfg = parse_linux_config(cfg_path.read_text(encoding='utf-8'))
        self.assertEqual(cfg.fwtype, 'nftables')
        self.assertEqual(cfg.mode_filter, 'autohostlist')
        self.assertTrue(cfg.disable_ipv6)
        self.assertTrue(cfg.nfqws_enable)
        self.assertEqual(cfg.nfqws_tcp_pkt_out, 9)
        self.assertEqual(cfg.nfqws_udp_pkt_out, 9)
        self.assertEqual(len(cfg.rules), 9)
        self.assertEqual(cfg.rules[0].protocol, 'udp')
        self.assertEqual(cfg.rules[0].ports, '443')
        self.assertEqual(cfg.rules[0].fake_quic, 'quic_initial_www_google_com.bin')
        self.assertEqual(cfg.rules[1].filter_l7, 'discord,stun')
        self.assertEqual(cfg.rules[3].hostlist_mode, 'custom_domains')
        self.assertIn('youtube.com', cfg.rules[3].hostlist_domains)
        self.assertEqual(cfg.rules[4].ip_id, 'zero')
        self.assertTrue(cfg.rules[8].any_protocol)
        self.assertEqual(cfg.rules[8].cutoff, 'n2')
        validate_config(cfg)

    def test_parses_all_54_bundled_presets_without_error(self):
        base = assets_dir() / 'imported'
        files = [base / 'config'] + sorted((base / 'zapret.cfgs' / 'configurations').iterdir())
        files = [p for p in files if p.is_file()]
        self.assertGreaterEqual(len(files), 54)
        for path in files:
            with self.subTest(preset=path.name):
                text = path.read_text(encoding='utf-8', errors='replace')
                cfg = parse_linux_config(text)
                self.assertGreater(len(cfg.rules), 0, f'{path.name} parsed 0 rules')
                validate_config(cfg)
                rendered = render_linux_config(cfg)
                self.assertIn("NFQWS_OPT='", rendered)
                # Verify rendered single-quoted config round-trips cleanly.
                reparsed = parse_linux_config(rendered)
                self.assertEqual(len(reparsed.rules), len(cfg.rules))

    def test_render_linux_config_is_allowlist_only_and_shell_inert(self):
        cfg = ZapretConfig(
            fwtype='nftables',
            mode_filter='autohostlist',
            rules=[
                ZapretRule(
                    protocol='tcp',
                    ports='80,443',
                    hostlist_mode='hostlist_placeholder',
                    dpi_desync='fake,multisplit',
                    split_pos='2,sniext+1',
                    fooling='md5sig',
                    repeats=6,
                    fake_tls='tls_clienthello_www_google_com.bin',
                    hostlist_exclude='zapret-hosts-user-exclude.txt',
                ),
            ],
        )
        rendered = render_linux_config(cfg)
        self.assertIn("NFQWS_OPT='", rendered)
        self.assertNotIn('INIT_FW_PRE_UP_HOOK', rendered)
        self.assertNotIn('INIT_FW_POST_UP_HOOK', rendered)
        self.assertNotIn('LISTS_RELOAD', rendered)
        self.assertNotIn('WS_USER', rendered)
        self.assertNotIn('NFQWS=', rendered)
        body = rendered.split("NFQWS_OPT='", 1)[1].rsplit("'", 1)[0]
        for forbidden in ("'", '"', '\\', '$', '`', '*', '?', '[', ']', '\x00'):
            self.assertNotIn(forbidden, body)

    def test_validation_rejects_shell_injection_and_path_traversal(self):
        bad_cases = [
            ZapretConfig(fwtype='nftables;id'),
            ZapretConfig(mode_filter='$(whoami)'),
            ZapretConfig(nfqws_ports_tcp='80,99999'),
            ZapretConfig(nfqws_ports_udp='443-80'),
            ZapretConfig(nfqws_tcp_pkt_out=True),  # type: ignore[arg-type]
            ZapretConfig(rules=[ZapretRule(dpi_desync='fake;reboot')]),
            ZapretConfig(rules=[ZapretRule(fooling='md5sig`id`')]),
            ZapretConfig(rules=[ZapretRule(fake_tls='../../etc/passwd.bin')]),
            ZapretConfig(rules=[ZapretRule(fake_tls='not_a_bin.txt')]),
            ZapretConfig(rules=[ZapretRule(hostlist_file='../secret.txt')]),
            ZapretConfig(rules=[ZapretRule(hostlist_mode='custom_domains', hostlist_domains='bad host!$(x)')]),
            ZapretConfig(rules=[ZapretRule(hostlist_mode='ipset', ipset_file='')]),
            ZapretConfig(rules=[ZapretRule(repeats=99)]),
            ZapretConfig(rules=[ZapretRule(ttl=300)]),
            ZapretConfig(rules=[ZapretRule(cutoff='x9')]),
            ZapretConfig(rules=[ZapretRule(ip_id='bad')]),
        ]
        for cfg in bad_cases:
            with self.subTest(cfg=cfg):
                with self.assertRaises(ConfigValidationError):
                    validate_config(cfg)

    def test_render_rejects_unsafe_zapret_root(self):
        cfg = ZapretConfig(rules=[ZapretRule(dpi_desync='multisplit', hostlist_mode='none')])
        with self.assertRaises(ConfigValidationError):
            render_linux_config(cfg, zapret_root='/opt/zapret;id')
        with self.assertRaises(ConfigValidationError):
            render_linux_config(cfg, zapret_root='/opt/../etc')

    def test_validate_strategy_slug(self):
        self.assertEqual(validate_strategy_slug('My Fast Preset'), 'my-fast-preset')
        self.assertEqual(validate_strategy_slug('game_v2'), 'game_v2')
        for bad in ('', '../evil', 'a/b', 'a\\b', 'bad;cmd', 'кириллица'):
            with self.subTest(slug=bad):
                with self.assertRaises(ConfigValidationError):
                    validate_strategy_slug(bad)

    def test_compile_winws_args_and_command(self):
        cfg = ZapretConfig(
            mode_filter='autohostlist',
            nfqws_ports_tcp='80,443',
            nfqws_ports_udp='443,50000-50100',
            rules=[
                ZapretRule(
                    protocol='tcp',
                    ports='443',
                    hostlist_mode='hostlist_placeholder',
                    dpi_desync='fake,multisplit',
                    fake_tls='tls_clienthello_www_google_com.bin',
                    hostlist_exclude='zapret-hosts-user-exclude.txt',
                ),
                ZapretRule(
                    protocol='udp',
                    ports='443',
                    hostlist_mode='hostlist_noauto_placeholder',
                    dpi_desync='fake',
                    fake_quic='quic_initial_www_google_com.bin',
                ),
            ],
        )
        zdir = Path(r'C:\Program Files\zhub\zapret')
        args = compile_winws_args(cfg, zapret_dir=zdir)
        self.assertEqual(args[0], '--wf-tcp=80,443')
        self.assertEqual(args[1], '--wf-udp=443,50000-50100')
        self.assertIn('--new', args)
        joined = ' '.join(args)
        self.assertNotIn('<HOSTLIST>', joined)
        self.assertNotIn('<HOSTLIST_NOAUTO>', joined)
        self.assertNotIn('FWTYPE', joined)
        self.assertNotIn('DISABLE_IPV6', joined)
        self.assertIn('tls_clienthello_www_google_com.bin', joined)
        self.assertIn('--hostlist-auto=', joined)
        cmd = render_winws_command(cfg, zapret_dir=zdir)
        self.assertTrue(cmd.startswith('winws.exe '))
        self.assertIn('"--dpi-desync-fake-tls=C:\\Program Files\\zhub\\zapret\\files\\fake\\tls_clienthello_www_google_com.bin"', cmd)
        self.assertIn('"--dpi-desync-fake-quic=C:\\Program Files\\zhub\\zapret\\files\\fake\\quic_initial_www_google_com.bin"', cmd)

    def test_compile_winws_args_falls_back_to_bundled_assets_fake_dir(self):
        import os
        import tempfile
        from unittest.mock import patch
        cfg = ZapretConfig(
            rules=[ZapretRule(protocol='tcp', ports='443', hostlist_mode='none', dpi_desync='fake', fake_tls='tls_clienthello_www_google_com.bin')],
        )
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {'ZHUB_ZAPRET_DIR': tmp}):
                args = compile_winws_args(cfg)
        joined = ' '.join(args)
        self.assertIn(str(assets_dir() / 'imported' / 'files' / 'fake' / 'tls_clienthello_www_google_com.bin'), joined)

    def test_list_fake_bins_finds_bundled_files(self):
        bins = list_fake_bins()
        self.assertIn('tls_clienthello_www_google_com.bin', bins)
        self.assertIn('quic_initial_www_google_com.bin', bins)


if __name__ == '__main__':
    unittest.main()
