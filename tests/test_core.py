import base64
import json
import unittest
from zapret_hub.core import *

class CoreTests(unittest.TestCase):
 def test_domains_reject_ip_and_shell(self):
  self.assertEqual(domains('*.discord.com\n1.2.3.0/24\n$(touch /tmp/x)\nyoutube.com\n# test'),['discord.com','youtube.com'])
 def test_catalog(self):
  items={s['id']:s for s in catalog()};self.assertTrue({'youtube','discord','steam','google','github','reddit'}<=set(items))
  self.assertEqual(items['discord']['checks'][1],'https://cdn.discordapp.com/embed/avatars/0.png')
 def test_strategies_preserve_firewall(self):
  self.assertGreaterEqual(len(strategies()),54)
  s=prepare_strategy('FWTYPE=iptables\n--new ^\n','FWTYPE=nftables\n');self.assertIn('FWTYPE=nftables',s);self.assertNotIn('^',s)
 def test_vless_reality(self):
  p=parse_link('vless://11111111-1111-4111-8111-111111111111@example.com:443?security=reality&pbk=abc&sid=ff&fp=chrome#Test')
  self.assertEqual(p['outbound']['tls']['reality']['public_key'],'abc')
  c=singbox_config(p,[{'process':'firefox','route':'direct'}],'eth0')
  self.assertEqual(c['route']['rules'][-1]['process_name'],['firefox'])
  self.assertEqual(c['route']['final'],'vpn')
 def test_ss(self):
  b=base64.b64encode(b'aes-128-gcm:secret').decode();p=parse_link('ss://'+b+'@example.com:8388#SS');self.assertEqual(p['outbound']['password'],'secret')
 def test_vmess(self):
  p={'add':'example.com','port':'443','id':'11111111-1111-4111-8111-111111111111','net':'ws','path':'/test','tls':'tls'}
  v=parse_link('vmess://'+base64.b64encode(json.dumps(p).encode()).decode());self.assertEqual(v['outbound']['transport']['path'],'/test')
 def test_hysteria2_salamander_link_and_sing_box_config(self):
  p=parse_link('hysteria2://p%40ss@example.com:443?sni=cdn.example.com&obfs=salamander&obfs-password=secret&alpn=h3#Node')
  self.assertEqual(p['kind'],'hysteria2');self.assertEqual(p['name'],'Node')
  self.assertEqual(p['outbound']['password'],'p@ss')
  self.assertEqual(p['outbound']['tls'],{'enabled':True,'server_name':'cdn.example.com','alpn':['h3']})
  self.assertEqual(p['outbound']['obfs'],{'type':'salamander','password':'secret'})
  config=singbox_config(p,[],'eth0')
  self.assertEqual(config['outbounds'][1]['type'],'hysteria2')
 def test_hysteria2_requires_safe_tls_and_valid_obfs(self):
  with self.assertRaisesRegex(ValueError,'отключает проверку TLS'):
   parse_link('hysteria2://secret@example.com:443?insecure=1')
  with self.assertRaisesRegex(ValueError,'нужен пароль obfs'):
   parse_link('hysteria2://secret@example.com:443?obfs=salamander')
 def test_subscription_import_accepts_over_500_and_reports_bad_lines(self):
  secure='hysteria2://secret@example.com:443?insecure=0'
  insecure='vless://11111111-1111-4111-8111-111111111111@example.com:443?allowInsecure=1'
  profiles,rejected=import_profiles_report('\n'.join([secure]*501+[insecure]))
  self.assertEqual(len(profiles),501);self.assertEqual(len(rejected),1);self.assertEqual(rejected[0][0],502)
  with self.assertRaisesRegex(ValueError,'1 до 1000'):
   import_profiles_report('\n'.join([secure]*1001))
 def test_wg_hooks_rejected(self):
  with self.assertRaises(ValueError):parse_wireguard('[Interface]\nPostUp=touch /tmp/x\n[Peer]\n')
 def test_ovpn_hooks_rejected(self):
  for line in ['up /tmp/a','plugin /tmp/a','config /tmp/a','log /etc/passwd','ca /etc/shadow','management 0.0.0.0 1234']:
   with self.assertRaises(ValueError):sanitize_openvpn('client\nremote vpn.example.com 1194\n'+line)
 def test_ovpn_routes_stripped(self):
  s=sanitize_openvpn('client\nremote vpn.example.com 1194\nredirect-gateway def1\n<ca>\ncertificate\n</ca>');self.assertNotIn('redirect-gateway',s)
 def test_unsupported_transport_rejected(self):
  with self.assertRaises(ValueError):parse_link('vless://11111111-1111-4111-8111-111111111111@example.com:443?type=xhttp')
 def test_insecure_tls_rejected(self):
  with self.assertRaises(ValueError):parse_link('trojan://secret@example.com:443?allowInsecure=1')
 def test_vpn_probe_forced_through_proxy_with_direct_default(self):
  p=parse_link('trojan://test@example.com:443')
  c=singbox_config(p,[],'eth0','direct')
  self.assertEqual(c['route']['final'],'direct')
  self.assertEqual(c['route']['rules'][0],{'inbound':['hub-check'],'action':'route','outbound':'vpn'})
  self.assertEqual(c['inbounds'][0]['listen'],'127.0.0.1')
 def test_custom_strategies_merge_dynamically_and_windows_process_path(self):
  import tempfile
  from pathlib import Path
  with tempfile.TemporaryDirectory() as tmp:
   cdir=Path(tmp)
   self.assertFalse(any(s.get('custom') for s in strategies(cdir)))
   (cdir/'my-fast.config').write_text('FWTYPE=nftables\n',encoding='utf-8')
   merged=strategies(cdir)
   custom=[s for s in merged if s.get('custom')]
   self.assertEqual(len(custom),1)
   self.assertEqual(custom[0]['id'],'custom-my-fast')
  p=parse_link('trojan://test@example.com:443')
  c=singbox_config(p,[{'process':r'C:\Program Files\App\app.exe','route':'direct'},{'process':r'\\srv\share\bin.exe','route':'vpn'}],None)
  self.assertNotIn('bind_interface',c['outbounds'][0])
  self.assertNotIn('default_interface',c['route'])
  self.assertIn('process_path',c['route']['rules'][-2])
  self.assertIn('process_path',c['route']['rules'][-1])
 def test_platform_compat_ping_and_atomic_write(self):
  import tempfile
  from pathlib import Path
  from zapret_hub.platform_compat import atomic_write, is_abs_process_path, parse_ping_output, read_file_bounded
  self.assertTrue(is_abs_process_path('/usr/bin/firefox'))
  self.assertTrue(is_abs_process_path(r'C:\Windows\System32\notepad.exe'))
  self.assertTrue(is_abs_process_path(r'\\server\share\app.exe'))
  self.assertFalse(is_abs_process_path('firefox.exe'))
  en=parse_ping_output('Reply from 1.1.1.1: bytes=32 time=24ms TTL=57',0)
  self.assertTrue(en['ok']);self.assertEqual(en['ms'],24.0)
  ru=parse_ping_output('Ответ от 1.1.1.1: число байт=32 время<1мс TTL=57',0)
  self.assertTrue(ru['ok']);self.assertTrue(ru['under_1ms']);self.assertEqual(ru['ms'],1.0)
  fail=parse_ping_output('Reply from 192.168.1.1: Destination host unreachable.',0)
  self.assertFalse(fail['ok'])
  with tempfile.TemporaryDirectory() as tmp:
   f=Path(tmp)/'test.txt'
   atomic_write(f,'hello мир')
   self.assertEqual(read_file_bounded(f,100).decode('utf-8'),'hello мир')
   with self.assertRaises(ValueError):
    read_file_bounded(f,4)
if __name__=='__main__':unittest.main()
