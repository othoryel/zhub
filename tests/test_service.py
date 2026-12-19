import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import call,patch
from types import SimpleNamespace
from zapret_hub import service
from zapret_hub.backup import encrypt_backup, snapshot_settings
class ServiceTests(unittest.TestCase):
 def hub(self):
  h=object.__new__(service.Hub);h.lock=threading.Lock();h.busy='';h.processes=[]
  h.state={'mode':'zapret','strategy':'old','services':['google'],'ratings':{},'history':[],'favorites':[],'favorite_services':[],'notifications':True,'simple_mode':True,'auto':True,'auto_strategy':True,'rules':[],'profiles':[]}
  h.cancel=threading.Event();h.shutdown=threading.Event();h.zapret_running=lambda:True;h.transactions=[];h.logs=[]
  h.save=lambda:None;h.log=lambda message,comparison=None:h.logs.append((message,comparison));h.interface=lambda:'eth0'
  h.write_transaction=lambda tx:h.transactions.append(tx);h.clear_transaction=lambda:None;return h
 def test_mode_failure_does_not_claim_vpn_after_tunnel_stopped(self):
  h=self.hub();h.state['mode']='vpn';h.state['active_profile']='profile'
  with patch.object(h,'stop_vpn') as stop,patch.object(service,'run',side_effect=RuntimeError('systemctl failed')):
   with self.assertRaisesRegex(RuntimeError,'systemctl failed'):h.action({'op':'mode','mode':'zapret'})
  stop.assert_called_once();self.assertEqual(h.state['mode'],'off')
 def test_mode_failure_from_zapret_preserves_previous_mode(self):
  h=self.hub();h.state['mode']='zapret'
  with patch.object(h,'stop_vpn'),patch.object(service,'run',side_effect=RuntimeError('systemctl failed')):
   with self.assertRaisesRegex(RuntimeError,'systemctl failed'):h.action({'op':'mode','mode':'off'})
  self.assertEqual(h.state['mode'],'zapret')
 def test_rules_failure_restores_previous_vpn(self):
  h=self.hub();h.state.update(mode='vpn',active_profile='profile',profiles=[{'id':'profile'}],rules=[],default_route='vpn')
  calls=[]
  def start(profile):
   calls.append((profile,h.state['rules'],h.state['default_route']))
   if len(calls)==1:raise RuntimeError('new route failed')
   h.state['mode']='vpn'
  h.start_vpn=start
  with self.assertRaisesRegex(RuntimeError,'new route failed'):
   h.action({'op':'rules','rules':[{'process':'browser','route':'direct'}],'default_route':'direct'})
  self.assertEqual(len(calls),2);self.assertEqual(h.state['rules'],[]);self.assertEqual(h.state['default_route'],'vpn');self.assertEqual(h.state['mode'],'vpn')
 def test_no_switch_while_vpn(self):
  h=self.hub();h.state['mode']='vpn'
  with self.assertRaises(RuntimeError):h.failover()
 def test_no_switch_when_healthy(self):
  h=self.hub();h.check=lambda:{'google':[{'ok':True,'url':'https://example.com','ms':10}]}
  with patch.object(h,'apply_strategy') as apply:h.failover();apply.assert_not_called()
 def test_no_switch_when_internet_down(self):
  h=self.hub();h.check=lambda:{'google':[{'ok':False,'url':'https://example.com','ms':None}]}
  with patch.object(service,'probe',return_value={'ok':False,'url':'https://example.com','ms':None}),patch.object(h,'apply_strategy') as apply:h.failover();apply.assert_not_called()
 def test_unknown_warp_operation_is_rejected(self):
  h=self.hub()
  with self.assertRaisesRegex(ValueError,'Неизвестная операция'):
   h.action({'op':'warp','enabled':True})
  self.assertFalse(h.lock.locked())
 def test_reject_concurrent_mutation(self):
  h=self.hub();h.lock.acquire()
  with self.assertRaises(RuntimeError):h.action({'op':'check'})
 def test_http_denied_is_not_healthy(self):
  self.assertFalse(self.hub().healthy({'discord':[{'ok':False,'reachable':True,'code':403}]}))
 def test_startup_starts_zapret_for_saved_enabled_mode(self):
  with tempfile.TemporaryDirectory() as temp:
   with patch.object(service,'DATA',Path(temp)),patch.object(service,'run') as run:
    service.Hub()
  self.assertEqual(run.call_args_list,[call(['systemctl','reset-failed','zapret.service']),call(['systemctl','start','zapret.service'])])
 def test_startup_stops_zapret_for_saved_off_mode(self):
  with tempfile.TemporaryDirectory() as temp:
   data=Path(temp);(data/'state.json').write_text(json.dumps({'mode':'off'}))
   with patch.object(service,'DATA',data),patch.object(service,'run') as run:
    hub=service.Hub()
  run.assert_called_once_with(['systemctl','stop','zapret.service'])
  self.assertEqual(hub.state['mode'],'off')
 def test_restart_resets_systemd_start_limit(self):
  with patch.object(service,'run') as run:service.control_zapret('restart')
  self.assertEqual(run.call_args_list,[call(['systemctl','reset-failed','zapret.service']),call(['systemctl','restart','zapret.service'])])
 def test_failed_service_retry_only_rechecks_failed_selected_services(self):
  h=self.hub();h.state.update(services=['bad','good'],results={'bad':[{'ok':False,'url':'bad'}],'good':[{'ok':True,'url':'good'}]})
  h.interface=lambda:'eth0';probes=[]
  def probe(url,interface):probes.append((url,interface));return {'ok':True,'url':url,'ms':12}
  fake_catalog=[{'id':'bad','checks':['bad-1','bad-2']},{'id':'good','checks':['good-1']}]
  with patch.object(service,'catalog',return_value=fake_catalog),patch.object(service,'probe',side_effect=probe):
   result=h.check_failed()
  self.assertEqual(probes,[('bad-1','eth0'),('bad-2','eth0')])
  self.assertEqual(result['good'],[{'ok':True,'url':'good'}]);self.assertEqual([x['ok'] for x in result['bad']],[True,True])
 def test_manual_service_check_limits_probe_to_requested_id(self):
  h=self.hub();h.state['services']=['bad','good'];h.status=lambda:{'api_version':service.API_VERSION}
  probes=[];fake_catalog=[{'id':'bad','checks':['bad-url']},{'id':'good','checks':['good-url']}]
  with patch.object(service,'catalog',return_value=fake_catalog),patch.object(service,'probe',side_effect=lambda url,interface:probes.append(url) or {'ok':True,'url':url,'ms':15}):
   h.action({'op':'check','services':['good']})
  self.assertEqual(probes,['good-url'])
  self.assertEqual(h.state['last_manual_check_at'],h.state['checked_at'])
 def test_import_accepts_hysteria2_and_reports_skipped_insecure_rows(self):
  h=self.hub();h.status=lambda:{'api_version':service.API_VERSION,'profiles':[]}
  secure='hysteria2://secret@example.com:443?obfs=salamander&obfs-password=private&insecure=0'
  insecure='vless://11111111-1111-4111-8111-111111111111@example.com:443?allowInsecure=1'
  reply=h.action({'op':'import','text':secure+'\n'+insecure})
  self.assertEqual(len(h.state['profiles']),1);self.assertEqual(h.state['profiles'][0]['kind'],'hysteria2')
  self.assertEqual(reply['import_summary'],{'accepted':1,'skipped':1})
  self.assertNotIn('private',str(h.logs))
 def test_backup_validation_accepts_hysteria2_and_over_500_profiles(self):
  profiles=[{'id':f'{index:032x}','name':f'Node {index}','kind':'hysteria2',
             'outbound':{'type':'hysteria2','server':'example.com','server_port':443,'password':'secret'}}
            for index in range(501)]
  payload=snapshot_settings({'profiles':profiles,'rules':[],'default_route':'vpn','services':['google'],
   'auto':True,'favorites':[],'favorite_services':[],'notifications':True,'simple_mode':True})
  cleaned=service.validate_backup_payload(payload)
  self.assertEqual(len(cleaned['profiles']),501);self.assertTrue(all(p['kind']=='hysteria2' for p in cleaned['profiles']))
 def test_backup_validation_keeps_older_exports_compatible(self):
  payload=snapshot_settings({'profiles':[],'rules':[],'default_route':'vpn','services':['google'],'auto':True,
   'favorites':[],'favorite_services':[],'notifications':True,'simple_mode':True})
  payload.pop('auto_strategy')
  cleaned=service.validate_backup_payload(payload)
  self.assertTrue(cleaned['auto_strategy'])
 def test_youtube_checks_include_a_bounded_video_cdn_result(self):
  h=self.hub();h.state['services']=['youtube'];h.status=lambda:{'api_version':service.API_VERSION}
  fake_catalog=[{'id':'youtube','checks':['https://www.youtube.test/generate_204']}]
  with patch.object(service,'catalog',return_value=fake_catalog),patch.object(service,'probe',return_value={'url':'https://www.youtube.test/generate_204','ok':True,'ms':12}),patch.object(service,'probe_youtube_video',return_value={'url':'YouTube video CDN','ok':False,'ms':800,'bytes':0}):
   result=h.check()
  self.assertEqual(len(result['youtube']),2);self.assertFalse(result['youtube'][-1]['ok']);self.assertEqual(result['youtube'][-1]['url'],'YouTube video CDN')
 def test_youtube_video_probe_uses_vpn_proxy_when_hub_vpn_is_active(self):
  h=self.hub();h.state.update(services=['youtube'],mode='vpn');h.status=lambda:{'api_version':service.API_VERSION}
  with patch.object(service,'catalog',return_value=[{'id':'youtube','checks':['https://www.youtube.test/']}]),patch.object(service,'probe',return_value={'url':'https://www.youtube.test/','ok':True,'ms':12}),patch.object(service,'probe_youtube_video',return_value={'url':'YouTube video CDN','ok':True,'ms':30,'bytes':262144}) as stream_probe:
   h.check()
  stream_probe.assert_called_once_with('eth0','socks5h://127.0.0.1:19876')
 def test_backup_export_encrypts_vpn_profiles(self):
  h=self.hub();pid='a'*32;h.state['profiles']=[{'id':pid,'name':'Private','kind':'vless','outbound':{'type':'vless','uuid':'private-secret'}}]
  reply=h.action({'op':'backup_export','passphrase':'a-very-long-backup-password'})
  import base64
  blob=base64.b64decode(reply['encrypted'],validate=True)
  self.assertNotIn(b'private-secret',blob)
  from zapret_hub.backup import decrypt_backup
  payload=decrypt_backup(blob,'a-very-long-backup-password')
  self.assertEqual(payload['profiles'][0]['outbound']['uuid'],'private-secret')
 def test_backup_import_restores_settings_and_profiles_without_runtime_mode(self):
  h=self.hub();h.state.update(mode='off',services=['google'],profiles=[]);h.status=lambda:{'api_version':service.API_VERSION}
  hostlist_updates=[];h.update_hosts=lambda:hostlist_updates.append(list(h.state['services']))
  payload=snapshot_settings({'profiles':[{'id':'b'*32,'name':'Restored','kind':'vless','outbound':{'type':'vless','uuid':'secret'}}],
   'rules':[{'process':'browser','route':'direct'}],'default_route':'direct','services':['youtube'],'auto':False,'auto_strategy':False,
   'favorites':[],'favorite_services':['youtube'],'notifications':False,'simple_mode':False})
  import base64
  encoded=base64.b64encode(encrypt_backup(payload,'a-very-long-backup-password')).decode('ascii')
  reply=h.action({'op':'backup_import','encrypted':encoded,'passphrase':'a-very-long-backup-password'})
  self.assertEqual(reply['api_version'],service.API_VERSION);self.assertEqual(h.state['mode'],'off')
  self.assertEqual(h.state['profiles'][0]['name'],'Restored');self.assertEqual(h.state['rules'][0]['route'],'direct')
  self.assertEqual(h.state['services'],['youtube']);self.assertFalse(h.state['auto']);self.assertFalse(h.state['auto_strategy']);self.assertFalse(h.state['notifications'])
  self.assertEqual(hostlist_updates,[['youtube']])
 def test_backup_import_rejects_invalid_payload_and_vpn_mode(self):
  h=self.hub();h.state.update(mode='off',services=['google']);h.status=lambda:{'api_version':service.API_VERSION}
  invalid={'schema':1,'profiles':[],'rules':[],'default_route':'direct','services':['missing'],'auto':True,'favorites':[],'favorite_services':[],'notifications':True,'simple_mode':True}
  import base64
  encoded=base64.b64encode(encrypt_backup(invalid,'a-very-long-backup-password')).decode('ascii');before=h.state.copy()
  with self.assertRaisesRegex(ValueError,'мониторинга'):
   h.action({'op':'backup_import','encrypted':encoded,'passphrase':'a-very-long-backup-password'})
  self.assertEqual(h.state['services'],before['services'])
  with self.assertRaisesRegex(ValueError,'повреждён'):
   h.action({'op':'backup_import','encrypted':'not-base64!','passphrase':'a-very-long-backup-password'})
  h.state['mode']='vpn'
  with self.assertRaisesRegex(RuntimeError,'отключи VPN'):
   h.action({'op':'backup_import','encrypted':encoded,'passphrase':'a-very-long-backup-password'})
  self.assertEqual(h.state['mode'],'vpn')
 def test_settings_store_service_favorites_and_notification_preference(self):
  h=self.hub();h.state['services']=['youtube','discord'];h.status=lambda:{'api_version':service.API_VERSION};h.update_hosts=lambda:None
  fake_catalog=[{'id':'youtube','checks':['https://youtube.test'],'domains':[]},{'id':'discord','checks':['https://discord.test'],'domains':[]}]
  with patch.object(service,'catalog',return_value=fake_catalog),patch.object(h,'update_hosts') as update_hosts:
   reply=h.action({'op':'settings','services':['youtube','discord'],'favorite_services':['discord'],'notifications':False,'auto':False,'auto_strategy':False})
   self.assertEqual(reply['api_version'],service.API_VERSION)
   self.assertEqual(h.state['favorite_services'],['discord']);self.assertFalse(h.state['notifications'])
   self.assertFalse(h.state['auto']);self.assertFalse(h.state['auto_strategy'])
   update_hosts.assert_not_called()
   with self.assertRaisesRegex(ValueError,'входить в мониторинг'):
    h.action({'op':'settings','services':['youtube'],'favorite_services':['discord'],'notifications':True,'auto':True})
 def test_settings_reject_non_boolean_auto_options(self):
  h=self.hub();h.status=lambda:{'api_version':service.API_VERSION}
  with self.assertRaisesRegex(ValueError,'логическими'):
   h.action({'op':'settings','services':['google'],'favorite_services':[],'notifications':True,'auto':True,'auto_strategy':'yes'})
 def test_vpn_ping_returns_selected_profile_icmp_result(self):
  h=self.hub();h.state['profiles']=[{'id':'profile-1','kind':'vless','outbound':{'server':'vpn.example','server_port':443}}]
  h.status=lambda:{'api_version':service.API_VERSION,'vpn_pings':h.state.get('vpn_pings',{})}
  result=SimpleNamespace(returncode=0,stdout='64 bytes from vpn.example: icmp_seq=1 ttl=52 time=42.7 ms',stderr='')
  with patch.object(service.subprocess,'run',return_value=result) as ping:
   reply=h.action({'op':'ping_vpn','id':'profile-1'})
  self.assertAlmostEqual(reply['vpn_pings']['profile-1']['ms'],42.7)
  self.assertTrue(reply['vpn_pings']['profile-1']['ok'])
  self.assertEqual(ping.call_args.args[0],['ping','-n','-c','1','-W','2','-I','eth0','--','vpn.example'])
 def test_vpn_ping_rejects_unknown_profile(self):
  h=self.hub()
  with self.assertRaisesRegex(ValueError,'не найден'):
   h.action({'op':'ping_vpn','id':'missing'})
 def test_vpn_ping_handles_servers_that_ignore_icmp(self):
  h=self.hub();h.state['profiles']=[{'id':'profile-1','kind':'wireguard','endpoint':{'peers':[{'address':'vpn.example','port':51820}]}}]
  h.status=lambda:{'api_version':service.API_VERSION,'vpn_pings':h.state.get('vpn_pings',{})}
  with patch.object(service.subprocess,'run',return_value=SimpleNamespace(returncode=1,stdout='',stderr='100% packet loss')):
   reply=h.action({'op':'ping_vpn','id':'profile-1'})
  self.assertFalse(reply['vpn_pings']['profile-1']['ok'])
  self.assertIn('ICMP',reply['vpn_pings']['profile-1']['detail'])
 def test_vpn_ping_reads_openvpn_remote_host(self):
  profile={'kind':'openvpn','config':'client\nremote vpn.example 1194 udp\n'}
  with patch.object(service.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout='time<1 ms',stderr='')) as ping:
   result=service.ping_vpn_server(profile)
  self.assertTrue(result['ok']);self.assertTrue(result['under_1ms'])
  self.assertEqual(ping.call_args.args[0][-1],'vpn.example')
 def test_vpn_ping_formats_sub_millisecond_response_without_rounding_to_zero(self):
  output=SimpleNamespace(returncode=0,stdout='time=0.04 ms',stderr='')
  with patch.object(service.subprocess,'run',return_value=output):
   result=service.ping_vpn_server({'kind':'vless','outbound':{'server':'vpn.example'}})
  self.assertEqual(result['ms'],0.0);self.assertTrue(result['under_1ms'])
 def test_vpn_ping_rejects_control_characters_in_server_address(self):
  profile={'kind':'vless','outbound':{'server':'vpn.example\x00--help'}}
  with patch.object(service.subprocess,'run') as ping, self.assertRaisesRegex(ValueError,'корректный адрес'):
   service.ping_vpn_server(profile,'eth0')
  ping.assert_not_called()
 def test_settings_restart_zapret_only_when_monitored_services_change(self):
  h=self.hub();h.status=lambda:{'api_version':service.API_VERSION};fake_catalog=[{'id':'google','checks':['https://google.test'],'domains':[]},{'id':'reddit','checks':['https://reddit.test'],'domains':[]}]
  with patch.object(service,'catalog',return_value=fake_catalog),patch.object(h,'update_hosts') as update_hosts:
   h.action({'op':'settings','services':['google','reddit'],'favorite_services':[],'notifications':True,'auto':True})
  update_hosts.assert_called_once_with()
 def test_preferences_validate_and_persist_ui_settings(self):
  h=self.hub();favorite=service.strategies()[0]['id'];h.status=lambda:{'api_version':service.API_VERSION}
  reply=h.action({'op':'preferences','favorites':[favorite],'simple_mode':False})
  self.assertEqual(reply['api_version'],service.API_VERSION);self.assertEqual(h.state['favorites'],[favorite]);self.assertFalse(h.state['simple_mode'])
  with self.assertRaisesRegex(ValueError,'избранных'):
   h.action({'op':'preferences','favorites':['invalid'],'simple_mode':True})
 def test_installation_diagnostics_report_system_and_files(self):
  h=self.hub()
  def systemctl(args,**kwargs):
   output={'is-active':'active','is-enabled':'enabled','show':'loaded'}[args[1]]
   return SimpleNamespace(returncode=0,stdout=output,stderr='')
  with patch.object(service.subprocess,'run',side_effect=systemctl),patch('pathlib.Path.is_file',return_value=True),patch('pathlib.Path.stat',return_value=SimpleNamespace(st_size=10)):
   report=h.diagnose()
  self.assertTrue(report['ok']);self.assertEqual(report['api_version'],service.API_VERSION);self.assertTrue(all(check['ok'] for check in report['checks']))
 def test_installation_diagnostics_highlight_stopped_zapret(self):
  h=self.hub()
  def systemctl(args,**kwargs):
   output={'is-active':'failed','is-enabled':'enabled','show':'loaded'}[args[1]]
   return SimpleNamespace(returncode=1 if args[1]=='is-active' else 0,stdout=output,stderr='')
  with patch.object(service.subprocess,'run',side_effect=systemctl),patch('pathlib.Path.is_file',return_value=True),patch('pathlib.Path.stat',return_value=SimpleNamespace(st_size=10)):
   report=h.diagnose()
  status=next(check for check in report['checks'] if check['id']=='zapret_active')
  self.assertFalse(report['ok']);self.assertFalse(status['ok']);self.assertEqual(status['detail'],'failed')
 def test_status_reports_undo_without_exposing_snapshot_filename(self):
  h=self.hub()
  with tempfile.TemporaryDirectory() as temp:
   data=Path(temp);snapshot=data/'undo-secret-name.config';snapshot.write_text('previous config')
   state={'mode':'zapret','profiles':[],'undo_snapshot':snapshot.name,'undo_strategy':'old','favorites':[],'simple_mode':True,'history':[],'services':[]}
   (data/'state.json').write_text(json.dumps(state))
   h.busy='';h.state=state
   with patch.object(service,'DATA',data),patch.object(service.subprocess,'run',return_value=SimpleNamespace(returncode=0)):
    reply=h.status()
  self.assertTrue(reply['undo_available']);self.assertNotIn('undo_snapshot',reply)
 def test_undo_restores_previous_strategy_and_is_one_step(self):
  h=self.hub()
  with tempfile.TemporaryDirectory() as temp:
   data=Path(temp);backup=data/'undo-deadbeef.config';backup.write_text('previous config')
   current=Path(temp)/'live-config';current.write_text('current config')
   h.config_path=current;h.state.update(strategy='new',undo_snapshot=backup.name,undo_strategy='old',undo_comparison={'before':{'strategy':'Old'},'after':{'strategy':'New'}},ratings={'old':{'results':{'google':[{'ok':True}]}}})
   h.status=lambda:{'api_version':service.API_VERSION}
   with patch.object(service,'DATA',data):
    h.restore_config=lambda text:current.write_text(text)
    h.action({'op':'undo_strategy'})
   self.assertEqual(current.read_text(),'previous config');self.assertEqual(h.state['strategy'],'old')
   self.assertFalse(h.state['undo_available'] if 'undo_available' in h.state else h.state['undo_snapshot'])
   self.assertFalse(backup.exists());self.assertEqual(h.transactions[-1],{'config':'previous config','strategy':'old','consume_undo':True})
   self.assertIn('Возвращена предыдущая стратегия',h.logs[-1][0])
 def test_undo_failure_keeps_snapshot_and_recovery_journal(self):
  h=self.hub()
  with tempfile.TemporaryDirectory() as temp:
   data=Path(temp);backup=data/'undo-deadbeef.config';backup.write_text('previous config')
   h.config_path=data/'live-config';h.config_path.write_text('current config')
   h.state.update(strategy='new',undo_snapshot=backup.name,undo_strategy='old')
   h.restore_config=lambda _:(_ for _ in ()).throw(RuntimeError('restart failed'))
   with patch.object(service,'DATA',data),patch.object(h,'status',return_value={}):
    with self.assertRaisesRegex(RuntimeError,'restart failed'):h.action({'op':'undo_strategy'})
   self.assertTrue(backup.exists());self.assertEqual(h.transactions[-1],{'config':'current config','strategy':'new'})
 def test_zapret_control_rejects_unknown_action(self):
  with self.assertRaises(ValueError):service.control_zapret('reload')
