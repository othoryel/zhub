import os
os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from PySide6.QtCore import QCoreApplication, QEvent, QSettings
from PySide6.QtWidgets import QApplication
from zapret_hub import app as ui

STATE={'installed':True,'api_version':7,'mode':'zapret','zapret_active':True,'busy':'','auto':True,'auto_strategy':True,'next_check':9999999999,
       'favorites':[],'favorite_services':[],'notifications':True,'simple_mode':True,'undo_available':False,
       'strategy':'one','strategies':[{'id':'one','name':'Original'}], 'catalog':[{'id':'youtube','name':'YouTube','checks':['https://www.youtube.com/generate_204']}],
       'services':['youtube'],'profiles':[{'id':'vpn1','name':'Example','kind':'vless'}],'rules':[],'history':[]}
APPS=[{'id':'zen','name':'Zen Browser','process':'/opt/zen/zen','targets':['/opt/zen/zen'],'icon':'','reason':''},
      {'id':'chat','name':'ChatGPT','process':'/opt/chat/ChatGPT','targets':['/opt/chat/ChatGPT','/opt/chat/codex'],'icon':'','reason':''}]
class UITests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):cls.qt=QApplication.instance() or QApplication([]);cls.qt.setStyleSheet(ui.STYLE)
 def setUp(self):
  self._tmp_settings=tempfile.TemporaryDirectory()
  self._qsettings=QSettings(str(Path(self._tmp_settings.name)/'zhub.ini'),QSettings.IniFormat)
  self._qsettings.clear();self._qsettings.sync()
  self.p0=patch.object(ui,'QSettings',return_value=self._qsettings)
  self.p1=patch.object(ui,'rpc',return_value=dict(STATE));self.p2=patch.object(ui,'installed_apps',return_value=APPS);self.p0.start();self.p1.start();self.p2.start()
  self.w=ui.Window();self.w.timer.stop()
  for t in list(self.w.tasks):t.wait()
  self.qt.processEvents();self.w.render(dict(STATE));self.requests=[];self.w.call=lambda op,**kw:self.requests.append((op,kw))
 def tearDown(self):
  self.w.timer.stop();self.w.power._animation_timer.stop();self.w.weather_layer.timer.stop()
  self.w.tray.hide();self.w.hide();self.w.deleteLater()
  QCoreApplication.sendPostedEvents(None,QEvent.DeferredDelete);self.qt.processEvents()
  self.p2.stop();self.p1.stop();self.p0.stop();self._tmp_settings.cleanup()
 def test_power_animation_runs_continuously(self):
  self.assertTrue(self.w.power._animation_timer.isActive());self.assertLessEqual(self.w.power._animation_timer.interval(),50)
 def test_application_identity_matches_the_desktop_launcher(self):
  qt_app=Mock()
  with patch.object(ui,'QApplication',return_value=qt_app),patch.object(ui,'Window') as window_type,patch.object(ui.sys,'exit'):
   ui.main()
  qt_app.setApplicationName.assert_called_once_with('zhub')
  qt_app.setDesktopFileName.assert_called_once_with('zapret-hub')
  window_type.return_value.show.assert_called_once_with()
  self.assertFalse(self.w.windowIcon().isNull())
  from pathlib import Path
  root=Path(__file__).resolve().parents[1]
  for installer in ('install.sh','update.sh'):
   desktop_source=(root/installer).read_text(encoding='utf-8')
   self.assertIn('Icon=/opt/zapret-hub/assets/zhub.svg',desktop_source)
   self.assertIn('StartupWMClass=zhub',desktop_source)
 def test_refresh_coalesces_overlapping_status_requests(self):
  scheduled=[];self.w.task=lambda fn,success,error=None:scheduled.append((fn,success,error))
  self.w.polling=False;self.w.refresh();self.w.refresh()
  self.assertEqual(len(scheduled),1);self.assertTrue(self.w.polling)
 def test_warp_integration_is_absent_from_ui(self):
  self.assertFalse(hasattr(self.w,'warp_card'))
  self.assertFalse(hasattr(self.w,'toggle_warp'))
  self.assertNotIn('WARP',ui.STYLE)
 def test_vpn_reveals_servers(self):
  self.w.select_mode('vpn');self.assertFalse(self.w.server_box.isHidden());self.assertEqual(self.w.home_servers.currentData(),'vpn1')
  self.w.power_clicked();self.assertEqual(self.requests[-1],('vpn',{'id':'vpn1'}))
 def test_power_and_tray_toggle(self):
  self.w.power_clicked();self.assertEqual(self.requests[-1],('mode',{'mode':'off'}));self.w.tray_power.trigger();self.assertEqual(len(self.requests),2)
 def test_tray_connects_the_selected_vpn_profile(self):
  self.w.tray_vpn.trigger()
  self.assertEqual(self.requests[-1],('vpn',{'id':'vpn1'}))
  self.assertEqual(self.w.mode,'vpn')
 def test_tray_vpn_opens_setup_without_profiles_and_disables_when_connected(self):
  state=dict(STATE);state['profiles']=[];self.w.render(state)
  self.assertTrue(self.w.tray_vpn.isEnabled())
  self.w.tray_vpn.trigger()
  self.assertEqual(self.w.nav.currentRow(),3);self.assertIn('Добавь VPN-сервер',self.w.banner.text())
  connected=dict(STATE);connected.update(mode='vpn',active_profile='vpn1');self.w.render(connected)
  self.assertFalse(self.w.tray_vpn.isEnabled());self.assertEqual(self.w.tray_vpn.text(),'VPN подключён')
 def test_auto_check_and_auto_strategy_selection_are_saved_separately(self):
  self.w.render(dict(STATE));self.w.auto.setChecked(False);self.w.auto_strategy.setChecked(False)
  self.w.save_services()
  self.assertEqual(self.requests[-1][0],'settings')
  self.assertFalse(self.requests[-1][1]['auto']);self.assertFalse(self.requests[-1][1]['auto_strategy'])
 def test_new_auto_settings_wait_for_updated_service(self):
  self.w.render(dict(STATE,api_version=6));self.assertFalse(self.w.save_monitor_button.isEnabled())
  with patch.object(ui.QMessageBox,'warning') as warning:
   ui.Window.save_services(self.w)
  self.assertEqual(self.requests,[]);warning.assert_called_once()
 def test_vpn_ping_button_targets_selected_profile(self):
  self.w.vpns.selectRow(0);self.w.update_controls();self.assertTrue(self.w.ping_vpn_button.isEnabled())
  self.w.ping_vpn();self.assertEqual(self.requests[-1],('ping_vpn',{'id':'vpn1'}))
 def test_vpn_ping_requires_api_seven(self):
  self.w.render(dict(STATE,api_version=6));self.w.vpns.selectRow(0);self.w.update_controls()
  self.assertFalse(self.w.ping_vpn_button.isEnabled())
  scheduled=[];self.w.task=lambda *args:scheduled.append(args)
  with patch.object(ui.QMessageBox,'warning') as warning:
   ui.Window.call(self.w,'ping_vpn',id='vpn1')
  self.assertFalse(scheduled);warning.assert_called_once()
  self.assertIn('API 7',warning.call_args.args[2])
 def test_vpn_ping_result_is_rendered_in_server_table(self):
  state=dict(STATE);state['vpn_pings']={'vpn1':{'ok':True,'ms':24}}
  self.w.render(state)
  self.assertEqual(self.w.vpns.item(0,3).text(),'24 мс')
 def test_initial_ui_mode_matches_saved_vpn_mode(self):
  state=dict(STATE);state.update(mode='vpn',active_profile='vpn1',zapret_active=False)
  self.w.loaded=False;self.w.render(state)
  self.assertEqual(self.w.mode,'vpn');self.assertTrue(self.w.mode_buttons['vpn'].isChecked())
 def test_network_check_button_displays_resolver_and_routes(self):
  report={'mode':'vpn','internet_route':{'ok':True,'device':'zh-tun','gateway':None,'source':'172.29.0.1'},
   'ipv6_route':{'ok':False,'detail':'Маршрут не найден'},'dns_servers':[{'address':'192.168.1.1','route':{'ok':True,'device':'enp3s0','gateway':'192.168.1.1','source':'192.168.1.149'}}],
   'note':'Снимок маршрута. Это не проверка утечки.'}
  with patch.object(ui,'diagnose_network',return_value=report) as check,patch.object(ui.QMessageBox,'information') as dialog:
   self.w.check_network()
   for task in list(self.w.tasks):task.wait()
   self.qt.processEvents()
  check.assert_called_once_with('zapret');self.assertIn('192.168.1.1',dialog.call_args.args[2]);self.assertIn('zh-tun',dialog.call_args.args[2])
 def test_encrypted_backup_controls_require_api_v5(self):
  self.w.render(dict(STATE));self.assertTrue(self.w.export_backup_button.isEnabled());self.assertTrue(self.w.import_backup_button.isEnabled())
  old=dict(STATE);old['api_version']=4;self.w.render(old)
  self.assertFalse(self.w.export_backup_button.isEnabled());self.assertFalse(self.w.import_backup_button.isEnabled())
 def test_backup_export_writes_only_encrypted_owner_readable_file(self):
  import base64,stat,tempfile
  from pathlib import Path
  from zapret_hub.backup import encrypt_backup,decrypt_backup
  password='a-very-long-backup-password';plain={'schema':1,'vpn_secret':'private-value'};encrypted=base64.b64encode(encrypt_backup(plain,password)).decode('ascii')
  with tempfile.TemporaryDirectory() as temp:
   path=Path(temp)/'settings.zhub'
   with patch.object(ui.QFileDialog,'getSaveFileName',return_value=(str(path),'')),patch.object(ui.QInputDialog,'getText',side_effect=[(password,True),(password,True)]),patch.object(ui,'rpc',return_value={'encrypted':encrypted}):
    self.w.export_backup()
    for task in list(self.w.tasks):task.wait()
    self.qt.processEvents()
   self.assertTrue(path.is_file())
   if os.name!='nt':self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
   blob=path.read_bytes();self.assertNotIn(b'private-value',blob);self.assertEqual(decrypt_backup(blob,password),plain)
 def test_installed_apps_no_manual_process_input(self):
  self.assertFalse(hasattr(self.w,'proc'));self.assertEqual(self.w.apps_table.item(0,0).text(),'Zen Browser')
 def test_routes_expand_helpers_and_default(self):
  self.w.apps_table.cellWidget(1,1).setCurrentIndex(1);self.w.default_route.setCurrentIndex(1);self.w.save_rules()
  op,data=self.requests[-1];self.assertEqual(op,'rules');self.assertEqual(data['default_route'],'direct');self.assertEqual(len(data['rules']),2)
 def test_poll_does_not_discard_unsaved_routes(self):
  self.w.apps_table.cellWidget(0,1).setCurrentIndex(2);self.w.render(dict(STATE));self.assertEqual(self.w.apps_table.cellWidget(0,1).currentIndex(),2)
 def test_search_filters_installed_apps(self):
  self.w.search.setText('chat');self.assertTrue(self.w.apps_table.isRowHidden(0));self.assertFalse(self.w.apps_table.isRowHidden(1))
 def service_state(self):
  s=dict(STATE);s['catalog']=[
   {'id':'youtube','name':'YouTube','checks':['main','video']},
   {'id':'discord','name':'Discord','checks':['web','cdn']},
   {'id':'twitch','name':'Twitch','checks':['web']},
  ];s['services']=['youtube','discord','twitch'];s['results']={
   'youtube':[{'url':'main','ok':True,'code':200},{'url':'video','ok':True,'code':200}],
   'discord':[{'url':'web','ok':False,'code':0},{'url':'cdn','ok':True,'code':200}],
  }
  self.w.loaded=False;self.w.render(s);return s
 def test_service_search_and_failure_filter(self):
  self.service_state();self.w.service_filter.setCurrentIndex(1)
  self.assertTrue(self.w.services.isRowHidden(0));self.assertFalse(self.w.services.isRowHidden(1));self.assertTrue(self.w.services.isRowHidden(2))
  self.assertIn('Показано 1 из 3',self.w.service_summary.text());self.assertIn('Сбои 1',self.w.service_summary.text())
  self.w.services_search.setText('twi');self.assertTrue(self.w.services.isRowHidden(1));self.assertIn('Показано 0 из 3',self.w.service_summary.text())
 def test_unchecked_service_filter_and_hidden_selection_preservation(self):
  self.service_state();self.w.service_filter.setCurrentIndex(2)
  self.assertTrue(self.w.services.isRowHidden(0));self.assertTrue(self.w.services.isRowHidden(1));self.assertFalse(self.w.services.isRowHidden(2))
  self.w.save_services();op,data=self.requests[-1]
  self.assertEqual(op,'settings');self.assertEqual(data['services'],['youtube','discord','twitch'])
  self.assertEqual(data['favorite_services'],[]);self.assertTrue(data['notifications'])
 def test_retry_failed_services_action_is_available_only_for_failures(self):
  self.service_state();self.assertTrue(self.w.retry_failed_button.isEnabled());self.w.retry_failed_button.click()
  self.assertEqual(self.requests[-1],('check_failed',{}))
  s=dict(STATE);s['results']={'youtube':[{'ok':True,'url':'main'}]};self.w.render(s)
  self.assertFalse(self.w.retry_failed_button.isEnabled())
 def test_home_favorites_update_from_service_table_and_check_one_service(self):
  self.service_state();row=next(i for i in range(self.w.services.rowCount()) if self.w.services.item(i,2).data(ui.Qt.UserRole)=='youtube')
  self.w.services.item(row,1).setCheckState(ui.Qt.Checked)
  self.assertEqual(self.w.favorite_services_list.count(),1)
  self.assertIn('YouTube',self.w.favorite_services_list.item(0).text())
  self.w.favorite_services_list.setCurrentRow(0);self.w.favorite_service_check_button.click()
  self.assertEqual(self.requests[-1],('check',{'services':['youtube']}))
 def test_favorite_services_stay_in_monitoring_and_save_notifications(self):
  self.service_state();row=next(i for i in range(self.w.services.rowCount()) if self.w.services.item(i,2).data(ui.Qt.UserRole)=='twitch')
  self.w.services.item(row,1).setCheckState(ui.Qt.Checked)
  self.assertEqual(self.w.services.item(row,0).checkState(),ui.Qt.Checked)
  self.w.services.item(row,0).setCheckState(ui.Qt.Unchecked)
  self.assertEqual(self.w.services.item(row,1).checkState(),ui.Qt.Unchecked)
  self.w.notify_failures.setChecked(False);self.w.save_services()
  self.assertFalse(self.requests[-1][1]['notifications']);self.assertNotIn('twitch',self.requests[-1][1]['favorite_services'])
 def test_notifications_only_fire_for_state_transitions(self):
  self.w.render(dict(STATE));failure=dict(STATE);failure['results']={'youtube':[{'url':'main','ok':False,'code':0}]}
  with patch.object(self.w.tray,'showMessage') as notify:
   self.w.render(failure);self.w.render(failure)
   self.assertEqual(notify.call_count,1);self.assertIn('YouTube',notify.call_args.args[1])
   recovered=dict(STATE);recovered['results']={'youtube':[{'url':'main','ok':True,'code':200}]};self.w.render(recovered)
   self.assertEqual(notify.call_count,2);self.assertIn('Снова доступны',notify.call_args.args[1])
 def test_manual_check_notifies_only_after_completion_once(self):
  self.w.render(dict(STATE))
  busy=dict(STATE);busy.update(busy='check',checked_at=10,last_manual_check_at=10)
  done=dict(busy);done.update(busy='',checked_at=10,last_manual_check_at=10,
   results={'youtube':[{'url':'page','ok':True},{'url':'YouTube video CDN','ok':False}]})
  with patch.object(self.w.tray,'showMessage') as notify:
   self.w.render(busy);self.assertEqual(notify.call_count,0)
   self.w.render(done);self.assertEqual(notify.call_count,1)
   self.assertIn('Проверка завершена',notify.call_args.args[1]);self.assertIn('YouTube не отвечает',notify.call_args.args[1])
   self.w.render(done);self.assertEqual(notify.call_count,1)
 def test_subscription_import_shows_accepted_and_skipped_profile_counts(self):
  result=dict(STATE);result['import_summary']={'accepted':667,'skipped':3}
  self.w.task=lambda fn,success,error=None:success(fn())
  with patch.object(ui,'rpc',return_value=result),patch.object(ui.QMessageBox,'warning') as warning:
   ui.Window.call(self.w,'import',text='subscription')
  self.assertIn('Добавлено VPN-профилей: 667',self.w.banner.text())
  self.assertIn('Пропущено: 3',self.w.banner.text());warning.assert_called_once()
 def test_subscription_import_requires_updated_service_api(self):
  self.w.render(dict(STATE,api_version=5));called=[];self.w.task=lambda *args:called.append(args)
  with patch.object(ui.QMessageBox,'warning') as warning:
   ui.Window.call(self.w,'import',text='hysteria2://sample@example.com:443')
  self.assertFalse(called);warning.assert_called_once()
  self.assertIn('API 6',warning.call_args.args[2])
 def test_search_filters_strategies(self):
  s=dict(STATE);s['strategies']=[{'id':'one','name':'Original'},{'id':'two','name':'Discord Fix'}]
  self.w.render(s);self.w.strategy_search.setText('discord')
  self.assertTrue(self.w.presets.isRowHidden(0));self.assertFalse(self.w.presets.isRowHidden(1))
 def test_favorites_can_be_filtered_and_saved(self):
  s=dict(STATE);s['strategies']=[{'id':'one','name':'Original'},{'id':'two','name':'Discord Fix'}]
  self.w.render(s);self.w.presets.selectRow(1);self.w.toggle_favorite();self.w.favorite_filter.setCurrentIndex(1)
  self.assertTrue(self.w.presets.isRowHidden(0));self.assertFalse(self.w.presets.isRowHidden(1))
  self.w.save_preferences();self.assertEqual(self.requests[-1],('preferences',{'favorites':['two'],'simple_mode':True}))
 def test_simple_and_detailed_modes_toggle_navigation(self):
  self.assertTrue(self.w.nav.item(2).isHidden());self.assertTrue(self.w.nav.item(4).isHidden())
  self.w.detailed_mode.setChecked(True);self.assertFalse(self.w.nav.item(2).isHidden());self.assertFalse(self.w.nav.item(4).isHidden())
  self.w.nav.setCurrentRow(2);self.w.detailed_mode.setChecked(False)
  self.assertTrue(self.w.nav.item(2).isHidden());self.assertEqual(self.w.nav.currentRow(),0)
 def test_hidden_strategy_cannot_be_selected(self):
  s=dict(STATE);s['strategies']=[{'id':'one','name':'Original'},{'id':'two','name':'Discord Fix'}]
  self.w.render(s);self.w.presets.selectRow(0);self.w.strategy_search.setText('discord')
  with self.assertRaisesRegex(ValueError,'видимую строку'):self.w.selected(self.w.presets)
 def test_external_vpn_banner_is_provider_neutral(self):
  s=dict(STATE);s['external_vpn']='external'
  self.w.render(s)
  self.assertIn('внешний VPN',self.w.banner.text())
  self.assertEqual(self.w.banner.text(),'Обнаружен внешний VPN. Zhub не управляет им.')
 def test_history_shows_before_and_after_comparison(self):
  s=dict(STATE);s['history']=[{'time':1,'message':'Переключили стратегию','comparison':{'before':{'strategy':'Old','passed':2,'total':4,'median_ms':90},'after':{'strategy':'New','passed':4,'total':4,'median_ms':30}}}]
  self.w.render(s);self.w.show_history_comparison(0,0)
  self.assertIn('До  Old · 2/4 адресов · 90 мс',self.w.history_detail.text())
  self.assertIn('После  New · 4/4 адресов · 30 мс',self.w.history_detail.text())
 def test_installation_wizard_formats_results(self):
  with patch.object(ui.QMessageBox,'exec',return_value=0):self.w.show_diagnostics({'ok':False,'checks':[{'ok':False,'label':'Zapret','detail':'не запущен'}]})
  self.assertIn('исправь пункты',self.w.banner.text())
 def test_installation_wizard_falls_back_when_backend_api_is_old(self):
  s=dict(STATE);s['api_version']=2;self.w.render(s);report={'ok':False,'checks':[]}
  with patch.object(ui,'local_diagnose',return_value=report) as diagnose,patch.object(ui.QMessageBox,'exec',return_value=0):
   self.w.check_installation()
   for task in list(self.w.tasks):task.wait()
   self.qt.processEvents()
  diagnose.assert_called_once();self.assertIn('Проверка завершена',self.w.banner.text())
 def test_tray_exposes_shortcuts_and_current_status(self):
  actions=[action.text() for action in self.w.tray.contextMenu().actions()]
  self.assertIn('Проверить сервисы',actions);self.assertIn('Перепроверить сбои',actions);self.assertIn('Проверить установку',actions)
  self.assertIn('Zapret работает',self.w.tray.toolTip())
 def test_stopped_zapret_shows_recovery_hint_and_blocks_strategy_scan(self):
  s=dict(STATE);s['zapret_active']=False
  self.w.render(s)
  self.assertIn('Служба Zapret остановлена',self.w.banner.text())
  self.assertFalse(self.w.scan_button.isEnabled())
  self.assertTrue(self.w.power.isEnabled())
  self.w.power_clicked();self.assertEqual(self.requests[-1],('mode',{'mode':'zapret'}))
 def test_off_mode_has_clear_status(self):
  s=dict(STATE);s.update(mode='off',zapret_active=False)
  self.w.render(s)
  self.assertEqual(self.w.banner.text(),'Zapret выключен. Нажми кнопку чтобы включить.')
 def test_youtube_video_failure_recommends_strategy_scan(self):
  s=dict(STATE);s['results']={'youtube':[{'url':'YouTube video CDN','ok':False,'code':0,'ms':5000}]}
  self.w.render(s)
  self.assertIn('Видеопоток YouTube не отвечает',self.w.banner.text());self.assertTrue(self.w.scan_button.isEnabled())
 def test_every_endpoint_failure_visible(self):
  s=dict(STATE);s['results']={'youtube':[{'url':'main','ok':False,'code':0},{'url':'images','ok':True,'code':204}]}
  self.w.render(s);self.assertEqual(self.w.services.item(0,4).text(),'1 / 2 доступны')
 def test_conflicting_shared_app_targets_are_rejected(self):
  self.w.apps=[{'name':'Parent','process':'/shared','targets':['/shared','/helper'],'icon':'','reason':''},{'name':'Helper','process':'/helper','targets':['/helper'],'icon':'','reason':''}]
  self.w.populate_apps([]);self.w.apps_table.cellWidget(0,1).setCurrentIndex(1);self.w.apps_table.cellWidget(1,1).setCurrentIndex(2)
  with self.assertRaisesRegex(ValueError,'делят процесс'):
   self.w.collect_rules()
 def test_no_mutations_while_busy(self):
  self.w.inflight=True;self.w.update_controls();self.assertFalse(self.w.power.isEnabled());self.assertFalse(self.w.tray_power.isEnabled())
