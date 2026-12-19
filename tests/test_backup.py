import unittest
from zapret_hub.backup import decrypt_backup, encrypt_backup, snapshot_settings


class BackupTests(unittest.TestCase):
 def payload(self):
  return {'schema':1,'profiles':[{'id':'profile1','name':'Personal','kind':'vless','outbound':{'password':'secret-value'}}],
          'rules':[{'process':'browser','route':'direct'}],'default_route':'vpn','services':['youtube'],
          'auto':True,'auto_strategy':False,'favorites':['strategy1'],'favorite_services':['youtube'],'notifications':True,'simple_mode':False}

 def test_encrypted_backup_round_trips_without_exposing_secrets(self):
  payload=self.payload();blob=encrypt_backup(payload,'a-long-test-passphrase')
  self.assertNotIn(b'secret-value',blob);self.assertEqual(decrypt_backup(blob,'a-long-test-passphrase'),payload)

 def test_backup_rejects_short_password_and_corrupted_files(self):
  with self.assertRaisesRegex(ValueError,'12'):
   encrypt_backup(self.payload(),'short')
  blob=encrypt_backup(self.payload(),'a-long-test-passphrase')
  corrupted=blob[:-1]+bytes([blob[-1]^1])
  with self.assertRaisesRegex(ValueError,'пароль|повреждён'):
   decrypt_backup(corrupted,'a-long-test-passphrase')

 def test_backup_rejects_wrong_password_and_unsupported_header(self):
  blob=encrypt_backup(self.payload(),'a-long-test-passphrase')
  with self.assertRaisesRegex(ValueError,'пароль|повреждён'):
   decrypt_backup(blob,'another-long-test-passphrase')
  with self.assertRaisesRegex(ValueError,'Формат'):
   decrypt_backup(b'not a backup','a-long-test-passphrase')

 def test_snapshot_settings_includes_interval_and_custom_domains_defaults(self):
  snap=snapshot_settings({'profiles':[],'rules':[],'default_route':'vpn','services':['youtube']})
  self.assertEqual(snap['check_interval_minutes'],60)
  self.assertEqual(snap['custom_domains'],[])
  self.assertTrue(snap['auto_strategy'])
  snap2=snapshot_settings({'check_interval_minutes':30,'custom_domains':['example.com']})
  self.assertEqual(snap2['check_interval_minutes'],30)
  self.assertEqual(snap2['custom_domains'],['example.com'])
