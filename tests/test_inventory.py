import sys
import tempfile
import unittest
from pathlib import Path
from zapret_hub.app_inventory import installed_apps, executable
class InventoryTests(unittest.TestCase):
 @unittest.skipIf(sys.platform == 'win32', 'POSIX shell wrapper test')
 def test_no_execution(self):
  with tempfile.TemporaryDirectory() as d:
   marker=Path(d)/'executed';script=Path(d)/'launcher';script.write_text('#!/bin/sh\ntouch '+str(marker)+'\n');script.chmod(0o755)
   self.assertIsNone(executable(str(script)));self.assertFalse(marker.exists())
 @unittest.skipIf(sys.platform == 'win32', 'POSIX .desktop/usr/bin test')
 def test_hidden_user_override_and_names(self):
  with tempfile.TemporaryDirectory() as d:
   user=Path(d)/'user';system=Path(d)/'system';user.mkdir();system.mkdir()
   base='[Desktop Entry]\nType=Application\nName=Example\nExec=/usr/bin/true\n'
   (system/'test.desktop').write_text(base);(user/'test.desktop').write_text(base+'Hidden=true\n')
   self.assertEqual(installed_apps([user,system]),[])
   (user/'test.desktop').write_text(base+'Name[ru]=Приложение\n');apps=installed_apps([user,system]);self.assertEqual(len(apps),1);self.assertEqual(apps[0]['name'],'Приложение')
 @unittest.skipIf(sys.platform == 'win32', 'POSIX shell wrapper test')
 def test_wrapper_is_resolved_without_running(self):
  with tempfile.TemporaryDirectory() as d:
   s=Path(d)/'wrapper';s.write_text('#!/bin/sh\nflags="test"\nexec /usr/bin/true "$@"\n');s.chmod(0o755)
   self.assertEqual(executable(str(s)),str(Path('/usr/bin/true').resolve()))
 def test_shared_runtime_not_assigned(self):self.assertIsNone(executable('python3 app.py'))

 def test_steam_game_not_mapped_to_whole_steam(self):self.assertIsNone(executable('/usr/bin/steam steam://rungameid/570'))
