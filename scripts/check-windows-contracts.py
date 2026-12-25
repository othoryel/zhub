"""Source-level guard rails. Run alongside the installer payload check."""
from pathlib import Path
import unittest

root = Path(__file__).resolve().parents[1]
src = root / 'crates/zhub-core/src'
setup = (root / 'packaging/windows/zhub-setup.nsi').read_text('utf8')


class WindowsContracts(unittest.TestCase):
    def test_external_process_ownership(self):
        # conflicts.rs is intentionally excluded: stop_conflict_target uses taskkill.exe
        # only on user-confirmed conflict PIDs re-verified under AppManager::op_lock.
        platform_files = [
            p for p in (src / 'platform').glob('*.rs')
            if p.name not in ('conflicts.rs', 'tests.rs')
        ]
        targets = platform_files + [src / 'updater.rs', src / 'components.rs']
        for path in targets:
            text = path.read_text('utf8')
            self.assertFalse('"taskkill"' in text, str(path))
            self.assertFalse('["stop", "WinDivert"]' in text, str(path))

    def test_startup_is_optional_and_cleaned_up(self):
        self.assertIn('NSD_GetState} $StartupCheckbox', setup)
        self.assertIn('NSD_Check} $StartupCheckbox', setup)
        self.assertTrue('WriteRegStr HKCU "$' in setup and 'zhub-startup.exe' in setup)
        uninstall = setup.split('Section "Uninstall"')[1]
        self.assertIn('ReadRegStr', uninstall)
        self.assertIn('DeleteRegValue HKCU', uninstall)
        self.assertIn('zhub-startup.exe', uninstall)
        runner = (root / 'packaging/windows/zhub-startup.nsi').read_text('utf8')
        self.assertIn('RequestExecutionLevel user', runner)
        self.assertIn('ExecShell "runas"', runner)

    def test_finish_launch_and_desktop_are_independent(self):
        self.assertIn('MUI_FINISHPAGE_RUN_FUNCTION LaunchZHub', setup)
        self.assertIn('MUI_FINISHPAGE_SHOWREADME_FUNCTION CreateDesktopShortcut', setup)
        self.assertNotIn('MUI_FINISHPAGE_RUN_NOTCHECKED', setup)
        self.assertNotIn('MUI_FINISHPAGE_SHOWREADME_NOTCHECKED', setup)
        launch = setup.split('Function LaunchZHub')[1].split('FunctionEnd')[0]
        self.assertIn(r'ExecShell "runas" "$INSTDIR\zhub.exe"', launch)
        self.assertNotIn('--minimized', launch)
        self.assertNotIn('ShowWindow $mui.FinishPage.ShowReadme', setup)
        self.assertIn('EnableWindow $mui.FinishPage.ShowReadme 0', setup)
        self.assertIn(r'IfFileExists "$DESKTOP\ZHub.lnk" done', setup)

    def test_no_interactive_installers(self):
        text = (src / 'components.rs').read_text('utf8')
        self.assertFalse('"--interactive"' in text)
        for option in ['DO_NOT_LAUNCH=1', '/qn']:
            self.assertTrue(option in text, option)


if __name__ == '__main__':
    unittest.main()
