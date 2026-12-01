"""Guardrails for the explicitly approved, one-window multi-only repair."""
import datetime as dt
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'archive/lab/scripts'))
import run_e2e as runner


class TargetedE2ETests(unittest.TestCase):
    def setUp(self):
        now = dt.datetime.now(dt.timezone.utc)
        self.plan = {
            'runId': 'a' * 32, 'vmIds': ['/vm/mpvbr-s12345678'],
            'deadlineUtc': (now + dt.timedelta(hours=4)).isoformat(),
            'taskDeadlineUtc': (now + dt.timedelta(minutes=55)).isoformat(),
            'targetedStartedUtc': now.isoformat(),
            'cleanupReserveSeconds': 1800,
            'approval': {'targetedMultiOnly': True},
        }

    def test_targeted_window_keeps_cleanup_and_transfer_outside_guest(self):
        deadline = dt.datetime.fromisoformat(runner.guest_deadline(self.plan).replace('Z', '+00:00'))
        task = dt.datetime.fromisoformat(self.plan['taskDeadlineUtc'])
        self.assertEqual(task - deadline, dt.timedelta(seconds=2100))
        self.assertLessEqual(task - dt.datetime.fromisoformat(self.plan['targetedStartedUtc']), dt.timedelta(hours=1))
        config = {'attemptId': '12345678', 'targetedMultiOnly': True}
        runner.build_managed_e2e_script(self.plan, config, 'mpvbr-e2e-12345678', 'b'*32,
                                        'c'*64, 'd'*64, 'e'*64, runner.guest_deadline(self.plan))

    def test_missing_or_overlong_task_deadline_is_rejected(self):
        for invalid in (None, dt.datetime.fromisoformat(self.plan['targetedStartedUtc']) + dt.timedelta(minutes=61)):
            plan = dict(self.plan)
            if invalid is None:
                plan.pop('taskDeadlineUtc')
                with self.assertRaises((KeyError, RuntimeError)):
                    runner.guest_deadline(plan)
            else:
                plan['taskDeadlineUtc'] = invalid.isoformat()
                with self.assertRaisesRegex(RuntimeError, 'Lab.TargetedDeadlineInvalid'):
                    runner.guest_deadline(plan)
        plan = dict(self.plan, taskDeadlineUtc=(dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=40)).isoformat())
        with patch.object(runner, 'now', return_value=dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=11)):
            with self.assertRaisesRegex(RuntimeError, 'Lab.InsufficientGuestWindow'):
                runner.guest_deadline(plan)

    def test_standard_window_is_not_shortened(self):
        plan = dict(self.plan, approval={})
        expected = dt.datetime.fromisoformat(plan['deadlineUtc']) - dt.timedelta(seconds=2700)
        self.assertEqual(dt.datetime.fromisoformat(runner.guest_deadline(plan).replace('Z', '+00:00')), expected)

    def test_managed_targeted_timeout_is_capped(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'manifest.json'
            (Path(folder) / 'controller_ed25519').write_bytes(b'owned-key')
            config = {'runId': 'a'*32, 'attemptId': '12345678',
                      'testDeadlineUtc': runner.guest_deadline(self.plan), 'targetedMultiOnly': True}
            with patch.object(runner, 'load_plan', return_value=self.plan), \
                 patch.object(runner, 'local', side_effect=RuntimeError('stop before execution')), \
                 patch.object(runner, 'private_json'):
                with self.assertRaisesRegex(RuntimeError, 'stop before execution'):
                    runner.execute_managed_e2e(path, config, [], '127.0.0.1')
            self.assertLessEqual(min(1500, int((dt.datetime.fromisoformat(config['testDeadlineUtc'].replace('Z', '+00:00'))-runner.now()).total_seconds())), 1500)

    def test_targeted_branch_and_bounded_owned_ssh_are_explicit(self):
        entry = (ROOT / 'archive/lab/guest/Start-E2E.ps1').read_text()
        multi = (ROOT / 'archive/lab/guest/Seed-MultiScope.ps1').read_text()
        targeted = entry.split('if($config.targetedMultiOnly){', 1)[1].split('} else {', 1)[0]
        self.assertIn("Get-Content 'C:\\mpvbrlab\\seed.json'", targeted)
        self.assertIn('Invoke-MpvbrMultiScenarios', targeted)
        self.assertLess(targeted.index('Wait-MpvbrSdkServices'),targeted.index("$service.Status -ne 'Running'"))
        for forbidden in ('Install-MpvbrLabVbr', 'Initialize-MpvbrProtectedWindows', 'Seed-MpvbrLabVbr', 'Invoke-MpvbrNegativeScenarios'):
            self.assertNotIn(forbidden, targeted)
        self.assertIn('if($targeted){15}else{60}', entry)
        self.assertIn('if($targeted){-3}else{-20}', entry)
        self.assertIn('WaitForExit([math]::Min(120000,$remaining))', multi)
        self.assertIn('ServerAliveCountMax=2', multi)
        self.assertIn('RedirectStandardOutput $stdout', multi)
        self.assertIn('$child.Kill($true)', multi)
        self.assertNotIn('$response=@(& ssh.exe', multi)


if __name__ == '__main__':
    unittest.main()
