import datetime as dt
import sys
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'archive/lab/scripts'))
import run_e2e as runner


class DirectMultiTests(unittest.TestCase):
    def test_direct_budget_keeps_thirty_minutes_for_cleanup(self):
        now=dt.datetime.now(dt.timezone.utc)
        plan={'deadlineUtc':(now+dt.timedelta(hours=4)).isoformat(),
              'taskDeadlineUtc':(now+dt.timedelta(minutes=55)).isoformat(),
              'cleanupReserveSeconds':1800,'approval':{'directMultiAttempt':True}}
        self.assertGreater(runner.budget_timeout(plan,9000),1490)
        self.assertLessEqual(runner.budget_timeout(plan,9000),1500)
        plan['taskDeadlineUtc']=(now+dt.timedelta(hours=5)).isoformat()
        with self.assertRaisesRegex(RuntimeError,'Lab.DirectWindowInsufficient'):
            runner.budget_timeout(plan,9000)

    def test_direct_flow_does_not_repeat_original_work(self):
        script=(ROOT/'archive/lab/guest/Invoke-DirectMulti.ps1').read_text()
        for forbidden in ('Install-MpvbrLabVbr','Seed-MpvbrLabVbr','Initialize-MpvbrProtectedWindows','Invoke-MpvbrNegativeScenarios'):
            self.assertNotIn(forbidden,script)
        self.assertIn('Wait-MpvbrSdkServices',script)
        self.assertIn('[math]::Min(480',script)
        self.assertIn('-ReserveSeconds 330',script)
        self.assertIn('$envLimit -ge 240',script)
        self.assertIn("$envLimit-30",script)
        self.assertIn('$ProgressPreference=',script)
        self.assertIn('-LimitSeconds 90',script)
        self.assertIn('$child.Kill($true)',script)
        self.assertIn('RedirectStandardOutput $stdout',script)
        self.assertIn('Lab.DirectJournalInventoryMismatch',script)
        self.assertIn('MultiComplete=$complete',script)

    def test_direct_runner_has_exact_scope_binding_and_final_cleanup(self):
        script=(ROOT/'archive/lab/scripts/run_direct_multi.py').read_text()
        self.assertIn('scope.get(\'BundleSha256\')!=config[\'bundleSha256\']',script)
        self.assertIn("with (folder/'direct-launch.started').open('x')",script)
        self.assertIn('ThreadPoolExecutor(max_workers=2)',script)
        self.assertIn('runner.cleanup_running_guests(path)',script)
        self.assertIn('runner.close_scp(path)',script)
        self.assertIn('lab.deallocate(path)',script)


if __name__=='__main__':unittest.main()
