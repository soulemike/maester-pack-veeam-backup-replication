import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'lab/scripts'))
import run_e2e as runner


class CommandRetentionTests(unittest.TestCase):
    def test_guest_cleanup_timeout_records_incomplete_and_cancels_alarm(self):
        saved = []
        with patch.object(runner, 'load_plan', return_value={'vmIds':['one','two']}), \
             patch.object(runner.signal, 'signal'), patch.object(runner.signal, 'alarm') as alarm, \
             patch.object(runner, 'cleanup_guest_credentials', side_effect=TimeoutError('expired')), \
             patch.object(runner, 'private_json', side_effect=lambda p,v:saved.append(v)):
            with self.assertRaises(TimeoutError):
                runner.cleanup_running_guests(Path('manifest.json'))
        self.assertEqual(alarm.call_args_list[0].args, (360,))
        self.assertEqual(alarm.call_args_list[-1].args, (0,))
        self.assertFalse(saved[0]['complete'])

    def test_only_exact_owned_terminal_bootstraps_are_retired(self):
        vm = '/subscriptions/test/resourceGroups/lab/providers/Microsoft.Compute/virtualMachines/mpvbr-s01234567'
        plan = {'runId': '0123456789abcdef0123456789abcdef'}
        names = ['mpvbr-ssh-vbr-11111111', 'mpvbr-ssh-vbr-22222222',
                 'mpvbr-ssh-vbr-33333333', 'unrelated']
        entries = [{'name': name, 'id': vm+'/runCommands/'+name} for name in names]
        entries += [{'name': 'unrelated'+str(i)} for i in range(16)]
        deleted = []
        saved = []
        binding = "-RunId '"+plan['runId']+"' -ExpectedHostname 'mpvbr-s01234567'"

        def fake(args, **kwargs):
            if args[:2] == ['vm', 'show']:return {}
            url = args[args.index('--url')+1]
            if args[args.index('--method')+1] == 'delete':
                deleted.append(url)
                return {}
            if '/runCommands?' in url:return {'value': entries}
            name = url.split('/runCommands/')[1].split('?')[0]
            return {'id': vm+'/runCommands/'+name, 'properties': {
                'source': {'script': 'foreign' if name.endswith('22222222') else binding},
                'instanceView': {'executionState': 'Running' if name.endswith('33333333') else 'Succeeded'}}}

        with patch.object(runner, 'load_plan', return_value=plan), patch.object(runner, 'assert_owned'), \
             patch.object(runner, 'az', side_effect=fake), \
             patch.object(runner, 'private_json', side_effect=lambda p,v:saved.append(v)):
            runner.prune_completed_bootstraps(Path('manifest.json'), vm)
        self.assertEqual(len(deleted), 1)
        self.assertIn('11111111', deleted[0])
        self.assertEqual(len(saved), 1)


if __name__ == '__main__':
    unittest.main()
