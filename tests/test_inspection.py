import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sentinel import inspection, inspection_guest
from sentinel.project import PROJECT_DIR


class InspectionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        shutil.copytree(PROJECT_DIR / 'data', self.root / 'data')
        shutil.copy(PROJECT_DIR / 'config.example.json', self.root / 'config.json')
        self.rows = inspection.catalog(self.root)
        self.status = {p: 'affected' for p in self.rows}
        self.applied = []
        self.after_error = False

    def guest(self, root, target, spec):
        if 'selected' in spec:
            self.applied.extend(spec['selected'])
            self.status.update({p: 'patched' for p in spec['selected']})
            return {'steps': [{'package': p, 'status': 'verified'} for p in self.applied], 'seconds': 2.8}
        if self.applied and self.after_error:
            raise ValueError('Lost connection')
        packages = {
            p: {'version': self.rows[p]['fixed' if state == 'patched' else 'baseline'],
                'status': state, 'function_ok': True}
            for p, state in self.status.items()
        }
        return {'machine': 'lab', 'tcp_listeners': [], 'packages': packages, 'hostname': 'test', 'release': 'Ubuntu'}

    def run_flow(self, protected=(), budget=7):
        with patch('sentinel.inspection.guest', side_effect=self.guest), patch('sentinel.inspection.services', return_value=[]):
            before = inspection.inspect(self.root, budget, protected)
            return inspection.apply(self.root, before['id'])

    def test_recheck_matches_applied_selection_to_findings(self):
        record = self.run_flow(budget=7)
        self.assertEqual(record['status'], 'verified')
        self.assertEqual(
            set(self.applied),
            {'aiohttp', 'python3-oauthlib', 'openssh-server-config', 'sysctl-network-config'},
        )
        self.assertEqual(record['comparison']['before_score'], 44.0)
        self.assertEqual(record['comparison']['after_score'], 4.3)
        self.assertEqual(len(record['comparison']['resolved']), 6)
        self.assertTrue(record['verified_optimum'])
        self.assertEqual(record, inspection.read_record(self.root, record['id']))
        with self.assertRaisesRegex(ValueError, 'already been used'):
            inspection.apply(self.root, record['id'])

    def test_live_inspection_shows_knapsack_outperforming_both_greedy_methods(self):
        with patch('sentinel.inspection.guest', side_effect=self.guest), patch('sentinel.inspection.services', return_value=[]):
            b5 = inspection.inspect(self.root, 5)
            b6 = inspection.inspect(self.root, 6)
        self.assertGreater(
            b5['comparisons']['knapsack']['total_score_units'],
            b5['comparisons']['score']['total_score_units'],
        )
        self.assertGreater(
            b6['comparisons']['knapsack']['total_score_units'],
            b6['comparisons']['ratio']['total_score_units'],
        )

    def test_protected_and_unknown_are_never_patched(self):
        self.status['aiohttp'] = 'review'
        self.status['openssh-server-config'] = 'patched'
        self.status['sysctl-network-config'] = 'patched'
        record = self.run_flow(['update_python3_oauthlib'], budget=7)
        self.assertEqual(self.applied, ['python3-twisted'])
        self.assertEqual(record['comparison']['unassessed'], ['CVE-2024-23334'])

    def test_cis_config_observation_handles_baseline_fixed_and_review(self):
        spec_ssh = {'baseline': 'PermitRootLogin yes', 'fixed': 'PermitRootLogin no'}
        with patch('sentinel.inspection_guest.package_version', return_value='PermitRootLogin yes'), \
             patch('sentinel.inspection_guest.functional', return_value=True):
            self.assertEqual(inspection_guest.observe('openssh-server-config', spec_ssh)['status'], 'affected')
        with patch('sentinel.inspection_guest.package_version', return_value='PermitRootLogin no'), \
             patch('sentinel.inspection_guest.functional', return_value=True):
            self.assertEqual(inspection_guest.observe('openssh-server-config', spec_ssh)['status'], 'patched')
        with patch('sentinel.inspection_guest.package_version', return_value='PermitRootLogin prohibit-password'), \
             patch('sentinel.inspection_guest.functional', return_value=True):
            self.assertEqual(inspection_guest.observe('openssh-server-config', spec_ssh)['status'], 'review')

    def test_patched_lab_performs_read_only_recheck(self):
        self.status = dict.fromkeys(self.rows, 'patched')
        record = self.run_flow()
        self.assertEqual(record['status'], 'rechecked')
        self.assertEqual(self.applied, [])
        self.assertEqual(record['comparison']['resolved'], [])

    def test_lost_recheck_cannot_be_counted_as_success(self):
        self.after_error = True
        record = self.run_flow()
        self.assertEqual(record['status'], 'unverified')
        self.assertNotIn('comparison', record)
        self.assertEqual(record['recheck_error'], 'Lost connection')

    def test_guest_rejects_drift_before_running_an_update(self):
        spec = {'selected': ['aiohttp'], 'catalog': self.rows, 'machine': 'lab',
                'versions': dict.fromkeys(self.rows, 'baseline')}
        with patch('sentinel.inspection_guest.platform.freedesktop_os_release', return_value={'ID': 'ubuntu', 'VERSION_ID': '24.04'}), \
             patch('pathlib.Path.read_text', return_value='lab'), \
             patch('sentinel.inspection_guest.package_version', return_value='changed'), \
             patch('sentinel.inspection_guest.update') as update:
            with self.assertRaisesRegex(ValueError, 'versions changed'):
                inspection_guest.main(spec)
            update.assert_not_called()

    def test_unexpected_apt_dependency_stops_before_installation(self):
        with patch('sentinel.inspection_guest.command', return_value='Inst python3-twisted\nInst unrelated') as cmd:
            with self.assertRaisesRegex(RuntimeError, 'preview'):
                inspection_guest.update('python3-twisted', {'fixed': 'example'})
            self.assertEqual(cmd.call_count, 1)

    def test_system_wide_security_update_discovery_parses_security_repo_only(self):
        sample = (
            'Reading package lists...\n'
            'Inst python3-oauthlib [3.2.2-1] (3.2.2-1ubuntu0.1 Ubuntu:24.04/noble-security [all])\n'
            'Inst openssl [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [arm64])\n'
            'Inst vim [9.1.0-1] (9.1.0-2 Ubuntu:24.04/noble-updates [arm64])\n'
        )
        fake = type('Proc', (), {'returncode': 0, 'stdout': sample})()
        with patch('sentinel.inspection_guest.subprocess.run', return_value=fake):
            found = inspection_guest.discover_security_updates()
        self.assertEqual(
            found,
            [
                {'package': 'openssl', 'current': '3.0.13-0ubuntu3.1', 'candidate': '3.0.13-0ubuntu3.4', 'in_catalog': False},
                {'package': 'python3-oauthlib', 'current': '3.2.2-1', 'candidate': '3.2.2-1ubuntu0.1', 'in_catalog': True},
            ],
        )


if __name__ == '__main__':
    unittest.main()
