"""Unit tests for CLI commands, Nmap XML parsing, and guest hardening helpers."""
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from sentinel import cli, inspection, inspection_guest


class CliAndGuestTests(unittest.TestCase):
    def test_cli_status_compare_and_plan(self):
        for argv, needle in (
            (['main.py', 'status'], 'Active Ubuntu remediation controls: 5'),
            (['main.py', 'compare'], 'Knapsack > Ratio (+2.2)'),
            (['main.py', 'compare', '--json'], '"budget_seconds": 6'),
            (['main.py', 'plan', '--budget', '6'], '"total_score": 34.4'),
        ):
            buf = io.StringIO()
            with patch.object(sys, 'argv', argv), patch('sys.stdout', buf):
                cli.main()
            self.assertIn(needle, buf.getvalue())

    def test_cli_apply_requires_inspection_id(self):
        with patch.object(sys, 'argv', ['main.py', 'apply']), patch('sys.stderr', io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main()
            self.assertEqual(ctx.exception.code, 2)

    def test_target_config_rejects_public_ipv4(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'config.json').write_text(
                json.dumps({'target': {'host': '8.8.8.8', 'ssh_user': 'lab', 'ssh_port': 22, 'service_port': 8080}}),
                encoding='utf-8',
            )
            with self.assertRaisesRegex(ValueError, 'private Ubuntu VM'):
                inspection.target_config(root)

    def test_nmap_xml_parser_handles_open_extraports_and_blocks_entities(self):
        target = {'host': '192.168.64.2', 'ssh_port': 22, 'service_port': 8080}
        sample_xml = (
            '<?xml version="1.0"?><nmaprun><host><ports>'
            '<extraports state="closed" count="1"/>'
            '<port protocol="tcp" portid="22"><state state="open"/>'
            '<service name="ssh" product="OpenSSH" version="9.6p1"/></port>'
            '</ports></host></nmaprun>'
        )
        with patch('sentinel.inspection.checked', return_value=sample_xml):
            entries = inspection.services(target, [{'address': '127.0.0.1', 'port': 8080}])
        by_port = {e['port']: e for e in entries}
        self.assertEqual(by_port[22]['state'], 'open')
        self.assertEqual(by_port[22]['product'], 'OpenSSH')
        self.assertEqual(by_port[8080]['state'], 'closed')

        evil_xml = '<!DOCTYPE foo [<!ENTITY xxe "boom">]><nmaprun/>'
        with patch('sentinel.inspection.checked', return_value=evil_xml):
            with self.assertRaisesRegex(ValueError, 'XML entity'):
                inspection.services(target, [])

    def test_guest_tcp_listeners_and_http_functional_check(self):
        ss_out = 'LISTEN 0 4096 127.0.0.1:8080 0.0.0.0:*\nLISTEN 0 128 [::]:22 [::]:*\n'
        with patch('sentinel.inspection_guest.command', return_value=ss_out):
            listeners = inspection_guest.tcp_listeners()
        self.assertEqual(listeners, [{'address': '127.0.0.1', 'port': 8080}, {'address': '::', 'port': 22}])

        fake_resp = MagicMock(status=200)
        fake_resp.read.return_value = b'Public page works.\n'
        fake_conn = MagicMock()
        fake_conn.getresponse.return_value = fake_resp
        with patch('sentinel.inspection_guest.HTTPConnection', return_value=fake_conn):
            self.assertTrue(inspection_guest.functional('aiohttp'))

        fake_conn.request.side_effect = OSError('Connection refused')
        with patch('sentinel.inspection_guest.HTTPConnection', return_value=fake_conn):
            self.assertFalse(inspection_guest.functional('aiohttp'))

    def test_guest_cis_update_helpers_validate_before_reload(self):
        with patch('sentinel.inspection_guest.subprocess.run') as run_fn, \
             patch('sentinel.inspection_guest.command') as cmd_fn, \
             patch('sentinel.inspection_guest.functional', return_value=True):
            inspection_guest.update_ssh_root_login()
            run_fn.assert_called_once()
            calls = [c.args for c in cmd_fn.call_args_list]
            self.assertIn(('sudo', '-n', 'sshd', '-t'), calls)
            self.assertIn(('sudo', '-n', 'systemctl', 'reload', 'ssh'), calls)

        with patch('sentinel.inspection_guest.subprocess.run') as run_fn, \
             patch('sentinel.inspection_guest.command') as cmd_fn:
            inspection_guest.update_sysctl_network()
            run_fn.assert_called_once()
            self.assertTrue(any('sysctl' in c.args for c in cmd_fn.call_args_list))

    def test_ssh_dropin_rollback_on_validation_error_and_equals_parsing(self):
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            dropin = Path(tmp) / '00-ceng374-lab.conf'
            with patch.object(inspection_guest, 'SSH_DROPIN', dropin), \
                 patch('sentinel.inspection_guest.subprocess.run') as run_fn, \
                 patch('sentinel.inspection_guest.command', side_effect=['', subprocess.CalledProcessError(1, 'sshd')]):
                with self.assertRaises(subprocess.CalledProcessError):
                    inspection_guest.update_ssh_root_login()
            rm_calls = [c.args[0] for c in run_fn.call_args_list if 'rm' in c.args[0]]
            self.assertEqual(len(rm_calls), 1)

            cfg_dir = Path(tmp) / 'sshd_config.d'
            cfg_dir.mkdir()
            (cfg_dir / '01-first.conf').write_text('PermitRootLogin=yes # inline\n', encoding='utf-8')
            (cfg_dir / '10-second.conf').write_text('PermitRootLogin no\n', encoding='utf-8')
            orig_path = inspection_guest.Path
            def fake_path(arg):
                if arg == '/etc/ssh/sshd_config.d':
                    return cfg_dir
                if arg == '/etc/ssh/sshd_config':
                    return Path(tmp) / 'missing_sshd_config'
                return orig_path(arg)
            with patch.object(inspection_guest, 'Path', side_effect=fake_path):
                self.assertEqual(inspection_guest.read_ssh_root_login(), 'PermitRootLogin yes')

    def test_guest_budget_deferral_continues_to_cheaper_controls(self):
        catalog = {p: {'baseline': 'old', 'fixed': 'new', 'cost': 1} for p in inspection_guest.PACKAGES}
        catalog['python3-twisted']['cost'] = 5
        catalog['aiohttp']['cost'] = 1
        spec = {
            'catalog': catalog,
            'machine': 'm1',
            'versions': {p: 'old' for p in inspection_guest.PACKAGES},
            'selected': ['python3-oauthlib', 'python3-twisted', 'aiohttp'],
            'budget': 4,
        }
        ticks = iter([0.0, 0.0, 2.0, 2.0, 2.0, 3.0, 3.0])
        with patch('sentinel.inspection_guest.platform.freedesktop_os_release', return_value={'ID': 'ubuntu', 'VERSION_ID': '24.04', 'PRETTY_NAME': 'Ubuntu 24.04'}), \
             patch('sentinel.inspection_guest.Path.read_text', return_value='m1'), \
             patch('sentinel.inspection_guest.package_version', return_value='old'), \
             patch('sentinel.inspection_guest.update') as upd_fn, \
             patch('sentinel.inspection_guest.time.monotonic', side_effect=lambda: next(ticks)):
            out = inspection_guest.main(spec)
        statuses = {s['package']: s['status'] for s in out['steps']}
        self.assertEqual(statuses, {'python3-oauthlib': 'verified', 'python3-twisted': 'deferred', 'aiohttp': 'verified'})
        self.assertEqual([c.args[0] for c in upd_fn.call_args_list], ['python3-oauthlib', 'aiohttp'])


if __name__ == '__main__':
    unittest.main()
