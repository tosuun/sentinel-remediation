import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from sentinel import gui

_NO_PROXY_OPENER = build_opener(ProxyHandler({}))


class GuiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / 'config.json').write_text(json.dumps({'target': {'host': '192.168.64.2', 'ssh_user': 'lab', 'ssh_port': 22}}))
        (self.root / 'data').mkdir()
        (self.root / 'data/candidates.json').write_text('{"source":"ubuntu","actions":[]}')
        (self.root / 'README.md').write_text('Sentinel guide')
        (self.root / 'ui').mkdir()
        (self.root / 'ui/index.html').write_text('Sentinel')
        self.server = gui.ConsoleServer(('127.0.0.1', 0), self.root)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f'http://127.0.0.1:{self.server.server_address[1]}'

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.temp.cleanup()

    def request(self, path, data=None, token=True, origin=None):
        headers = {}
        if data is not None:
            headers['Content-Type'] = 'application/json'
            if token:
                headers['X-Console-Token'] = self.server.csrf_token
            if origin is None:
                headers['Origin'] = self.url
        if origin:
            headers['Origin'] = origin
        request = Request(self.url + path, data=json.dumps(data).encode() if data is not None else None, headers=headers)
        try:
            response = _NO_PROXY_OPENER.open(request, timeout=3)
        except HTTPError as response:
            with response:
                return response.code, json.loads(response.read())
        with response:
            content = response.read()
            return response.status, json.loads(content) if response.headers['Content-Type'].startswith('application/json') else content.decode()

    def make_inspection(self):
        directory = self.root / 'results/inspections'
        directory.mkdir(parents=True, exist_ok=True)
        record_id = 'a' * 32
        path = directory / f'{record_id}.json'
        path.write_text(json.dumps({
            'id': record_id,
            'status': 'verified',
            'created_at': '2026-12-01T16:45:00+00:00',
            'plan': {'budget_seconds': 6, 'selected_actions': ['update_aiohttp']},
            'comparison': {'before_score': 44.0, 'after_score': 9.6},
            'seconds': 3.122,
        }))
        return path

    def test_state_and_inspection_history(self):
        self.make_inspection()
        code, state = self.request('/api/state')
        self.assertEqual(code, 200)
        self.assertEqual(state['target']['host'], '192.168.64.2')
        self.assertTrue(state['csrf_token'])
        code, history = self.request('/api/inspections')
        self.assertEqual(code, 200)
        self.assertEqual(len(history['items']), 1)
        self.assertEqual(history['items'][0]['status'], 'verified')

    def test_tokens_origin_and_unknown_fields_are_rejected(self):
        self.assertEqual(self.request('/api/inspect', {'budget': 6}, token=False)[0], 403)
        self.assertEqual(self.request('/api/inspect', {'budget': 6}, origin=False)[0], 403)
        self.assertEqual(self.request('/api/inspect', {'budget': 6}, origin='http://evil.example')[0], 403)
        self.assertEqual(self.request('/api/inspect', {'budget': 6, 'host': '10.0.0.1'})[0], 400)

    def test_only_recorded_evidence_can_be_opened(self):
        path = self.make_inspection()
        rel = str(path.relative_to(self.root))
        self.assertEqual(self.request('/api/evidence?path=' + rel)[0], 200)
        for bad in ('config.json', '../../.ssh/id_rsa', 'results/inspections/../config.json'):
            self.assertEqual(self.request('/api/evidence?path=' + bad)[0], 403)
        (self.root / 'results/inspections/escape.json').symlink_to(self.root / 'config.json')
        self.assertEqual(self.request('/api/evidence?path=results/inspections/escape.json')[0], 403)

    def test_missing_candidates_do_not_fake_knapsack_plan(self):
        code, body = self.request('/api/plan', {'budget': 6, 'method': 'knapsack'})
        self.assertEqual(code, 400)
        self.assertIn('No measured Ubuntu candidates', body['error'])

    def test_inspect_endpoint_delegates_to_inspection_module(self):
        with patch('sentinel.gui.inspection.inspect', return_value={'id': 'b' * 32, 'status': 'inspected'}) as inspect_fn:
            code, body = self.request('/api/inspect', {'budget': 6})
        self.assertEqual(code, 200)
        self.assertEqual(body['status'], 'inspected')
        inspect_fn.assert_called_once_with(self.root.resolve(), 6, [])


if __name__ == '__main__':
    unittest.main()
