"""Local web console for the Ubuntu inspection and 0/1 Knapsack remediation pipeline."""
import argparse
import hmac
import json
import secrets
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from sentinel import inspection
from sentinel.project import PROJECT_DIR, plan_updates


def evidence_file(root, value):
    path = (root / value).resolve()
    allowed = ('inspections', 'budget-comparisons')
    if not any(path.is_relative_to((root / 'results' / name).resolve()) for name in allowed):
        raise ValueError('Only recorded inspection evidence can be opened.')
    if path.suffix != '.json' or not path.is_relative_to(root.resolve() / 'results'):
        raise ValueError('Only recorded inspection evidence can be opened.')
    return path


class ConsoleServer(ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name = 'localhost'
        self.server_port = self.server_address[1]

    def __init__(self, address, root=PROJECT_DIR):
        self.root = root.resolve()
        self.inspection_lock = threading.Lock()
        self.csrf_token = secrets.token_urlsafe(32)
        super().__init__(address, ConsoleHandler)


class ConsoleHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def send_data(self, status, content, content_type='application/json; charset=utf-8'):
        body = json.dumps(content).encode() if content_type.startswith('application/json') else content
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header(
            'Content-Security-Policy',
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        )
        self.end_headers()
        self.wfile.write(body)

    def valid_host(self):
        port = self.server.server_address[1]
        return self.headers.get('Host') in (f'127.0.0.1:{port}', f'localhost:{port}')

    def do_GET(self):
        if not self.valid_host():
            self.send_data(403, {'error': 'Localhost access required.'})
            return
        route = urlparse(self.path)
        root = self.server.root
        try:
            if route.path in ('/', '/styles.css', '/app.js'):
                name, kind = {
                    '/': ('index.html', 'text/html'),
                    '/styles.css': ('styles.css', 'text/css'),
                    '/app.js': ('app.js', 'text/javascript'),
                }[route.path]
                self.send_data(200, (root / 'ui' / name).read_bytes(), f'{kind}; charset=utf-8')
            elif route.path == '/api/state':
                cfg = root / 'config.json'
                if not cfg.is_file():
                    cfg = root / 'config.example.json'
                config = json.loads(cfg.read_text(encoding='utf-8'))
                self.send_data(200, {'target': config['target'], 'csrf_token': self.server.csrf_token})
            elif route.path == '/api/latest-inspection':
                paths = (root / 'results/inspections').glob('*.json')
                latest = max(paths, key=lambda p: p.stat().st_mtime_ns, default=None)
                self.send_data(200, {'record': inspection.read_record(root, latest.stem) if latest else None})
            elif route.path == '/api/inspections':
                paths = sorted(
                    (root / 'results/inspections').glob('*.json'),
                    key=lambda p: p.stat().st_mtime_ns,
                    reverse=True,
                )[:10]
                items = []
                for path in paths:
                    try:
                        rec = inspection.read_record(root, path.stem)
                    except (OSError, ValueError):
                        continue
                    items.append({
                        'id': rec['id'],
                        'status': rec.get('status'),
                        'created_at': rec.get('created_at'),
                        'budget_seconds': rec.get('plan', {}).get('budget_seconds'),
                        'selected_count': len(rec.get('plan', {}).get('selected_actions', [])),
                        'comparison': rec.get('comparison'),
                        'seconds': rec.get('seconds'),
                        'path': str(path.relative_to(root)),
                    })
                self.send_data(200, {'items': items})
            elif route.path == '/api/evidence':
                name = parse_qs(route.query).get('path', [''])[0]
                try:
                    path = evidence_file(root, name)
                except ValueError:
                    self.send_data(403, {'error': 'Only recorded inspection evidence can be opened.'})
                    return
                if path.stat().st_size > 1_000_000:
                    raise ValueError('Record is too large to display.')
                self.send_data(200, {'path': str(path.relative_to(root)), 'content': path.read_text(encoding='utf-8')})
            elif route.path == '/api/docs':
                self.send_data(200, {'path': 'README.md', 'content': (root / 'README.md').read_text(encoding='utf-8')})
            else:
                self.send_data(404, {'error': 'Not found.'})
        except OSError:
            self.send_data(400, {'error': 'Requested local resource is unavailable.'})
        except (ValueError, KeyError, TypeError) as error:
            self.send_data(400, {'error': str(error)})

    def do_POST(self):
        expected = f"http://{self.headers.get('Host')}"
        if not self.valid_host() or self.headers.get('Origin') != expected:
            self.send_data(403, {'error': 'Local same-origin requests only.'})
            return
        if not hmac.compare_digest(self.headers.get('X-Console-Token', ''), self.server.csrf_token):
            self.send_data(403, {'error': 'Refresh the console before submitting a request.'})
            return
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= 4096 or self.headers.get('Content-Type', '').split(';')[0] != 'application/json':
                raise ValueError('A small JSON request is required.')
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise ValueError('Expected a JSON object.')
            if self.path in ('/api/inspect', '/api/apply-inspection'):
                if not self.server.inspection_lock.acquire(blocking=False):
                    self.send_data(409, {'error': 'A lab operation is already in progress.'})
                    return
                try:
                    if self.path == '/api/inspect':
                        if set(data) - {'budget', 'protected'}:
                            raise ValueError('The lab target comes from config.json.')
                        protected = data.get('protected', [])
                        if not isinstance(protected, list) or not all(isinstance(p, str) for p in protected):
                            raise ValueError('Invalid protected control list.')
                        result = inspection.inspect(self.server.root, data.get('budget'), protected)
                    else:
                        if set(data) != {'id'}:
                            raise ValueError('Use the saved inspection ID.')
                        result = inspection.apply(self.server.root, data['id'])
                    self.send_data(200, result)
                finally:
                    self.server.inspection_lock.release()
            elif self.path == '/api/plan':
                self.send_data(200, plan_updates(data, self.server.root))
            else:
                self.send_data(404, {'error': 'Not found.'})
        except OSError:
            self.send_data(400, {'error': 'Local operation failed due to an I/O error.'})
        except (ValueError, KeyError, TypeError) as error:
            self.send_data(400, {'error': str(error)})


def main():
    parser = argparse.ArgumentParser(description='Open the Sentinel local remediation console.')
    parser.add_argument('--port', type=int, default=8765)
    args = parser.parse_args()
    server = ConsoleServer(('127.0.0.1', args.port))
    print(f'Sentinel console: http://127.0.0.1:{server.server_address[1]}', flush=True)
    print('Keep this terminal open. Enter sudo password here when applying APT or CIS controls.', flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == '__main__':
    main()
