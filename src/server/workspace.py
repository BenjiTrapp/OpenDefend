"""Local HTTP server for the static OpenDefend workspace."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from src.server import integrations
import os
import subprocess
import threading
import mimetypes
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
WEB_ROOT = ROOT / 'web'

MIME_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.json': 'application/json; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
}


class WorkspaceServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, web_root=WEB_ROOT, verbose=False):
        self.obsidian_vault = None
        self.integrations = {}
        self.integration_slots = threading.BoundedSemaphore(3)
        self.lab_commands = {}
        self.lab_processes = {}
        self.lab_lock = threading.Lock()
        self.web_root = Path(web_root).resolve()
        self.verbose = verbose
        super().__init__(address, WorkspaceHandler)


class WorkspaceHandler(BaseHTTPRequestHandler):
    server_version = 'OpenDefendWorkspace/1'
    protocol_version = 'HTTP/1.0'

    def do_GET(self):
        self.respond(body=True)

    def do_HEAD(self):
        self.respond(body=False)

    def integration(self, route):
        if not self.server.integration_slots.acquire(blocking=False):
            return self.send_json(429, {'message': 'Busy. Retry shortly.'})
        try:
            self.connection.settimeout(10)
            size = int(self.headers.get('Content-Length', 0))
            limit = 32 * 1024**2 if route == 'obsidian' else 256000
            if not 0 < size <= limit or self.headers.get_content_type() != 'application/json':
                return self.send_json(400, {'message': 'Invalid or oversized request. Reduce context.'})
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                return self.send_error(400)
            if route == 'obsidian':
                return self.obsidian(data)
            return self.send_json(200, integrations.dispatch(self.server.integrations, route, data))
        except integrations.Invalid as exc:
            return self.send_json(400, {'message': str(exc)})
        except ImportError:
            return self.send_json(503, {'message': 'Install requirements-integrations.txt in the server environment.'})
        except Exception:
            return self.send_json(502, {'message': 'Integration failed. Check service, permissions and configuration.'})
        finally:
            self.server.integration_slots.release()

    def obsidian(self, data):
        from src.server.obsidian import export
        vault = self.server.obsidian_vault
        action = data.get('action')
        if data == {'action': 'status'}:
            return self.send_json(200, {'vault': vault.name if vault else None})
        if action not in ('push', 'zip') or set(data) != {'action', 'cases'}:
            return self.send_json(400, {'message': 'Invalid export request.'})
        if action == 'push' and not vault:
            return self.send_json(409, {'message': 'Start with --obsidian-vault or download a ZIP.'})
        try:
            name, payload = export(data['cases'], vault if action == 'push' else None)
        except (ValueError, KeyError, TypeError, AttributeError, OSError, SyntaxError):
            return self.send_json(400, {'message': 'Export failed. Check case data, screenshot hashes and vault permissions.'})
        if payload is None:
            return self.send_json(201, {'folder': name})
        self.send_response(200)
        self.send_header('Content-Type', 'application/zip')
        self.send_header('Content-Disposition', f'attachment; filename="{name}.zip"')
        self.send_header('Content-Length', str(len(payload)))
        self.security_headers()
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):
        route = self.path.removeprefix('/integration/') if self.path.startswith('/integration/') else None
        tool = {'/lab/tdc/start': 'tdc', '/lab/rea/start': 'rea', '/lab/ghidra/start': 'ghidra'}.get(self.path)
        if not tool and route not in ('settings', 'chat', 'mcp', 'discover', 'install', 'obsidian'):
            return self.reject_write()
        address, port = self.server.server_address[:2]
        host = self.headers.get('Host', '')
        if (address != '127.0.0.1' or self.client_address[0] != address
                or host not in (f'127.0.0.1:{port}', f'localhost:{port}')
                or self.headers.get('Origin') != 'http://' + host
                or self.headers.get('X-OpenDefend') != ('integration' if route else 'launch')
                or (not route and self.headers.get('Content-Length', '0') != '0')
                or 'Transfer-Encoding' in self.headers):
            return self.send_error(403)
        if route:
            return self.integration(route)
        command = self.server.lab_commands.get(tool)
        if not command and tool == 'ghidra':
            return self.send_json(409, {'message': 'Install Ghidra or set GHIDRA_HOME before starting OpenDefend.'})
        if not command:
            return self.send_json(409, {'message': f'Configure --{tool}-' +
                                   ('dir' if tool == 'tdc' else 'launcher') +
                                   ' when starting OpenDefend.'})
        with self.server.lab_lock:
            previous = self.server.lab_processes.get(tool)
            if previous and previous.poll() is None:
                return self.send_json(200, {'message': 'Launcher already running.'})
            env = os.environ.copy()
            if tool == 'tdc':
                env.update(WEBUI_HOST='127.0.0.1', WEBUI_PORT='9000')
            try:
                process = subprocess.Popen(command, cwd=Path(command[-1]).parent,
                                           env=env, stdin=subprocess.DEVNULL)
            except OSError:
                return self.send_json(500, {'message': 'Launch failed. Check the configured path and permissions.'})
            self.server.lab_processes[tool] = process
        try:
            code = process.wait(timeout=0.4)
        except subprocess.TimeoutExpired:
            return self.send_json(202, {'message': 'Launch requested. Check the tool for readiness.'})
        if code:
            return self.send_json(500, {'message': 'Launcher failed. Check the server terminal.'})
        return self.send_json(200, {'message': 'Launcher finished. Check the tool.'})

    def reject_write(self):
        self.send_error(405, 'Method not allowed')

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = reject_write

    def log_message(self, fmt, *args):
        if self.server.verbose:
            super().log_message(fmt, *args)

    def security_headers(self):
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Cache-Control', 'no-store')

    def send_json(self, status, payload, body=True):
        data = (json.dumps(payload) + '\n').encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.security_headers()
        self.end_headers()
        if body:
            self.wfile.write(data)

    def resolve(self, request_path):
        path = unquote(urlsplit(request_path).path)
        if '\x00' in path or not path.startswith('/'):
            return None
        relative = path.lstrip('/')
        if relative in ('', 'index.html'):
            relative = 'index.html'
        if relative.endswith('/') or any(part in ('', '.', '..') for part in relative.split('/')):
            return None
        target = (self.server.web_root / relative).resolve()
        if not target.is_relative_to(self.server.web_root) or not target.is_file():
            return None
        return target

    def respond(self, body):
        parsed = urlsplit(self.path).path
        if parsed == '/healthz':
            return self.send_json(200, {'ok': True, 'app': 'OpenDefend', 'workspace': 'web'}, body)
        target = self.resolve(self.path)
        if target is None:
            return self.send_error(404, 'Not found')
        data = target.read_bytes()
        content_type = MIME_TYPES.get(target.suffix.lower())
        if content_type is None:
            content_type = mimetypes.guess_type(target.name)[0] or 'application/octet-stream'
        self.send_response(200)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        self.security_headers()
        self.end_headers()
        if body:
            self.wfile.write(data)


def make_server(host='127.0.0.1', port=8765, web_root=WEB_ROOT, verbose=False):
    return WorkspaceServer((host, int(port)), web_root=web_root, verbose=verbose)


def workspace_url(host, port):
    shown = f'[{host}]' if ':' in host else host
    return f'http://{shown}:{port}/'
