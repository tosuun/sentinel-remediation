"""Fixed Ubuntu 24.04 package and CIS configuration inventory/remediation worker."""
import json
import os
import platform
import re
import select
import signal
import subprocess
import sys
import time
from http.client import HTTPConnection, HTTPException
from pathlib import Path

LAB = Path.home() / 'security-lab/aiohttp-demo'
PYTHON = LAB / '.venv/bin/python'
WHEELS = Path.home() / 'ceng374-olcum/aiohttp'
SSH_DROPIN = Path('/etc/ssh/sshd_config.d/00-ceng374-lab.conf')
SYSCTL_DROPIN = Path('/etc/sysctl.d/99-ceng374-lab.conf')
SYSCTL_REDIRECTS = Path('/proc/sys/net/ipv4/conf/all/accept_redirects')
SYSCTL_SYNCOOKIES = Path('/proc/sys/net/ipv4/tcp_syncookies')
CONFIG_ITEMS = ('openssh-server-config', 'sysctl-network-config')
PACKAGES = ('aiohttp', 'python3-oauthlib', 'python3-twisted', *CONFIG_ITEMS)


def command(*args, **kwargs):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, **kwargs).strip()


def read_ssh_root_login():
    paths = []
    dropin_dir = Path('/etc/ssh/sshd_config.d')
    if dropin_dir.is_dir():
        paths.extend(sorted(dropin_dir.glob('*.conf')))
    main_cfg = Path('/etc/ssh/sshd_config')
    if main_cfg.is_file():
        paths.append(main_cfg)
    for path in paths:
        try:
            text = path.read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        for raw in text.splitlines():
            line = raw.split('#', 1)[0].strip()
            if not line:
                continue
            parts = re.split(r'[\s=]+', line, maxsplit=1)
            if len(parts) == 2 and parts[0].lower() == 'permitrootlogin' and parts[1]:
                return f'PermitRootLogin {parts[1].split()[0].lower()}'
    return 'PermitRootLogin prohibit-password'


def package_version(package):
    if package == 'aiohttp':
        if not PYTHON.is_file():
            return None
        return command(PYTHON, '-c', 'from importlib.metadata import version; print(version("aiohttp"))')
    if package == 'openssh-server-config':
        if not Path('/etc/ssh/sshd_config').is_file():
            return None
        return read_ssh_root_login()
    if package == 'sysctl-network-config':
        if not SYSCTL_REDIRECTS.is_file():
            return None
        value = SYSCTL_REDIRECTS.read_text(encoding='utf-8').strip()
        return f'accept_redirects={value}'
    line = subprocess.run(['dpkg-query', '-W', '-f=${db:Status-Status} ${Version}', package],
                          capture_output=True, text=True)
    if line.returncode == 1:
        return None
    line.check_returncode()
    if not line.stdout.startswith('installed '):
        return None
    return line.stdout.split()[1]


def functional(package):
    if package == 'aiohttp':
        conn = HTTPConnection('127.0.0.1', 8080, timeout=2)
        try:
            conn.request('GET', '/public/hello.txt')
            response = conn.getresponse()
            return response.status == 200 and response.read(100).strip() == b'Public page works.'
        except (OSError, HTTPException):
            return False
        finally:
            conn.close()
    if package == 'openssh-server-config':
        proc = subprocess.run(['systemctl', 'is-active', 'ssh'], capture_output=True, text=True, timeout=10)
        return proc.returncode == 0 and proc.stdout.strip() == 'active'
    if package == 'sysctl-network-config':
        try:
            return SYSCTL_SYNCOOKIES.read_text(encoding='utf-8').strip() == '1'
        except OSError:
            return False
    check = {
        'python3-twisted': 'from twisted.mail.imap4 import IMAP4Server; IMAP4Server()',
        'python3-oauthlib': ('from oauthlib.oauth2 import WebApplicationClient; '
                             'from urllib.parse import urlsplit, parse_qs; '
                             'q=parse_qs(urlsplit(WebApplicationClient("lab").prepare_request_uri('
                             '"https://example.org/authorize")).query); '
                             'assert q.get("client_id")==["lab"] and q.get("response_type")==["code"]')
    }
    return subprocess.run(['/usr/bin/python3', '-c', check[package]],
                          capture_output=True, timeout=10).returncode == 0


def observe(package, spec):
    version = package_version(package)
    status = 'review'
    if version == spec['fixed']:
        status = 'patched'
    elif version == spec['baseline']:
        status = 'affected'
    elif package in CONFIG_ITEMS:
        status = 'review'
    elif version and package != 'aiohttp':
        if subprocess.run(['dpkg', '--compare-versions', version, 'gt', spec['fixed']]).returncode == 0:
            status = 'patched'
    elif version and all(part.isdecimal() for part in version.split('.')):
        if tuple(map(int, version.split('.'))) > tuple(map(int, spec['fixed'].split('.'))):
            status = 'patched'
    return {'version': version, 'status': status, 'function_ok': functional(package) if version else None}


def find_lab_server_pid():
    matches = []
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            argv = (entry / 'cmdline').read_bytes().split(b'\x00')
            if ((entry / 'cwd').resolve() == LAB.resolve() and len(argv) >= 2 and
                    argv[1] == b'server.py' and (LAB / os.fsdecode(argv[0])).absolute() == PYTHON.absolute()):
                matches.append(int(entry.name))
        except OSError:
            continue
    return matches[0] if len(matches) == 1 else None


def update_aiohttp(fixed):
    pid_file = LAB / 'server.pid'
    pid = None
    handle = None
    if pid_file.is_file():
        try:
            pid = int(pid_file.read_text().strip())
            handle = os.fdopen(os.pidfd_open(pid), 'rb', buffering=0)
        except (ValueError, ProcessLookupError, FileNotFoundError):
            handle = None
    if handle is None:
        discovered = find_lab_server_pid()
        if discovered is not None:
            try:
                pid = discovered
                handle = os.fdopen(os.pidfd_open(pid), 'rb', buffering=0)
            except (ProcessLookupError, FileNotFoundError):
                handle = None
    if handle is not None:
        with handle:
            proc = Path('/proc') / str(pid)
            argv = (proc / 'cmdline').read_bytes().split(b'\x00')
            if ((proc / 'cwd').resolve() != LAB.resolve() or len(argv) < 2 or
                    argv[1] != b'server.py' or (LAB / os.fsdecode(argv[0])).absolute() != PYTHON.absolute()):
                raise RuntimeError('Could not confirm the running lab service and interpreter.')
            command(PYTHON, '-m', 'pip', 'install', '--disable-pip-version-check', '--no-index',
                    '--find-links', WHEELS, '--no-deps', 'aiohttp==' + fixed)
            poller = select.poll()
            poller.register(handle, select.POLLIN)
            signal.pidfd_send_signal(handle.fileno(), signal.SIGTERM)
            if not poller.poll(10000):
                raise RuntimeError('The lab server did not stop.')
    else:
        if functional('aiohttp'):
            raise RuntimeError('Port 8080 is responding, but server.pid does not point to a running process.')
        command(PYTHON, '-m', 'pip', 'install', '--disable-pip-version-check', '--no-index',
                '--find-links', WHEELS, '--no-deps', 'aiohttp==' + fixed)
    with (LAB / 'server.log').open('ab') as log:
        service = subprocess.Popen([PYTHON, 'server.py'], cwd=LAB, stdin=subprocess.DEVNULL,
                                   stdout=log, stderr=log, start_new_session=True)
    pid_file.write_text(str(service.pid))
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and service.poll() is None:
        if functional('aiohttp') and service.poll() is None:
            return
        time.sleep(.2)
    if service.poll() is None:
        service.terminate()
        try:
            service.wait(timeout=3)
        except subprocess.TimeoutExpired:
            service.kill()
    raise RuntimeError('Updated server failed its public-page check.')


def update_ssh_root_login():
    content = '# Managed by CENG374 lab (CIS 5.1.20)\nPermitRootLogin no\n'
    previous = SSH_DROPIN.read_text(encoding='utf-8') if SSH_DROPIN.is_file() else None
    subprocess.run(['sudo', '-n', 'tee', str(SSH_DROPIN)],
                   input=content, text=True, capture_output=True, check=True)
    command('sudo', '-n', 'chmod', '644', str(SSH_DROPIN))
    try:
        command('sudo', '-n', 'sshd', '-t')
    except subprocess.CalledProcessError:
        if previous is None:
            subprocess.run(['sudo', '-n', 'rm', '-f', str(SSH_DROPIN)], capture_output=True, check=False)
        else:
            subprocess.run(['sudo', '-n', 'tee', str(SSH_DROPIN)],
                           input=previous, text=True, capture_output=True, check=False)
        raise
    command('sudo', '-n', 'systemctl', 'reload', 'ssh')
    # Wait briefly for systemd to transition from 'reloading' back to 'active'.
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if functional('openssh-server-config'):
            return
        time.sleep(0.05)


def update_sysctl_network():
    content = (
        '# Managed by CENG374 lab (CIS 3.3.5 & 3.3.10)\n'
        'net.ipv4.conf.all.accept_redirects = 0\n'
        'net.ipv4.conf.default.accept_redirects = 0\n'
        'net.ipv4.tcp_syncookies = 1\n'
    )
    subprocess.run(['sudo', '-n', 'tee', str(SYSCTL_DROPIN)],
                   input=content, text=True, capture_output=True, check=True)
    command('sudo', '-n', 'chmod', '644', str(SYSCTL_DROPIN))
    command('sudo', '-n', 'sysctl', '-p', str(SYSCTL_DROPIN))


def update(package, spec):
    if package == 'aiohttp':
        update_aiohttp(spec['fixed'])
    elif package == 'openssh-server-config':
        update_ssh_root_login()
    elif package == 'sysctl-network-config':
        update_sysctl_network()
    else:
        args = ['--no-remove', '--only-upgrade', 'install', package + '=' + spec['fixed']]
        preview = command('apt-get', '-s', *args, env={**os.environ, 'LC_ALL': 'C'})
        planned = [line.split()[1] for line in preview.splitlines() if line.startswith('Inst ')]
        if planned != [package] or any(line.startswith('Remv ') for line in preview.splitlines()):
            raise RuntimeError('APT preview changed the proposed package set.')
        command('sudo', '-n', 'apt-get', '-y', '--no-download', *args)
    if package_version(package) != spec['fixed'] or not functional(package):
        raise RuntimeError('Installed version or functional check failed.')


def tcp_listeners():
    listeners = []
    for line in command('ss', '-H', '-ltn').splitlines():
        address, port = line.split()[3].rsplit(':', 1)
        listeners.append({'address': address.strip('[]'), 'port': int(port)})
    return listeners


def discover_security_updates():
    """Read pending Ubuntu -security upgrades from local APT cache (read-only, no sudo)."""
    try:
        proc = subprocess.run(
            ['apt-get', '-s', 'upgrade'],
            capture_output=True,
            text=True,
            env={**os.environ, 'LC_ALL': 'C'},
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []
    updates = []
    for line in proc.stdout.splitlines():
        if not line.startswith('Inst ') or '-security' not in line:
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        pkg = parts[1]
        current = parts[2].strip('[]') if parts[2].startswith('[') else None
        cand_part = parts[3] if current else parts[2]
        candidate = cand_part.lstrip('(').rstrip(')')
        updates.append({
            'package': pkg,
            'current': current,
            'candidate': candidate,
            'in_catalog': pkg in PACKAGES,
        })
    return sorted(updates, key=lambda item: item['package'])


def main(spec):
    release = platform.freedesktop_os_release()
    if (release['ID'], release['VERSION_ID']) != ('ubuntu', '24.04') or set(spec['catalog']) != set(PACKAGES):
        raise ValueError('This inventory requires the Ubuntu 24.04 lab and its recorded catalog.')
    machine = Path('/etc/machine-id').read_text().strip()
    if 'selected' not in spec:
        return {
            'machine': machine,
            'hostname': platform.node(),
            'release': release['PRETTY_NAME'],
            'tcp_listeners': tcp_listeners(),
            'packages': {p: observe(p, spec['catalog'][p]) for p in PACKAGES},
            'security_updates': discover_security_updates(),
        }
    if machine != spec['machine']:
        raise ValueError('Ubuntu identity changed. Start a new inspection.')
    if any(package_version(p) != spec['versions'][p] for p in PACKAGES):
        raise ValueError('Installed versions changed. Start a new inspection.')
    steps = []
    started = time.monotonic()
    for package in spec['selected']:
        item = spec['catalog'][package]
        elapsed = time.monotonic() - started
        if steps and elapsed + item['cost'] > spec['budget']:
            steps.append({'package': package, 'status': 'deferred', 'reason': 'Insufficient remaining budget'})
            continue
        try:
            if package_version(package) != item['baseline']:
                raise ValueError('Starting version changed.')
            update(package, item)
            steps.append({'package': package, 'status': 'verified', 'seconds': time.monotonic()-started-elapsed})
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
            reason = exc.output if isinstance(exc, subprocess.CalledProcessError) else str(exc)
            steps.append({'package': package, 'status': 'failed', 'reason': str(reason)[-1200:]})
            break
    return {'steps': steps, 'seconds': time.monotonic() - started}


if __name__ == '__main__':
    print(json.dumps(main(json.loads(sys.argv[1]))))
