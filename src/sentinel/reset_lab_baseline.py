"""Prepare or restore the Ubuntu lab VM baseline for repeatable CENG 374 demos."""
import argparse
import shlex
import subprocess

from sentinel.inspection import ssh_command, target_config
from sentinel.project import PROJECT_DIR

REMOTE_SCRIPT = r"""
set -euo pipefail
MODE="$1"

set_config_baseline() {
    sudo -n tee /etc/ssh/sshd_config.d/00-ceng374-lab.conf >/dev/null <<'EOF'
# Managed by CENG374 lab (vulnerable baseline for demo)
PermitRootLogin yes
EOF
    sudo -n chmod 644 /etc/ssh/sshd_config.d/00-ceng374-lab.conf
    sudo -n sshd -t
    sudo -n systemctl reload ssh

    sudo -n tee /etc/sysctl.d/99-ceng374-lab.conf >/dev/null <<'EOF'
# Managed by CENG374 lab (vulnerable baseline for demo)
net.ipv4.conf.all.accept_redirects = 1
net.ipv4.conf.default.accept_redirects = 1
net.ipv4.tcp_syncookies = 1
EOF
    sudo -n chmod 644 /etc/sysctl.d/99-ceng374-lab.conf
    sudo -n sysctl -p /etc/sysctl.d/99-ceng374-lab.conf >/dev/null
    echo "CIS controls set to vulnerable baseline (PermitRootLogin yes, accept_redirects=1)."
}

set_config_hardened() {
    sudo -n tee /etc/ssh/sshd_config.d/00-ceng374-lab.conf >/dev/null <<'EOF'
# Managed by CENG374 lab (CIS 5.1.20)
PermitRootLogin no
EOF
    sudo -n chmod 644 /etc/ssh/sshd_config.d/00-ceng374-lab.conf
    sudo -n sshd -t
    sudo -n systemctl reload ssh

    sudo -n tee /etc/sysctl.d/99-ceng374-lab.conf >/dev/null <<'EOF'
# Managed by CENG374 lab (CIS 3.3.5 & 3.3.10)
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.tcp_syncookies = 1
EOF
    sudo -n chmod 644 /etc/sysctl.d/99-ceng374-lab.conf
    sudo -n sysctl -p /etc/sysctl.d/99-ceng374-lab.conf >/dev/null
    echo "CIS controls restored to hardened state (PermitRootLogin no, accept_redirects=0)."
}

set_packages_baseline() {
    OAUTH_OLD="$HOME/ceng374-olcum/oauthlib/python3-oauthlib_3.2.2-1_all.deb"
    OAUTH_NEW="$HOME/ceng374-olcum/oauthlib/python3-oauthlib_3.2.2-1ubuntu0.1_all.deb"
    TWISTED_OLD="$HOME/ceng374-olcum/twisted/python3-twisted_24.3.0-1ubuntu0.2_all.deb"
    TWISTED_NEW="$HOME/ceng374-olcum/twisted/python3-twisted_24.3.0-1ubuntu0.3_all.deb"
    WHEELS="$HOME/ceng374-olcum/aiohttp"
    LAB="$HOME/security-lab/aiohttp-demo"

    if [ -f "$OAUTH_OLD" ] && [ -f "$OAUTH_NEW" ]; then
        sudo -n install -m 644 "$OAUTH_NEW" /var/cache/apt/archives/
        sudo -n dpkg -i "$OAUTH_OLD" >/dev/null
        echo "python3-oauthlib reset to 3.2.2-1 (fixed archive staged in APT cache)."
    else
        echo "Skipping python3-oauthlib reset (cached .deb files not found under ~/ceng374-olcum/oauthlib)."
    fi

    if [ -f "$TWISTED_OLD" ] && [ -f "$TWISTED_NEW" ]; then
        sudo -n install -m 644 "$TWISTED_NEW" /var/cache/apt/archives/
        sudo -n dpkg -i "$TWISTED_OLD" >/dev/null
        echo "python3-twisted reset to 24.3.0-1ubuntu0.2 (fixed archive staged in APT cache)."
    else
        echo "Skipping python3-twisted reset (cached .deb files not found under ~/ceng374-olcum/twisted)."
    fi

    if [ -d "$WHEELS" ] && [ -x "$LAB/.venv/bin/python" ]; then
        "$LAB/.venv/bin/python" -m pip install -q --disable-pip-version-check --no-index --find-links "$WHEELS" --no-deps aiohttp==3.9.1
        /usr/bin/python3 - "$LAB" <<'PYEOF'
import os, signal, subprocess, sys, time
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

lab = Path(sys.argv[1]).resolve()
py = lab / '.venv/bin/python'

def find_lab_pids():
    found = []
    for entry in Path('/proc').iterdir():
        if not entry.name.isdigit():
            continue
        try:
            if (entry / 'cwd').resolve() != lab:
                continue
            argv = (entry / 'cmdline').read_bytes().split(b'\x00')
            if len(argv) >= 2 and argv[1] == b'server.py':
                found.append(int(entry.name))
        except OSError:
            continue
    return found

for pid in find_lab_pids():
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
deadline = time.monotonic() + 5
while time.monotonic() < deadline and find_lab_pids():
    time.sleep(0.2)
for pid in find_lab_pids():
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
time.sleep(0.2)

with (lab / 'server.log').open('ab') as log:
    proc = subprocess.Popen(
        [str(py), 'server.py'],
        cwd=lab,
        stdin=subprocess.DEVNULL,
        stdout=log,
        stderr=log,
        start_new_session=True,
    )
(lab / 'server.pid').write_text(str(proc.pid))
deadline = time.monotonic() + 10
while time.monotonic() < deadline and proc.poll() is None:
    try:
        with urlopen('http://127.0.0.1:8080/public/hello.txt', timeout=1) as resp:
            if resp.status == 200 and resp.read(100).strip() == b'Public page works.':
                time.sleep(0.3)
                if proc.poll() is None:
                    print(f'aiohttp reset to 3.9.1 and lab server ready (PID {proc.pid}).')
                    sys.exit(0)
    except (OSError, URLError):
        pass
    time.sleep(0.2)
print('ERROR: aiohttp lab server did not become ready. Check server.log.', file=sys.stderr)
sys.exit(1)
PYEOF
    else
        echo "Skipping aiohttp reset (lab venv or wheel cache not found)."
    fi
}

case "$MODE" in
    config)
        set_config_baseline
        ;;
    all)
        set_config_baseline
        set_packages_baseline
        ;;
    hardened)
        set_config_hardened
        ;;
    *)
        echo "Unknown mode: $MODE" >&2
        exit 2
        ;;
esac
"""


def main():
    parser = argparse.ArgumentParser(description='Reset or harden the Ubuntu lab baseline over SSH.')
    parser.add_argument(
        '--mode',
        choices=('config', 'all', 'hardened'),
        default='all',
        help='config: set 2 CIS controls to baseline; all: reset CIS + cached packages; hardened: restore safe CIS config.',
    )
    args = parser.parse_args()
    target = target_config(PROJECT_DIR)
    ssh = ssh_command(target)
    remote_cmd = 'sudo -v && bash -s -- ' + shlex.quote(args.mode) + ' <<\'CENG374_EOF\'\n' + REMOTE_SCRIPT + '\nCENG374_EOF'
    code = subprocess.run([ssh[0], '-tt', *ssh[1:], remote_cmd]).returncode
    raise SystemExit(code)


if __name__ == '__main__':
    main()
