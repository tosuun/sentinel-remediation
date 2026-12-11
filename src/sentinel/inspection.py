"""Inspect, plan, and verify the fixed Ubuntu remediation catalog."""
import fcntl
import ipaddress
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from xml.etree import ElementTree

from sentinel.project import load_candidates, plan_updates, read_json

GUEST_WORKER = Path(__file__).resolve().parent / 'inspection_guest.py'


def now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def catalog(root):
    items, _ = load_candidates(root)
    rows = {}
    for item in items:
        evidence = read_json(root / item['evidence'])
        findings = evidence.get('cvss_31_findings')
        if findings is None:
            findings = [{'cve_id': evidence.get('cve_id') or evidence['cve_ids'][0], **evidence['cvss_31']}]
        rows[item['package']] = {
            'id': item['id'], 'kind': item.get('kind', 'package'),
            'baseline': item['measurement']['baseline'],
            'fixed': item['measurement']['target'], 'cost': item['cost_seconds'],
            'findings': findings, 'source': evidence.get('ubuntu_notice_url') or findings[0]['source_url'],
        }
    return rows


def target_config(root):
    config_path = root / 'config.json'
    if not config_path.is_file():
        config_path = root / 'config.example.json'
    target = read_json(config_path)['target']
    address = ipaddress.ip_address(target['host'])
    if address.version != 4 or not address.is_private or address.is_multicast:
        raise ValueError('Configure the IPv4 address of the private Ubuntu VM.')
    return target


def ssh_command(target):
    return ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=6',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'ControlPath=~/.ssh/ceng374-%C',
            '-p', str(target['ssh_port']), '-l', target['ssh_user'], '--', target['host']]


def checked(args, timeout=35, **kwargs):
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, **kwargs)
    except subprocess.TimeoutExpired:
        raise ValueError('The lab request timed out. Check Ubuntu and inspect again.') from None
    if proc.returncode:
        raise ValueError((proc.stderr or proc.stdout or 'Lab operation failed.').strip()[-1300:])
    return proc.stdout


def guest(root, target, spec):
    worker = GUEST_WORKER.read_text(encoding='utf-8')
    command = shlex.join(['/usr/bin/python3', '-c', worker, json.dumps(spec)])
    ssh = ssh_command(target)
    needs_sudo = any(p != 'aiohttp' for p in spec.get('selected', []))
    if needs_sudo and sys.stdin.isatty():
        # Password prompts stay in the launching terminal. Read the private report afterwards.
        path = checked(ssh + ['mktemp "$HOME/.ceng374-report.XXXXXXXXXX"']).strip()
        if '..' in path or not re.fullmatch(r'/[A-Za-z0-9_./-]+/\.ceng374-report\.[A-Za-z0-9]+', path):
            raise ValueError('Could not allocate the guest report.')
        try:
            try:
                code = subprocess.run(
                    [ssh[0], '-tt', *ssh[1:], 'sudo -v && ' + command + ' > ' + shlex.quote(path)],
                    timeout=240,
                    check=False,
                ).returncode
            except subprocess.TimeoutExpired:
                raise ValueError('Guest operation timed out. Check the launching terminal.') from None
            if code:
                raise ValueError('Guest operation failed. Check the launching terminal.')
            return json.loads(checked(ssh + ['cat -- ' + shlex.quote(path)]))
        finally:
            subprocess.run(ssh + ['rm -f -- ' + shlex.quote(path)], capture_output=True, timeout=10, check=False)
    if needs_sudo:
        try:
            checked(ssh + ['sudo -n true'])
        except ValueError:
            raise ValueError('Start the console in a controller terminal to enter the Ubuntu sudo password when applying this plan.') from None
    return json.loads(checked(ssh + [command], timeout=180 if 'selected' in spec else 35))


def services(target, listeners):
    ports = {target['ssh_port'], target['service_port']}
    for socket in listeners:
        address = socket['address'].split('%')[0]
        if address == '*' or not ipaddress.ip_address(address).is_loopback:
            ports.add(socket['port'])
    if not all(type(port) is int and 1 <= port <= 65535 for port in ports):
        raise ValueError('Invalid configured lab ports.')
    raw = checked(['nmap', '-n', '-Pn', '-sT', '-sV', '--version-light', '--host-timeout', '25s',
                   '-p', ','.join(map(str, sorted(ports))), '-oX', '-', target['host']])
    if '<!ENTITY' in raw.upper():
        raise ValueError('Rejected unexpected XML entity declaration in Nmap output.')
    try:
        # Local Nmap stdout XML only; XML entity declarations are rejected above.
        xml = ElementTree.fromstring(raw)  # nosec B314
    except ElementTree.ParseError:
        raise ValueError('Nmap did not return a readable inventory.') from None
    entries = []
    for port in xml.findall('./host/ports/port'):
        service = port.find('service')
        data = service.attrib if service is not None else {}
        entries.append({'port': int(port.get('portid')), 'state': port.find('state').get('state'),
                        'service': data.get('name'), 'product': data.get('product'), 'version': data.get('version')})
    if {entry['port'] for entry in entries} != ports:
        # Nmap may group identical port states; retain the observation explicitly.
        missing = ports - {entry['port'] for entry in entries}
        groups = xml.findall('./host/ports/extraports')
        if len(groups) != 1 or int(groups[0].get('count')) != len(missing):
            raise ValueError('Nmap did not return a complete inventory of the configured ports.')
        entries.extend({'port': p, 'state': groups[0].get('state'), 'service': None,
                        'product': None, 'version': None} for p in sorted(missing))
    return entries


def snapshot(root, target, items):
    specs = {p: {k: row[k] for k in ('baseline', 'fixed', 'cost')} for p, row in items.items()}
    host = guest(root, target, {'catalog': specs})
    rows = {p: {**item, **host['packages'][p]} for p, item in items.items()}
    return {**host, 'packages': rows, 'ports': services(target, host['tcp_listeners']), 'observed_at': now()}


def compare(before, after):
    def by_cve(snap):
        return {f['cve_id']: (item['status'], f['score']) for item in snap['packages'].values()
                for f in item['findings']}
    first, last = by_cve(before), by_cve(after)
    return {
        'resolved': sorted(c for c in first if first[c][0] == 'affected' and last[c][0] == 'patched'),
        'remaining': sorted(c for c in last if last[c][0] == 'affected'),
        'unassessed': sorted(c for c in last if last[c][0] == 'review'),
        'before_score': round(sum(score for status, score in first.values() if status == 'affected'), 1),
        'after_score': round(sum(score for status, score in last.values() if status == 'affected'), 1),
    }


def save(root, record):
    folder = root / 'results/inspections'
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / (record['id'] + '.json')
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8')
    os.replace(temporary, path)


def read_record(root, identifier):
    if not isinstance(identifier, str) or not re.fullmatch(r'[a-f0-9]{32}', identifier):
        raise ValueError('Unknown inspection.')
    return read_json(root / 'results/inspections' / (identifier + '.json'))


def inspect(root, budget, protected=()):
    # Validate the budget before connecting.
    plan_updates({'budget': budget, 'method': 'knapsack'}, root, protected=protected)
    target = target_config(root)
    items = catalog(root)
    before = snapshot(root, target, items)
    excluded = set(protected) | {row['id'] for row in before['packages'].values() if row['status'] != 'affected'}
    planned = plan_updates({'budget': budget, 'method': 'knapsack'}, root, protected=excluded)
    record = {'id': secrets.token_hex(16), 'target': target, 'status': 'inspected', 'before': before,
              'protected': sorted(protected), 'plan': planned['plan'],
              'comparisons': planned['comparisons'], 'verified_optimum': planned['verified_optimum'],
              'created_at': now()}
    save(root, record)
    return record


def apply(root, identifier):
    folder = root / 'results/inspections'
    folder.mkdir(parents=True, exist_ok=True)
    with (folder / '.apply.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('Another plan is being applied.') from None
        return apply_record(root, read_record(root, identifier))


def apply_record(root, record):
    if record['status'] != 'inspected':
        raise ValueError('This plan has already been used. Start a new inspection.')
    target = target_config(root)
    if record['target'] != target:
        raise ValueError('Target configuration changed. Start a new inspection.')
    before, plan = record['before'], record['plan']
    items = catalog(root)
    selected = [p for p, row in items.items() if row['id'] in plan['selected_actions']]
    for p, row in items.items():
        if any(row[k] != before['packages'][p][k] for k in row):
            raise ValueError('The local catalog changed. Start a new inspection.')
    record['status'] = 'applying'
    save(root, record)
    try:
        if selected:
            spec = {'selected': selected, 'budget': plan['budget_seconds'], 'machine': before['machine'],
                    'versions': {p: row['version'] for p, row in before['packages'].items()},
                    'catalog': {p: {k: row[k] for k in ('baseline', 'fixed', 'cost')} for p, row in items.items()}}
            outcome = guest(root, target, spec)
            record.update(outcome, within_budget=outcome['seconds'] <= plan['budget_seconds'])
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        record['operation_error'] = str(exc)
    try:
        after = snapshot(root, target, items)
        if after['machine'] != before['machine']:
            raise ValueError('The inspected guest changed. The measurements cannot be compared.')
        record.update(after=after, comparison=compare(before, after))
        verified = {s['package'] for s in record.get('steps', []) if s['status'] == 'verified'}
        if record.get('operation_error') or any(s['status'] == 'failed' for s in record.get('steps', [])):
            record['status'] = 'failed'
        elif not selected:
            record['status'] = 'rechecked'
        elif set(selected) == verified and all(after['packages'][p]['status'] == 'patched' and
                                               after['packages'][p]['function_ok'] for p in selected):
            record['status'] = 'verified'
        else:
            record['status'] = 'partial'
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        record.update(status='unverified', recheck_error=str(exc))
    record['finished_at'] = now()
    save(root, record)
    return record
