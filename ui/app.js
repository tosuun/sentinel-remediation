'use strict';
const $ = id => document.getElementById(id);
const escapeHTML = value => String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
const methodNames = {
  knapsack: '0/1 Knapsack (Optimal)',
  score: 'Greedy · Highest score first',
  ratio: 'Greedy · Score / second',
};

let state = null;
let inspectionRecord = null;
let inspectionBusy = false;

async function api(path, data) {
  const response = await fetch(
    path,
    data === undefined
      ? {cache: 'no-store'}
      : {
          method: 'POST',
          headers: {'Content-Type': 'application/json', 'X-Console-Token': state?.csrf_token || ''},
          body: JSON.stringify(data),
        }
  );
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || 'Request failed.');
  return result;
}

function showError(error) {
  $('global-error').textContent = error.message;
  $('global-error').hidden = false;
}

function comparisonNote(comparisons, verified) {
  if (!comparisons) return '';
  const k = comparisons.knapsack.total_score;
  const s = comparisons.score.total_score;
  const r = comparisons.ratio.total_score;
  const notes = [];
  if (k > s) notes.push(`0/1 Knapsack beats Score greedy by +${(k - s).toFixed(1)} pts`);
  if (k > r) notes.push(`0/1 Knapsack beats Ratio greedy by +${(k - r).toFixed(1)} pts`);
  if (verified) notes.push('Exhaustive subset search confirms the global optimum.');
  return notes.join(' · ');
}

function renderInspection(record, saved = false) {
  inspectionRecord = record;
  $('inspection-result').hidden = !record;
  if (!record) return;

  const {before, after, plan, status, comparisons, verified_optimum} = record;
  const selected = new Set(plan.selected_actions);
  const packages = Object.entries(before.packages);
  const namesById = new Map(packages.map(([name, item]) => [item.id, name]));
  const prefix = saved ? 'Latest saved inspection' : 'Live Ubuntu inspection';

  $('inspection-heading').textContent = `${prefix} · ${before.hostname}`;
  const observed = new Date(before.observed_at).toLocaleString();
  $('inspection-info').textContent = `${before.release} · ${record.target.host} · ${observed}`;
  $('inspection-ports').textContent = 'External Nmap · ' + before.ports.map(p =>
    [p.port + '/tcp', p.state, p.state === 'open' ? (p.product || p.service) : '', p.version].filter(Boolean).join(' ')
  ).join('  /  ');

  const beforeScore = packages.reduce(
    (sum, [, p]) => sum + (p.status === 'affected' ? p.findings.reduce((s, f) => s + f.score, 0) : 0),
    0
  );
  const change = record.comparison;
  const riskValue = change ? `${change.before_score.toFixed(1)} → ${change.after_score.toFixed(1)}` : `${beforeScore.toFixed(1)} pts`;
  $('inspection-metrics').innerHTML = [
    ['Matched CVSS Risk', riskValue],
    ['Selected by Knapsack', `${selected.size} / ${packages.length} controls`],
    ['Budget Usage', `${plan.total_cost_seconds}s / ${plan.budget_seconds}s`],
    ['Status', status.toUpperCase()],
  ].map(([k, v]) => `<div class="metric-card"><span>${escapeHTML(k)}</span><strong>${escapeHTML(v)}</strong></div>`).join('');

  $('inspection-packages').innerHTML = packages.map(([name, item]) => {
    const final = after?.packages[name];
    const version = item.version || 'Unavailable';
    const versions = final && final.version !== item.version ? `${version} → ${final.version || 'Unavailable'}` : version;
    let decision = {review: 'Review needed', patched: 'Already patched', affected: 'Deferred'}[item.status];
    if (selected.has(item.id)) decision = 'Selected';
    const check = (final || item).function_ok;
    const tag = item.kind === 'config' ? 'CIS config' : 'Package CVE';
    const refs = item.findings.map(f => `${escapeHTML(f.cve_id)} (${escapeHTML(f.score)})`).join(', ');
    return `<tr>
      <th scope="row">${escapeHTML(name)} <span class="kind-pill">${tag}</span><small>${refs}</small></th>
      <td>${escapeHTML(versions)}<small>Target: ${escapeHTML(item.fixed)} · Cost: ${item.cost}s</small></td>
      <td class="${selected.has(item.id) ? 'included' : ''}">${decision}</td>
      <td>${check === null ? 'Unavailable' : check ? 'Passed' : 'Failed'}</td>
    </tr>`;
  }).join('');

  const count = packages.reduce((n, [, p]) => n + (p.status === 'affected' ? p.findings.length : 0), 0);
  const reviewed = packages.filter(([, p]) => p.status === 'review').length;
  $('inspection-summary').textContent = `${count} active findings matched · ${reviewed} controls need review · ${selected.size} actions selected · ${plan.total_cost_seconds} of ${plan.budget_seconds} s planned (+${plan.total_score.toFixed(1)} pts)`;

  const lines = [record.operation_error, record.recheck_error].filter(Boolean);
  for (const step of record.steps || []) lines.push([step.package, step.status, step.reason].filter(Boolean).join(' · '));
  if (change) {
    lines.push(`Recheck · ${change.resolved.length} resolved · ${change.remaining.length} remaining · ${change.unassessed.length} unassessed. CVSS priority total: ${change.before_score} → ${change.after_score}.`);
  }
  if (record.seconds !== undefined) {
    lines.push(`Measured maintenance: ${record.seconds.toFixed(3)} s · ${record.within_budget ? 'within budget' : 'over budget'}.`);
  }
  $('inspection-difference').textContent = lines.join(' ');

  const methodsBox = $('inspection-methods-details');
  if (comparisons) {
    $('inspection-methods').innerHTML = Object.entries(comparisons).map(([method, res]) => {
      const list = res.selected_actions.map(id => namesById.get(id) || id).join(', ') || 'None';
      return `<tr class="${method === 'knapsack' ? 'included' : ''}">
        <th scope="row">${escapeHTML(methodNames[method] || method)}</th>
        <td>${escapeHTML(list)}</td>
        <td>${res.total_cost_seconds} s</td>
        <td>${res.total_score.toFixed(1)}</td>
      </tr>`;
    }).join('');
    $('inspection-verification').textContent = comparisonNote(comparisons, verified_optimum);
    methodsBox.hidden = false;
  } else {
    methodsBox.hidden = true;
  }

  const discoveryBox = $('inspection-discovery-details');
  const discovered = (after || before).security_updates;
  if (Array.isArray(discovered)) {
    const manualCount = discovered.filter(u => !u.in_catalog).length;
    $('inspection-discovery-summary').textContent =
      `System-wide discovery · ${discovered.length} pending Ubuntu security updates (${manualCount} manual review)`;
    $('inspection-discovery').innerHTML = discovered.length
      ? discovered.map(u => `<tr>
          <th scope="row">${escapeHTML(u.package)}</th>
          <td>${escapeHTML(u.current || '—')}</td>
          <td>${escapeHTML(u.candidate)}</td>
          <td class="${u.in_catalog ? 'included' : ''}">${u.in_catalog ? 'Managed by Knapsack' : 'Manual review'}</td>
        </tr>`).join('')
      : '<tr><td colspan="4">No additional pending Ubuntu security updates found in local APT cache.</td></tr>';
    discoveryBox.hidden = false;
  } else {
    discoveryBox.hidden = true;
  }

  $('inspection-report').dataset.report = 'results/inspections/' + record.id + '.json';
  $('inspection-apply').hidden = status !== 'inspected';
  $('inspection-apply').textContent = selected.size ? 'Apply selected updates and recheck' : 'Recheck Ubuntu';
}

async function runInspection(apply = false) {
  if (inspectionBusy || !state) return;
  const input = $('scan-budget');
  if (!apply && !input.reportValidity()) return;
  inspectionBusy = true;
  for (const id of ['inspect', 'inspection-apply', 'scan-budget']) $(id).disabled = true;
  $('inspection-message').textContent = apply
    ? 'Applying selected fixes on Ubuntu and running verification recheck…'
    : 'Scanning Ubuntu packages & CIS controls over SSH and checking ports with Nmap…';
  try {
    const record = apply
      ? await api('/api/apply-inspection', {id: inspectionRecord.id})
      : await api('/api/inspect', {budget: input.valueAsNumber});
    renderInspection(record);
    $('inspection-message').textContent = '';
    await loadHistory();
  } catch (error) {
    $('inspection-message').textContent = error.message;
    try { renderInspection((await api('/api/latest-inspection')).record, true); } catch {}
  } finally {
    inspectionBusy = false;
    for (const id of ['inspect', 'inspection-apply', 'scan-budget']) $(id).disabled = false;
  }
}

async function loadHistory() {
  try {
    const {items} = await api('/api/inspections');
    $('inspection-history').innerHTML = items.length
      ? items.map(item => {
          const when = item.created_at ? new Date(item.created_at).toLocaleString() : item.id;
          const score = item.comparison ? `${item.comparison.before_score} → ${item.comparison.after_score} pts` : `${item.selected_count} selected`;
          const dur = typeof item.seconds === 'number' ? ` · ${item.seconds.toFixed(3)} s` : '';
          return `<div class="history-row">
            <div><strong>${escapeHTML(item.status?.toUpperCase() || 'INSPECTED')}</strong> · ${escapeHTML(score)} · ${escapeHTML(item.budget_seconds)}s budget${escapeHTML(dur)}<small>${escapeHTML(when)}</small></div>
            <button data-report="${escapeHTML(item.path)}">Open JSON</button>
          </div>`;
        }).join('')
      : '<p>No saved inspection runs yet.</p>';
  } catch {}
}

async function loadState() {
  try {
    state = await api('/api/state');
    $('inspect').disabled = false;
    $('global-error').hidden = true;
    const latest = await api('/api/latest-inspection');
    if (latest.record) renderInspection(latest.record, true);
    await loadHistory();
  } catch (error) {
    showError(error);
  }
}

async function openDocument(path, isGuide = false) {
  try {
    const result = await api(isGuide ? '/api/docs' : `/api/evidence?path=${encodeURIComponent(path)}`);
    $('document-title').textContent = result.path;
    $('document-content').textContent = result.content;
    $('document-dialog').showModal();
  } catch (error) {
    showError(error);
  }
}

document.addEventListener('click', event => {
  const button = event.target.closest('button');
  if (!button) return;
  if (button.dataset.report) openDocument(button.dataset.report);
  if (button.dataset.doc) openDocument('', true);
});

$('inspection-form').addEventListener('submit', event => {
  event.preventDefault();
  runInspection();
});
$('scan-budget').addEventListener('input', () => {
  renderInspection(null);
  $('inspection-message').textContent = 'Click Inspect Ubuntu to scan and optimize with this budget.';
});
$('inspection-apply').addEventListener('click', () => runInspection(true));
$('close-dialog').addEventListener('click', () => $('document-dialog').close());
loadState();
