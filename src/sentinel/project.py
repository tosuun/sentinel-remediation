"""Project paths, saved data, status and budget planning."""
import json
from pathlib import Path

from sentinel.selection import Action, exhaustive_optimum, greedy, knapsack, validate

PROJECT_DIR = Path(__file__).resolve().parents[2]
METHODS = ('knapsack', 'score', 'ratio')


def read_json(path):
    with path.open(encoding='utf-8') as file:
        return json.load(file)


def load_candidates(root=PROJECT_DIR):
    data = read_json(root / 'data/candidates.json')
    if data.get('source') != 'ubuntu':
        raise ValueError('The active dataset must contain verified Ubuntu evidence.')
    actions = data.get('actions')
    if not isinstance(actions, list):
        raise ValueError('Expected a list of Ubuntu candidates.')
    models = [Action(item['id'], item['cost_seconds'], item['score_units']) for item in actions]
    validate(models, 0)
    return actions, models


def get_status(root=PROJECT_DIR):
    config_path = root / 'config.json'
    if not config_path.is_file():
        config_path = root / 'config.example.json'
    config = read_json(config_path)
    target = config['target']
    actions, _ = load_candidates(root)
    return {
        'stage': 'remediation_pipeline',
        'stage_label': 'Ubuntu inspection and Knapsack remediation pipeline',
        'target_configured': bool(target.get('host') and target.get('ssh_user') and target.get('ubuntu_release')),
        'target': target,
        'manual_runs_required': 0,
        'automation_available': bool(actions) and bool(target.get('host') and target.get('ssh_user')),
        'actions': actions,
        'next_step': 'Run python3 gui.py for the live console or python3 main.py compare for Knapsack vs Greedy.',
        'guide': 'README.md',
    }


def compare_budgets(budgets=(2, 5, 6, 7, 11), root=PROJECT_DIR):
    rows = []
    for budget in budgets:
        planned = plan_updates({'budget': budget, 'method': 'knapsack'}, root)
        knap = planned['comparisons']['knapsack']
        score = planned['comparisons']['score']
        ratio = planned['comparisons']['ratio']
        rows.append({
            'budget_seconds': budget,
            'comparisons': planned['comparisons'],
            'verified_optimum': planned['verified_optimum'],
            'knapsack_beats_score': knap['total_score_units'] > score['total_score_units'],
            'knapsack_beats_ratio': knap['total_score_units'] > ratio['total_score_units'],
        })
    return rows


def plan_updates(data, root=PROJECT_DIR, *, protected=()):
    budget, method = data.get('budget'), data.get('method')
    if isinstance(budget, bool) or not isinstance(budget, int) or not 0 <= budget <= 3600:
        raise ValueError('Budget must be a whole number from 0 to 3600 seconds.')
    if method not in METHODS:
        raise ValueError('Choose Knapsack, Score, or Ratio.')
    candidates, models = load_candidates(root)
    if not models:
        raise ValueError('No measured Ubuntu candidates yet. Measure Ubuntu repair candidates before planning.')
    if set(protected) - {action.id for action in models}:
        raise ValueError('Unknown protected package.')
    models = [action for action in models if action.id not in protected]
    comparisons = {name: knapsack(models, budget) if name == 'knapsack' else greedy(models, budget, name) for name in METHODS}
    optimum = exhaustive_optimum(models, budget) if len(models) <= 20 else None
    return {'method': method, 'plan': comparisons[method], 'comparisons': comparisons,
            'candidates': candidates,
            'verified_optimum': optimum is not None and comparisons['knapsack'] == optimum}
