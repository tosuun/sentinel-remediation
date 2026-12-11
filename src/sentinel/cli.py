"""Command-line entry point for the Ubuntu vulnerability & Knapsack remediation pipeline."""
import argparse
import json

from sentinel import inspection
from sentinel.project import METHODS, PROJECT_DIR, compare_budgets, get_status, plan_updates


def print_comparison(budgets):
    rows = compare_budgets(budgets)
    print(f"{'Budget':>6} | {'Knapsack':>10} | {'Score Grd':>10} | {'Ratio Grd':>10} | Note")
    print('-' * 72)
    for row in rows:
        k = row['comparisons']['knapsack']['total_score']
        s = row['comparisons']['score']['total_score']
        r = row['comparisons']['ratio']['total_score']
        notes = []
        if row['knapsack_beats_score']:
            notes.append(f'Knapsack > Score (+{k - s:.1f})')
        if row['knapsack_beats_ratio']:
            notes.append(f'Knapsack > Ratio (+{k - r:.1f})')
        note = ', '.join(notes) if notes else 'All methods match'
        print(f"{row['budget_seconds']:>5}s | {k:>10.1f} | {s:>10.1f} | {r:>10.1f} | {note}")


def main():
    parser = argparse.ArgumentParser(description='Sentinel: Ubuntu vulnerability inspection and 0/1 Knapsack remediation.')
    parser.add_argument('command', nargs='?', choices=('status', 'compare', 'plan', 'inspect', 'apply'), default='status')
    parser.add_argument('--budget', type=int, default=6)
    parser.add_argument('--method', choices=METHODS, default='knapsack')
    parser.add_argument('--id', dest='inspection_id', help='Saved inspection ID for the apply command.')
    parser.add_argument('--json', action='store_true', help='Print raw JSON for compare output.')
    args = parser.parse_args()
    try:
        if args.command == 'inspect':
            print(json.dumps(inspection.inspect(PROJECT_DIR, args.budget), indent=2))
            return
        if args.command == 'apply':
            if not args.inspection_id:
                raise ValueError('Provide --id <inspection_id> from a saved inspection.')
            print(json.dumps(inspection.apply(PROJECT_DIR, args.inspection_id), indent=2))
            return
        if args.command == 'compare':
            budgets = (2, 5, 6, 7, 11)
            if args.json:
                print(json.dumps(compare_budgets(budgets), indent=2))
            else:
                print_comparison(budgets)
            return
        if args.command == 'plan':
            print(json.dumps(plan_updates({'budget': args.budget, 'method': args.method}), indent=2))
            return
        status = get_status()
        print(f"Stage: {status['stage_label']}")
        print(f"Ubuntu target configured: {'yes' if status['target_configured'] else 'no'}")
        print(f"Active Ubuntu remediation controls: {len(status['actions'])}")
        print(f"Automation ready: {'yes' if status['automation_available'] else 'no'}")
        print('Live inspection: python3 main.py inspect --budget 6')
        print('Algorithm comparison: python3 main.py compare')
        print('Web console: python3 gui.py')
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f'{error}\n')


if __name__ == '__main__':
    main()
