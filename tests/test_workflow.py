import json
import tempfile
import unittest
from pathlib import Path

from sentinel.project import compare_budgets, get_status, load_candidates, plan_updates


class ProjectTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        (self.root / 'data').mkdir()
        (self.root / 'config.json').write_text(json.dumps({'target': {'host': '', 'ssh_user': '', 'ubuntu_release': ''}}))
        self.write_candidates({'source': 'ubuntu', 'actions': []})

    def tearDown(self):
        self.temp.cleanup()

    def write_candidates(self, data):
        (self.root / 'data/candidates.json').write_text(json.dumps(data))

    def test_empty_ubuntu_dataset_cannot_plan(self):
        self.assertEqual(get_status(self.root)['actions'], [])
        with self.assertRaisesRegex(ValueError, 'No measured Ubuntu candidates'):
            plan_updates({'budget': 6, 'method': 'knapsack'}, self.root)

    def test_non_ubuntu_dataset_is_rejected(self):
        self.write_candidates({'source': 'other', 'actions': []})
        with self.assertRaises(ValueError):
            load_candidates(self.root)

    def test_target_configuration_without_candidates_does_not_enable_automation(self):
        (self.root / 'config.json').write_text(json.dumps({'target': {'host': '192.0.2.10', 'ssh_user': 'lab', 'ubuntu_release': 'test'}}))
        status = get_status(self.root)
        self.assertTrue(status['target_configured'])
        self.assertFalse(status['automation_available'])
        self.write_candidates({'source': 'ubuntu', 'actions': [{'id': 'example-A', 'cost_seconds': 2, 'score_units': 75}]})
        self.assertTrue(get_status(self.root)['automation_available'])

    def test_active_catalog_separates_knapsack_from_both_greedy_baselines(self):
        rows = {row['budget_seconds']: row for row in compare_budgets((2, 5, 6, 7, 11))}
        self.assertTrue(rows[2]['knapsack_beats_score'])
        self.assertTrue(rows[5]['knapsack_beats_score'])
        self.assertTrue(rows[6]['knapsack_beats_ratio'])
        for row in rows.values():
            self.assertTrue(row['verified_optimum'])

    def test_plan_uses_only_active_measured_actions(self):
        self.write_candidates({
            'source': 'ubuntu',
            'actions': [
                {'id': 'example-A', 'cost_seconds': 4, 'score_units': 70},
                {'id': 'example-B', 'cost_seconds': 3, 'score_units': 50},
            ],
        })
        plan = plan_updates({'budget': 4, 'method': 'knapsack'}, self.root)
        self.assertEqual(plan['plan']['selected_actions'], ['example-A'])
        self.assertTrue(plan['verified_optimum'])

    def test_invalid_budget_and_method_are_rejected(self):
        for request in ({'budget': True, 'method': 'knapsack'}, {'budget': -1, 'method': 'score'}, {'budget': 1, 'method': 'shell'}):
            with self.subTest(request=request), self.assertRaises(ValueError):
                plan_updates(request, self.root)

    def test_invalid_cost_and_duplicate_ids_are_rejected(self):
        for actions in (
            [{'id': 'A', 'cost_seconds': 0, 'score_units': 10}],
            [{'id': 'A', 'cost_seconds': 1, 'score_units': 10}, {'id': 'A', 'cost_seconds': 2, 'score_units': 20}],
        ):
            self.write_candidates({'source': 'ubuntu', 'actions': actions})
            with self.assertRaises(ValueError):
                load_candidates(self.root)


if __name__ == '__main__':
    unittest.main()
