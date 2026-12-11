import random
import unittest

from sentinel.selection import Action, exhaustive_optimum, greedy, knapsack


class SelectionTests(unittest.TestCase):
    def test_knapsack_matches_exhaustive_search_on_random_instances(self):
        generator = random.Random(374)
        for _ in range(100):
            actions = [Action(f"action-{i}", generator.randint(1, 15), generator.randint(0, 1000))
                       for i in range(generator.randint(0, 8))]
            budget = generator.randint(0, 30)
            with self.subTest(actions=actions, budget=budget):
                self.assertEqual(knapsack(actions, budget), exhaustive_optimum(actions, budget))
                for method in ('score', 'ratio'):
                    plan = greedy(actions, budget, method)
                    self.assertLessEqual(plan['total_cost_seconds'], budget)
                    self.assertLessEqual(plan['total_score_units'], knapsack(actions, budget)['total_score_units'])

    def test_score_greedy_can_miss_optimum(self):
        actions = [Action('A', 6, 100), Action('B', 5, 90), Action('C', 5, 90)]
        self.assertEqual(greedy(actions, 10, 'score')['total_score_units'], 100)
        self.assertEqual(knapsack(actions, 10)['total_score_units'], 180)

    def test_ratio_greedy_can_miss_optimum(self):
        actions = [Action('A', 10, 60), Action('B', 20, 100), Action('C', 30, 120)]
        self.assertEqual(greedy(actions, 50, 'ratio')['total_score_units'], 160)
        self.assertEqual(knapsack(actions, 50)['total_score_units'], 220)

    def test_empty_zero_expensive_and_exact_fit(self):
        for actions, budget, ids in (([], 5, []), ([Action('A', 1, 10)], 0, []),
                                     ([Action('A', 8, 10)], 7, []),
                                     ([Action('A', 7, 10)], 7, ['A'])):
            for plan in (knapsack(actions, budget), greedy(actions, budget, 'score'), greedy(actions, budget, 'ratio')):
                self.assertEqual(plan['selected_actions'], ids)

    def test_invalid_inputs_are_rejected(self):
        for actions, budget in (([Action('A', 0, 1)], 1), ([Action('A', -1, 1)], 1),
                                ([Action('A', 1, -1)], 1), ([Action('A', 1, 1), Action('A', 2, 2)], 3),
                                ([], -1), ([], True), ([Action('A', True, 1)], 1)):
            for method in (knapsack, exhaustive_optimum):
                with self.assertRaises(ValueError):
                    method(actions, budget)
            for method in ('score', 'ratio'):
                with self.assertRaises(ValueError):
                    greedy(actions, budget, method)

    def test_ties_are_deterministic(self):
        actions = [Action('B', 3, 10), Action('A', 3, 10)]
        self.assertEqual(knapsack(actions, 3)['selected_actions'], ['A'])
        self.assertEqual(knapsack(actions, 3), knapsack(list(reversed(actions)), 3))


if __name__ == '__main__':
    unittest.main()
