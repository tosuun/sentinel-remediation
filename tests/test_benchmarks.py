"""Unit tests for the reproducible benchmark runner and statistical routines."""
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / 'benchmarks') not in sys.path:
    sys.path.insert(0, str(ROOT / 'benchmarks'))

import run_benchmarks as bench  # noqa: E402


class BenchmarkTests(unittest.TestCase):
    def test_wilcoxon_detects_strictly_positive_gain(self):
        diffs = [1.0, 2.5, 3.0, 4.0, 5.5, 6.0, 7.0, 8.5, 9.0, 10.0, 11.0, 12.0]
        res = bench.wilcoxon_signed_rank(diffs)
        self.assertEqual(res['wins'], 12)
        self.assertEqual(res['losses'], 0)
        self.assertLess(res['p_value'], 0.01)

    def test_wilcoxon_handles_all_ties(self):
        res = bench.wilcoxon_signed_rank([0.0, 0.0, 0.0, 0.0])
        self.assertEqual(res['n_nonzero'], 0)
        self.assertEqual(res['p_value'], 1.0)

    def test_student_t_exact_critical_values_and_p_values(self):
        self.assertAlmostEqual(bench.t_critical_95(9), 2.262157, places=4)
        self.assertAlmostEqual(bench.t_critical_95(29), 2.045230, places=4)
        self.assertAlmostEqual(bench.t_critical_95(449), 1.965261, places=4)
        self.assertAlmostEqual(bench.student_t_two_sided_p(2.262157, 9), 0.05, places=4)
        # Ensure heavy ties reduce N-normalized Wilcoxon effect size r below no-tie bound
        with_ties = bench.wilcoxon_signed_rank([1.0, 2.0, 3.0, 4.0, 5.0] + [0.0] * 15)
        no_ties = bench.wilcoxon_signed_rank([1.0, 2.0, 3.0, 4.0, 5.0])
        self.assertLess(with_ties['effect_size_r'], no_ties['effect_size_r'])

    def test_generated_workloads_are_deterministic_and_knapsack_never_loses(self):
        c1, t1, k1 = bench.generate_workload_bundle(random.Random(374), 25)
        c2, t2, k2 = bench.generate_workload_bundle(random.Random(374), 25)
        self.assertEqual(c1, c2)
        self.assertEqual(t1, t2)
        self.assertEqual(k1, k2)
        budget = max(1, sum(a.cost_seconds for a in c1) // 2)
        for actions in (c1, t1):
            knap, _ = bench.run_method('knapsack', actions, budget)
            for baseline in ('ratio', 'score', 'fifo'):
                plan, _ = bench.run_method(baseline, actions, budget)
                self.assertLessEqual(plan['total_cost_seconds'], budget)
                self.assertGreaterEqual(knap['total_score_units'], plan['total_score_units'])


if __name__ == '__main__':
    unittest.main()
