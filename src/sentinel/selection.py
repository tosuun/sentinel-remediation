"""Three deterministic budget-constrained selection methods."""

from dataclasses import dataclass
from fractions import Fraction
from itertools import combinations


@dataclass(frozen=True)
class Action:
    id: str
    cost_seconds: int
    score_units: int


def validate(actions, budget):
    if isinstance(budget, bool) or not isinstance(budget, int) or budget < 0:
        raise ValueError("Budget must be a nonnegative whole number of seconds.")
    seen = set()
    for action in actions:
        if not isinstance(action.id, str) or not action.id or action.id in seen:
            raise ValueError("Action IDs must be nonempty and unique.")
        seen.add(action.id)
        if isinstance(action.cost_seconds, bool) or not isinstance(action.cost_seconds, int) or action.cost_seconds <= 0:
            raise ValueError("Action costs must be positive integer seconds.")
        if isinstance(action.score_units, bool) or not isinstance(action.score_units, int) or action.score_units < 0:
            raise ValueError("Scores must be nonnegative integer tenths.")


def result(selected, budget):
    selected = sorted(selected, key=lambda action: action.id)
    return {"budget_seconds": budget, "selected_actions": [action.id for action in selected],
            "total_cost_seconds": sum(action.cost_seconds for action in selected),
            "total_score_units": sum(action.score_units for action in selected),
            "total_score": sum(action.score_units for action in selected) / 10}


def greedy(actions, budget, method):
    actions = tuple(actions)
    validate(actions, budget)
    if method == "score":
        ordering = lambda action: (-action.score_units, action.id)
    elif method == "ratio":
        ordering = lambda action: (-Fraction(action.score_units, action.cost_seconds), action.id)
    else:
        raise ValueError("Unknown greedy selection method.")
    selected, remaining = [], budget
    for action in sorted(actions, key=ordering):
        if action.score_units > 0 and action.cost_seconds <= remaining:
            selected.append(action)
            remaining -= action.cost_seconds
    return result(selected, budget)


def knapsack(actions, budget):
    actions = tuple(sorted(actions, key=lambda action: action.id))
    validate(actions, budget)
    # A fresh state layer for each item prevents selecting the same action twice.
    states = {0: (0, ())}
    for action in actions:
        if not action.score_units:
            continue
        next_states = dict(states)
        for cost, (score, ids) in states.items():
            new_cost = cost + action.cost_seconds
            if new_cost > budget:
                continue
            candidate = (score + action.score_units, ids + (action.id,))
            current = next_states.get(new_cost)
            if current is None or candidate[0] > current[0] or (candidate[0] == current[0] and candidate[1] < current[1]):
                next_states[new_cost] = candidate
        states = next_states
    _, (_, selected_ids) = min(states.items(), key=lambda item: (-item[1][0], item[0], item[1][1]))
    return result([action for action in actions if action.id in selected_ids], budget)


def exhaustive_optimum(actions, budget):
    actions = tuple(sorted(actions, key=lambda action: action.id))
    validate(actions, budget)
    if len(actions) > 20:
        raise ValueError("Exhaustive verification is restricted to at most 20 actions.")
    feasible = []
    for count in range(len(actions) + 1):
        for subset in combinations(actions, count):
            if sum(action.cost_seconds for action in subset) <= budget:
                feasible.append(result(subset, budget))
    return min(feasible, key=lambda entry: (-entry['total_score_units'], entry['total_cost_seconds'], entry['selected_actions']))
