"""The planning loop: observe facts -> pick the best runnable action -> act -> update -> repeat.

Planning is goal-directed: before acting, the agent works *backwards* from the goal over the
actions' declared needs/produces to learn which facts matter. Cheap actions are tried first;
when one fails (e.g. SQLi login bypass), the agent simply keeps going with the next candidate.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

import httpx
import networkx as nx

from .actions import ACTIONS, Action, Finding, Result

GOAL = "goal.internal_secrets"
LAB_HOSTS = {"localhost", "127.0.0.1", "::1", "gateway"}


class ScopeError(RuntimeError):
    pass


def check_scope(url: str, extra_hosts: set[str]) -> None:
    host = urlparse(url).hostname or ""
    if host not in LAB_HOSTS | extra_hosts:
        raise ScopeError(f"{host!r} is not an authorised lab target (allowed: {sorted(LAB_HOSTS | extra_hosts)})")


@dataclass
class Step:
    n: int
    action: str
    success: bool
    new_facts: list[str]
    finding: Finding | None
    note: str
    ms: float
    snippet: list[str] = field(default_factory=list)


@dataclass
class Run:
    target: str
    goal: str
    reached: bool = False
    steps: list[Step] = field(default_factory=list)
    facts: dict = field(default_factory=dict)
    graph: nx.DiGraph = field(default_factory=nx.DiGraph)
    path: list[str] = field(default_factory=list)   # winning chain of action names


def relevant_actions(actions: list[Action], goal: str) -> dict[str, int]:
    """Backward chaining: distance (in actions) from each relevant action to the goal."""
    dist: dict[str, int] = {}
    frontier, d = {goal}, 0
    while frontier:
        nxt = set()
        for a in actions:
            if a.name not in dist and set(a.provides) & frontier:
                dist[a.name] = d
                nxt |= set(a.requires)
        frontier, d = nxt, d + 1
    return dist


class Agent:
    def __init__(self, target: str, actions: list[Action] | None = None, goal: str = GOAL,
                 max_steps: int = 25, allow_hosts: set[str] | None = None, log=print):
        check_scope(target, allow_hosts or set())
        self.target, self.goal, self.max_steps, self.log = target, goal, max_steps, log
        self.actions = actions or ACTIONS
        self.relevance = relevant_actions(self.actions, goal)

    def _candidates(self, facts: dict, tried: set[str]) -> list[Action]:
        ready = [a for a in self.actions if a.name not in tried and all(r in facts for r in a.requires)
                 and a.name in self.relevance and not all(p in facts for p in a.provides)]
        return sorted(ready, key=lambda a: (a.cost, -self.relevance[a.name]))

    def run(self) -> Run:
        run = Run(self.target, self.goal)
        g = run.graph
        facts = run.facts
        facts["target"] = self.target
        g.add_node("target", kind="fact")
        tried: set[str] = set()
        with httpx.Client(base_url=self.target, timeout=10) as client:
            for n in range(1, self.max_steps + 1):
                if self.goal in facts:
                    break
                cands = self._candidates(facts, tried)
                if not cands:
                    self.log("  ✗ no runnable action left — goal unreachable with current knowledge")
                    break
                action = cands[0]
                tried.add(action.name)
                t0 = time.perf_counter()
                res: Result = action.run(client, facts)
                ms = (time.perf_counter() - t0) * 1000
                new = [k for k in res.facts if k not in facts]
                if res.success:
                    facts.update(res.facts)
                g.add_node(action.name, kind="action", success=res.success,
                           finding=res.finding.title if res.finding else None,
                           severity=res.finding.severity if res.finding else None)
                for req in action.requires:
                    g.add_edge(req, action.name)
                for k in new if res.success else []:
                    g.add_node(k, kind="fact")
                    g.add_edge(action.name, k)
                mark = "✓" if res.success else "✗"
                sev = f"  [{res.finding.severity.upper()}] {res.finding.title}" if res.finding else ""
                self.log(f"  {n:>2}. {mark} {action.name:<20} +{new if res.success else []}{sev}"
                         f"{'  — ' + res.note if res.note else ''}")
                run.steps.append(Step(n, action.name, res.success, new if res.success else [], res.finding,
                                      res.note, ms, res.snippet))
        run.reached = self.goal in facts
        if run.reached:
            run.path = winning_path(g, self.goal)
        return run


def winning_path(g: nx.DiGraph, goal: str) -> list[str]:
    """All successful actions that the goal transitively depends on, in a valid execution order."""
    needed = nx.ancestors(g, goal) | {goal}
    sub = g.subgraph(needed)
    return [n for n in nx.topological_sort(sub) if g.nodes[n].get("kind") == "action"]
