#!/usr/bin/env python3
"""Explicit-state BFS finite-state model checker for implicit concurrency and protocol invariants."""

from collections import deque
from dataclasses import dataclass
from typing import Callable, Dict, Hashable, List, Optional, Tuple


@dataclass
class CheckResult:
    name: str
    status: str  # "PROVED" or "REFUTED"
    states_explored: int
    transitions_explored: int
    violated_invariant: Optional[str] = None
    counterexample_trace: Optional[List[str]] = None
    source_ref: str = ""


def check_model(
    name: str,
    initial_state: Hashable,
    step_fn: Callable[[Hashable], List[Tuple[str, Hashable]]],
    invariants: List[Tuple[str, Callable[[Hashable], bool]]],
    source_ref: str = "",
    max_states: int = 200_000,
) -> CheckResult:
    """Explore 100% of reachable states via BFS and verify all invariants at every state."""
    for inv_name, pred in invariants:
        if not pred(initial_state):
            return CheckResult(
                name=name,
                status="REFUTED",
                states_explored=1,
                transitions_explored=0,
                violated_invariant=inv_name,
                counterexample_trace=[f"INIT: {initial_state}"],
                source_ref=source_ref,
            )

    visited: Dict[Hashable, Optional[Tuple[Hashable, str]]] = {initial_state: None}
    queue = deque([initial_state])
    transitions = 0

    while queue:
        cur = queue.popleft()
        for action, nxt in step_fn(cur):
            transitions += 1
            for inv_name, pred in invariants:
                if not pred(nxt):
                    # Reconstruct shortest trace
                    trace = [f"--({action})--> {nxt}"]
                    back = cur
                    while visited[back] is not None:
                        prev, act = visited[back]
                        trace.append(f"--({act})--> {back}")
                        back = prev
                    trace.append(f"INIT: {back}")
                    trace.reverse()
                    return CheckResult(
                        name=name,
                        status="REFUTED",
                        states_explored=len(visited),
                        transitions_explored=transitions,
                        violated_invariant=inv_name,
                        counterexample_trace=trace,
                        source_ref=source_ref,
                    )
            if nxt not in visited:
                if len(visited) >= max_states:
                    raise RuntimeError(f"Model {name} exceeded max_states={max_states}")
                visited[nxt] = (cur, action)
                queue.append(nxt)

    return CheckResult(
        name=name,
        status="PROVED",
        states_explored=len(visited),
        transitions_explored=transitions,
        source_ref=source_ref,
    )
