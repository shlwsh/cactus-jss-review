"""Explainable CCV-R scorer; no model or network dependency."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

from cactus.domain.models import ContextUnit


def _terms(text: str) -> set[str]:
    return {term.lower() for term in re.findall(r"[A-Za-z_][A-Za-z0-9_]+", text)}


def score_units(units: Iterable[ContextUnit], task_text: str, *, graph_distance: Mapping[str, int] | None = None, failure_units: set[str] | None = None, history_counts: Mapping[str, int] | None = None, phase: str = "localize", weights: Mapping[str, float] | None = None) -> dict[str, float]:
    graph_distance = graph_distance or {}
    failure_units = failure_units or set()
    history_counts = history_counts or {}
    w = {"r": .30, "d": .20, "e": .15, "h": .10, "f": .15, "s": .10}
    if weights:
        w.update(weights)
    query_terms = _terms(task_text)
    result: dict[str, float] = {}
    for unit in units:
        unit_terms = _terms(f"{unit.path} {unit.symbol_id or ''} {unit.text[:1000]}")
        relevance = len(query_terms & unit_terms) / max(1, len(query_terms))
        distance = 1.0 / (1.0 + max(0, graph_distance.get(unit.unit_id, 99)))
        history = min(1.0, history_counts.get(unit.unit_id, 0) / 3.0)
        failure = 1.0 if unit.unit_id in failure_units else 0.0
        state = {"localize": .5, "modify": .8, "verify": .6}.get(phase, .5)
        edit = 1.0 if unit.kind in {"function", "class"} else .3
        result[unit.unit_id] = sum((w["r"] * relevance, w["d"] * distance, w["e"] * edit, w["h"] * history, w["f"] * failure, w["s"] * state))
    return result
