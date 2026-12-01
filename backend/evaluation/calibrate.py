"""Choose decision thresholds on the *dev* split only.

Thresholds are fitted on dev and then reported on test; the function refuses test rows outright so a
future refactor cannot quietly tune on the held-out data. The objective is computed as a macro average
over sources (each dataset counts equally) so one large dataset cannot dictate the operating point.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from typing import Any

OBJECTIVES = ("youden", "fpr_cap", "fpr_cap_worst")


def _per_source(rows: list[dict[str, Any]], system: str) -> dict[str, tuple[list[float], list[float]]]:
    by: dict[str, tuple[list[float], list[float]]] = defaultdict(lambda: ([], []))
    for r in rows:
        by[r["source"]][0 if r["label"] == 1 else 1].append(r["scores"][system])
    return {s: (sorted(p), sorted(n)) for s, (p, n) in by.items() if p and n}


def _macro(by: dict[str, tuple[list[float], list[float]]], t: float) -> tuple[float, float]:
    tprs = [1 - bisect_right(p, t) / len(p) for p, _ in by.values()]
    fprs = [1 - bisect_right(n, t) / len(n) for _, n in by.values()]
    return sum(tprs) / len(tprs), sum(fprs) / len(fprs)


def _worst_fpr(by: dict[str, tuple[list[float], list[float]]], t: float) -> float:
    return max(1 - bisect_right(n, t) / len(n) for _, n in by.values())


def calibrate(rows: list[dict[str, Any]], system: str, objective: str = "youden", fpr_cap: float = 0.02,
              sources: list[str] | None = None) -> dict[str, Any]:
    """Pick a threshold on dev rows.

    youden         maximise macro TPR - macro FPR (can pick a useless point when a source carries no signal)
    fpr_cap        maximise macro TPR while the *average* FPR over sources stays under the cap
    fpr_cap_worst  maximise macro TPR while *every* source's FPR stays under the cap (what a deployer actually needs)
    ``sources`` restricts the fit to the datasets the system is meant to handle.
    """
    if objective not in OBJECTIVES:
        raise ValueError(f"objective must be one of {OBJECTIVES}")
    if any(r["split"] != "dev" for r in rows):
        raise ValueError("calibration may only use the dev split")
    if sources:
        rows = [r for r in rows if r["source"] in sources]
    by = _per_source(rows, system)
    if not by:
        raise ValueError("need at least one dev source containing both attacks and benign samples")
    candidates = sorted({-1.0, *(s for p, n in by.values() for s in (*p, *n))})
    best: tuple[tuple[float, ...], float, float, float] | None = None
    for t in candidates:
        tpr, fpr = _macro(by, t)
        if objective == "youden":
            key = (tpr - fpr, t)  # ties -> higher (more conservative) threshold
        else:
            if (_worst_fpr(by, t) if objective == "fpr_cap_worst" else fpr) > fpr_cap:
                continue
            key = (tpr, -fpr, t)
        if best is None or key > best[0]:
            best = (key, t, tpr, fpr)
    if best is None:  # cap unreachable even at the highest threshold (cannot happen: max score gives fpr 0)
        raise ValueError("no threshold satisfies the FPR cap")
    _, t, tpr, fpr = best
    return {"system": system, "objective": objective, "fpr_cap": fpr_cap if objective != "youden" else None,
            "threshold": t, "dev_macro_tpr": tpr, "dev_macro_fpr": fpr, "sources": sorted(by), "n_dev_rows": len(rows)}
