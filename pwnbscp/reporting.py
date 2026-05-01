from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import __version__
from .models import ExploitPlan, ExploitResult, Finding, MotifHint, ReconState


def build_report(
    lab_id: str,
    mode: str,
    active: bool,
    findings: list[Finding],
    motif_hints: list[MotifHint],
    state: ReconState,
    plans: list[ExploitPlan],
    results: list[ExploitResult],
) -> dict[str, Any]:
    return {
        "tool": "pwnBSCP",
        "version": __version__,
        "lab_id": lab_id,
        "mode": mode,
        "active": active,
        "findings": [finding.to_dict() for finding in findings],
        "motif_hints": [hint.to_dict() for hint in motif_hints],
        "state": state.to_dict(),
        "plans": [plan.to_dict() for plan in plans],
        "results": [result.to_dict() for result in results],
    }


def write_report_json(
    path: str,
    lab_id: str,
    mode: str,
    active: bool,
    findings: list[Finding],
    motif_hints: list[MotifHint],
    state: ReconState,
    plans: list[ExploitPlan],
    results: list[ExploitResult],
) -> Path:
    report_path = Path(path).expanduser().resolve()
    report_path.write_text(
        json.dumps(
            build_report(
                lab_id=lab_id,
                mode=mode,
                active=active,
                findings=findings,
                motif_hints=motif_hints,
                state=state,
                plans=plans,
                results=results,
            ),
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    return report_path
