#!/usr/bin/env python3
"""Run arcade-agent v0.7.0 programmatic architecture analysis for Fork Observatory Pages.

Produces deterministic JSON metrics + ECSA 2017 smell inventory without mutating the repo.
"""

from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from pathlib import Path
from typing import Any

from arcade_agent.algorithms.coupling import compute_balanced_scores
from arcade_agent.tools.compute_metrics import compute_metrics
from arcade_agent.tools.detect_smells import detect_smells
from arcade_agent.tools.ingest import ingest
from arcade_agent.tools.parse import parse
from arcade_agent.tools.recover import recover


def analyze_repository(target_dir: Path, language: str | None, exclude_dirs: list[str]) -> dict[str, Any]:
    t0 = time.perf_counter()
    lang_arg = language.strip() if language and language.strip() and language.strip() != "auto" else None
    repo = ingest(
        str(target_dir),
        language=lang_arg,
        exclude_tests=True,
        exclude_dirs=exclude_dirs or None,
    )
    if not repo.source_files:
        return {
            "engine": "arcade-agent",
            "version": "0.7.0",
            "ok": False,
            "error": "no_source_files",
            "files": 0,
            "edges": 0,
            "components": 0,
            "balanced_score": None,
            "rci": None,
            "turbomq_norm": None,
            "smell_count": 0,
            "smells_by_type": {},
            "top_smells": [],
        }

    parse_files = [str(f) for f in repo.source_files]
    graph = parse(str(repo.path), language=repo.language or lang_arg, files=parse_files, use_cache=False)
    arch = recover(graph, algorithm="pkg")
    smells = detect_smells(arch, graph)
    metrics = compute_metrics(arch, graph)
    derived, _, _ = compute_balanced_scores(arch, graph, smells, metrics=metrics)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)

    mmap = {m.name: m.value for m in (metrics + derived)}
    counts_by_type = dict(
        Counter(
            s.smell_type.value if hasattr(s.smell_type, "value") else str(s.smell_type)
            for s in smells
        )
    )

    top_smells = []
    for item in smells[:20]:
        stype = item.smell_type.value if hasattr(item.smell_type, "value") else str(item.smell_type)
        comps = ", ".join(str(c) for c in (item.affected_components or [])[:4])
        top_smells.append({
            "smell_type": stype,
            "severity": str(item.severity),
            "component": comps,
            "description": str(item.description or "")[:240],
        })

    bal = mmap.get("BalancedArchitectureScore")
    rci = mmap.get("RCI")
    tmq = mmap.get("TurboMQNormalized") if mmap.get("TurboMQNormalized") is not None else mmap.get("TurboMQ")

    return {
        "engine": "arcade-agent",
        "version": "0.7.0",
        "ok": True,
        "elapsed_ms": elapsed_ms,
        "files": len(repo.source_files),
        "edges": int(getattr(graph, "edge_count", len(getattr(graph, "edges", [])))),
        "components": len(getattr(arch, "components", [])),
        "balanced_score": round(float(bal), 4) if bal is not None else None,
        "rci": round(float(rci), 4) if rci is not None else None,
        "turbomq_norm": round(float(tmq), 4) if tmq is not None else None,
        "smell_count": len(smells),
        "smells_by_type": counts_by_type,
        "top_smells": top_smells,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run arcade-agent metrics for GitHub Atlas Fork Observatory")
    parser.add_argument("--repo-root", required=True)
    parser.add_argument("--source-path", default=".")
    parser.add_argument("--language", default="")
    parser.add_argument("--exclude-dirs", default="")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    root = Path(args.repo_root).resolve()
    sub = args.source_path.strip() or "."
    target_dir = (root / sub).resolve()
    if not target_dir.exists():
        target_dir = root

    excludes = [x.strip() for x in args.exclude_dirs.split(",") if x.strip()]
    try:
        result = analyze_repository(target_dir, args.language, excludes)
    except Exception as exc:
        result = {
            "engine": "arcade-agent",
            "version": "0.7.0",
            "ok": False,
            "error": str(exc),
            "files": 0,
            "edges": 0,
            "components": 0,
            "balanced_score": None,
            "rci": None,
            "turbomq_norm": None,
            "smell_count": 0,
            "smells_by_type": {},
            "top_smells": [],
        }

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(
        f"arcade-agent summary: ok={result.get('ok')} files={result.get('files')} "
        f"edges={result.get('edges')} balanced={result.get('balanced_score')} smells={result.get('smell_count')}"
    )


if __name__ == "__main__":
    main()
