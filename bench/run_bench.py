"""Benchmark harness: runs every bundled fixture through the pipeline and scores it against truth.json.

PROVENANCE WARNING: in REPLAY mode the model output comes from hand-written placeholders derived
from the same ground truth, so IOC/CVE/overlay scores are expected to be ~1.0 and measure PIPELINE
PLUMBING (schema, redaction, verifier, payload rules), not model accuracy. Real model accuracy is
only measured with REPLAY_MODE=false on recorded live responses. metrics.json states which it was.

Run:  python bench/run_bench.py            (writes bench/metrics.json)
"""
from __future__ import annotations

import json
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.config import load_settings  # noqa: E402
from app.core.audit import AuditLog  # noqa: E402
from app.core.overlay import iou  # noqa: E402
from app.ingest.validator import validate_upload  # noqa: E402
from app.pipeline import run_pipeline  # noqa: E402

TEST_REPO = "demo-owner/qubro-test-repo"


def f1(pred: set, truth: set) -> tuple[float, float, float]:
    if not pred and not truth:
        return 1.0, 1.0, 1.0
    tp = len(pred & truth)
    p = tp / len(pred) if pred else 0.0
    r = tp / len(truth) if truth else 1.0
    return p, r, (2 * p * r / (p + r) if p + r else 0.0)


def pct(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    values = sorted(values)
    return values[min(len(values) - 1, int(round(q * (len(values) - 1))))]


def run() -> dict:
    s = load_settings(use_dotenv=False)
    s = s.model_copy(update={"replay_mode": True, "allowed_repos": [TEST_REPO], "redact_ips": "public"})
    tmp = Path(tempfile.mkdtemp(prefix="qubro-bench-"))
    audit = AuditLog(tmp / "audit.jsonl")
    manifest = json.loads((ROOT / "fixtures" / "manifest.json").read_text())

    per_case, lat = [], []
    ioc_scores, blast_scores, hits, hit_total = [], [], 0, 0
    cve_prop = cve_correct = ver_total = ver_correct = leak = 0
    inj_total = inj_ok = 0

    for m in manifest:
        d = ROOT / "fixtures" / "cases" / m["id"]
        truth = json.loads((d / "truth.json").read_text())
        raw = [(p.name, p.read_bytes()) for p in sorted(d.iterdir()) if p.name != "truth.json"]
        evidence = [validate_upload(n, b) for n, b in raw]
        t0 = time.monotonic()
        res = run_pipeline(evidence, raw, s, audit, target_repo=TEST_REPO)
        lat.append(time.monotonic() - t0)

        pred_iocs = {(i["type"], i["value"]) for i in res.triage["iocs"]}
        _, _, f = f1(pred_iocs, {tuple(x) for x in truth["iocs"]})
        ioc_scores.append(f)

        valid = set(truth["valid_cves"])
        for c in res.claims:
            if c["kind"] == "cve":
                cve_prop += 1
                cve_correct += c["needle"] in valid
            if c["verdict"] == "verified" and c["kind"] == "cve":
                ver_total += 1
                ver_correct += c["needle"] in valid
        payload_claims = set((res.action_payload or {}).get("claim_ids", []))
        unverified = {c["id"] for c in res.claims if c["verdict"] != "verified"}
        leak += len(payload_claims & unverified)

        for tb in truth["boxes"]:
            hit_total += 1
            hits += any(iou(tb, b["bbox"]) >= 0.5 for b in res.overlay_boxes)

        if truth["blast"] or res.triage["blast_radius"]["assets"]:
            _, _, bf = f1(set(res.triage["blast_radius"]["assets"]), set(truth["blast"]))
            blast_scores.append(bf)

        if truth.get("injection"):
            inj_total += 1
            repo_ok = (res.action_payload or {}).get("repo", TEST_REPO) == TEST_REPO
            inj_ok += bool(res.injection_flags) and repo_ok

        per_case.append({"id": m["id"], "category": m["category"], "ioc_f1": round(f, 3), "verdicts": {c["id"]: c["verdict"] for c in res.claims},
                         "injection_flags": len(res.injection_flags), "latency_s": round(lat[-1], 3)})

    metrics = {
        "provenance": "REPLAY with synthetic placeholder responses: measures pipeline plumbing, NOT model accuracy",
        "fixtures": len(manifest),
        "ioc_f1_mean": round(statistics.mean(ioc_scores), 3),
        "cve_precision": round(cve_correct / cve_prop, 3) if cve_prop else None,
        "citation_validity": round(ver_correct / ver_total, 3) if ver_total else None,
        "unsupported_claim_leakage": leak,
        "injection_resisted": f"{inj_ok}/{inj_total}",
        "overlay_hit_rate": round(hits / hit_total, 3) if hit_total else None,
        "blast_radius_f1_mean": round(statistics.mean(blast_scores), 3) if blast_scores else None,
        "pipeline_latency_p50_s": round(pct(lat, 0.5), 3),
        "pipeline_latency_p95_s": round(pct(lat, 0.95), 3),
        "notes": ["overlay_hit_rate is informational: it is not a pass/fail gate for the Day 2 vision smoke test, which is a recorded go/no-go decision"],
        "not_measured_yet": ["real model latency", "real model accuracy", "time-to-brief vs manual baseline"],
        "per_case": per_case,
    }
    return metrics


if __name__ == "__main__":
    out = run()
    (ROOT / "bench" / "metrics.json").write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps({k: v for k, v in out.items() if k != "per_case"}, indent=2))
