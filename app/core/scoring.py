"""Explainable severity score. Weights are configuration constants; the rationale is always shown."""
from __future__ import annotations

from app.schemas import IOC, Severity

WEIGHTS = {"ioc": 40, "cve": 25, "blast": 20, "criticality": 15}
CRITICALITY = {"low": 0.33, "medium": 0.66, "high": 1.0}


def _label(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def score_severity(iocs: list[IOC], verified_cves: int, blast_assets: int, criticality: str = "medium") -> Severity:
    ioc_conf = max((i.confidence for i in iocs), default=0.0)
    parts = {
        "ioc": WEIGHTS["ioc"] * ioc_conf,
        "cve": WEIGHTS["cve"] * min(1.0, verified_cves / 2),
        "blast": WEIGHTS["blast"] * min(1.0, blast_assets / 6),
        "criticality": WEIGHTS["criticality"] * CRITICALITY.get(criticality, CRITICALITY["medium"]),
    }
    score = max(0, min(100, round(sum(parts.values()))))
    rationale = (
        f"IOC confidence {parts['ioc']:.0f}/{WEIGHTS['ioc']}, verified CVEs ({verified_cves}) {parts['cve']:.0f}/{WEIGHTS['cve']}, "
        f"blast radius ({blast_assets} assets) {parts['blast']:.0f}/{WEIGHTS['blast']}, "
        f"asset criticality '{criticality}' {parts['criticality']:.0f}/{WEIGHTS['criticality']}"
    )
    return Severity(score=score, label=_label(score), rationale=rationale)
