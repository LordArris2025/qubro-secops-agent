"""Triage JSON schema v1 (strict). Model output must validate against TriageResult."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IOC(Strict):
    type: Literal["ip", "domain", "hash", "cve", "process", "port", "user", "path"]
    value: str
    evidence_ref: str = ""
    confidence: float = Field(ge=0.0, le=1.0)


class VisualFinding(Strict):
    description: str
    bbox: list[float] = Field(min_length=4, max_length=4, description="[x, y, w, h] normalised 0..1")
    confidence: float = Field(ge=0.0, le=1.0)


class Hypothesis(Strict):
    id: str
    summary: str
    mitre_attack: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    cve_candidates: list[str] = Field(default_factory=list)


class Topology(Strict):
    nodes: list[str] = Field(default_factory=list)
    edges: list[tuple[str, str]] = Field(default_factory=list)
    compromised: list[str] = Field(default_factory=list)


class BlastRadius(Strict):
    assets: list[str] = Field(default_factory=list)
    edges: list[tuple[str, str]] = Field(default_factory=list)
    isolation_plan: str = ""


class Severity(Strict):
    score: int = Field(ge=0, le=100)
    label: Literal["low", "medium", "high", "critical"]
    rationale: str = ""


class Action(Strict):
    id: str
    type: Literal["patch", "config", "isolate", "investigate"]
    text: str
    claim_ids: list[str] = Field(default_factory=list)
    requires_approval: bool = True


class Citation(Strict):
    url: str | None = None
    retrieved_at: str | None = None


class Claim(Strict):
    id: str
    text: str
    kind: Literal["cve", "fixed_version", "patch"]
    needle: str = Field(description="Exact identifier or version string that must appear in the cited source")
    citation: Citation = Field(default_factory=Citation)
    verdict: Literal["verified", "partial", "unverified"] = "unverified"


class TriageResult(Strict):
    schema_version: Literal["1"] = "1"
    incident_id: str = ""
    source_modalities: list[str] = Field(default_factory=list)
    iocs: list[IOC] = Field(default_factory=list)
    visual_findings: list[VisualFinding] = Field(default_factory=list)
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    topology: Topology = Field(default_factory=Topology)
    blast_radius: BlastRadius = Field(default_factory=BlastRadius)
    severity: Severity | None = None
    recommended_actions: list[Action] = Field(default_factory=list)
    claims: list[Claim] = Field(default_factory=list)
