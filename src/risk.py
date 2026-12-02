"""Explainable, deterministic risk scoring model for Reachability findings.

Model ID: reachability-risk-v1
--------------------------------
This is an internal prioritization heuristic combining vulnerability severity,
target sensitivity, identity privilege, network exposure, verification posture,
and data freshness. It is explicitly NOT an industry-standard CVSS/EPSS score,
and CVSS alone is never treated as proof of exploitation.

Scoring Breakdown (0.0 - 10.0 when minimum context exists; None -> unassessed):
  1. Technical Severity Reference (max 3.5 pts): derived from CVSS / severity.
  2. Business & Asset Impact      (max 3.0 pts): Crown Jewel classification + Asset tier.
  3. Exposure & IAM Privilege     (max 2.0 pts): Direct vs indirect exposure + IAM permission.
  4. Independent Verification     (max 1.0 pt) : Bonus ONLY when network/exploitability/vuln verified.
  5. Path Topology Tie-Breaker    (max 0.5 pt) : Bounded hop + path-count contribution (never dominant).

Raw Sum [0.0..10.0] is adjusted by evidence certainty & freshness dampening so that:
  - Unknown exploitability / missing confirmation never masquerades as verified risk.
  - Low-confidence evidence measurably reduces certainty and effective confidence.
  - Stale or expired evidence reduces certainty and flags 'stale_evidence'.
  - Missing core inputs yield score=None and level='unassessed'.
"""

from typing import List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field

from src.provenance import EvidenceType, FreshnessStatus

RiskLevel = Literal["critical", "high", "medium", "low", "informational", "unassessed"]
AssessmentBasis = Literal[
    "verified",
    "observed",
    "modeled",
    "stale_evidence",
    "confirmed_absent",
    "insufficient_evidence",
]


class RiskFactor(BaseModel):
    """Individual explainable component contributing to the risk assessment."""

    name: str
    impact: float = Field(..., description="Numeric score contribution or multiplier")
    status: str = Field(..., description="measured | modeled | verified | missing | penalized")
    rationale: str


class RiskInput(BaseModel):
    """Structured inputs for deterministic risk evaluation."""

    cvss: Optional[float] = Field(default=None, ge=0.0, le=10.0)
    severity: Optional[str] = Field(default=None)
    vulnerability_confirmed: Optional[bool] = Field(default=None)
    network_verified: bool = Field(default=False)
    exploitability_verified: bool = Field(default=False)
    asset_criticality: Optional[str] = Field(default=None)
    asset_is_critical: Optional[bool] = Field(default=None)
    crown_jewel_classification: Optional[str] = Field(default=None)
    network_exposure: Optional[str] = Field(default=None)
    iam_privilege_level: Optional[str] = Field(default=None)
    hops: Optional[int] = Field(default=None, ge=1)
    attack_path_count: int = Field(default=1, ge=0)
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    freshness: FreshnessStatus = Field(default="unknown")
    evidence_types: List[EvidenceType] = Field(default_factory=list)


class RiskAssessment(BaseModel):
    """Transparent, explainable risk score separating potential impact, CVSS, and evidence certainty."""

    model_config = ConfigDict(protected_namespaces=())

    score: Optional[float] = Field(default=None, ge=0.0, le=10.0, description="Evidence-adjusted overall risk score")
    level: RiskLevel = Field(default="unassessed")
    potential_impact_score: Optional[float] = Field(
        default=None,
        ge=0.0,
        le=10.0,
        description="Inherent modeled severity/exposure/privilege impact independent of evidence staleness or confidence",
    )
    potential_impact_level: RiskLevel = Field(
        default="unassessed",
        description="Severity classification of potential impact if modeled relationships hold",
    )
    assessment_basis: AssessmentBasis = Field(default="insufficient_evidence")
    cvss_score: Optional[float] = Field(default=None, description="Referenced base CVSS score (not exploitation proof)")
    model_version: str = Field(default="reachability-risk-v1")
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    factors: List[RiskFactor] = Field(default_factory=list)
    missing_evidence: List[str] = Field(default_factory=list)
    explanation: str = Field(default="")


_SEVERITY_FALLBACK_CVSS = {
    "CRITICAL": 9.4,
    "HIGH": 7.5,
    "MEDIUM": 5.0,
    "LOW": 2.5,
    "INFO": 0.5,
    "INFORMATIONAL": 0.5,
}

_CROWN_JEWEL_IMPACT = {
    "TOP-SECRET": 2.2,
    "RESTRICTED": 1.9,
    "CONFIDENTIAL": 1.3,
    "INTERNAL": 0.8,
    "PUBLIC": 0.3,
}

_EXPOSURE_POINTS = {
    "direct": 1.2,
    "iam": 0.9,
    "indirect": 0.85,
    "internal": 0.5,
    "isolated": 0.0,
}

_PRIVILEGE_POINTS = {
    "admin": 0.8,
    "superuser": 0.8,
    "write": 0.65,
    "decrypt": 0.65,
    "sign": 0.6,
    "read": 0.3,
    "none": 0.0,
}


def _score_to_level(score: Optional[float]) -> RiskLevel:
    if score is None:
        return "unassessed"
    if score >= 7.5:
        return "critical"
    if score >= 5.5:
        return "high"
    if score >= 3.2:
        return "medium"
    if score > 0.5:
        return "low"
    return "informational"


def assess_risk(inp: RiskInput) -> RiskAssessment:
    """Compute a deterministic, explainable risk assessment from explicit inputs."""
    factors: List[RiskFactor] = []
    missing_evidence: List[str] = []

    # Check if we lack enough fundamental inputs to score at all
    if inp.cvss is None and not inp.severity and not inp.crown_jewel_classification:
        missing_evidence.extend([
            "Vulnerability CVSS/severity is unknown",
            "Target Crown Jewel classification is unknown",
            "Network connectivity and exploitability are unverified",
        ])
        return RiskAssessment(
            score=None,
            level="unassessed",
            potential_impact_score=None,
            potential_impact_level="unassessed",
            assessment_basis="insufficient_evidence",
            cvss_score=None,
            confidence=None,
            factors=[],
            missing_evidence=missing_evidence,
            explanation="Insufficient evidence: neither vulnerability severity nor target classification is known.",
        )

    # 1. Technical severity reference (max 3.5)
    effective_cvss = inp.cvss
    if effective_cvss is None and inp.severity:
        effective_cvss = _SEVERITY_FALLBACK_CVSS.get(inp.severity.strip().upper())

    if effective_cvss is not None:
        sev_pts = round((effective_cvss / 10.0) * 3.5, 3)
        factors.append(
            RiskFactor(
                name="vulnerability_severity_reference",
                impact=sev_pts,
                status="measured" if inp.cvss is not None else "modeled",
                rationale=(
                    f"Base CVSS reference {effective_cvss}/10 contributes {sev_pts}/3.5 pts "
                    "(severity reference only; does not prove exploitability)."
                ),
            )
        )
    else:
        sev_pts = 0.0
        missing_evidence.append("CVSS severity score is missing")
        factors.append(
            RiskFactor(
                name="vulnerability_severity_reference",
                impact=0.0,
                status="missing",
                rationale="No CVSS score or severity provided; technical severity assumed 0.0.",
            )
        )

    # 2. Crown Jewel & Asset Criticality Impact (max 3.0)
    cj_key = inp.crown_jewel_classification.strip().upper() if inp.crown_jewel_classification else None
    if cj_key and cj_key in _CROWN_JEWEL_IMPACT:
        cj_pts = _CROWN_JEWEL_IMPACT[cj_key]
        cj_status = "measured"
        cj_reason = f"Target Crown Jewel classification '{cj_key}' contributes {cj_pts}/2.2 pts."
    else:
        cj_pts = 0.7
        cj_status = "missing"
        missing_evidence.append("Target Crown Jewel classification is unknown")
        cj_reason = "Target sensitivity classification unknown; assigned conservative baseline 0.7/2.2 pts."

    tier_key = inp.asset_criticality.strip().lower() if inp.asset_criticality else ""
    if "tier-1" in tier_key or inp.asset_is_critical is True:
        asset_pts = 0.8
        asset_status = "measured"
        asset_reason = "Hosting service/asset is Tier-1 critical (+0.8/0.8 pts)."
    elif "tier-2" in tier_key:
        asset_pts = 0.4
        asset_status = "measured"
        asset_reason = "Hosting service/asset is Tier-2 (+0.4/0.8 pts)."
    elif "tier-3" in tier_key or inp.asset_is_critical is False:
        asset_pts = 0.2
        asset_status = "measured"
        asset_reason = "Hosting service/asset is Tier-3 / non-critical (+0.2/0.8 pts)."
    else:
        asset_pts = 0.2
        asset_status = "missing"
        missing_evidence.append("Asset criticality tier is unknown")
        asset_reason = "Asset criticality tier unknown (+0.2/0.8 baseline)."

    factors.append(RiskFactor(name="crown_jewel_impact", impact=cj_pts, status=cj_status, rationale=cj_reason))
    factors.append(RiskFactor(name="asset_criticality", impact=asset_pts, status=asset_status, rationale=asset_reason))

    # 3. Network Exposure & IAM Privilege (max 2.0)
    exp_key = inp.network_exposure.strip().lower() if inp.network_exposure else ""
    if exp_key in _EXPOSURE_POINTS:
        exp_pts = _EXPOSURE_POINTS[exp_key]
        exp_status = "modeled" if not inp.network_verified else "verified"
        exp_reason = f"Exposure type '{exp_key}' contributes {exp_pts}/1.2 pts."
    else:
        exp_pts = 0.4
        exp_status = "missing"
        missing_evidence.append("Network exposure posture is unknown")
        exp_reason = "Network exposure unknown; baseline 0.4/1.2 pts."

    priv_key = inp.iam_privilege_level.strip().lower() if inp.iam_privilege_level else ""
    priv_pts = 0.15
    priv_status = "missing"
    for k, val in _PRIVILEGE_POINTS.items():
        if k in priv_key:
            priv_pts = val
            priv_status = "modeled"
            break
    if priv_status == "missing" and not priv_key:
        missing_evidence.append("IAM privilege level is unknown or unmapped")
        priv_reason = "IAM privilege level not specified (+0.15/0.8 baseline)."
    else:
        priv_reason = f"IAM privilege level '{inp.iam_privilege_level}' contributes {priv_pts}/0.8 pts."

    factors.append(RiskFactor(name="network_exposure", impact=exp_pts, status=exp_status, rationale=exp_reason))
    factors.append(RiskFactor(name="iam_privilege", impact=priv_pts, status=priv_status, rationale=priv_reason))

    # 4. Verification & Exploitability Evidence (max 1.0)
    ver_pts = 0.0
    if inp.exploitability_verified:
        ver_pts += 0.55
    else:
        missing_evidence.append("Exploitability has not been independently verified")

    if inp.network_verified:
        ver_pts += 0.30
    else:
        missing_evidence.append("Network reachability has not been independently verified")

    if inp.vulnerability_confirmed is True:
        ver_pts += 0.15
    elif inp.vulnerability_confirmed is False:
        missing_evidence.append("Vulnerability was confirmed absent on the target asset")
    else:
        missing_evidence.append("Runtime package/vulnerability presence is not independently confirmed")

    ver_pts = round(ver_pts, 3)
    factors.append(
        RiskFactor(
            name="verification_evidence",
            impact=ver_pts,
            status="verified" if ver_pts >= 0.85 else ("modeled" if ver_pts > 0 else "missing"),
            rationale=(
                f"Verification evidence contributes {ver_pts}/1.0 pts "
                f"(exploitability_verified={inp.exploitability_verified}, "
                f"network_verified={inp.network_verified}, vuln_confirmed={inp.vulnerability_confirmed})."
            ),
        )
    )

    # 5. Topology Tie-Breaker (max 0.5 — hops must NOT dominate)
    if inp.hops is not None:
        hop_pts = round(max(0.05, 0.35 - max(0, inp.hops - 2) * 0.08), 3)
    else:
        hop_pts = 0.15
    multi_path_pts = round(min(0.15, max(0, inp.attack_path_count - 1) * 0.05), 3)
    topo_pts = round(hop_pts + multi_path_pts, 3)
    factors.append(
        RiskFactor(
            name="topology_proximity",
            impact=topo_pts,
            status="modeled",
            rationale=(
                f"Path distance ({inp.hops or 'unknown'} hops) and path multiplicity ({inp.attack_path_count}) "
                f"contribute a bounded tie-breaker of {topo_pts}/0.5 pts."
            ),
        )
    )

    raw_structural = sev_pts + cj_pts + asset_pts + exp_pts + priv_pts + topo_pts
    # Max possible structural points = 3.5 (CVSS) + 2.2 (CrownJewel) + 0.8 (Asset) + 1.2 (Exposure) + 0.8 (IAM) + 0.5 (Topo) = 9.0
    if inp.vulnerability_confirmed is False:
        potential_impact_score = round(min(10.0, (raw_structural / 9.0) * 10.0 * 0.2), 1)
    else:
        potential_impact_score = round(min(10.0, (raw_structural / 9.0) * 10.0), 1)
    potential_impact_level = _score_to_level(potential_impact_score)

    raw_sum = raw_structural + ver_pts

    # 6. Certainty & Freshness Adjustment
    multiplier = 1.0

    # Dampen score when vulnerability is confirmed absent
    if inp.vulnerability_confirmed is False:
        multiplier *= 0.15
        factors.append(
            RiskFactor(
                name="confirmed_absent_adjustment",
                impact=0.15,
                status="verified",
                rationale="Vulnerability is confirmed absent on the asset; risk multiplied by 0.15.",
            )
        )

    # Dampen slightly when exploitability is unknown vs confirmed exploitable
    if not inp.exploitability_verified:
        multiplier *= 0.90
        factors.append(
            RiskFactor(
                name="unverified_exploitability_dampener",
                impact=0.90,
                status="penalized",
                rationale="Exploitability is unverified; risk score dampened by 0.90x.",
            )
        )

    # Confidence adjustment (explicit low confidence lowers risk score & output confidence)
    effective_conf: Optional[float] = inp.confidence
    if inp.confidence is not None:
        conf_mult = round(0.75 + 0.25 * inp.confidence, 4)
        multiplier *= conf_mult
        if inp.confidence < 0.5:
            missing_evidence.append(f"Supporting evidence has low confidence ({inp.confidence})")
            factors.append(
                RiskFactor(
                    name="low_confidence_dampener",
                    impact=conf_mult,
                    status="penalized",
                    rationale=f"Low evidence confidence ({inp.confidence}) dampens score by {conf_mult}x.",
                )
            )
    else:
        # Unmeasured / simulated evidence retains null confidence and applies modeling uncertainty
        if all(ev in ("simulated", "unknown", "inferred") for ev in (inp.evidence_types or ["unknown"])):
            multiplier *= 0.92
            factors.append(
                RiskFactor(
                    name="modeled_uncertainty_dampener",
                    impact=0.92,
                    status="modeled",
                    rationale="Path relies on simulated/unverified data; confidence is null and score dampened by 0.92x.",
                )
            )

    # Freshness adjustment
    if inp.freshness == "stale":
        multiplier *= 0.85
        if effective_conf is not None:
            effective_conf = round(effective_conf * 0.75, 4)
        missing_evidence.append("Supporting topology or vulnerability evidence is stale")
        factors.append(
            RiskFactor(
                name="stale_evidence_dampener",
                impact=0.85,
                status="penalized",
                rationale="Evidence is stale; score dampened by 0.85x pending re-verification.",
            )
        )
    elif inp.freshness == "expired":
        multiplier *= 0.70
        if effective_conf is not None:
            effective_conf = round(effective_conf * 0.5, 4)
        missing_evidence.append("Supporting evidence has expired")
        factors.append(
            RiskFactor(
                name="expired_evidence_dampener",
                impact=0.70,
                status="penalized",
                rationale="Evidence is expired; score dampened by 0.70x.",
            )
        )
    elif inp.freshness == "unknown":
        multiplier *= 0.92
        missing_evidence.append("Evidence freshness timestamp is unknown")

    final_score = round(max(0.0, min(10.0, raw_sum * multiplier)), 1)
    level = _score_to_level(final_score)

    if inp.vulnerability_confirmed is False:
        basis: AssessmentBasis = "confirmed_absent"
    elif inp.freshness in ("stale", "expired"):
        basis = "stale_evidence"
    elif inp.network_verified and inp.exploitability_verified:
        basis = "verified"
    elif any(ev == "observed" for ev in inp.evidence_types):
        basis = "observed"
    else:
        basis = "modeled"

    explanation = (
        f"Overall risk {final_score}/10 ({level}, basis={basis}); potential modeled impact {potential_impact_score}/10 "
        f"({potential_impact_level}) derived from CVSS ref {effective_cvss or 'N/A'}, target tier '{cj_key or 'unknown'}', "
        f"exposure '{exp_key or 'unknown'}', verification (net={inp.network_verified}, exp={inp.exploitability_verified}), "
        f"and freshness '{inp.freshness}'."
    )

    return RiskAssessment(
        score=final_score,
        level=level,
        potential_impact_score=potential_impact_score,
        potential_impact_level=potential_impact_level,
        assessment_basis=basis,
        cvss_score=inp.cvss,
        confidence=effective_conf,
        factors=factors,
        missing_evidence=list(dict.fromkeys(missing_evidence)),
        explanation=explanation,
    )
