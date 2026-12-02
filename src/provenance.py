"""Shared data provenance, freshness evaluation, and conflict detection models.

This module provides the single source of truth for distinguishing modeled/seeded
relationships from independently observed or verified infrastructure evidence.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional, Sequence, Tuple
from pydantic import BaseModel, Field, field_validator

from src.config import Settings, get_settings

SourceType = Literal["seed", "manual", "api", "scanner", "cloud_provider", "unknown"]
EvidenceType = Literal["declared", "observed", "verified", "simulated", "inferred", "unknown"]
FreshnessStatus = Literal["fresh", "stale", "expired", "unknown"]

VALID_SOURCE_TYPES = {"seed", "manual", "api", "scanner", "cloud_provider", "unknown"}
VALID_EVIDENCE_TYPES = {"declared", "observed", "verified", "simulated", "inferred", "unknown"}

DEFAULT_SEED_SOURCE = "data/seed.cypher"
DEFAULT_SEED_TIMESTAMP = "2024-10-01T00:00:00Z"


class ProvenanceRecord(BaseModel):
    """Metadata describing the origin, verification state, confidence, and freshness of a record."""

    source: Optional[str] = Field(default=None, description="Origin system or artifact identifier")
    source_type: SourceType = Field(default="unknown", description="Classification of data origin")
    evidence_type: EvidenceType = Field(default="unknown", description="Epistemic status of the claim")
    confidence: Optional[float] = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="Measured confidence in [0, 1], or null when unmeasured/simulated",
    )
    first_seen: Optional[str] = Field(default=None, description="ISO-8601 UTC timestamp when first recorded")
    last_seen: Optional[str] = Field(default=None, description="ISO-8601 UTC timestamp when last observed")
    last_verified: Optional[str] = Field(
        default=None, description="ISO-8601 UTC timestamp when last independently verified"
    )
    expires_at: Optional[str] = Field(default=None, description="Optional ISO-8601 UTC freshness expiration")
    evidence_reference: Optional[str] = Field(
        default=None, description="Identifier or URI referencing supporting evidence"
    )
    present: Optional[bool] = Field(
        default=None,
        description="True if observed present, False if confirmed absent, None if presence is unverified/unknown",
    )

    @field_validator("source_type", mode="before")
    @classmethod
    def _normalize_source_type(cls, value: Any) -> str:
        if isinstance(value, str) and value.strip().lower() in VALID_SOURCE_TYPES:
            return value.strip().lower()
        return "unknown"

    @field_validator("evidence_type", mode="before")
    @classmethod
    def _normalize_evidence_type(cls, value: Any) -> str:
        if isinstance(value, str) and value.strip().lower() in VALID_EVIDENCE_TYPES:
            return value.strip().lower()
        return "unknown"


class FreshnessAssessment(BaseModel):
    """Evaluation of whether provenance timestamps indicate fresh, stale, expired, or unknown state."""

    status: FreshnessStatus = Field(default="unknown")
    is_stale: bool = Field(default=False)
    age_hours: Optional[float] = Field(default=None, description="Age in hours from the governing timestamp")
    last_seen: Optional[str] = Field(default=None)
    last_verified: Optional[str] = Field(default=None)
    expires_at: Optional[str] = Field(default=None)
    reason: str = Field(default="No observation or verification timestamp recorded.")


class ConflictRecord(BaseModel):
    """Represents conflicting observations or contradictory claims across data sources."""

    subject_id: str = Field(..., description="Node or relationship identifier")
    field: str = Field(..., description="Conflicting property or epistemic dimension")
    values: List[Any] = Field(default_factory=list, description="Observed distinct values")
    sources: List[str] = Field(default_factory=list, description="Sources involved in the conflict")
    severity: Literal["warning", "conflict"] = Field(default="conflict")
    description: str = Field(..., description="Human-readable summary of the conflict")


def parse_iso_timestamp(value: Optional[str]) -> Optional[datetime]:
    """Parse an ISO-8601 string (supporting 'Z' suffix) into a timezone-aware UTC datetime."""
    if not value or not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    try:
        normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def seed_provenance(reference: str, recorded_at: str = DEFAULT_SEED_TIMESTAMP) -> ProvenanceRecord:
    """Create honest simulated provenance for seeded demonstration records.

    Seeded records must never claim independent verification or measured confidence.
    """
    return ProvenanceRecord(
        source=DEFAULT_SEED_SOURCE,
        source_type="seed",
        evidence_type="simulated",
        confidence=None,
        first_seen=recorded_at,
        last_seen=recorded_at,
        last_verified=None,
        expires_at=None,
        evidence_reference=reference,
        present=None,
    )


def props_to_provenance(props: Optional[Dict[str, Any]]) -> ProvenanceRecord:
    """Extract a ProvenanceRecord from Neo4j or in-memory node/relationship properties.

    Guards against invalid upgrades: seeded records cannot be elevated to 'verified'
    and 'verified' records without a 'last_verified' timestamp are downgraded to 'declared'.
    """
    if not props:
        return ProvenanceRecord()

    raw_source = props.get("source")
    raw_source_type = props.get("source_type", "unknown")
    raw_evidence_type = props.get("evidence_type", "unknown")
    last_verified = props.get("last_verified")

    source_type: str = (
        raw_source_type.strip().lower()
        if isinstance(raw_source_type, str) and raw_source_type.strip().lower() in VALID_SOURCE_TYPES
        else "unknown"
    )
    evidence_type: str = (
        raw_evidence_type.strip().lower()
        if isinstance(raw_evidence_type, str) and raw_evidence_type.strip().lower() in VALID_EVIDENCE_TYPES
        else "unknown"
    )

    # Guardrail: seeded records remain simulated unless replaced by external non-seed evidence
    if source_type == "seed" and evidence_type == "verified":
        evidence_type = "simulated"
        last_verified = None

    # Guardrail: verified claim requires a valid ISO-8601 last_verified timestamp
    parsed_verified = parse_iso_timestamp(last_verified) if isinstance(last_verified, str) else None
    if parsed_verified is None:
        last_verified = None
        if evidence_type == "verified":
            evidence_type = "declared"

    raw_first_seen = props.get("first_seen")
    first_seen = str(raw_first_seen) if isinstance(raw_first_seen, str) and parse_iso_timestamp(raw_first_seen) else None

    raw_last_seen = props.get("last_seen")
    last_seen = str(raw_last_seen) if isinstance(raw_last_seen, str) and parse_iso_timestamp(raw_last_seen) else None

    raw_expires = props.get("expires_at")
    expires_at = str(raw_expires) if isinstance(raw_expires, str) and parse_iso_timestamp(raw_expires) else None

    raw_conf = props.get("confidence")
    confidence: Optional[float] = None
    if isinstance(raw_conf, (int, float)) and not isinstance(raw_conf, bool):
        if 0.0 <= float(raw_conf) <= 1.0:
            confidence = round(float(raw_conf), 4)

    # Do not fabricate measured confidence for simulated records
    if evidence_type == "simulated" and source_type == "seed":
        confidence = None

    present_val = props.get("present")
    present: Optional[bool] = present_val if isinstance(present_val, bool) else None

    return ProvenanceRecord(
        source=str(raw_source) if raw_source is not None else None,
        source_type=source_type,  # type: ignore[arg-type]
        evidence_type=evidence_type,  # type: ignore[arg-type]
        confidence=confidence,
        first_seen=first_seen,
        last_seen=last_seen,
        last_verified=str(last_verified) if last_verified else None,
        expires_at=expires_at,
        evidence_reference=str(props["evidence_reference"]) if props.get("evidence_reference") else None,
        present=present,
    )


def provenance_to_props(prov: ProvenanceRecord) -> Dict[str, Any]:
    """Convert a ProvenanceRecord into primitive property key/value pairs for graph storage."""
    props: Dict[str, Any] = {
        "source_type": prov.source_type,
        "evidence_type": prov.evidence_type,
    }
    if prov.source is not None:
        props["source"] = prov.source
    if prov.confidence is not None:
        props["confidence"] = prov.confidence
    if prov.first_seen is not None:
        props["first_seen"] = prov.first_seen
    if prov.last_seen is not None:
        props["last_seen"] = prov.last_seen
    if prov.last_verified is not None:
        props["last_verified"] = prov.last_verified
    if prov.expires_at is not None:
        props["expires_at"] = prov.expires_at
    if prov.evidence_reference is not None:
        props["evidence_reference"] = prov.evidence_reference
    if prov.present is not None:
        props["present"] = prov.present
    return props


def evaluate_freshness(
    prov: ProvenanceRecord,
    now: Optional[datetime] = None,
    settings: Optional[Settings] = None,
) -> FreshnessAssessment:
    """Evaluate data freshness against configurable TTL thresholds without deleting historical evidence."""
    cfg = settings or get_settings()
    ref_now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

    exp_dt = parse_iso_timestamp(prov.expires_at)
    if exp_dt is not None and ref_now > exp_dt:
        age = round(max(0.0, (ref_now - exp_dt).total_seconds() / 3600.0), 2)
        return FreshnessAssessment(
            status="expired",
            is_stale=True,
            age_hours=age,
            last_seen=prov.last_seen,
            last_verified=prov.last_verified,
            expires_at=prov.expires_at,
            reason=f"Evidence expired {age}h ago at {prov.expires_at}.",
        )

    ver_dt = parse_iso_timestamp(prov.last_verified)
    seen_dt = parse_iso_timestamp(prov.last_seen)

    if prov.evidence_type == "verified" and ver_dt is not None:
        age = round(max(0.0, (ref_now - ver_dt).total_seconds() / 3600.0), 2)
        if age > cfg.freshness_verified_ttl_hours:
            return FreshnessAssessment(
                status="stale",
                is_stale=True,
                age_hours=age,
                last_seen=prov.last_seen,
                last_verified=prov.last_verified,
                expires_at=prov.expires_at,
                reason=(
                    f"Verification timestamp ({prov.last_verified}) is {age}h old, "
                    f"exceeding verified TTL ({cfg.freshness_verified_ttl_hours}h)."
                ),
            )
        return FreshnessAssessment(
            status="fresh",
            is_stale=False,
            age_hours=age,
            last_seen=prov.last_seen,
            last_verified=prov.last_verified,
            expires_at=prov.expires_at,
            reason=f"Independently verified {age}h ago within TTL ({cfg.freshness_verified_ttl_hours}h).",
        )

    if seen_dt is not None:
        age = round(max(0.0, (ref_now - seen_dt).total_seconds() / 3600.0), 2)
        ttl = (
            cfg.freshness_observed_ttl_hours
            if prov.evidence_type in ("observed", "declared", "inferred")
            else cfg.freshness_stale_hours
        )
        if age > ttl:
            return FreshnessAssessment(
                status="stale",
                is_stale=True,
                age_hours=age,
                last_seen=prov.last_seen,
                last_verified=prov.last_verified,
                expires_at=prov.expires_at,
                reason=(
                    f"Last observation ({prov.last_seen}) is {age}h old, "
                    f"exceeding freshness threshold ({ttl}h)."
                ),
            )
        return FreshnessAssessment(
            status="fresh",
            is_stale=False,
            age_hours=age,
            last_seen=prov.last_seen,
            last_verified=prov.last_verified,
            expires_at=prov.expires_at,
            reason=f"Observed {age}h ago within threshold ({ttl}h).",
        )

    return FreshnessAssessment(
        status="unknown",
        is_stale=False,
        age_hours=None,
        last_seen=prov.last_seen,
        last_verified=prov.last_verified,
        expires_at=prov.expires_at,
        reason="No valid last_seen or last_verified timestamp recorded.",
    )


def is_freshly_verified(
    prov: ProvenanceRecord,
    now: Optional[datetime] = None,
    settings: Optional[Settings] = None,
) -> bool:
    """Return True only when a record is non-seed, independently verified, present, and not stale/expired."""
    if prov.source_type in ("seed", "unknown"):
        return False
    if prov.evidence_type != "verified":
        return False
    if prov.present is False:
        return False
    freshness = evaluate_freshness(prov, now=now, settings=settings)
    return freshness.status == "fresh" and not freshness.is_stale


def aggregate_freshness(assessments: Sequence[FreshnessAssessment]) -> Tuple[FreshnessStatus, bool]:
    """Conservatively aggregate freshness across multiple path nodes or edges."""
    if not assessments:
        return "unknown", False

    statuses = [a.status for a in assessments]
    if "expired" in statuses:
        return "expired", True
    if "stale" in statuses:
        return "stale", True
    if all(s == "fresh" for s in statuses):
        return "fresh", False
    return "unknown", any(a.is_stale for a in assessments)


def detect_conflicts(
    observations: Sequence[Dict[str, Any]],
    subject_id: str = "unknown",
) -> List[ConflictRecord]:
    """Identify contradictory observations or incompatible claims for the same graph entity."""
    if len(observations) < 2:
        return []

    conflicts: List[ConflictRecord] = []
    sources = [str(obs.get("source") or obs.get("source_type") or f"obs-{i}") for i, obs in enumerate(observations)]

    # 1. Presence vs. confirmed absence conflict
    presences = [obs.get("present") for obs in observations if isinstance(obs.get("present"), bool)]
    if True in presences and False in presences:
        conflicts.append(
            ConflictRecord(
                subject_id=subject_id,
                field="present",
                values=sorted(list(set(presences))),
                sources=sources,
                severity="conflict",
                description="One observation reports entity/edge present while another confirms it absent.",
            )
        )

    # 2. Evidence type conflict (e.g., verified alongside simulated or contradicted states)
    ev_types = [str(obs.get("evidence_type")) for obs in observations if obs.get("evidence_type")]
    if "verified" in ev_types and "simulated" in ev_types:
        conflicts.append(
            ConflictRecord(
                subject_id=subject_id,
                field="evidence_type",
                values=sorted(list(set(ev_types))),
                sources=sources,
                severity="warning",
                description="Mixed simulated and verified claims exist for the same entity.",
            )
        )

    # 3. Structural / attribute conflicts across sources
    for field in ("port", "protocol", "cvss", "severity", "status", "direct", "active", "action", "exploitability_verified"):
        vals = [obs[field] for obs in observations if field in obs and obs[field] is not None]
        distinct = []
        for v in vals:
            if v not in distinct:
                distinct.append(v)
        if len(distinct) > 1:
            conflicts.append(
                ConflictRecord(
                    subject_id=subject_id,
                    field=field,
                    values=distinct,
                    sources=sources,
                    severity="conflict",
                    description=f"Conflicting '{field}' values reported across sources: {distinct}.",
                )
            )

    return conflicts
