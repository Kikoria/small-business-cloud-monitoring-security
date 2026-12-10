"""Publish non-executable permission initialization review plans."""

import argparse
import hashlib
import json
import math
import sys
import time

from pathlib import Path
from uuid import UUID, uuid4

from adapters.greenbone.permission_initialization import (
    build_initialization_plan,
    digest,
)

from adapters.greenbone.permission_reconciliation import (
    MAX_EVIDENCE_BYTES,
    parse_json,
)


class PublicationError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise PublicationError(message)


def numeric(value):
    return (
        type(value) in (int, float)
        and math.isfinite(value)
    )


def create_publication(
    report,
    policy,
    *,
    now=None,
    evidence_max_age=60,
    lifetime=900,
):
    now = time.time() if now is None else now

    require(
        numeric(now) and now > 0,
        "Invalid publication time",
    )

    require(
        type(evidence_max_age) is int
        and 1 <= evidence_max_age <= 300,
        "Invalid evidence age limit",
    )

    require(
        type(lifetime) is int
        and 60 <= lifetime <= 3600,
        "Invalid publication lifetime",
    )

    require(
        isinstance(report, dict),
        "Invalid reconciliation report",
    )

    observed = report.get("evidence_observed_at")

    require(
        numeric(observed) and observed > 0,
        "Invalid evidence timestamp",
    )

    require(
        0 <= now - observed <= evidence_max_age,
        "Evidence is stale or from the future",
    )

    require(
        report.get("evidence_freshness_verified") is True,
        "Evidence freshness was not validated",
    )

    plan = build_initialization_plan(report, policy)

    publication = {
        "schema_version": 1,
        "publication_id": str(uuid4()),
        "publication_type": "permission_initialization_review",
        "status": "PENDING_ADMINISTRATIVE_REVIEW",
        "created_at": now,
        "expires_at": now + lifetime,
        "review_lifetime_seconds": lifetime,
        "source_evidence_observed_at": observed,
        "source_evidence_max_age_seconds": evidence_max_age,
        "source_evidence_sha256": plan[
            "source_evidence_sha256"
        ],
        "source_report_sha256": digest(report),
        "policy_sha256": digest(policy),
        "plan_sha256": plan["plan_sha256"],
        "plan": plan,
        "approval_granted": False,
        "approval_authenticated": False,
        "executable": False,
        "permission_application_authorized": False,
        "assessment_execution_authorized": False,
        "mutations_performed": False,
    }

    publication["publication_sha256"] = digest(publication)

    return publication


def validate_publication(publication, policy, *, now=None):
    now = time.time() if now is None else now

    require(
        numeric(now) and now > 0,
        "Invalid validation time",
    )

    require(
        isinstance(publication, dict),
        "Invalid publication",
    )

    expected_fields = {
        "schema_version",
        "publication_id",
        "publication_type",
        "status",
        "created_at",
        "expires_at",
        "review_lifetime_seconds",
        "source_evidence_observed_at",
        "source_evidence_max_age_seconds",
        "source_evidence_sha256",
        "source_report_sha256",
        "policy_sha256",
        "plan_sha256",
        "plan",
        "approval_granted",
        "approval_authenticated",
        "executable",
        "permission_application_authorized",
        "assessment_execution_authorized",
        "mutations_performed",
        "publication_sha256",
    }

    require(
        set(publication) == expected_fields,
        "Unexpected publication fields",
    )

    require(
        type(publication["schema_version"]) is int
        and publication["schema_version"] == 1,
        "Unsupported publication schema",
    )

    identifier = publication["publication_id"]

    require(
        isinstance(identifier, str),
        "Invalid publication identifier",
    )

    try:
        parsed = UUID(identifier)
    except ValueError:
        raise PublicationError(
            "Invalid publication identifier"
        ) from None

    require(
        parsed.version == 4
        and str(parsed) == identifier,
        "Invalid publication identifier",
    )

    require(
        publication["publication_type"]
        == "permission_initialization_review",
        "Unexpected publication type",
    )

    require(
        publication["status"]
        == "PENDING_ADMINISTRATIVE_REVIEW",
        "Unexpected publication status",
    )

    created = publication["created_at"]
    expires = publication["expires_at"]
    lifetime = publication["review_lifetime_seconds"]

    require(
        numeric(created)
        and numeric(expires)
        and type(lifetime) is int
        and 60 <= lifetime <= 3600
        and created > 0
        and expires == created + lifetime,
        "Invalid publication lifetime",
    )

    require(
        created <= now < expires,
        "Publication expired or not yet valid",
    )

    observed = publication["source_evidence_observed_at"]
    max_age = publication["source_evidence_max_age_seconds"]

    require(
        numeric(observed)
        and observed > 0
        and type(max_age) is int
        and 1 <= max_age <= 300
        and 0 <= created - observed <= max_age,
        "Invalid source evidence age",
    )

    for field in (
        "approval_granted",
        "approval_authenticated",
        "executable",
        "permission_application_authorized",
        "assessment_execution_authorized",
        "mutations_performed",
    ):
        require(
            publication[field] is False,
            "Unexpected authorization state",
        )

    require(
        publication["policy_sha256"] == digest(policy),
        "Permission policy changed",
    )

    plan = publication["plan"]

    require(
        isinstance(plan, dict)
        and plan.get("mode") == "review_only",
        "Invalid embedded plan",
    )

    for field in (
        "executable",
        "permission_application_authorized",
        "assessment_execution_authorized",
        "mutations_performed",
    ):
        require(
            plan.get(field) is False,
            "Unexpected embedded authorization",
        )

    require(
        plan.get("approval_required") is True,
        "Administrative approval required",
    )

    plan_body = dict(plan)
    plan_hash = plan_body.pop("plan_sha256", None)

    require(
        plan_hash == digest(plan_body)
        and plan_hash == publication["plan_sha256"],
        "Embedded plan digest mismatch",
    )

    for field in (
        "source_evidence_sha256",
        "source_report_sha256",
        "policy_sha256",
    ):
        require(
            plan.get(field) == publication[field],
            "Embedded plan binding mismatch",
        )

    body = dict(publication)
    expected_hash = body.pop("publication_sha256")

    require(
        expected_hash == digest(body),
        "Publication digest mismatch",
    )

    return {
        "publication_id": identifier,
        "review_valid": True,
        "integrity_verified": True,
        "authenticity_verified": False,
        "expires_at": expires,
        "permission_application_authorized": False,
        "assessment_execution_authorized": False,
    }


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--policy", required=True)
    parser.add_argument("--lifetime", type=int, default=900)
    parser.add_argument(
        "--max-evidence-age",
        type=int,
        default=60,
    )

    args = parser.parse_args()

    try:
        policy = parse_json(
            Path(args.policy).read_bytes()
        )

        report = parse_json(
            sys.stdin.buffer.read(MAX_EVIDENCE_BYTES + 1)
        )

        publication = create_publication(
            report,
            policy,
            lifetime=args.lifetime,
            evidence_max_age=args.max_evidence_age,
        )

        validate_publication(publication, policy)

        print(
            json.dumps(
                publication,
                sort_keys=True,
                indent=2,
                allow_nan=False,
            )
        )

        return 0

    except (ValueError, TypeError, KeyError, OSError):
        print(
            "FAIL: Permission publication rejected",
            file=sys.stderr,
        )

        return 1


if __name__ == "__main__":
    raise SystemExit(main())