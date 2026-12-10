"""Controlled single-attempt assessment submission."""

import hashlib
import uuid
import xml.etree.ElementTree as ET

from greenbone_execution_audit import ExecutionAudit


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_start_response(response):
    """Accept only a confirmed GMP task submission."""

    if hasattr(response, "tag"):
        root = response
    else:
        root = ET.fromstring(response)

    require(
        root.tag == "start_task_response",
        "Unexpected submission response type",
    )

    require(
        root.get("status") == "202",
        "Submission acceptance not confirmed",
    )

    reports = root.findall("report_id")

    require(
        len(reports) == 1,
        "Missing or duplicate report identity",
    )

    report_id = reports[0].text

    require(
        isinstance(report_id, str)
        and bool(report_id),
        "Missing report UUID",
    )

    require(
        str(uuid.UUID(report_id)) == report_id,
        "Invalid canonical report UUID",
    )

    return report_id


def submit_assessment(
    gmp,
    audit,
    policy,
    policy_bytes,
    verified,
    final_validation,
):
    """
    Submit one explicitly authorized assessment.

    The caller must hold both execution locks and
    complete the integrated authorization workflow.

    final_validation must repeat the required live
    authorization checks and raise on any failure.

    No retry is performed by this module.
    """

    require(
        isinstance(audit, ExecutionAudit),
        "Invalid execution audit instance",
    )

    require(
        isinstance(policy, dict),
        "Invalid execution policy",
    )

    require(
        policy.get("execution_mode") == "live",
        "Live execution mode required",
    )

    require(
        policy.get("assessment_execution_enabled") is True,
        "Assessment execution is disabled",
    )

    require(
        policy.get("require_fresh_enrollment") is True
        and policy.get("require_exact_target_hosts") is True
        and policy.get("require_no_native_schedule") is True,
        "Required execution safeguards disabled",
    )

    require(
        isinstance(policy_bytes, bytes)
        and bool(policy_bytes),
        "Invalid policy evidence",
    )

    require(
        callable(final_validation),
        "Final authorization callback required",
    )

    assessments = policy.get("assessments")

    require(
        isinstance(assessments, list)
        and len(assessments) == 1,
        "Exactly one assessment required",
    )

    assessment = assessments[0]

    require(
        assessment.get("enabled") is True,
        "Assessment is disabled",
    )

    audit.assert_ready(verified.run_id)

    policy_hash = hashlib.sha256(
        policy_bytes
    ).hexdigest()

    intent = audit.create_intent(
        enrollment_run_id=verified.run_id,
        manifest_sha256=verified.manifest_sha256,
        registry_sha256=verified.registry_sha256,
        policy_sha256=policy_hash,
        hostname=assessment["hostname"],
        address=assessment["ip"],
        target_id=assessment["target_id"],
        task_id=assessment["task_id"],
    )

    execution_id = intent["execution_id"]

    print("Execution ID:", execution_id)
    print("PASS: Persistent execution intent recorded")

    # No submission has been attempted at this point.
    try:
        final_validation()

    except Exception:
        audit.record_outcome(
            execution_id,
            "ABORTED_BEFORE_SUBMISSION",
        )

        print("Execution outcome: ABORTED_BEFORE_SUBMISSION")

        raise

    print("PASS: Final pre-submission authorization")

    # Once the submission call is entered, any failure
    # must be treated as potentially accepted.
    try:
        response = gmp.start_task(
            task_id=intent["task_id"],
        )

        report_id = validate_start_response(
            response
        )

    except Exception:
        try:
            audit.record_outcome(
                execution_id,
                "SUBMISSION_UNCERTAIN",
            )
        except Exception:
            # The unresolved intent remains blocking.
            print("Execution outcome persistence failed")
            raise RuntimeError(
                "Unresolved submission requires reconciliation"
            ) from None

        print("Execution outcome: SUBMISSION_UNCERTAIN")

        raise RuntimeError(
            "Submission outcome requires reconciliation"
        ) from None

    # A confirmed response must never be retried if
    # outcome persistence fails.
    try:
        outcome = audit.record_outcome(
            execution_id,
            "SUBMITTED",
            report_id,
        )

    except Exception:
        print("Confirmed report UUID:", report_id)

        raise RuntimeError(
            "Confirmed submission audit persistence failed"
        ) from None

    print("Execution outcome: SUBMITTED")
    print("Report UUID:", report_id)
    print("PASS: Confirmed submission outcome persisted")

    return outcome