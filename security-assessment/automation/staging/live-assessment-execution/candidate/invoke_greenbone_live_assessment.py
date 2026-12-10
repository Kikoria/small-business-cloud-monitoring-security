"""Invocation-bound controlled Greenbone assessment."""

import copy
import hashlib
import json
import re
import sys
import time
import uuid

from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, "/automation")

from gvm.protocols.gmp import Gmp

from invoke_greenbone_assessments import (
    validate_enrollment_evidence,
    validate_live_inventory,
    validate_live_target_response,
    validate_live_task_response,
    reject_duplicate_keys,
    reject_constant,
)

from invoke_greenbone_global_assessment import (
    load_input,
    connect,
    authenticate,
    collect_tasks,
    compare_enrollment,
    validate_database_freshness,
    validate_global_inventory,
    EXPECTED_USERS,
)

from greenbone_execution_policy import (
    canonical_policy,
    load_trusted_baseline,
    validate_execution_policy,
    validate_policy_binding,
)

from invoke_greenbone_execution_candidate import (
    validate_ledger,
)

from greenbone_controlled_submission import (
    submit_assessment,
)

ROOT = Path("/automation")

EXPECTED_POLICY_HASH = (
    "905d33f4969a17373ed9b3bedfdd7a5f"
    "2865a3398e69b8ebaf1fb9f2adceba83"
)

APPROVED_TASK = "67ef1dbf-7a71-40a9-97ca-9916d7887c92"
APPROVED_TARGET = "ac4702b0-a8d1-4e45-8d93-6126326270f9"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def parse_json(data):
    return json.loads(
        data.decode("utf-8-sig"),
        object_pairs_hook=reject_duplicate_keys,
        parse_constant=reject_constant,
    )


def validate_receipt(verified, invocation_id, receipt_hash):

    path = (
        ROOT / "output" / "history" / verified.run_id
        / f"assessment-invocation-{invocation_id}.json"
    )

    require(
        path.is_file() and not path.is_symlink(),
        "Invocation receipt missing",
    )

    data = path.read_bytes()

    require(
        digest(data) == receipt_hash.lower(),
        "Invocation receipt checksum mismatch",
    )

    receipt = parse_json(data)
    publication = parse_json(verified.publication_bytes)

    expected = {
        "schema_version": 1,
        "invocation_id": invocation_id,
        "run_id": verified.run_id,
        "status": "SUCCESS",
        "completed_at": publication["completed_at"],
        "publication_sha256": digest(
            verified.publication_bytes
        ).upper(),
        "manifest_sha256": verified.manifest_sha256.upper(),
        "registry_sha256": verified.registry_sha256.upper(),
    }

    require(
        type(receipt.get("schema_version")) is int
        and receipt == expected,
        "Invocation receipt binding mismatch",
    )

    completed = datetime.fromisoformat(
        publication["completed_at"]
    )

    require(
        completed.tzinfo is not None,
        "Publication timezone missing",
    )

    age = (
        datetime.now(timezone.utc) - completed
    ).total_seconds()

    require(
        0 <= age <= 120,
        "Invocation publication expired",
    )

    print("PASS: Invocation receipt authorization", flush=True)


def prepare_policy():

    baseline, baseline_bytes = load_trusted_baseline()

    candidate = copy.deepcopy(baseline)
    candidate["execution_mode"] = "live"
    candidate["assessment_execution_enabled"] = True

    policy_bytes = canonical_policy(candidate)

    live_policy, authorization_policy = (
        validate_execution_policy(policy_bytes)
    )

    require(
        validate_policy_binding(
            live_policy,
            policy_bytes,
        ) == EXPECTED_POLICY_HASH,
        "Execution policy checksum mismatch",
    )

    assessment = live_policy["assessments"][0]

    require(
        assessment["hostname"] == "KIKORIO"
        and assessment["ip"] == "192.168.86.225"
        and assessment["task_id"] == APPROVED_TASK
        and assessment["target_id"] == APPROVED_TARGET
        and assessment["expected_hosts"] == ["192.168.86.225"]
        and assessment["expected_max_hosts"] == 1,
        "Execution scope exceeds approved endpoint",
    )

    return (
        live_policy,
        authorization_policy,
        policy_bytes,
        baseline_bytes,
    )


def validate_live_state(
    reader,
    provisioner,
    verified,
    policy,
    database_evidence,
):

    validate_database_freshness(database_evidence)

    inventory = validate_live_inventory(
        provisioner,
        verified,
        policy,
    )

    require(
        inventory["visible_blocking_tasks"] == 0,
        "Blocking assessments detected",
    )

    assessment = policy["assessments"][0]

    validate_live_target_response(
        provisioner.get_target(
            target_id=assessment["target_id"],
        ),
        policy,
    )

    validate_live_task_response(
        provisioner.get_task(
            task_id=assessment["task_id"],
        ),
        policy,
    )

    decision = validate_global_inventory(
        database_evidence,
        collect_tasks(reader),
        collect_tasks(provisioner),
        policy,
    )

    require(
        decision["decision"]
        == "GLOBAL_INVENTORY_VALIDATED_DRY_RUN"
        and decision["global_inventory_consistent"] is True
        and decision["assessment_execution_authorized"] is False
        and decision["assessment_execution_enabled"] is False,
        "Global inventory authorization failed",
    )

    validate_database_freshness(database_evidence)

    print("PASS: Exact live assessment state", flush=True)


def request_final_database(
    directory,
    invocation_id,
    run_id,
):

    nonce = uuid.uuid4().hex

    request_path = directory / "database-request.json"
    response_path = directory / "database-response.json"

    require(
        not request_path.exists()
        and not response_path.exists(),
        "Handshake files already exist",
    )

    requested_at = datetime.now(timezone.utc)

    request = {
        "schema_version": 1,
        "invocation_id": invocation_id,
        "run_id": run_id,
        "nonce": nonce,
        "requested_at": requested_at.isoformat(),
    }

    with request_path.open("x", encoding="utf-8") as stream:
        json.dump(request, stream, allow_nan=False)
        stream.flush()

    print("FINAL_DATABASE_INVENTORY_REQUESTED", flush=True)

    deadline = time.monotonic() + 45

    while not response_path.exists():

        require(
            time.monotonic() < deadline,
            "Final database authorization timed out",
        )

        time.sleep(0.25)

    require(
        response_path.is_file()
        and not response_path.is_symlink(),
        "Invalid database response file",
    )

    response = parse_json(response_path.read_bytes())

    require(
        set(response) == {
            "schema_version",
            "invocation_id",
            "run_id",
            "nonce",
            "database_inventory",
        },
        "Invalid database response schema",
    )

    require(
        type(response["schema_version"]) is int
        and response["schema_version"] == 1
        and response["invocation_id"] == invocation_id
        and response["run_id"] == run_id
        and response["nonce"] == nonce,
        "Database response binding mismatch",
    )

    evidence = response["database_inventory"]

    collected_at = datetime.fromisoformat(
        evidence["collected_at"]
    )

    require(
        collected_at.tzinfo is not None
        and collected_at >= requested_at,
        "Database evidence predates final request",
    )

    validate_database_freshness(evidence)

    print("PASS: Fresh final database inventory", flush=True)

    return evidence


def main():

    require(
        len(sys.argv) == 5,
        "Run ID, invocation ID, receipt hash and approval required",
    )

    run_id, invocation_id, receipt_hash, approval = sys.argv[1:]

    require(
        approval == "APPROVE-KIKORIO-ONE-ASSESSMENT",
        "Explicit execution approval missing",
    )

    require(
        re.fullmatch(r"[0-9]{8}-[0-9]{6}-[0-9]{3}", run_id)
        is not None,
        "Invalid enrollment run ID",
    )

    require(
        re.fullmatch(r"[a-f0-9]{32}", invocation_id)
        is not None,
        "Invalid invocation ID",
    )

    require(
        re.fullmatch(r"[a-fA-F0-9]{64}", receipt_hash)
        is not None,
        "Invalid receipt checksum",
    )

    handshake = Path("/handshake")

    require(
        handshake.is_dir() and not handshake.is_symlink(),
        "Handshake directory missing",
    )

    (
        live_policy,
        policy,
        policy_bytes,
        baseline_bytes,
    ) = prepare_policy()

    audit = validate_ledger()
    audit.assert_ready(run_id)

    verified = validate_enrollment_evidence(
        ROOT,
        run_id,
        policy,
    )

    validate_receipt(
        verified,
        invocation_id,
        receipt_hash,
    )

    bundle = load_input(sys.stdin)

    try:
        with Gmp(connection=connect()) as reader:

            authenticate(
                reader,
                bundle["inventory_reader"],
                EXPECTED_USERS["inventory_reader"],
            )

            with Gmp(connection=connect()) as provisioner:

                authenticate(
                    provisioner,
                    bundle["scan_provisioner"],
                    EXPECTED_USERS["scan_provisioner"],
                )

                validate_live_state(
                    reader,
                    provisioner,
                    verified,
                    policy,
                    bundle["database_inventory"],
                )

                def final_validation():

                    evidence = request_final_database(
                        handshake,
                        invocation_id,
                        run_id,
                    )

                    current = validate_enrollment_evidence(
                        ROOT,
                        run_id,
                        policy,
                    )

                    compare_enrollment(verified, current)

                    validate_receipt(
                        current,
                        invocation_id,
                        receipt_hash,
                    )

                    validate_live_state(
                        reader,
                        provisioner,
                        current,
                        policy,
                        evidence,
                    )

                    require(
                        (
                            ROOT / "assessment-policy.json"
                        ).read_bytes() == baseline_bytes,
                        "Production policy changed",
                    )

                    require(
                        validate_policy_binding(
                            live_policy,
                            policy_bytes,
                        ) == EXPECTED_POLICY_HASH,
                        "Execution policy changed",
                    )

                    final = validate_enrollment_evidence(
                        ROOT,
                        run_id,
                        policy,
                    )

                    compare_enrollment(verified, final)

                    validate_receipt(
                        final,
                        invocation_id,
                        receipt_hash,
                    )

                    validate_database_freshness(evidence)

                    print(
                        "PASS: Final authorization handshake",
                        flush=True,
                    )

                submit_assessment(
                    provisioner,
                    audit,
                    live_policy,
                    policy_bytes,
                    verified,
                    final_validation,
                )

                print(
                    "PASS: Controlled assessment submitted",
                    flush=True,
                )

        return 0

    finally:
        for key in EXPECTED_USERS:
            bundle[key].clear()

        bundle.clear()


if __name__ == "__main__":

    try:
        sys.exit(main())

    except Exception as error:

        print(
            f"FAIL: {type(error).__name__}",
            file=sys.stderr,
            flush=True,
        )

        sys.exit(1)
