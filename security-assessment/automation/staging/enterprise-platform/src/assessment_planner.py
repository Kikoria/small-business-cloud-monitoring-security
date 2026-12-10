"""Shared multi-endpoint assessment eligibility planner.

This module produces development-only planning documents.

Eligibility does not constitute authorization to provision
resources or submit vulnerability assessments.
"""

import copy
import math
import time

from uuid import uuid4

from configuration_authority import ConfigurationAuthorityStore

from identity import (
    evaluate_inventory,
    REGISTRY_FIELDS,
)

from state import (
    StateError,
    RevisionConflict,
    digest,
    require,
)


PLAN_SCHEMA_VERSION = 1


class PlanningError(StateError):
    pass


def valid_time(value):
    if type(value) not in (int, float):
        return False

    try:
        return math.isfinite(value) and value > 0
    except (OverflowError, ValueError):
        return False


def resolve_profile(configs, operating_system):
    selection = configs["assessment-policy.json"][
        "profile_selection"
    ]

    profile_id = selection[
        "operating_system_overrides"
    ].get(
        operating_system,
        selection["default_profile"],
    )

    matches = [
        profile
        for profile in configs["scan-profiles.json"][
            "profiles"
        ]
        if profile["profile_id"] == profile_id
    ]

    if len(matches) != 1:
        raise PlanningError(
            "Assessment profile resolution failed"
        )

    profile = matches[0]

    if not profile["enabled"]:
        raise PlanningError(
            "Assessment profile disabled"
        )

    if operating_system not in profile[
        "supported_operating_systems"
    ]:
        raise PlanningError(
            "Assessment profile incompatible"
        )

    return copy.deepcopy(profile)


class AssessmentPlanner:

    def __init__(self, store, *, clock=time.time):
        if not isinstance(
            store,
            ConfigurationAuthorityStore,
        ):
            raise PlanningError(
                "Configuration authority store required"
            )

        self._store = store
        self._clock = clock

    def _read_registry(self):
        records = self._store.list_registry()

        registry = []
        revisions = {}

        for record in records:
            endpoint_id = record["endpoint_id"]

            current = self._store.get_endpoint(
                endpoint_id
            )

            revision = current["revision"]

            require(
                type(revision) is int
                and revision >= 1,
                "Invalid registry revision",
            )

            require(
                endpoint_id not in revisions,
                "Duplicate registry identity",
            )

            projection = {
                key: current[key]
                for key in REGISTRY_FIELDS
            }

            registry.append(projection)
            revisions[endpoint_id] = revision

        registry.sort(
            key=lambda record: record["endpoint_id"]
        )

        return registry, revisions

    def _snapshot(self):
        active = (
            self._store.get_active_configuration()
        )

        registry, revisions = self._read_registry()

        return {
            "generation": active["generation"],
            "revision": active["revision"],
            "configuration": active["configuration"],
            "registry": registry,
            "registry_revisions": revisions,
            "registry_digest": digest({
                "registry": registry,
                "revisions": revisions,
            }),
        }

    def _evaluate(
        self,
        observations,
        snapshot,
        evaluation_time,
    ):
        configs = snapshot["configuration"]

        evaluation = evaluate_inventory(
            observations,
            snapshot["registry"],
            configs,
            evaluation_time=evaluation_time,
        )

        candidates = []
        withheld = []

        for decision in evaluation["decisions"]:

            if not decision["assessment_eligible"]:
                withheld.append(
                    copy.deepcopy(decision)
                )
                continue

            endpoint_id = decision["endpoint_id"]

            try:
                profile = resolve_profile(
                    configs,
                    decision["operating_system"],
                )

            except PlanningError:

                withheld.append({
                    **decision,
                    "status": "PROFILE_UNAVAILABLE",
                    "assessment_eligible": False,
                })

                continue

            require(
                endpoint_id
                in snapshot["registry_revisions"],
                "Eligible endpoint missing registry revision",
            )

            candidates.append({
                "endpoint_id": endpoint_id,
                "hostname": decision["hostname"],
                "address": decision["address"],
                "operating_system": decision[
                    "operating_system"
                ],
                "endpoint_revision": snapshot[
                    "registry_revisions"
                ][endpoint_id],
                "profile_id": profile["profile_id"],
                "profile": profile,
                "profile_digest": digest(profile),
                "assessment_eligible": True,
                "assessment_execution_authorized": False,
            })

        candidates.sort(
            key=lambda record: record["endpoint_id"]
        )

        require(
            len(candidates) + len(withheld)
            == len(observations),
            "Inventory decision count mismatch",
        )

        return candidates, withheld

    def build_plan(
        self,
        observations,
        expected_generation,
    ):
        require(
            type(expected_generation) is int
            and expected_generation >= 1,
            "Invalid expected configuration generation",
        )

        if not isinstance(observations, list):
            raise PlanningError(
                "Normalized inventory unavailable"
            )

        # Isolate the input from caller-side mutation.
        observations = copy.deepcopy(observations)

        with self._store._transaction():

            snapshot = self._snapshot()

            if (
                snapshot["generation"]
                != expected_generation
            ):
                raise RevisionConflict(
                    "Configuration generation conflict"
                )

            now = self._clock()

            require(
                valid_time(now),
                "Invalid planning timestamp",
            )

            candidates, withheld = self._evaluate(
                observations,
                snapshot,
                now,
            )

            configs = snapshot["configuration"]

            freshness = configs[
                "enrollment-policy.json"
            ]["freshness"]

            # Conservative upper bound. Individual
            # observations must also remain fresh.
            valid_until = (
                now
                + freshness["max_enrollment_age_seconds"]
            )

            eligible_ids = {
                item["endpoint_id"]
                for item in candidates
            }

            for observation in observations:

                if not isinstance(observation, dict):
                    continue

                endpoint_id = observation.get(
                    "endpoint_id"
                )

                if not isinstance(endpoint_id, str):
                    continue

                if endpoint_id not in eligible_ids:
                    continue

                valid_until = min(
                    valid_until,
                    observation["sample_timestamp"]
                    + freshness["max_sample_age_seconds"],
                    observation[
                        "collection_sample_timestamp"
                    ]
                    + freshness["max_sample_age_seconds"],
                    observation["collection_timestamp"]
                    + freshness[
                        "max_collection_age_seconds"
                    ],
                )

            plan = {
                "schema_version": PLAN_SCHEMA_VERSION,
                "plan_id": str(uuid4()),
                "created_at": now,
                "valid_until": valid_until,
                "organization": copy.deepcopy(
                    configs["organization.json"][
                        "organization"
                    ]
                ),
                "configuration_generation": snapshot[
                    "generation"
                ],
                "configuration_revision": snapshot[
                    "revision"
                ],
                "registry_digest": snapshot[
                    "registry_digest"
                ],
                "registry_revisions": snapshot[
                    "registry_revisions"
                ],
                "inventory_digest": digest(
                    observations
                ),
                "observed_count": len(observations),
                "eligible_count": len(candidates),
                "withheld_count": len(withheld),
                "candidates": candidates,
                "withheld": withheld,
                "execution_policy": copy.deepcopy(
                    configs["assessment-policy.json"][
                        "execution"
                    ]
                ),
                "provisioning_policy": copy.deepcopy(
                    configs["assessment-policy.json"][
                        "provisioning"
                    ]
                ),
                "scheduling_policy": copy.deepcopy(
                    configs["assessment-policy.json"][
                        "scheduling"
                    ]
                ),
                "concurrency_policy": copy.deepcopy(
                    configs["assessment-policy.json"][
                        "concurrency"
                    ]
                ),
                "registry_modified": False,
                "provisioning_authorized": False,
                "assessment_execution_authorized": False,
                "operational_policy_authorized": False,
            }

            require(
                self._snapshot() == snapshot,
                "Planning state changed",
            )

            finished_at = self._clock()

            require(
                valid_time(finished_at)
                and now <= finished_at
                and finished_at < valid_until,
                "Planning evidence expired",
            )

            return {
                **plan,
                "plan_digest": digest(plan),
            }

    def validate_plan(self, plan, observations):
        """Reevaluate a development plan against current state.

        This is a consistency check, not a signed approval,
        resource reservation or execution authorization.
        """

        require(
            isinstance(plan, dict),
            "Invalid assessment plan",
        )

        require(
            isinstance(observations, list),
            "Normalized inventory unavailable",
        )

        plan = copy.deepcopy(plan)
        observations = copy.deepcopy(observations)

        supplied_digest = plan.pop(
            "plan_digest",
            None,
        )

        require(
            supplied_digest == digest(plan),
            "Assessment plan integrity failure",
        )

        require(
            type(plan.get("schema_version")) is int
            and plan["schema_version"]
            == PLAN_SCHEMA_VERSION,
            "Unsupported assessment plan schema",
        )

        require(
            plan.get("inventory_digest")
            == digest(observations),
            "Inventory snapshot mismatch",
        )

        require(
            plan.get("registry_modified") is False
            and plan.get("provisioning_authorized")
            is False
            and plan.get(
                "assessment_execution_authorized"
            ) is False
            and plan.get(
                "operational_policy_authorized"
            ) is False,
            "Unexpected operational authorization",
        )

        with self._store._transaction():

            snapshot = self._snapshot()

            if (
                plan.get("configuration_generation")
                != snapshot["generation"]
                or plan.get("configuration_revision")
                != snapshot["revision"]
            ):
                raise RevisionConflict(
                    "Assessment configuration changed"
                )

            if (
                plan.get("registry_digest")
                != snapshot["registry_digest"]
                or plan.get("registry_revisions")
                != snapshot["registry_revisions"]
            ):
                raise RevisionConflict(
                    "Assessment registry changed"
                )

            configs = snapshot["configuration"]

            require(
                plan.get("organization")
                == configs["organization.json"][
                    "organization"
                ],
                "Assessment organization mismatch",
            )

            now = self._clock()

            require(
                valid_time(now)
                and valid_time(plan.get("created_at"))
                and valid_time(plan.get("valid_until"))
                and plan["created_at"] <= now
                and now < plan["valid_until"],
                "Assessment plan expired",
            )

            candidates, withheld = self._evaluate(
                observations,
                snapshot,
                now,
            )

            require(
                candidates == plan.get("candidates")
                and withheld == plan.get("withheld"),
                "Assessment eligibility changed",
            )

            require(
                plan.get("observed_count")
                == len(observations)
                and plan.get("eligible_count")
                == len(candidates)
                and plan.get("withheld_count")
                == len(withheld),
                "Assessment plan count mismatch",
            )

            assessment = configs[
                "assessment-policy.json"
            ]

            for field, policy_key in (
                ("execution_policy", "execution"),
                ("provisioning_policy", "provisioning"),
                ("scheduling_policy", "scheduling"),
                ("concurrency_policy", "concurrency"),
            ):
                require(
                    plan.get(field)
                    == assessment[policy_key],
                    "Assessment policy projection mismatch",
                )

            require(
                self._snapshot() == snapshot,
                "Assessment state changed",
            )

            finished_at = self._clock()

            require(
                valid_time(finished_at)
                and now <= finished_at
                and finished_at < plan["valid_until"],
                "Assessment plan expired during validation",
            )

        return {
            "valid": True,
            "plan_id": plan["plan_id"],
            "configuration_generation": snapshot[
                "generation"
            ],
            "eligible_count": len(candidates),
            "provisioning_authorized": False,
            "assessment_execution_authorized": False,
        }
