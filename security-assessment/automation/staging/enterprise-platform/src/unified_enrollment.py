"""Stage 4.3: read-only discovery and existing-authority planning integration.
Telemetry is not identity proof. No registration, approval or execution is performed.
"""
import copy
import time
from collections import Counter
from urllib.parse import urlsplit
from adapters.grafana.inventory import GrafanaInventory, InventoryError, query_https
from configuration import validate_configuration, load_configuration
from configuration_authority import ConfigurationAuthorityStore
from identity import evaluate_inventory
from assessment_planner import AssessmentPlanner, PlanningError, resolve_profile, valid_time
from state import digest, RevisionConflict

CANONICAL = ('endpoint_network_info', 'endpoint_network_observed_timestamp_seconds')
SHADOW = ('enterprise_endpoint_network_info', 'enterprise_endpoint_network_observed_timestamp_seconds')


def require(condition, message):
    if not condition:
        raise PlanningError(message)


def query_configuration(configs, query_url=None):
    """Explicit temporary mapping; never mutate the approved configuration."""
    validate_configuration(configs)
    result = copy.deepcopy(configs)
    inv = result['organization.json']['inventory']
    require((inv['identity_metric'], inv['collection_timestamp_metric']) == CANONICAL,
            'Unexpected canonical inventory mapping')
    inv['identity_metric'], inv['collection_timestamp_metric'] = SHADOW
    settings = result['deployment.json']['grafana']
    if query_url is not None:
        require(settings['query_url'] in (None, query_url), 'Configured query URL mismatch')
        settings['query_url'] = query_url
    url = settings['query_url']
    require(isinstance(url, str), 'Explicit trusted query URL required')
    p = urlsplit(url)
    require(p.scheme == 'https' and bool(p.hostname) and p.username is None and p.password is None
            and not p.query and not p.fragment and p.path.endswith('/api/v1/query'), 'Invalid query URL')
    validate_configuration(result, operational=True)
    return result


def discover(configs, resolver, *, query_url=None, transport=query_https, clock=time.time):
    """Use actual Grafana adapter, additionally require matching full label sets.
    Reject ambiguous transport, conflicting exported identity labels and empty inventory.
    Stale/address/UUID decisions remain the responsibility of the existing policy engine.
    """
    cfg = query_configuration(configs, query_url)
    inv = cfg['organization.json']['inventory']
    protected = set(inv['identity_labels'].values()) | set(inv['scope_labels'])
    full_keys = []
    at = clock()
    require(valid_time(at), 'Invalid discovery clock')
    def checked_transport(*args):
        payload = transport(*args)
        rows = payload['data']['result']
        require(type(rows) is list, 'Invalid metric rows')
        keys = set()
        for row in rows:
            labels = row['metric']
            require(type(labels) is dict and all(type(k) is str and type(v) is str for k,v in labels.items()), 'Invalid metric labels')
            require(not any(k.startswith('exported_') and k[9:] in protected for k in labels), 'Identity label collision')
            key = tuple(sorted((k,v) for k,v in labels.items() if k != '__name__'))
            require(key not in keys, 'Duplicate metric series')
            keys.add(key)
        full_keys.append(keys)
        return payload
    rows = GrafanaInventory(cfg['deployment.json'], cfg['organization.json'], resolver,
                            transport=checked_transport, clock=lambda:at).observations()
    require(len(full_keys) == 4 and all(x == full_keys[0] for x in full_keys), 'Inventory full label sets differ')
    require(bool(rows), 'Persistent inventory is empty')
    # The existing inventory audit treats duplicate hostnames as conflicts;
    # do not permit a plan that silently ignores that stronger guard.
    hosts = Counter(row['hostname'].casefold() for row in rows)
    require(all(n == 1 for n in hosts.values()), 'Conflicting hostnames in inventory')
    finished = clock()
    require(valid_time(finished) and finished >= at, 'Discovery clock moved backwards')
    return rows, at


def preview(configs, resolver, *, query_url=None, transport=query_https, clock=time.time):
    """Live policy preview with deliberately absent registry; no authority claim."""
    snapshot = copy.deepcopy(configs)
    rows, at = discover(snapshot, resolver, query_url=query_url, transport=transport, clock=clock)
    now = clock()
    require(valid_time(now) and now >= at, 'Invalid preview clock')
    evaluated = evaluate_inventory(rows, [], snapshot, evaluation_time=now)
    proposals = []
    scope = snapshot['organization.json']['organization']
    for decision in evaluated['decisions']:
        if decision['status'] != 'PENDING_IDENTITY_VERIFICATION':
            continue
        try:
            profile = resolve_profile(snapshot, decision['operating_system'])['profile_id']
        except PlanningError:
            profile = None
        proposals.append({'endpoint_id':decision['endpoint_id'], **scope,
                          'approved_address':decision['address'], 'operating_system':decision['operating_system'],
                          'identity_verified':False, 'authorization':'pending',
                          'proposed_profile_id':profile, 'registration_performed':False})
    return {'schema_version':1, 'mode':'unregistered_discovery_preview',
            'registry_available':False, 'operational_registry_accessed':False,
            'metric_names':list(SHADOW), 'inventory_query_time':at, 'inventory_digest':digest(rows),
            'configuration_digest':digest(snapshot), 'observations':rows,
            'evaluation':evaluated, 'pending_registration_previews':proposals,
            'registry_modified':False, 'authorization_performed':False,
            'provisioning_authorized':False, 'assessment_execution_authorized':False}


def plan_from_authority(store, resolver, *, expected_generation, query_url=None,
                        transport=query_https, clock=time.time):
    """Trusted application entry point. Uses existing planner and active authority.
    No credentials for operator authentication are accepted here; callers must
    enforce authority-read access. Not exposed by the live preview CLI.
    """
    require(isinstance(store, ConfigurationAuthorityStore), "Configuration authority store required")
    require(type(expected_generation) is int and expected_generation >= 1, "Invalid expected generation")
    with store._transaction():
        active = store.get_active_configuration()
        if active['generation'] != expected_generation:
            raise RevisionConflict('Configuration generation conflict')
    rows, at = discover(active['configuration'], resolver, query_url=query_url,
                        transport=transport, clock=clock)
    with store._transaction():
        if store.get_active_configuration() != active:
            raise RevisionConflict('Active configuration changed during discovery')
        planner = AssessmentPlanner(store, clock=clock)
        plan = planner.build_plan(rows, expected_generation)
        validation = planner.validate_plan(plan, rows)
        observed = {row['endpoint_id'] for row in rows}
        missing = sorted(row['endpoint_id'] for row in store.list_registry() if row['endpoint_id'] not in observed)
        require(plan['configuration_revision'] == active['revision'], 'Plan revision mismatch')
    return {'schema_version':1, 'mode':'development_authority_plan',
            'metric_names':list(SHADOW), 'inventory_query_time':at, 'observations':rows,
            'plan':plan, 'validation':validation, 'missing_registry_endpoint_ids':missing,
            'registry_modified':False, 'authorization_performed':False,
            'provisioning_authorized':False, 'assessment_execution_authorized':False}


def main(argv=None, *, transport=query_https, clock=time.time, provider=None):
    """CLI deliberately exposes only the no-registry discovery preview."""
    import argparse
    import json
    import sys
    from pathlib import Path
    from adapters.credentials.providers import WindowsCredentialProvider
    parser = argparse.ArgumentParser(description="Read-only Stage 4.3 enrollment preview")
    parser.add_argument('--workspace', required=True, type=Path)
    parser.add_argument('--query-url', required=True)
    parser.add_argument('--windows-credential-reference', required=True)
    args = parser.parse_args(argv)
    try:
        directory = args.workspace / 'config'
        configs, hashes, revision = load_configuration(directory, include_permissions=True)
        query_configuration(configs, args.query_url)  # Validate before credential retrieval.
        selected = provider if provider is not None else WindowsCredentialProvider()
        class Resolver:
            def resolve(self, _):
                return selected.resolve(args.windows_credential_reference)
        result = preview(configs, Resolver(), query_url=args.query_url, transport=transport, clock=clock)
        _, current_hashes, current_revision = load_configuration(directory, include_permissions=True)
        require(hashes == current_hashes and revision == current_revision, 'Configuration changed during preview')
        result['configuration_file_hashes'] = hashes
        result['configuration_files_revision'] = revision
        result['configuration_modified'] = False
        result['configuration_files_unchanged'] = True
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0
    except Exception as exc:
        # No arbitrary exception text, credential contents, or response payloads.
        print('Preview failed: invalid configuration, inventory, credentials, or configuration drift. '
              'Error type: ' + type(exc).__name__, file=sys.stderr)
        return 1
