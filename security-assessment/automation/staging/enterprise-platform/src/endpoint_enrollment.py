"""Explicit pending enrollment and independently signed endpoint identity decisions.
No GMP, assessment submission, automatic approval, trust enrollment or role changes.
The protected deployment must pin each device's public key out of band.
"""
import argparse
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import re
import sys

from authorization import IdentityEvidence, IdentityProvider, PERMISSIONS
from configuration import strict_json_pairs, reject_constant
from configuration_authority import ConfigurationAuthorityStore
from identity import canonical_uuid, evaluate_inventory
from state import SQLiteStateStore, canonical_json, digest, require
from unified_enrollment import discover

REGISTER = 'endpoint.register'
PROOF_OPERATIONS = ('verify_identity', 'approve')
PROOF_FIELDS = {'evidence_id','endpoint_id','customer_id','environment','address',
                'operating_system','observed_at','expires_at'}
CONTEXT_FIELDS = {'schema_version','operation','configuration_generation',
                  'configuration_revision','endpoint_revision'}


def hex_text(value, n):
    return isinstance(value,str) and re.fullmatch('[0-9a-f]{'+str(n)+'}',value) is not None


def read_document(path, expected=None):
    with Path(path).open('rb') as stream:
        raw=stream.read(262145)
    require(len(raw)<=262144,'Document too large')
    if expected is not None:
        require(hex_text(expected,64) and hashlib.sha256(raw).hexdigest()==expected,'Document digest mismatch')
    return json.loads(raw.decode('utf-8'),object_pairs_hook=strict_json_pairs,parse_constant=reject_constant)


class SignedEndpointProof(IdentityProvider):
    """Verify possession of a separately pinned endpoint key; never trust a key from the proof."""
    def __init__(self, trust, *, scope, generation, revision, operation, endpoint_revision):
        require(type(trust) is dict and set(trust)=={'schema_version','organization','public_keys'},'Invalid endpoint trust document')
        require(type(trust['schema_version']) is int and trust['schema_version']==1 and trust['organization']==scope,'Endpoint trust scope mismatch')
        keys=trust['public_keys']
        require(type(keys) is dict and bool(keys) and all(canonical_uuid(k) and hex_text(v,64) for k,v in keys.items()),'Invalid endpoint public key mapping')
        require(len(set(keys.values()))==len(keys),'Public key reused across identities')
        require(operation in PROOF_OPERATIONS and type(generation) is int and generation>=1 and hex_text(revision,64) and type(endpoint_revision) is int and endpoint_revision>=1,'Invalid proof context')
        self._keys=copy.deepcopy(keys)
        self._scope=copy.deepcopy(scope)
        self.context=dict(schema_version=1,operation=operation,configuration_generation=generation,configuration_revision=revision,endpoint_revision=endpoint_revision)

    def verify(self, evidence):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        require(type(evidence) is dict and set(evidence)=={'document','signature'},'Invalid proof envelope')
        doc=evidence['document']
        require(type(doc) is dict and set(doc)==PROOF_FIELDS|CONTEXT_FIELDS,'Invalid proof fields')
        require(all(type(doc[k]) is type(v) and doc[k]==v for k,v in self.context.items()),'Identity proof context mismatch')
        require(all(doc[k]==v for k,v in self._scope.items()),'Identity proof scope mismatch')
        require(canonical_uuid(doc['endpoint_id']) and canonical_uuid(doc['evidence_id']) and hex_text(evidence['signature'],128),'Invalid identity proof')
        try:
            key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(self._keys[doc['endpoint_id']]))
            key.verify(bytes.fromhex(evidence['signature']),canonical_json(doc).encode('utf-8'))
        except Exception:
            raise ValueError('Endpoint signature verification failed') from None
        return IdentityEvidence(**{k:doc[k] for k in PROOF_FIELDS})


class EnrollmentOperations:
    """Mixin for the existing administrative authority; raw inherited methods stay disabled."""
    def _enrollment_active(self, generation, revision):
        require(type(generation) is int and generation>0 and hex_text(revision,64),'Invalid expected configuration')
        active=self.get_active_configuration()
        require((active['generation'],active['revision'])==(generation,revision),'Active configuration changed')
        policy=active['configuration']['enrollment-policy.json']
        require(policy['discovery']['enabled'] is True and policy['authorization']['mode']=='manual','Manual enrollment policy required')
        require(active['assessment_execution_authorized'] is False,'Unexpected assessment authorization')
        return active

    def _discover_for_enrollment(self, credential, permission, reason, generation, revision, resolver, transport):
        with self._transaction():
            actor, started=self._authenticate_configuration_actor(credential,permission,reason)
            active=self._enrollment_active(generation,revision)
            self._check_expiration(actor,started)
        kwargs={'clock':self._clock}
        if transport is not None: kwargs['transport']=transport
        rows,_=discover(active['configuration'],resolver,**kwargs)
        return active, rows, actor.subject

    def register_discovered(self, credential, reason, generation, revision, resolver, *, transport=None):
        active,rows,subject=self._discover_for_enrollment(credential,REGISTER,reason,generation,revision,resolver,transport)
        with self._transaction():
            actor,started=self._authenticate_configuration_actor(credential,REGISTER,reason)
            require(actor.subject==subject and self._enrollment_active(generation,revision)==active,'Enrollment authority changed')
            registry=self.list_registry()
            known={r['endpoint_id'] for r in registry}
            occupied={r['approved_address'] for r in registry}
            def candidates(now):
                evaluation=evaluate_inventory(rows,registry,active['configuration'],evaluation_time=now)
                return [r for r in evaluation['decisions'] if r['status']=='PENDING_IDENTITY_VERIFICATION' and r['endpoint_id'] not in known and r['address'] not in occupied],evaluation
            selected,evaluation=candidates(started)
            for row in selected:
                record=dict(endpoint_id=row['endpoint_id'],**self.organization,approved_address=row['address'],operating_system=row['operating_system'],identity_verified=False,authorization='pending')
                # Dedicated authenticated path. AdministrativeAuthority.register_endpoint stays disabled.
                SQLiteStateStore.register_endpoint(self,record,actor.subject,reason)
            end=self._check_expiration(actor,started)
            require(candidates(end)[0]==selected,'Enrollment evidence expired during registration')
            require(self._enrollment_active(generation,revision)==active,'Active configuration changed')
            after=self.list_registry()
            require(len(after)==len(registry)+len(selected),'Unexpected registry count')
            result=dict(status='PENDING_ENROLLMENT_COMMITTED',configuration_generation=generation,configuration_revision=revision,observed_endpoint_count=len(rows),registered_count=len(selected),registry_endpoint_count=len(after),registry_authorization_counts=dict(Counter(r['authorization'] for r in after)),registry_modified=bool(selected),registered_endpoints=[dict(endpoint_id=r['endpoint_id'],hostname=r['hostname'],address=r['address'],operating_system=r['operating_system']) for r in selected],observation_status_counts=evaluation['status_counts'],identity_proof_verified=False,authorization_performed=False,greenbone_requests_performed=False,assessment_execution_authorized=False)
        return result

    def decide_discovered(self, credential, reason, generation, revision, resolver, operation, endpoint_id, expected_endpoint_revision, proof, *, transport=None):
        require(operation in PROOF_OPERATIONS and canonical_uuid(endpoint_id),'Invalid endpoint decision')
        provider=self._identity_provider
        require(type(provider) is SignedEndpointProof,'Pinned endpoint proof provider required')
        require(provider.context==dict(schema_version=1,operation=operation,configuration_generation=generation,configuration_revision=revision,endpoint_revision=expected_endpoint_revision),'Proof provider context mismatch')
        active,rows,subject=self._discover_for_enrollment(credential,PERMISSIONS[operation],reason,generation,revision,resolver,transport)
        with self._transaction():
            actor,started=self._authenticate_configuration_actor(credential,PERMISSIONS[operation],reason)
            require(actor.subject==subject and self._enrollment_active(generation,revision)==active,'Enrollment authority changed')
            current=self.get_endpoint(endpoint_id)
            require(type(expected_endpoint_revision) is int and current['revision']==expected_endpoint_revision and current['authorization']=='pending','Endpoint state changed')
            require(current['identity_verified'] is (operation=='approve'),'Invalid endpoint decision sequence')
            # Initial registration, proof verification and approval are separate actors.
            history=self.db.execute('SELECT event_type,actor FROM authorization_events WHERE endpoint_id=? ORDER BY endpoint_revision',(endpoint_id,)).fetchall()
            prior={r['actor'] for r in history if r['event_type'] in ('registered','verify_identity')}
            require(bool(history) and actor.subject not in prior,'Independent enrollment actor required')
            registry=self.list_registry()
            def check_observation(now):
                evaluation=evaluate_inventory(rows,registry,active['configuration'],evaluation_time=now)
                match=[r for r in evaluation['decisions'] if r['endpoint_id']==endpoint_id]
                status='PENDING_IDENTITY_VERIFICATION' if operation=='verify_identity' else 'PENDING_APPROVAL'
                require(len(match)==1 and match[0]['status']==status and match[0]['address']==current['approved_address'] and match[0]['operating_system']==current['operating_system'],'Fresh observation does not match pending identity')
            check_observation(started)
            verified=provider.verify(proof)
            require(verified.endpoint_id==endpoint_id,'Proof endpoint mismatch')
            result=ConfigurationAuthorityStore.authorize_active(self,endpoint_id,operation,credential,reason,expected_endpoint_revision,generation,evidence=proof)
            require(result['persisted'] is True and result['actor']==actor.subject and result['assessment_execution_authorized'] is False,'Unexpected identity decision')
            end=self._check_expiration(actor,started)
            check_observation(end)
            require(end<result['valid_until'] and self._enrollment_active(generation,revision)==active,'Identity decision expired or changed')
        return dict(status='ENDPOINT_DECISION_COMMITTED',operation=operation,endpoint_id=endpoint_id,endpoint_revision=result['current_record']['revision'],identity_verified=result['current_record']['identity_verified'],authorization=result['current_record']['authorization'],identity_proof_verified=True,assessment_execution_authorized=False,greenbone_requests_performed=False)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('operation',choices=('trust-status','register','verify_identity','approve'))
    p.add_argument('--bootstrap',required=True,type=Path);p.add_argument('--bootstrap-sha256',required=True)
    p.add_argument('--database',type=Path);p.add_argument('--generation',type=int);p.add_argument('--revision')
    p.add_argument('--reason');p.add_argument('--endpoint-id');p.add_argument('--endpoint-revision',type=int)
    p.add_argument('--endpoint-trust',type=Path);p.add_argument('--endpoint-trust-sha256');p.add_argument('--proof',type=Path)
    a=p.parse_args(argv);phase='bootstrap';write_attempted=False
    try:
        from bootstrap import load_bootstrap
        from admin_workflow import AdministrativeAuthority, DisabledIdentityProvider
        from admin_cli import acquire_credential
        from adapters.credentials.oidc import OIDCProvider
        from adapters.credentials.providers import CredentialResolver, WindowsCredentialProvider
        raw=a.bootstrap.read_bytes()
        require(hex_text(a.bootstrap_sha256,64) and hashlib.sha256(raw).hexdigest()==a.bootstrap_sha256,'Bootstrap digest mismatch')
        doc=load_bootstrap(a.bootstrap)
        require(a.bootstrap.read_bytes()==raw,'Bootstrap changed')
        trust=doc['authentication']['trust']
        permissions={REGISTER,*[PERMISSIONS[o] for o in PROOF_OPERATIONS]}
        role_mappings={name:sorted(permissions & set(values)) for name,values in trust['role_mappings'].items() if permissions & set(values)}
        if a.operation=='trust-status':
            print(json.dumps(dict(status='ENROLLMENT_TRUST_REVIEW',required_permissions=sorted(permissions),mapped_roles=role_mappings,missing_permissions=sorted(permissions-{x for values in role_mappings.values() for x in values}),trust_modified=False,assessment_execution_authorized=False),indent=2));return 0
        require(a.database is not None and a.database.is_file() and a.generation is not None and a.revision and a.reason,'Missing enrollment arguments')
        permission=REGISTER if a.operation=='register' else PERMISSIONS[a.operation]
        require(any(permission in values for values in role_mappings.values()),'Enrollment permission not mapped in protected bootstrap')
        identity_provider=DisabledIdentityProvider();proof=None
        if a.operation in PROOF_OPERATIONS:
            require(a.endpoint_trust and a.endpoint_trust_sha256 and a.proof and a.endpoint_id and a.endpoint_revision,'Missing endpoint proof arguments')
            identity_provider=SignedEndpointProof(read_document(a.endpoint_trust,a.endpoint_trust_sha256),scope=doc['organization'],generation=a.generation,revision=a.revision,operation=a.operation,endpoint_revision=a.endpoint_revision)
            proof=read_document(a.proof)
        phase='authentication'
        provider=OIDCProvider(trust);a.browser=True;a.redirect_uri='http://127.0.0.1:8765/callback'
        credential=acquire_credential(a,trust)
        class OperationalEnrollmentAuthority(EnrollmentOperations,AdministrativeAuthority): pass
        resolver=CredentialResolver({'windows_credential_manager':WindowsCredentialProvider()})
        phase='enrollment'
        with OperationalEnrollmentAuthority(a.database,doc['organization'],principal_provider=provider,identity_provider=identity_provider,create=False) as store:
            write_attempted=True
            if a.operation=='register': result=store.register_discovered(credential,a.reason,a.generation,a.revision,resolver)
            else: result=store.decide_discovered(credential,a.reason,a.generation,a.revision,resolver,a.operation,a.endpoint_id,a.endpoint_revision,proof)
        print(json.dumps(result,indent=2,allow_nan=False));return 0
    except Exception as exc:
        # A transaction failure rolls back; unexpected failure after a commit may require readback.
        print(json.dumps(dict(status='ENROLLMENT_REJECTED',phase=phase,error_type=type(exc).__name__,state_may_have_changed=write_attempted,assessment_execution_authorized=False)))
        return 1

if __name__=='__main__': raise SystemExit(main())
