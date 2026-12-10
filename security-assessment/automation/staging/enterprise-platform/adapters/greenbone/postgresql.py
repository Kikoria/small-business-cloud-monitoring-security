"""Normalize independent SQL snapshot. Mapping must be supplied by a validated deployment adapter."""
import json
from pathlib import Path
from greenbone_reconciliation import validate_inventory

SQL = Path(__file__).with_name('sql') / 'inventory.sql'
class SnapshotError(RuntimeError):
    pass

def require(ok):
    if not ok:
        raise SnapshotError('Unsupported or inconsistent database inventory')

def normalize_snapshot(raw, mapping, now, max_age=60):
    try:
        s = json.loads(raw) if isinstance(raw, (str,bytes)) else raw
        require(s['read_only']=='on')
        locations=mapping['locations']; statuses=mapping['statuses']; alive=mapping['alive_tests']; hidden=mapping['hidden']
        require(set(locations.values())=={'active','trash'})
        def rows(t):
            r=s[t]; require(isinstance(r,list)); return r
        def ref(t, key, loc='active', optional=False):
            if optional and key in (0,None): return None
            require(type(key) is int and key>0)
            found=[r['uuid'] for r in rows(t+('_trash' if loc=='trash' else '')) if r['id']==key]
            require(len(found)==1)
            if t=='configs':
                require(next(r for r in rows(t+('_trash' if loc=='trash' else '')) if r['id']==key)['usage_type']=='scan')
            return found[0]
        def split(v):
            require(isinstance(v,str)); return [x.strip() for x in v.split(',')] if v else []
        for table in ('scanners','configs','port_lists','schedules','credentials','targets'):
            for suffix in ('', '_trash'):
                records = rows(table+suffix)
                require(len({r['id'] for r in records}) == len(records))
                require(len({r['uuid'] for r in records}) == len(records))
        # GMP get_scan_configs explicitly requests usage_type=scan.
        # Classify every row before excluding known compliance policies.
        # Unknown/missing types and scan trash remain fail-closed.
        for suffix in ('', '_trash'):
            require(all(r['usage_type'] in ('scan','policy') for r in rows('configs'+suffix)))
        for table in ('scanners','port_lists'):
            require(not rows(table+'_trash'))
        require(not any(r['usage_type']=='scan' for r in rows('configs_trash')))
        out=dict(schema_version=1,observed_at=s['observed_at'],complete=True,global_visibility=True)
        for key,t in [('scanners','scanners'),('scan_configurations','configs'),('port_lists','port_lists')]:
            out[key]=[dict(id=r['uuid'],name=r['name']) for r in rows(t) if t!='configs' or r['usage_type']=='scan']
        out['targets']=[]; out['tasks']=[]
        for trash in (False,True):
            t='targets_trash' if trash else 'targets'
            links=rows('targets_trash_login_data' if trash else 'targets_login_data')
            for link in links:
                require(any(r['id']==link['target'] for r in rows(t)))
            for r in rows(t):
                require(r['reverse_lookup_only']==0 and r['reverse_lookup_unify']==0)
                creds=[ref('credentials',l['credential'],locations[l['credential_location']] if trash else 'active') for l in links if l['target']==r['id']]
                out['targets'].append(dict(id=r['uuid'],name=r['name'],hosts=split(r['hosts']),excluded_hosts=split(r['exclude_hosts'] or ''),port_list_id=ref('port_lists',r['port_list'],locations[r['port_list_location']] if trash else 'active'),alive_test=alive[r['alive_test']],credential_ids=sorted(creds),trashed=trash))
        for r in rows('tasks'):
            require(r['usage_type']=='scan' and all(r[k] in (None,0) for k in ('agent_group','oci_image_target','web_application_target')))
            trash=hidden[r['hidden']]; require(type(trash) is bool)
            out['tasks'].append(dict(id=r['uuid'],name=r['name'],trashed=trash,status=statuses[r['run_status']],target_id=ref('targets',r['target'],locations[r['target_location']]),scanner_id=ref('scanners',r['scanner'],locations[r['scanner_location']]),scan_configuration_id=ref('configs',r['config'],locations[r['config_location']]),schedule_id=ref('schedules',r['schedule'],locations[r['schedule_location']],True)))
        validate_inventory(out,now,max_age)
        return out
    except Exception:
        raise SnapshotError('Database inventory unavailable or unsupported') from None
