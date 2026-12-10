BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL statement_timeout='10s';
SET LOCAL lock_timeout='3s';
SET LOCAL row_security=off;
SELECT json_build_object(
 'observed_at',extract(epoch from transaction_timestamp()),
 'read_only',current_setting('transaction_read_only'),
 'scanners',(SELECT coalesce(json_agg(r),'[]'::json) FROM (SELECT id,uuid,name FROM public.scanners) r),
 'configs',(SELECT coalesce(json_agg(r),'[]'::json) FROM (SELECT id,uuid,name,usage_type FROM public.configs) r),
 'port_lists',(SELECT coalesce(json_agg(r),'[]'::json) FROM (SELECT id,uuid,name FROM public.port_lists) r),
 'schedules',(SELECT coalesce(json_agg(r),'[]'::json) FROM (SELECT id,uuid FROM public.schedules) r),
 'credentials',(SELECT coalesce(json_agg(r),'[]'::json) FROM (SELECT id,uuid FROM public.credentials) r),
 'targets',(SELECT coalesce(json_agg(r),'[]'::json) FROM (SELECT id,uuid,name,hosts,exclude_hosts,port_list,alive_test,reverse_lookup_only,reverse_lookup_unify FROM public.targets) r),
 'targets_login_data',(SELECT coalesce(json_agg(r),'[]'::json) FROM (SELECT target,type,credential FROM public.targets_login_data) r),
 'tasks',(SELECT coalesce(json_agg(r),'[]'::json) FROM (SELECT id,uuid,name,hidden,run_status,config,target,schedule,scanner,config_location,target_location,schedule_location,scanner_location,agent_group,oci_image_target,web_application_target,usage_type FROM public.tasks) r),
 'scanners_trash',(SELECT coalesce(json_agg(r),'[]'::json) FROM (SELECT id,uuid,name FROM public.scanners_trash) r),
 'configs_trash',(SELECT coalesce(json_agg(r),'[]'::json) FROM (SELECT id,uuid,name,usage_type FROM public.configs_trash) r),
 'port_lists_trash',(SELECT coalesce(json_agg(r),'[]'::json) FROM (SELECT id,uuid,name FROM public.port_lists_trash) r),
 'schedules_trash',(SELECT coalesce(json_agg(r),'[]'::json) FROM (SELECT id,uuid FROM public.schedules_trash) r),
 'credentials_trash',(SELECT coalesce(json_agg(r),'[]'::json) FROM (SELECT id,uuid FROM public.credentials_trash) r),
 'targets_trash',(SELECT coalesce(json_agg(r),'[]'::json) FROM (SELECT id,uuid,name,hosts,exclude_hosts,port_list,alive_test,reverse_lookup_only,reverse_lookup_unify,port_list_location FROM public.targets_trash) r),
 'targets_trash_login_data',(SELECT coalesce(json_agg(r),'[]'::json) FROM (SELECT target,type,credential,credential_location FROM public.targets_trash_login_data) r)
);
ROLLBACK;
