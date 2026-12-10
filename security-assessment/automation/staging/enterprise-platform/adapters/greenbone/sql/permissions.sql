BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;

SET LOCAL statement_timeout = '15s';
SET LOCAL lock_timeout = '3s';

SELECT json_build_object(
    'schema_version', 1,
    'read_only', current_setting('transaction_read_only'),
    'observed_at', extract(epoch FROM clock_timestamp()),

    'users', (
        SELECT coalesce(json_agg(row_to_json(r)), '[]'::json)
        FROM (
            SELECT id, uuid, name, owner
            FROM public.users
        ) r
    ),

    'roles', (
        SELECT coalesce(json_agg(row_to_json(r)), '[]'::json)
        FROM (
            SELECT id, uuid, name, owner
            FROM public.roles
        ) r
    ),

    'groups', (
        SELECT coalesce(json_agg(row_to_json(r)), '[]'::json)
        FROM (
            SELECT id, uuid, name, owner
            FROM public.groups
        ) r
    ),

    'role_memberships', (
        SELECT coalesce(json_agg(row_to_json(r)), '[]'::json)
        FROM (
            SELECT role, "user"
            FROM public.role_users
        ) r
    ),

    'group_memberships', (
        SELECT coalesce(json_agg(row_to_json(r)), '[]'::json)
        FROM (
            SELECT "group", "user"
            FROM public.group_users
        ) r
    ),

    'permissions', (
        SELECT coalesce(json_agg(row_to_json(r)), '[]'::json)
        FROM (
            SELECT uuid, name, owner,
                   resource_type, resource,
                   resource_uuid, resource_location,
                   subject_type, subject, subject_location
            FROM public.permissions
        ) r
    ),

    'permissions_trash', (
        SELECT coalesce(json_agg(row_to_json(r)), '[]'::json)
        FROM (
            SELECT uuid, name, owner,
                   resource_type, resource,
                   resource_uuid, resource_location,
                   subject_type, subject, subject_location
            FROM public.permissions_trash
        ) r
    ),

    'resources', (
        SELECT coalesce(json_agg(row_to_json(r)), '[]'::json)
        FROM (
            SELECT 'scanner' AS resource_type,
                   id, uuid, owner, false AS trashed
            FROM public.scanners
            UNION ALL
            SELECT 'config', id, uuid, owner, false
            FROM public.configs
            UNION ALL
            SELECT 'port_list', id, uuid, owner, false
            FROM public.port_lists
            UNION ALL
            SELECT 'target', id, uuid, owner, false
            FROM public.targets
            UNION ALL
            SELECT 'schedule', id, uuid, owner, false
            FROM public.schedules
            UNION ALL
            SELECT 'credential', id, uuid, owner, false
            FROM public.credentials
            UNION ALL
            SELECT 'scanner', id, uuid, owner, true
            FROM public.scanners_trash
            UNION ALL
            SELECT 'config', id, uuid, owner, true
            FROM public.configs_trash
            UNION ALL
            SELECT 'port_list', id, uuid, owner, true
            FROM public.port_lists_trash
            UNION ALL
            SELECT 'target', id, uuid, owner, true
            FROM public.targets_trash
            UNION ALL
            SELECT 'schedule', id, uuid, owner, true
            FROM public.schedules_trash
            UNION ALL
            SELECT 'credential', id, uuid, owner, true
            FROM public.credentials_trash
        ) r
    ),

    'tasks', (
        SELECT coalesce(json_agg(row_to_json(r)), '[]'::json)
        FROM (
            SELECT id, uuid, owner, hidden
            FROM public.tasks
        ) r
    )
);

ROLLBACK;