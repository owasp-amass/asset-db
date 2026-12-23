-- +migrate Up

-- ============================================================================
-- OWASP Amass: the names of Open Asset Model v1.0.0 (PostgreSQL)
--
-- Nothing is collected again: every asset keeps its entity ID, its edges and
-- its properties.
--
-- * Relations that said one thing under several labels have one now:
--     registrant (network and AS records)  -> registrant_contact
--     dmarc_reports_to, report_endpoint    -> reports_to
--     cloud_account                        -> account_id
--     program_page                         -> profile_page
--     username_seed                        -> shares_username
--     bucket                               -> cloud_resource
-- * StorageBucket is now CloudResource, any resource named at a cloud
--   provider: the table, its indexes and functions are renamed, and
--   bucket_name and bucket_exists become name and resource_exists.
-- * An identifier's creation_date and update_date are created_date and
--   updated_date, as in the registration records.
-- * A street address no longer has a gln: an Identifier of that type holds it.
-- ============================================================================

-- the relation's label is held in the column and in the stored relation
UPDATE public.edge e
SET label   = m.new_label::citext,
    content = CASE WHEN e.content ? 'label'
                   THEN jsonb_set(e.content, '{label}', to_jsonb(m.new_label)) ELSE e.content END
FROM (VALUES ('registrant', 'registrant_contact'),
             ('dmarc_reports_to', 'reports_to'),
             ('report_endpoint', 'reports_to'),
             ('cloud_account', 'account_id'),
             ('program_page', 'profile_page'),
             ('username_seed', 'shares_username'),
             ('bucket', 'cloud_resource')) AS m(old_label, new_label)
WHERE e.label = m.old_label::citext
  AND NOT EXISTS (SELECT 1 FROM public.edge d
                  WHERE d.from_entity_id = e.from_entity_id AND d.to_entity_id = e.to_entity_id
                    AND d.etype_id = e.etype_id AND d.label = m.new_label::citext);
-- only an account whose program page is also stored as its profile has one
-- left: the profile_page edge already says the same
DELETE FROM public.edge WHERE label = 'program_page'::citext;

ALTER TABLE public.storagebucket RENAME TO cloudresource;
ALTER TABLE public.cloudresource RENAME COLUMN bucket_name TO name;
ALTER TABLE public.cloudresource RENAME COLUMN bucket_exists TO resource_exists;
ALTER INDEX IF EXISTS public.idx_storagebucket_updated_at_id_desc RENAME TO idx_cloudresource_updated_at_id_desc;
ALTER INDEX IF EXISTS public.idx_storagebucket_bucket_name RENAME TO idx_cloudresource_name;
ALTER INDEX IF EXISTS public.idx_storagebucket_provider RENAME TO idx_cloudresource_provider;
UPDATE public.entity_type_lu SET name = 'cloudresource' WHERE name = 'storagebucket';
UPDATE public.entity SET table_name = 'public.cloudresource' WHERE table_name = 'public.storagebucket';
-- work still queued names the type it is for
UPDATE public.work_item SET kind = 'CloudResource' WHERE kind = 'StorageBucket';

UPDATE public.identifier
SET attrs = (attrs - 'creation_date' - 'update_date')
    || jsonb_strip_nulls(jsonb_build_object('created_date', attrs->'creation_date',
                                            'updated_date', attrs->'update_date'))
WHERE attrs ? 'creation_date' OR attrs ? 'update_date';
UPDATE public.streetaddress SET attrs = attrs - 'gln' WHERE attrs ? 'gln';

-- a reader that keeps what it read starts over: these changes leave the
-- entities' and edges' times as they were
UPDATE public.graph_change SET deletions = deletions + 1 WHERE id = 1;

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.identifier_upsert_json(_rec jsonb)
RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_unique_id       text;
    v_id_value        text;
    v_id_type         text;
    v_status          text;
    v_created_date    timestamp;
    v_updated_date    timestamp;
    v_expiration_date timestamp;
    v_attrs           jsonb;
BEGIN
    v_unique_id       := NULLIF(_rec->>'unique_id', '');
    v_id_value        := NULLIF(_rec->>'id', '');
    v_id_type         := NULLIF(_rec->>'id_type', '');
    v_status          := NULLIF(_rec->>'status', '');
    v_created_date    := NULLIF(_rec->>'created_date', '')::timestamp;
    v_updated_date    := NULLIF(_rec->>'updated_date', '')::timestamp;
    v_expiration_date := NULLIF(_rec->>'expiration_date', '')::timestamp;

    -- Build attrs from the appropriate fields.
    v_attrs := jsonb_strip_nulls(
        jsonb_build_object(
            'status',          v_status,
            'created_date',    v_created_date,
            'updated_date',    v_updated_date,
            'expiration_date', v_expiration_date
        )
    ) || '{}'::jsonb;

    RETURN public.identifier_upsert(
        v_unique_id,
        v_id_value,
        v_id_type,
        v_attrs
    );
END
$fn$;
-- +migrate StatementEnd

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.streetaddress_upsert_json(_rec jsonb)
RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_street_address  text;
    v_city            text;
    v_country         text;
    v_unit            text;
    v_building        text;
    v_province        text;
    v_locality        text;
    v_postal_code     text;
    v_street_name     text;
    v_building_number text;
    v_po_box          text;
    v_attrs           jsonb;
BEGIN
    v_street_address  := NULLIF(_rec->>'address', '');
    v_city            := NULLIF(_rec->>'city', '');
    v_country         := NULLIF(_rec->>'country', '');
    v_unit            := NULLIF(_rec->>'unit', '');
    v_building        := NULLIF(_rec->>'building', '');
    v_province        := NULLIF(_rec->>'province', '');
    v_locality        := NULLIF(_rec->>'locality', '');
    v_postal_code     := NULLIF(_rec->>'postal_code', '');
    v_street_name     := NULLIF(_rec->>'street_name', '');
    v_building_number := NULLIF(_rec->>'building_number', '');
    v_po_box          := NULLIF(_rec->>'po_box', '');

    -- Build attrs from the appropriate fields.
    v_attrs := jsonb_strip_nulls(
        jsonb_build_object(
            'po_box', v_po_box
        )
    ) || '{}'::jsonb;

    RETURN public.streetaddress_upsert(
        v_street_address,
        v_city,
        v_country,
        v_unit,
        v_building,
        v_province,
        v_locality,
        v_postal_code,
        v_street_name,
        v_building_number,
        v_attrs
    );
END
$fn$;
-- +migrate StatementEnd

DROP FUNCTION IF EXISTS public.storagebucket_updated_since(timestamp without time zone, integer);
DROP FUNCTION IF EXISTS public.storagebucket_find_by_content(jsonb, timestamp without time zone, integer);
DROP FUNCTION IF EXISTS public.storagebucket_get_by_id(bigint);
DROP FUNCTION IF EXISTS public.storagebucket_upsert_json(jsonb);
DROP FUNCTION IF EXISTS public.storagebucket_upsert(text, text, text, text, boolean, boolean);
DROP FUNCTION IF EXISTS public.storagebucket_upsert_entity_json(jsonb);

-- Upsert a CloudResource AND its corresponding Entity.
-- Returns the entity_id.
-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.cloudresource_upsert_entity_json(_rec jsonb)
RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_unique_id text;
    v_row       bigint;
BEGIN
    v_unique_id := NULLIF(_rec->>'unique_id', '');

    -- 1) Upsert into cloudresource.
    v_row := public.cloudresource_upsert_json(_rec);

    -- 2) Upsert into entity via the generic helper.
    RETURN public.entity_upsert(
        _etype_name  := 'cloudresource'::citext,
        _natural_key := v_unique_id::citext,
        _table_name  := 'public.cloudresource'::citext,
        _row_id      := v_row
    );
END
$fn$;
-- +migrate StatementEnd

-- Upsert by unique_id (scalar params). Returns the row id.
-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.cloudresource_upsert(
    _unique_id   text,
    _name        text,
    _provider    text DEFAULT NULL,
    _service     text DEFAULT NULL,
    _exists      boolean DEFAULT false,
    _public      boolean DEFAULT false
) RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_id bigint;
BEGIN
    IF _unique_id IS NULL OR _name IS NULL THEN
        RAISE EXCEPTION 'cloudresource_upsert requires non-NULL unique_id and name';
    END IF;

    INSERT INTO public.cloudresource (
        unique_id, name, provider, service, resource_exists, is_public
    ) VALUES (
        _unique_id, _name, _provider, _service,
        COALESCE(_exists, false), COALESCE(_public, false)
    )
    ON CONFLICT (unique_id) DO UPDATE
    SET
        name            = EXCLUDED.name,
        provider        = COALESCE(EXCLUDED.provider, cloudresource.provider),
        service         = COALESCE(EXCLUDED.service,  cloudresource.service),
        resource_exists = EXCLUDED.resource_exists,
        is_public       = EXCLUDED.is_public,
        updated_at      = now()
    RETURNING id INTO v_id;

    -- the touch guard kept the row unchanged: return its id
    IF v_id IS NULL THEN
        SELECT id INTO v_id FROM public.cloudresource WHERE unique_id = _unique_id;
    END IF;

    RETURN v_id;
END
$fn$;
-- +migrate StatementEnd

-- JSONB upsert variant. Returns row id.
-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.cloudresource_upsert_json(_rec jsonb)
RETURNS bigint
LANGUAGE plpgsql
AS $fn$
BEGIN
    RETURN public.cloudresource_upsert(
        NULLIF(_rec->>'unique_id', ''),
        NULLIF(_rec->>'name', ''),
        NULLIF(_rec->>'provider', ''),
        NULLIF(_rec->>'service', ''),
        COALESCE((_rec->>'exists')::boolean, false),
        COALESCE((_rec->>'public')::boolean, false)
    );
END
$fn$;
-- +migrate StatementEnd

-- Return the full row by id
-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.cloudresource_get_by_id(_row_id bigint)
RETURNS public.cloudresource
LANGUAGE sql
STABLE
AS $fn$
    SELECT *
    FROM public.cloudresource
    WHERE id = _row_id
    LIMIT 1;
$fn$;
-- +migrate StatementEnd

-- Rows matching the provided filters and since timestamp
-- Supported keys in _filters: unique_id, name, provider, service, exists, public
-- Requires at least one supported filter to be present.
-- _limit = NULL means unlimited (0 is treated as unlimited as well)
-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.cloudresource_find_by_content(
    _filters jsonb,
    _since   timestamp without time zone DEFAULT NULL,
    _limit   integer DEFAULT NULL
) RETURNS TABLE (
    entity_id       bigint,
    id              bigint,
    created_at      timestamp without time zone,
    updated_at      timestamp without time zone,
    unique_id       text,
    name            text,
    provider        text,
    service         text,
    resource_exists boolean,
    is_public       boolean
)
LANGUAGE plpgsql
STABLE
AS $fn$
DECLARE
    v_unique_id text    := NULLIF(_filters->>'unique_id', '');
    v_name      text    := NULLIF(_filters->>'name', '');
    v_provider  text    := NULLIF(_filters->>'provider', '');
    v_service   text    := NULLIF(_filters->>'service', '');
    v_exists    boolean := CASE WHEN _filters ? 'exists'
                                THEN NULLIF(_filters->>'exists', '')::boolean END;
    v_public    boolean := CASE WHEN _filters ? 'public'
                                THEN NULLIF(_filters->>'public', '')::boolean END;
    v_limit     integer := NULLIF(_limit, 0); -- treat 0 as unlimited
BEGIN
    IF v_unique_id IS NULL AND v_name IS NULL AND v_provider IS NULL
       AND v_service IS NULL AND v_exists IS NULL AND v_public IS NULL THEN
        RAISE EXCEPTION 'cloudresource_find_by_content requires at least one filter';
    END IF;

    RETURN QUERY
    SELECT
        e.entity_id,
        a.id,
        a.created_at,
        a.updated_at,
        a.unique_id,
        a.name,
        a.provider,
        a.service,
        a.resource_exists,
        a.is_public
    FROM public.cloudresource a
    JOIN public.entity e ON e.table_name = 'public.cloudresource'::citext AND e.row_id = a.id
    WHERE
        (v_unique_id IS NULL OR a.unique_id       = v_unique_id)
    AND (v_name IS NULL OR a.name          = v_name)
    AND (v_provider  IS NULL OR a.provider        = v_provider)
    AND (v_service   IS NULL OR a.service         = v_service)
    AND (v_exists    IS NULL OR a.resource_exists = v_exists)
    AND (v_public    IS NULL OR a.is_public       = v_public)
    AND (_since      IS NULL OR a.updated_at     >= _since)
    ORDER BY a.updated_at DESC, a.id DESC
    LIMIT v_limit; -- LIMIT NULL is unlimited
END
$fn$;
-- +migrate StatementEnd

-- Rows updated since a given timestamp
-- _limit = NULL means unlimited (0 is treated as unlimited as well)
-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.cloudresource_updated_since(
    _since timestamp without time zone,
    _limit integer DEFAULT NULL
) RETURNS TABLE (
    entity_id       bigint,
    id              bigint,
    created_at      timestamp without time zone,
    updated_at      timestamp without time zone,
    unique_id       text,
    name            text,
    provider        text,
    service         text,
    resource_exists boolean,
    is_public       boolean
)
LANGUAGE plpgsql
STABLE
AS $fn$
BEGIN
    RETURN QUERY
    SELECT
        e.entity_id,
        a.id,
        a.created_at,
        a.updated_at,
        a.unique_id,
        a.name,
        a.provider,
        a.service,
        a.resource_exists,
        a.is_public
    FROM public.cloudresource a
    JOIN public.entity e ON e.table_name = 'public.cloudresource'::citext AND e.row_id = a.id
    WHERE a.updated_at >= _since
    ORDER BY a.updated_at DESC, a.id DESC
    LIMIT NULLIF(_limit, 0); -- LIMIT NULL is unlimited
END
$fn$;
-- +migrate StatementEnd

-- +migrate Down

DROP FUNCTION IF EXISTS public.cloudresource_updated_since(timestamp without time zone, integer);
DROP FUNCTION IF EXISTS public.cloudresource_find_by_content(jsonb, timestamp without time zone, integer);
DROP FUNCTION IF EXISTS public.cloudresource_get_by_id(bigint);
DROP FUNCTION IF EXISTS public.cloudresource_upsert_json(jsonb);
DROP FUNCTION IF EXISTS public.cloudresource_upsert(text, text, text, text, boolean, boolean);
DROP FUNCTION IF EXISTS public.cloudresource_upsert_entity_json(jsonb);

UPDATE public.streetaddress SET attrs = attrs - 'gln' WHERE attrs ? 'gln';
UPDATE public.identifier
SET attrs = (attrs - 'created_date' - 'updated_date')
    || jsonb_strip_nulls(jsonb_build_object('creation_date', attrs->'created_date',
                                            'update_date', attrs->'updated_date'))
WHERE attrs ? 'created_date' OR attrs ? 'updated_date';

UPDATE public.work_item SET kind = 'StorageBucket' WHERE kind = 'CloudResource';
UPDATE public.entity SET table_name = 'public.storagebucket' WHERE table_name = 'public.cloudresource';
UPDATE public.entity_type_lu SET name = 'storagebucket' WHERE name = 'cloudresource';
ALTER INDEX IF EXISTS public.idx_cloudresource_updated_at_id_desc RENAME TO idx_storagebucket_updated_at_id_desc;
ALTER INDEX IF EXISTS public.idx_cloudresource_name RENAME TO idx_storagebucket_bucket_name;
ALTER INDEX IF EXISTS public.idx_cloudresource_provider RENAME TO idx_storagebucket_provider;
ALTER TABLE public.cloudresource RENAME COLUMN resource_exists TO bucket_exists;
ALTER TABLE public.cloudresource RENAME COLUMN name TO bucket_name;
ALTER TABLE public.cloudresource RENAME TO storagebucket;

-- what an edge comes from says which label it had
UPDATE public.edge e
SET label   = m.old_label::citext,
    content = CASE WHEN e.content ? 'label'
                   THEN jsonb_set(e.content, '{label}', to_jsonb(m.old_label)) ELSE e.content END
FROM (VALUES ('autnumrecord', 'registrant', 'registrant_contact'),
             ('ipnetrecord', 'registrant', 'registrant_contact'),
             ('fqdn', 'dmarc_reports_to', 'reports_to'),
             ('service', 'report_endpoint', 'reports_to'),
             ('identifier', 'cloud_account', 'account_id'),
             ('account', 'username_seed', 'shares_username'),
             ('fqdn', 'bucket', 'cloud_resource')) AS m(source_type, old_label, new_label),
     public.entity s
JOIN public.entity_type_lu st ON st.id = s.etype_id
WHERE e.label = m.new_label::citext AND e.from_entity_id = s.entity_id AND st.name = m.source_type::citext;
UPDATE public.edge e
SET label   = 'program_page',
    content = CASE WHEN e.content ? 'label'
                   THEN jsonb_set(e.content, '{label}', '"program_page"') ELSE e.content END
FROM public.entity s
JOIN public.account a ON s.table_name = 'public.account'::citext AND s.row_id = a.id
WHERE e.from_entity_id = s.entity_id AND e.label = 'profile_page'::citext AND a.account_type = 'bug_bounty_program';

UPDATE public.graph_change SET deletions = deletions + 1 WHERE id = 1;

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.identifier_upsert_json(_rec jsonb)
RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_unique_id       text;
    v_id_value        text;
    v_id_type         text;
    v_status          text;
    v_created_date    timestamp;
    v_updated_date    timestamp;
    v_expiration_date timestamp;
    v_attrs           jsonb;
BEGIN
    v_unique_id       := NULLIF(_rec->>'unique_id', '');
    v_id_value        := NULLIF(_rec->>'id', '');
    v_id_type         := NULLIF(_rec->>'id_type', '');
    v_status          := NULLIF(_rec->>'status', '');
    v_created_date    := NULLIF(_rec->>'creation_date', '')::timestamp;
    v_updated_date    := NULLIF(_rec->>'update_date', '')::timestamp;
    v_expiration_date := NULLIF(_rec->>'expiration_date', '')::timestamp;

    -- Build attrs from the appropriate fields.
    v_attrs := jsonb_strip_nulls(
        jsonb_build_object(
            'status',          v_status,
            'creation_date',    v_created_date,
            'update_date',    v_updated_date,
            'expiration_date', v_expiration_date
        )
    ) || '{}'::jsonb;

    RETURN public.identifier_upsert(
        v_unique_id,
        v_id_value,
        v_id_type,
        v_attrs
    );
END
$fn$;
-- +migrate StatementEnd

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.streetaddress_upsert_json(_rec jsonb)
RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_street_address  text;
    v_city            text;
    v_country         text;
    v_unit            text;
    v_building        text;
    v_province        text;
    v_locality        text;
    v_postal_code     text;
    v_street_name     text;
    v_building_number text;
    v_po_box          text;
    v_gln             integer;
    v_attrs           jsonb;
BEGIN
    v_street_address  := NULLIF(_rec->>'address', '');
    v_city            := NULLIF(_rec->>'city', '');
    v_country         := NULLIF(_rec->>'country', '');
    v_unit            := NULLIF(_rec->>'unit', '');
    v_building        := NULLIF(_rec->>'building', '');
    v_province        := NULLIF(_rec->>'province', '');
    v_locality        := NULLIF(_rec->>'locality', '');
    v_postal_code     := NULLIF(_rec->>'postal_code', '');
    v_street_name     := NULLIF(_rec->>'street_name', '');
    v_building_number := NULLIF(_rec->>'building_number', '');
    v_po_box          := NULLIF(_rec->>'po_box', '');
    v_gln             := NULLIF(_rec->>'gln', '');

    -- Build attrs from the appropriate fields.
    v_attrs := jsonb_strip_nulls(
        jsonb_build_object(
            'po_box', v_po_box,
            'gln',    v_gln
        )
    ) || '{}'::jsonb;

    RETURN public.streetaddress_upsert(
        v_street_address,
        v_city,
        v_country,
        v_unit,
        v_building,
        v_province,
        v_locality,
        v_postal_code,
        v_street_name,
        v_building_number,
        v_attrs
    );
END
$fn$;
-- +migrate StatementEnd

-- Upsert a StorageBucket AND its corresponding Entity.
-- Returns the entity_id.
-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.storagebucket_upsert_entity_json(_rec jsonb)
RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_unique_id text;
    v_row       bigint;
BEGIN
    v_unique_id := NULLIF(_rec->>'unique_id', '');

    -- 1) Upsert into storagebucket.
    v_row := public.storagebucket_upsert_json(_rec);

    -- 2) Upsert into entity via the generic helper.
    RETURN public.entity_upsert(
        _etype_name  := 'storagebucket'::citext,
        _natural_key := v_unique_id::citext,
        _table_name  := 'public.storagebucket'::citext,
        _row_id      := v_row
    );
END
$fn$;
-- +migrate StatementEnd

-- Upsert by unique_id (scalar params). Returns the row id.
-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.storagebucket_upsert(
    _unique_id   text,
    _bucket_name text,
    _provider    text DEFAULT NULL,
    _service     text DEFAULT NULL,
    _exists      boolean DEFAULT false,
    _public      boolean DEFAULT false
) RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_id bigint;
BEGIN
    IF _unique_id IS NULL OR _bucket_name IS NULL THEN
        RAISE EXCEPTION 'storagebucket_upsert requires non-NULL unique_id and bucket_name';
    END IF;

    INSERT INTO public.storagebucket (
        unique_id, bucket_name, provider, service, bucket_exists, is_public
    ) VALUES (
        _unique_id, _bucket_name, _provider, _service,
        COALESCE(_exists, false), COALESCE(_public, false)
    )
    ON CONFLICT (unique_id) DO UPDATE
    SET
        bucket_name   = EXCLUDED.bucket_name,
        provider      = COALESCE(EXCLUDED.provider, storagebucket.provider),
        service       = COALESCE(EXCLUDED.service,  storagebucket.service),
        bucket_exists = EXCLUDED.bucket_exists,
        is_public     = EXCLUDED.is_public,
        updated_at    = now()
    RETURNING id INTO v_id;

    -- the touch guard kept the row unchanged: return its id
    IF v_id IS NULL THEN
        SELECT id INTO v_id FROM public.storagebucket WHERE unique_id = _unique_id;
    END IF;

    RETURN v_id;
END
$fn$;
-- +migrate StatementEnd

-- JSONB upsert variant. Returns row id.
-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.storagebucket_upsert_json(_rec jsonb)
RETURNS bigint
LANGUAGE plpgsql
AS $fn$
BEGIN
    RETURN public.storagebucket_upsert(
        NULLIF(_rec->>'unique_id', ''),
        NULLIF(_rec->>'bucket_name', ''),
        NULLIF(_rec->>'provider', ''),
        NULLIF(_rec->>'service', ''),
        COALESCE((_rec->>'exists')::boolean, false),
        COALESCE((_rec->>'public')::boolean, false)
    );
END
$fn$;
-- +migrate StatementEnd

-- Return the full row by id
-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.storagebucket_get_by_id(_row_id bigint)
RETURNS public.storagebucket
LANGUAGE sql
STABLE
AS $fn$
    SELECT *
    FROM public.storagebucket
    WHERE id = _row_id
    LIMIT 1;
$fn$;
-- +migrate StatementEnd

-- Rows matching the provided filters and since timestamp
-- Supported keys in _filters: unique_id, bucket_name, provider, service, exists, public
-- Requires at least one supported filter to be present.
-- _limit = NULL means unlimited (0 is treated as unlimited as well)
-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.storagebucket_find_by_content(
    _filters jsonb,
    _since   timestamp without time zone DEFAULT NULL,
    _limit   integer DEFAULT NULL
) RETURNS TABLE (
    entity_id     bigint,
    id            bigint,
    created_at    timestamp without time zone,
    updated_at    timestamp without time zone,
    unique_id     text,
    bucket_name   text,
    provider      text,
    service       text,
    bucket_exists boolean,
    is_public     boolean
)
LANGUAGE plpgsql
STABLE
AS $fn$
DECLARE
    v_unique_id   text    := NULLIF(_filters->>'unique_id', '');
    v_bucket_name text    := NULLIF(_filters->>'bucket_name', '');
    v_provider    text    := NULLIF(_filters->>'provider', '');
    v_service     text    := NULLIF(_filters->>'service', '');
    v_exists      boolean := CASE WHEN _filters ? 'exists'
                                  THEN NULLIF(_filters->>'exists', '')::boolean END;
    v_public      boolean := CASE WHEN _filters ? 'public'
                                  THEN NULLIF(_filters->>'public', '')::boolean END;
    v_limit       integer := NULLIF(_limit, 0); -- treat 0 as unlimited
BEGIN
    IF v_unique_id IS NULL AND v_bucket_name IS NULL AND v_provider IS NULL
       AND v_service IS NULL AND v_exists IS NULL AND v_public IS NULL THEN
        RAISE EXCEPTION 'storagebucket_find_by_content requires at least one filter';
    END IF;

    RETURN QUERY
    SELECT
        e.entity_id,
        a.id,
        a.created_at,
        a.updated_at,
        a.unique_id,
        a.bucket_name,
        a.provider,
        a.service,
        a.bucket_exists,
        a.is_public
    FROM public.storagebucket a
    JOIN public.entity e ON e.table_name = 'public.storagebucket'::citext AND e.row_id = a.id
    WHERE
        (v_unique_id   IS NULL OR a.unique_id     = v_unique_id)
    AND (v_bucket_name IS NULL OR a.bucket_name   = v_bucket_name)
    AND (v_provider    IS NULL OR a.provider      = v_provider)
    AND (v_service     IS NULL OR a.service       = v_service)
    AND (v_exists      IS NULL OR a.bucket_exists = v_exists)
    AND (v_public      IS NULL OR a.is_public     = v_public)
    AND (_since        IS NULL OR a.updated_at   >= _since)
    ORDER BY a.updated_at DESC, a.id DESC
    LIMIT v_limit; -- LIMIT NULL is unlimited
END
$fn$;
-- +migrate StatementEnd

-- Rows updated since a given timestamp
-- _limit = NULL means unlimited (0 is treated as unlimited as well)
-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.storagebucket_updated_since(
    _since timestamp without time zone,
    _limit integer DEFAULT NULL
) RETURNS TABLE (
    entity_id     bigint,
    id            bigint,
    created_at    timestamp without time zone,
    updated_at    timestamp without time zone,
    unique_id     text,
    bucket_name   text,
    provider      text,
    service       text,
    bucket_exists boolean,
    is_public     boolean
)
LANGUAGE plpgsql
STABLE
AS $fn$
BEGIN
    RETURN QUERY
    SELECT
        e.entity_id,
        a.id,
        a.created_at,
        a.updated_at,
        a.unique_id,
        a.bucket_name,
        a.provider,
        a.service,
        a.bucket_exists,
        a.is_public
    FROM public.storagebucket a
    JOIN public.entity e ON e.table_name = 'public.storagebucket'::citext AND e.row_id = a.id
    WHERE a.updated_at >= _since
    ORDER BY a.updated_at DESC, a.id DESC
    LIMIT NULLIF(_limit, 0); -- LIMIT NULL is unlimited
END
$fn$;
-- +migrate StatementEnd
