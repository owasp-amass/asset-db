-- +migrate Up

-- ============================================================================
-- OWASP Amass: a tag is one row per collector
--
-- A property names who collected it (open-asset-model: the "source" field of
-- SimpleProperty, DNSRecordProperty, HTTPResponseProperty and VulnProperty).
-- The same name and value from two collectors are two tags, so what one
-- collector wrote can be told apart, and taken back, without touching what
-- another wrote. tag_source(content) is that collector ('' for a tag that
-- names none, as every tag stored before), and it joins each tag table's
-- identity index and the upserts' conflict targets.
--
-- A vulnerability's own data source (NVD, a scanner) was kept as "source";
-- it is "data_source" now, so the old key is moved first.
-- ============================================================================

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.tag_source(_content jsonb) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE
AS $fn$ SELECT COALESCE(_content->>'source', '') $fn$;
-- +migrate StatementEnd

UPDATE public.entity_tag
SET content = (content - 'source') || jsonb_build_object('data_source', content->'source')
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'vulnproperty')
  AND content ? 'source' AND NOT content ? 'data_source';
UPDATE public.edge_tag
SET content = (content - 'source') || jsonb_build_object('data_source', content->'source')
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'vulnproperty')
  AND content ? 'source' AND NOT content ? 'data_source';

DROP INDEX IF EXISTS public.entity_tag_identity_uidx;
CREATE UNIQUE INDEX entity_tag_identity_uidx ON public.entity_tag
  (entity_id, ttype_id, property_name, public.tag_value_key(property_value), public.tag_source(content));
DROP INDEX IF EXISTS public.edge_tag_identity_uidx;
CREATE UNIQUE INDEX edge_tag_identity_uidx ON public.edge_tag
  (edge_id, ttype_id, property_name, public.tag_value_key(property_value), public.tag_source(content));

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.entity_tag_upsert(
    _entity_id      bigint,
    _ttype_name     text,
    _property_name  text,
    _property_value text,
    _content        jsonb DEFAULT '{}'::jsonb
) RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_ttype_id smallint;
    v_tag_id   bigint;
    v_value    text;
BEGIN
    IF _entity_id IS NULL THEN
        RAISE EXCEPTION 'entity_tag_upsert requires non-NULL entity_id';
    END IF;
    IF _ttype_name IS NULL OR btrim(_ttype_name) = '' THEN
        RAISE EXCEPTION 'entity_tag_upsert requires non-NULL ttype_name';
    END IF;
    IF _property_name IS NULL OR _property_value IS NULL THEN
        RAISE EXCEPTION 'entity_tag_upsert requires non-NULL property_name and property_value';
    END IF;

    SELECT id INTO v_ttype_id
    FROM public.tag_type_lu
    WHERE name = lower(_ttype_name);

    IF v_ttype_id IS NULL THEN
        RAISE EXCEPTION 'tag_type_lu has no entry for name=%', _ttype_name;
    END IF;

    v_value := public.tag_stored_value(_ttype_name, _property_value);
    INSERT INTO public.entity_tag (
        entity_id, ttype_id, property_name, property_value, content
    )
    VALUES (
        _entity_id, v_ttype_id, _property_name, v_value, COALESCE(_content, '{}'::jsonb)
    )
    ON CONFLICT (entity_id, ttype_id, property_name, public.tag_value_key(property_value),
        public.tag_source(content)) DO UPDATE
    SET
        content    = CASE
                       WHEN public.entity_tag.content IS DISTINCT FROM COALESCE(EXCLUDED.content, '{}'::jsonb)
                         THEN public.entity_tag.content || EXCLUDED.content
                       ELSE public.entity_tag.content
                     END,
        updated_at = now()
    RETURNING tag_id INTO v_tag_id;

    -- the touch guard kept the row unchanged: return its id
    IF v_tag_id IS NULL THEN
        SELECT tag_id INTO v_tag_id FROM public.entity_tag
        WHERE entity_id = _entity_id AND ttype_id = v_ttype_id AND property_name = _property_name
          AND public.tag_value_key(property_value) = public.tag_value_key(v_value)
          AND public.tag_source(content) = public.tag_source(COALESCE(_content, '{}'::jsonb));
    END IF;

    RETURN v_tag_id;
END
$fn$;
-- +migrate StatementEnd

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.edge_tag_upsert(
    _edge_id        bigint,
    _ttype_name     text,
    _property_name  text,
    _property_value text,
    _content        jsonb DEFAULT '{}'::jsonb
) RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_ttype_id smallint;
    v_tag_id   bigint;
    v_value    text;
BEGIN
    IF _edge_id IS NULL THEN
        RAISE EXCEPTION 'edge_tag_upsert requires non-NULL edge_id';
    END IF;
    IF _ttype_name IS NULL OR btrim(_ttype_name) = '' THEN
        RAISE EXCEPTION 'edge_tag_upsert requires non-NULL ttype_name';
    END IF;
    IF _property_name IS NULL OR _property_value IS NULL THEN
        RAISE EXCEPTION 'edge_tag_upsert requires non-NULL property_name and property_value';
    END IF;

    SELECT id INTO v_ttype_id
    FROM public.tag_type_lu
    WHERE name = lower(_ttype_name);

    IF v_ttype_id IS NULL THEN
        RAISE EXCEPTION 'tag_type_lu has no entry for name=%', _ttype_name;
    END IF;

    v_value := public.tag_stored_value(_ttype_name, _property_value);
    INSERT INTO public.edge_tag (
        edge_id, ttype_id, property_name, property_value, content
    )
    VALUES (
        _edge_id, v_ttype_id, _property_name, v_value, COALESCE(_content, '{}'::jsonb)
    )
    ON CONFLICT (edge_id, ttype_id, property_name, public.tag_value_key(property_value),
        public.tag_source(content)) DO UPDATE
    SET
        content    = CASE
                       WHEN public.edge_tag.content IS DISTINCT FROM COALESCE(EXCLUDED.content, '{}'::jsonb)
                         THEN public.edge_tag.content || EXCLUDED.content
                       ELSE public.edge_tag.content
                     END,
        updated_at = now()
    RETURNING tag_id INTO v_tag_id;

    -- the touch guard kept the row unchanged: return its id
    IF v_tag_id IS NULL THEN
        SELECT tag_id INTO v_tag_id FROM public.edge_tag
        WHERE edge_id = _edge_id AND ttype_id = v_ttype_id AND property_name = _property_name
          AND public.tag_value_key(property_value) = public.tag_value_key(v_value)
          AND public.tag_source(content) = public.tag_source(COALESCE(_content, '{}'::jsonb));
    END IF;

    RETURN v_tag_id;
END
$fn$;
-- +migrate StatementEnd

-- +migrate Down

-- Back to one tag per name and value: of the tags differing only in their
-- collector, the oldest is kept, and the vulnerability's data source goes
-- back to "source".

DELETE FROM public.entity_tag t USING public.entity_tag o
WHERE t.entity_id = o.entity_id AND t.ttype_id = o.ttype_id AND t.property_name = o.property_name
  AND public.tag_value_key(t.property_value) = public.tag_value_key(o.property_value) AND t.tag_id > o.tag_id;
DELETE FROM public.edge_tag t USING public.edge_tag o
WHERE t.edge_id = o.edge_id AND t.ttype_id = o.ttype_id AND t.property_name = o.property_name
  AND public.tag_value_key(t.property_value) = public.tag_value_key(o.property_value) AND t.tag_id > o.tag_id;

UPDATE public.entity_tag SET content = content - 'source'
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'vulnproperty');
UPDATE public.edge_tag SET content = content - 'source'
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'vulnproperty');
UPDATE public.entity_tag
SET content = (content - 'data_source') || jsonb_build_object('source', content->'data_source')
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'vulnproperty') AND content ? 'data_source';
UPDATE public.edge_tag
SET content = (content - 'data_source') || jsonb_build_object('source', content->'data_source')
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'vulnproperty') AND content ? 'data_source';

DROP INDEX IF EXISTS public.entity_tag_identity_uidx;
CREATE UNIQUE INDEX entity_tag_identity_uidx
  ON public.entity_tag (entity_id, ttype_id, property_name, public.tag_value_key(property_value));
DROP INDEX IF EXISTS public.edge_tag_identity_uidx;
CREATE UNIQUE INDEX edge_tag_identity_uidx
  ON public.edge_tag (edge_id, ttype_id, property_name, public.tag_value_key(property_value));

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.entity_tag_upsert(
    _entity_id      bigint,
    _ttype_name     text,
    _property_name  text,
    _property_value text,
    _content        jsonb DEFAULT '{}'::jsonb
) RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_ttype_id smallint;
    v_tag_id   bigint;
    v_value    text;
BEGIN
    IF _entity_id IS NULL THEN
        RAISE EXCEPTION 'entity_tag_upsert requires non-NULL entity_id';
    END IF;
    IF _ttype_name IS NULL OR btrim(_ttype_name) = '' THEN
        RAISE EXCEPTION 'entity_tag_upsert requires non-NULL ttype_name';
    END IF;
    IF _property_name IS NULL OR _property_value IS NULL THEN
        RAISE EXCEPTION 'entity_tag_upsert requires non-NULL property_name and property_value';
    END IF;

    SELECT id INTO v_ttype_id
    FROM public.tag_type_lu
    WHERE name = lower(_ttype_name);

    IF v_ttype_id IS NULL THEN
        RAISE EXCEPTION 'tag_type_lu has no entry for name=%', _ttype_name;
    END IF;

    v_value := public.tag_stored_value(_ttype_name, _property_value);
    INSERT INTO public.entity_tag (
        entity_id, ttype_id, property_name, property_value, content
    )
    VALUES (
        _entity_id, v_ttype_id, _property_name, v_value, COALESCE(_content, '{}'::jsonb)
    )
    ON CONFLICT (entity_id, ttype_id, property_name, public.tag_value_key(property_value)) DO UPDATE
    SET
        content    = CASE
                       WHEN public.entity_tag.content IS DISTINCT FROM COALESCE(EXCLUDED.content, '{}'::jsonb)
                         THEN public.entity_tag.content || EXCLUDED.content
                       ELSE public.entity_tag.content
                     END,
        updated_at = now()
    RETURNING tag_id INTO v_tag_id;

    -- the touch guard kept the row unchanged: return its id
    IF v_tag_id IS NULL THEN
        SELECT tag_id INTO v_tag_id FROM public.entity_tag
        WHERE entity_id = _entity_id AND ttype_id = v_ttype_id AND property_name = _property_name
          AND public.tag_value_key(property_value) = public.tag_value_key(v_value);
    END IF;

    RETURN v_tag_id;
END
$fn$;
-- +migrate StatementEnd

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.edge_tag_upsert(
    _edge_id        bigint,
    _ttype_name     text,
    _property_name  text,
    _property_value text,
    _content        jsonb DEFAULT '{}'::jsonb
) RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_ttype_id smallint;
    v_tag_id   bigint;
    v_value    text;
BEGIN
    IF _edge_id IS NULL THEN
        RAISE EXCEPTION 'edge_tag_upsert requires non-NULL edge_id';
    END IF;
    IF _ttype_name IS NULL OR btrim(_ttype_name) = '' THEN
        RAISE EXCEPTION 'edge_tag_upsert requires non-NULL ttype_name';
    END IF;
    IF _property_name IS NULL OR _property_value IS NULL THEN
        RAISE EXCEPTION 'edge_tag_upsert requires non-NULL property_name and property_value';
    END IF;

    SELECT id INTO v_ttype_id
    FROM public.tag_type_lu
    WHERE name = lower(_ttype_name);

    IF v_ttype_id IS NULL THEN
        RAISE EXCEPTION 'tag_type_lu has no entry for name=%', _ttype_name;
    END IF;

    v_value := public.tag_stored_value(_ttype_name, _property_value);
    INSERT INTO public.edge_tag (
        edge_id, ttype_id, property_name, property_value, content
    )
    VALUES (
        _edge_id, v_ttype_id, _property_name, v_value, COALESCE(_content, '{}'::jsonb)
    )
    ON CONFLICT (edge_id, ttype_id, property_name, public.tag_value_key(property_value)) DO UPDATE
    SET
        content    = CASE
                       WHEN public.edge_tag.content IS DISTINCT FROM COALESCE(EXCLUDED.content, '{}'::jsonb)
                         THEN public.edge_tag.content || EXCLUDED.content
                       ELSE public.edge_tag.content
                     END,
        updated_at = now()
    RETURNING tag_id INTO v_tag_id;

    -- the touch guard kept the row unchanged: return its id
    IF v_tag_id IS NULL THEN
        SELECT tag_id INTO v_tag_id FROM public.edge_tag
        WHERE edge_id = _edge_id AND ttype_id = v_ttype_id AND property_name = _property_name
          AND public.tag_value_key(property_value) = public.tag_value_key(v_value);
    END IF;

    RETURN v_tag_id;
END
$fn$;
-- +migrate StatementEnd

DROP FUNCTION IF EXISTS public.tag_source(jsonb);
