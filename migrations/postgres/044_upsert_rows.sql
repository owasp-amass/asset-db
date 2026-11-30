-- +migrate Up

-- ============================================================================
-- OWASP Amass: upserts that return the stored row
--
-- edge_upsert, entity_tag_upsert and edge_tag_upsert return only an ID, so
-- every create read the row back on another connection: two round trips for
-- each write. These return the row the upsert left, in the columns the reads
-- by ID give, on the write connection. edge_upsert_with_tag writes an edge
-- and one of its tags (an edge and its source) in one statement.
-- ============================================================================

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.edge_upsert_row(
    _etype_name     text,
    _label          text,
    _from_entity_id bigint,
    _to_entity_id   bigint,
    _content        jsonb DEFAULT '{}'::jsonb
) RETURNS TABLE (
    o_edge_id    bigint,
    o_created_at timestamp without time zone,
    o_updated_at timestamp without time zone,
    o_etype_name text,
    o_from_id    bigint,
    o_to_id      bigint,
    o_content    jsonb
)
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_edge_id bigint;
BEGIN
    v_edge_id := public.edge_upsert(_etype_name, _label, _from_entity_id, _to_entity_id, _content);
    RETURN QUERY
    SELECT e.edge_id, e.created_at, e.updated_at, t.name::text, e.from_entity_id, e.to_entity_id, e.content
    FROM public.edge e
    JOIN public.edge_type_lu t ON t.id = e.etype_id
    WHERE e.edge_id = v_edge_id;
END
$fn$;
-- +migrate StatementEnd

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.entity_tag_upsert_row(
    _entity_id      bigint,
    _ttype_name     text,
    _property_name  text,
    _property_value text,
    _content        jsonb DEFAULT '{}'::jsonb
) RETURNS TABLE (
    o_tag_id     bigint,
    o_entity_id  bigint,
    o_created_at timestamp without time zone,
    o_updated_at timestamp without time zone,
    o_ttype_name text,
    o_content    jsonb
)
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_tag_id bigint;
BEGIN
    v_tag_id := public.entity_tag_upsert(_entity_id, _ttype_name, _property_name, _property_value, _content);
    RETURN QUERY
    SELECT et.tag_id, et.entity_id, et.created_at, et.updated_at, tt.name::text, et.content
    FROM public.entity_tag et
    JOIN public.tag_type_lu tt ON tt.id = et.ttype_id
    WHERE et.tag_id = v_tag_id;
END
$fn$;
-- +migrate StatementEnd

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.edge_tag_upsert_row(
    _edge_id        bigint,
    _ttype_name     text,
    _property_name  text,
    _property_value text,
    _content        jsonb DEFAULT '{}'::jsonb
) RETURNS TABLE (
    o_tag_id     bigint,
    o_edge_id    bigint,
    o_created_at timestamp without time zone,
    o_updated_at timestamp without time zone,
    o_ttype_name text,
    o_content    jsonb
)
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_tag_id bigint;
BEGIN
    v_tag_id := public.edge_tag_upsert(_edge_id, _ttype_name, _property_name, _property_value, _content);
    RETURN QUERY
    SELECT et.tag_id, et.edge_id, et.created_at, et.updated_at, tt.name::text, et.content
    FROM public.edge_tag et
    JOIN public.tag_type_lu tt ON tt.id = et.ttype_id
    WHERE et.tag_id = v_tag_id;
END
$fn$;
-- +migrate StatementEnd

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.edge_upsert_with_tag(
    _etype_name     text,
    _label          text,
    _from_entity_id bigint,
    _to_entity_id   bigint,
    _content        jsonb,
    _ttype_name     text,
    _property_name  text,
    _property_value text,
    _tag_content    jsonb
) RETURNS TABLE (
    o_edge_id        bigint,
    o_created_at     timestamp without time zone,
    o_updated_at     timestamp without time zone,
    o_etype_name     text,
    o_from_id        bigint,
    o_to_id          bigint,
    o_content        jsonb,
    o_tag_id         bigint,
    o_tag_created_at timestamp without time zone,
    o_tag_updated_at timestamp without time zone,
    o_ttype_name     text,
    o_tag_content    jsonb
)
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_edge_id bigint;
    v_tag_id  bigint;
BEGIN
    v_edge_id := public.edge_upsert(_etype_name, _label, _from_entity_id, _to_entity_id, _content);
    v_tag_id := public.edge_tag_upsert(v_edge_id, _ttype_name, _property_name, _property_value, _tag_content);
    RETURN QUERY
    SELECT e.edge_id, e.created_at, e.updated_at, t.name::text, e.from_entity_id, e.to_entity_id, e.content,
           et.tag_id, et.created_at, et.updated_at, tt.name::text, et.content
    FROM public.edge e
    JOIN public.edge_type_lu t ON t.id = e.etype_id
    JOIN public.edge_tag et ON et.tag_id = v_tag_id
    JOIN public.tag_type_lu tt ON tt.id = et.ttype_id
    WHERE e.edge_id = v_edge_id;
END
$fn$;
-- +migrate StatementEnd

-- +migrate Down

DROP FUNCTION IF EXISTS public.edge_upsert_with_tag(text, text, bigint, bigint, jsonb, text, text, text, jsonb);
DROP FUNCTION IF EXISTS public.edge_tag_upsert_row(bigint, text, text, text, jsonb);
DROP FUNCTION IF EXISTS public.entity_tag_upsert_row(bigint, text, text, text, jsonb);
DROP FUNCTION IF EXISTS public.edge_upsert_row(text, text, bigint, bigint, jsonb);
