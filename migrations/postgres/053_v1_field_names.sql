-- +migrate Up

-- ============================================================================
-- OWASP Amass: one name for one thing in Open Asset Model v1.0.0 (PostgreSQL)
--
-- Nothing is collected again: every asset, relation and property keeps its
-- ID, its times and its data.
--
-- * A data source is data_source in every property: who collected it (stored
--   as source), and the source itself of a SourceProperty (stored as name).
--   The database, feed or tool that reported a vulnerability, stored as
--   data_source, is reported_by. tag_source(content), part of a property's
--   identity, reads the new name.
-- * A field does not repeat its type's name: account_type, id_type,
--   product_type and service_type are type, product_name is name,
--   account_number is number and transfer_method is method.
-- * A person's first_name is given_name, beside family_name.
-- * A phone's ext and country_abbrev are extension and country, and a
--   certificate's ext_key_usage is extended_key_usage.
-- * An HTTP response's status is status_code, and a port relation's
--   port_number is port.
-- ============================================================================

DROP INDEX IF EXISTS public.entity_tag_identity_uidx;
DROP INDEX IF EXISTS public.edge_tag_identity_uidx;

UPDATE public.entity_tag
SET content = (content - 'source' - 'data_source')
    || jsonb_build_object('reported_by', COALESCE(content->'data_source', '""'::jsonb))
    || CASE WHEN content ? 'source' THEN jsonb_build_object('data_source', content->'source') ELSE '{}'::jsonb END
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'vulnproperty');
UPDATE public.entity_tag
SET content = (content - 'source') || jsonb_build_object('data_source', content->'source')
WHERE ttype_id IN (SELECT id FROM public.tag_type_lu
    WHERE name IN ('simpleproperty', 'dnsrecordproperty', 'httpresponseproperty'))
  AND content ? 'source';
UPDATE public.entity_tag
SET content = (content - 'name') || jsonb_build_object('data_source', content->'name')
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'sourceproperty')
  AND content ? 'name';
UPDATE public.edge_tag
SET content = (content - 'source' - 'data_source')
    || jsonb_build_object('reported_by', COALESCE(content->'data_source', '""'::jsonb))
    || CASE WHEN content ? 'source' THEN jsonb_build_object('data_source', content->'source') ELSE '{}'::jsonb END
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'vulnproperty');
UPDATE public.edge_tag
SET content = (content - 'source') || jsonb_build_object('data_source', content->'source')
WHERE ttype_id IN (SELECT id FROM public.tag_type_lu
    WHERE name IN ('simpleproperty', 'dnsrecordproperty', 'httpresponseproperty'))
  AND content ? 'source';
UPDATE public.edge_tag
SET content = (content - 'name') || jsonb_build_object('data_source', content->'name')
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'sourceproperty')
  AND content ? 'name';

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.tag_source(_content jsonb) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE
AS $fn$ SELECT COALESCE(_content->>'data_source', '') $fn$;
-- +migrate StatementEnd

CREATE UNIQUE INDEX entity_tag_identity_uidx ON public.entity_tag
  (entity_id, ttype_id, property_name, public.tag_value_key(property_value), public.tag_source(content));
CREATE UNIQUE INDEX edge_tag_identity_uidx ON public.edge_tag
  (edge_id, ttype_id, property_name, public.tag_value_key(property_value), public.tag_source(content));

UPDATE public.entity_tag
SET content = (content - 'status') || jsonb_build_object('status_code', content->'status')
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'httpresponseproperty') AND content ? 'status';
UPDATE public.edge_tag
SET content = (content - 'status') || jsonb_build_object('status_code', content->'status')
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'httpresponseproperty') AND content ? 'status';
UPDATE public.edge
SET content = (content - 'port_number') || jsonb_build_object('port', content->'port_number')
WHERE etype_id = (SELECT id FROM public.edge_type_lu WHERE name = 'portrelation') AND content ? 'port_number';

UPDATE public.fundstransfer SET attrs = (attrs - 'transfer_method') || jsonb_build_object('method', attrs->'transfer_method')
WHERE attrs ? 'transfer_method';
UPDATE public.phone SET attrs = (attrs - 'ext') || jsonb_build_object('extension', attrs->'ext')
WHERE attrs ? 'ext';
UPDATE public.phone SET attrs = (attrs - 'country_abbrev') || jsonb_build_object('country', attrs->'country_abbrev')
WHERE attrs ? 'country_abbrev';
UPDATE public.tlscertificate SET attrs = (attrs - 'ext_key_usage') || jsonb_build_object('extended_key_usage', attrs->'ext_key_usage')
WHERE attrs ? 'ext_key_usage';

-- the functions that store and find an asset read its fields by name from the
-- record they are given: each is defined again as it is, with the new names
-- +migrate StatementBegin
DO $do$
DECLARE
    f   record;
    def text;
BEGIN
    FOR f IN SELECT p.oid, m.func, m.was, m.now
        FROM (VALUES
            ('account_upsert_json', 'account_type', 'type'),
            ('account_upsert_json', 'account_number', 'number'),
            ('account_find_by_content', 'account_type', 'type'),
            ('account_find_by_content', 'account_number', 'number'),
            ('fundstransfer_upsert_json', 'transfer_method', 'method'),
            ('identifier_upsert_json', 'id_type', 'type'),
            ('identifier_find_by_content', 'id_type', 'type'),
            ('person_upsert_json', 'first_name', 'given_name'),
            ('person_find_by_content', 'first_name', 'given_name'),
            ('phone_upsert_json', 'ext', 'extension'),
            ('phone_upsert_json', 'country_abbrev', 'country'),
            ('product_upsert_json', 'product_name', 'name'),
            ('product_upsert_json', 'product_type', 'type'),
            ('product_find_by_content', 'product_name', 'name'),
            ('product_find_by_content', 'product_type', 'type'),
            ('service_upsert_json', 'service_type', 'type'),
            ('service_find_by_content', 'service_type', 'type'),
            ('tlscertificate_upsert_json', 'ext_key_usage', 'extended_key_usage')
        ) AS m(func, was, now)
        LEFT JOIN pg_proc p ON p.proname = m.func AND p.pronamespace = 'public'::regnamespace
    LOOP
        def := pg_get_functiondef(f.oid);
        IF def IS NULL OR position(quote_literal(f.was) IN def) = 0 THEN
            RAISE EXCEPTION 'function % does not read %', f.func, f.was;
        END IF;
        EXECUTE replace(def, quote_literal(f.was), quote_literal(f.now));
    END LOOP;
END
$do$;
-- +migrate StatementEnd

-- a reader that keeps what it read starts over: the times are as they were
UPDATE public.graph_change SET deletions = deletions + 1 WHERE id = 1;

-- +migrate Down

DROP INDEX IF EXISTS public.entity_tag_identity_uidx;
DROP INDEX IF EXISTS public.edge_tag_identity_uidx;

UPDATE public.entity_tag
SET content = (content - 'reported_by' - 'data_source')
    || jsonb_build_object('data_source', COALESCE(content->'reported_by', '""'::jsonb))
    || CASE WHEN content ? 'data_source' THEN jsonb_build_object('source', content->'data_source')
       ELSE '{}'::jsonb END
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'vulnproperty');
UPDATE public.entity_tag
SET content = (content - 'data_source') || jsonb_build_object('source', content->'data_source')
WHERE ttype_id IN (SELECT id FROM public.tag_type_lu
    WHERE name IN ('simpleproperty', 'dnsrecordproperty', 'httpresponseproperty'))
  AND content ? 'data_source';
UPDATE public.entity_tag
SET content = (content - 'data_source') || jsonb_build_object('name', content->'data_source')
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'sourceproperty')
  AND content ? 'data_source';
UPDATE public.edge_tag
SET content = (content - 'reported_by' - 'data_source')
    || jsonb_build_object('data_source', COALESCE(content->'reported_by', '""'::jsonb))
    || CASE WHEN content ? 'data_source' THEN jsonb_build_object('source', content->'data_source')
       ELSE '{}'::jsonb END
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'vulnproperty');
UPDATE public.edge_tag
SET content = (content - 'data_source') || jsonb_build_object('source', content->'data_source')
WHERE ttype_id IN (SELECT id FROM public.tag_type_lu
    WHERE name IN ('simpleproperty', 'dnsrecordproperty', 'httpresponseproperty'))
  AND content ? 'data_source';
UPDATE public.edge_tag
SET content = (content - 'data_source') || jsonb_build_object('name', content->'data_source')
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'sourceproperty')
  AND content ? 'data_source';

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.tag_source(_content jsonb) RETURNS text
LANGUAGE sql IMMUTABLE PARALLEL SAFE
AS $fn$ SELECT COALESCE(_content->>'source', '') $fn$;
-- +migrate StatementEnd

CREATE UNIQUE INDEX entity_tag_identity_uidx ON public.entity_tag
  (entity_id, ttype_id, property_name, public.tag_value_key(property_value), public.tag_source(content));
CREATE UNIQUE INDEX edge_tag_identity_uidx ON public.edge_tag
  (edge_id, ttype_id, property_name, public.tag_value_key(property_value), public.tag_source(content));

UPDATE public.entity_tag
SET content = (content - 'status_code') || jsonb_build_object('status', content->'status_code')
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'httpresponseproperty') AND content ? 'status_code';
UPDATE public.edge_tag
SET content = (content - 'status_code') || jsonb_build_object('status', content->'status_code')
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'httpresponseproperty') AND content ? 'status_code';
UPDATE public.edge
SET content = (content - 'port') || jsonb_build_object('port_number', content->'port')
WHERE etype_id = (SELECT id FROM public.edge_type_lu WHERE name = 'portrelation') AND content ? 'port';

UPDATE public.fundstransfer SET attrs = (attrs - 'method') || jsonb_build_object('transfer_method', attrs->'method')
WHERE attrs ? 'method';
UPDATE public.phone SET attrs = (attrs - 'extension') || jsonb_build_object('ext', attrs->'extension')
WHERE attrs ? 'extension';
UPDATE public.phone SET attrs = (attrs - 'country') || jsonb_build_object('country_abbrev', attrs->'country')
WHERE attrs ? 'country';
UPDATE public.tlscertificate SET attrs = (attrs - 'extended_key_usage') || jsonb_build_object('ext_key_usage', attrs->'extended_key_usage')
WHERE attrs ? 'extended_key_usage';

-- the functions that store and find an asset read its fields by name from the
-- record they are given: each is defined again as it is, with the new names
-- +migrate StatementBegin
DO $do$
DECLARE
    f   record;
    def text;
BEGIN
    FOR f IN SELECT p.oid, m.func, m.was, m.now
        FROM (VALUES
            ('account_upsert_json', 'type', 'account_type'),
            ('account_upsert_json', 'number', 'account_number'),
            ('account_find_by_content', 'type', 'account_type'),
            ('account_find_by_content', 'number', 'account_number'),
            ('fundstransfer_upsert_json', 'method', 'transfer_method'),
            ('identifier_upsert_json', 'type', 'id_type'),
            ('identifier_find_by_content', 'type', 'id_type'),
            ('person_upsert_json', 'given_name', 'first_name'),
            ('person_find_by_content', 'given_name', 'first_name'),
            ('phone_upsert_json', 'extension', 'ext'),
            ('phone_upsert_json', 'country', 'country_abbrev'),
            ('product_upsert_json', 'name', 'product_name'),
            ('product_upsert_json', 'type', 'product_type'),
            ('product_find_by_content', 'name', 'product_name'),
            ('product_find_by_content', 'type', 'product_type'),
            ('service_upsert_json', 'type', 'service_type'),
            ('service_find_by_content', 'type', 'service_type'),
            ('tlscertificate_upsert_json', 'extended_key_usage', 'ext_key_usage')
        ) AS m(func, was, now)
        LEFT JOIN pg_proc p ON p.proname = m.func AND p.pronamespace = 'public'::regnamespace
    LOOP
        def := pg_get_functiondef(f.oid);
        IF def IS NULL OR position(quote_literal(f.was) IN def) = 0 THEN
            RAISE EXCEPTION 'function % does not read %', f.func, f.was;
        END IF;
        EXECUTE replace(def, quote_literal(f.was), quote_literal(f.now));
    END LOOP;
END
$do$;
-- +migrate StatementEnd

UPDATE public.graph_change SET deletions = deletions + 1 WHERE id = 1;
