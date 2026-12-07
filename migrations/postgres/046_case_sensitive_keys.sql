-- +migrate Up

-- ============================================================================
-- OWASP Amass: an entity's natural key keeps the case of its asset's key
--
-- Each asset table is unique on its own key, and only the FQDN and domain
-- record keys are case-insensitive (citext); every other key is text and
-- unique with its case: an identifier, an account, a contact record's URL,
-- an organization's or a person's unique ID, a handle. The entity's natural
-- key was lowercased and unique without case (043 kept the case of URLs and
-- files only), so two assets whose keys differ only in case (the page
-- titles "OWASP Top Ten" and "OWASP Top ten", or the organization name claims
-- "Acme Corp" and "ACME CORP") were two rows of their table, and the second
-- one's entity broke the natural-key index: it was never stored. The natural
-- key of an FQDN or a domain record stays lowercased and unique without case;
-- every other one keeps its case and is unique with it, as in SQLite.
--
-- The natural keys already stored were lowercased: each is set again from
-- its asset's own key before the index is rebuilt, so an asset stored later
-- whose key differs only in case is not refused by an older entity's
-- lowercased key.
-- ============================================================================

DROP INDEX IF EXISTS public.entity_etype_natural_key_uniq;

UPDATE public.entity e SET natural_key = t.unique_id::citext FROM public.account t
WHERE e.table_name = 'public.account'::citext AND e.row_id = t.id AND e.natural_key::text <> t.unique_id;
UPDATE public.entity e SET natural_key = t.handle::citext FROM public.autnumrecord t
WHERE e.table_name = 'public.autnumrecord'::citext AND e.row_id = t.id AND e.natural_key::text <> t.handle;
UPDATE public.entity e SET natural_key = t.discovered_at::citext FROM public.contactrecord t
WHERE e.table_name = 'public.contactrecord'::citext AND e.row_id = t.id AND e.natural_key::text <> t.discovered_at;
UPDATE public.entity e SET natural_key = t.unique_id::citext FROM public.fundstransfer t
WHERE e.table_name = 'public.fundstransfer'::citext AND e.row_id = t.id AND e.natural_key::text <> t.unique_id;
UPDATE public.entity e SET natural_key = t.unique_id::citext FROM public.geolocation t
WHERE e.table_name = 'public.geolocation'::citext AND e.row_id = t.id AND e.natural_key::text <> t.unique_id;
UPDATE public.entity e SET natural_key = t.unique_id::citext FROM public.identifier t
WHERE e.table_name = 'public.identifier'::citext AND e.row_id = t.id AND e.natural_key::text <> t.unique_id;
UPDATE public.entity e SET natural_key = t.handle::citext FROM public.ipnetrecord t
WHERE e.table_name = 'public.ipnetrecord'::citext AND e.row_id = t.id AND e.natural_key::text <> t.handle;
UPDATE public.entity e SET natural_key = t.unique_id::citext FROM public.organization t
WHERE e.table_name = 'public.organization'::citext AND e.row_id = t.id AND e.natural_key::text <> t.unique_id;
UPDATE public.entity e SET natural_key = t.unique_id::citext FROM public.person t
WHERE e.table_name = 'public.person'::citext AND e.row_id = t.id AND e.natural_key::text <> t.unique_id;
UPDATE public.entity e SET natural_key = t.unique_id::citext FROM public.product t
WHERE e.table_name = 'public.product'::citext AND e.row_id = t.id AND e.natural_key::text <> t.unique_id;
UPDATE public.entity e SET natural_key = t.release_name::citext FROM public.productrelease t
WHERE e.table_name = 'public.productrelease'::citext AND e.row_id = t.id AND e.natural_key::text <> t.release_name;
UPDATE public.entity e SET natural_key = t.unique_id::citext FROM public.service t
WHERE e.table_name = 'public.service'::citext AND e.row_id = t.id AND e.natural_key::text <> t.unique_id;
UPDATE public.entity e SET natural_key = t.unique_id::citext FROM public.storagebucket t
WHERE e.table_name = 'public.storagebucket'::citext AND e.row_id = t.id AND e.natural_key::text <> t.unique_id;
UPDATE public.entity e SET natural_key = t.street_address::citext FROM public.streetaddress t
WHERE e.table_name = 'public.streetaddress'::citext AND e.row_id = t.id AND e.natural_key::text <> t.street_address;
UPDATE public.entity e SET natural_key = t.cert_key::citext FROM public.tlscertificate t
WHERE e.table_name = 'public.tlscertificate'::citext AND e.row_id = t.id AND e.natural_key::text <> t.cert_key;

CREATE UNIQUE INDEX IF NOT EXISTS entity_etype_natural_key_uniq ON public.entity (etype_id,
  (CASE WHEN table_name::text IN ('public.fqdn', 'public.domainrecord') THEN lower(natural_key::text)
        ELSE natural_key::text END));

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.entity_upsert(
    _etype_name  citext,
    _natural_key citext,
    _table_name  citext,
    _row_id      bigint
) RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_etype_id  smallint;
    v_entity_id bigint;
    v_table     citext;
BEGIN
    IF _etype_name IS NULL OR _natural_key IS NULL OR _table_name IS NULL OR _row_id IS NULL THEN
        RAISE EXCEPTION 'entity_upsert requires non-NULL etype_name, natural_key, table_name, row_id';
    END IF;

    SELECT id INTO v_etype_id
    FROM public.entity_type_lu
    WHERE name = _etype_name::text;

    IF v_etype_id IS NULL THEN
        RAISE EXCEPTION 'entity_type_lu has no entry for name=%', _etype_name;
    END IF;

    v_table := lower(_table_name)::citext;
    INSERT INTO public.entity (
        etype_id, natural_key, table_name, row_id
    )
    VALUES (
        v_etype_id,
        CASE WHEN v_table::text IN ('public.fqdn', 'public.domainrecord') THEN lower(_natural_key)::citext
             ELSE _natural_key END,
        v_table, _row_id
    )
    ON CONFLICT (etype_id, row_id) DO UPDATE
    SET
        natural_key = EXCLUDED.natural_key,
        updated_at  = now()
    RETURNING entity_id INTO v_entity_id;

    -- the touch guard kept the row unchanged: return its id
    IF v_entity_id IS NULL THEN
        SELECT entity_id INTO v_entity_id FROM public.entity WHERE row_id = _row_id AND etype_id = v_etype_id;
    END IF;

    RETURN v_entity_id;
END
$fn$;
-- +migrate StatementEnd

-- +migrate Down

-- The natural keys go back to the 043 rule: lowercased except a URL's and a
-- file's. Assets whose keys differ only in case, stored since, make the
-- index fail to build: remove one of each pair first.

DROP INDEX IF EXISTS public.entity_etype_natural_key_uniq;

UPDATE public.entity SET natural_key = lower(natural_key::text)::citext
WHERE table_name::text NOT IN ('public.url', 'public.file') AND natural_key::text <> lower(natural_key::text);

CREATE UNIQUE INDEX IF NOT EXISTS entity_etype_natural_key_uniq ON public.entity (etype_id,
  (CASE WHEN table_name::text IN ('public.url', 'public.file') THEN natural_key::text
        ELSE lower(natural_key::text) END));

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.entity_upsert(
    _etype_name  citext,
    _natural_key citext,
    _table_name  citext,
    _row_id      bigint
) RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_etype_id  smallint;
    v_entity_id bigint;
    v_table     citext;
BEGIN
    IF _etype_name IS NULL OR _natural_key IS NULL OR _table_name IS NULL OR _row_id IS NULL THEN
        RAISE EXCEPTION 'entity_upsert requires non-NULL etype_name, natural_key, table_name, row_id';
    END IF;

    SELECT id INTO v_etype_id
    FROM public.entity_type_lu
    WHERE name = _etype_name::text;

    IF v_etype_id IS NULL THEN
        RAISE EXCEPTION 'entity_type_lu has no entry for name=%', _etype_name;
    END IF;

    v_table := lower(_table_name)::citext;
    INSERT INTO public.entity (
        etype_id, natural_key, table_name, row_id
    )
    VALUES (
        v_etype_id,
        CASE WHEN v_table::text IN ('public.url', 'public.file') THEN _natural_key
             ELSE lower(_natural_key)::citext END,
        v_table, _row_id
    )
    ON CONFLICT (etype_id, row_id) DO UPDATE
    SET
        natural_key = EXCLUDED.natural_key,
        updated_at  = now()
    RETURNING entity_id INTO v_entity_id;

    -- the touch guard kept the row unchanged: return its id
    IF v_entity_id IS NULL THEN
        SELECT entity_id INTO v_entity_id FROM public.entity WHERE row_id = _row_id AND etype_id = v_etype_id;
    END IF;

    RETURN v_entity_id;
END
$fn$;
-- +migrate StatementEnd
