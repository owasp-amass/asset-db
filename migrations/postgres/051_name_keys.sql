-- +migrate Up

-- ============================================================================
-- OWASP Amass: an organization's name is one Identifier in any case
--
-- The unique ID of an org_name or legal_name Identifier ignores case, and its
-- value keeps the name as it was written, so one unique ID can come with
-- another value: "Acme Corp" after "ACME CORP". The value is then replaced;
-- it broke the unique ID's constraint before, and the write was refused.
-- (Go code gives the names already stored their key, and makes one of those
-- that differ in case only, when the database is opened: internal/namekey.)
-- ============================================================================

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.identifier_upsert(
    _unique_id text,
    _id_value  text,
    _id_type   text DEFAULT NULL,
    _attrs     jsonb DEFAULT '{}'::jsonb
) RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_id     bigint;
    v_stored text;
BEGIN
    IF _unique_id IS NULL OR _id_value IS NULL OR _id_type IS NULL THEN
        RAISE EXCEPTION 'identifier_upsert requires non-NULL unique_id, id_value, and id_type';
    END IF;

    -- stored under this ID with another value: a name in another case
    SELECT id, id_value INTO v_id, v_stored FROM public.identifier WHERE unique_id = _unique_id;
    IF v_id IS NOT NULL AND v_stored <> _id_value THEN
        UPDATE public.identifier
        SET
            id_value   = _id_value,
            attrs      = attrs || COALESCE(_attrs, '{}'::jsonb),
            updated_at = now()
        WHERE id = v_id;
        RETURN v_id;
    END IF;

    INSERT INTO public.identifier (
        unique_id, id_value, id_type, attrs
    ) VALUES (
        _unique_id, _id_value, _id_type, _attrs
    )
    ON CONFLICT (id_value, id_type) DO UPDATE
    SET
        unique_id  = EXCLUDED.unique_id,
        attrs      = identifier.attrs || COALESCE(EXCLUDED.attrs, '{}'::jsonb),
        updated_at = now()
    RETURNING id INTO v_id;

    -- the touch guard kept the row unchanged: return its id
    IF v_id IS NULL THEN
        SELECT id INTO v_id FROM public.identifier WHERE id_value = _id_value AND id_type = _id_type;
    END IF;

    RETURN v_id;
END
$fn$;
-- +migrate StatementEnd

-- +migrate Down

-- +migrate StatementBegin
CREATE OR REPLACE FUNCTION public.identifier_upsert(
    _unique_id text,
    _id_value  text,
    _id_type   text DEFAULT NULL,
    _attrs     jsonb DEFAULT '{}'::jsonb
) RETURNS bigint
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_id bigint;
BEGIN
    IF _unique_id IS NULL OR _id_value IS NULL OR _id_type IS NULL THEN
        RAISE EXCEPTION 'identifier_upsert requires non-NULL unique_id, id_value, and id_type';
    END IF;

    INSERT INTO public.identifier (
        unique_id, id_value, id_type, attrs
    ) VALUES (
        _unique_id, _id_value, _id_type, _attrs
    )
    ON CONFLICT (id_value, id_type) DO UPDATE
    SET
        unique_id  = EXCLUDED.unique_id,
        attrs      = identifier.attrs || COALESCE(EXCLUDED.attrs, '{}'::jsonb),
        updated_at = now()
    RETURNING id INTO v_id;

    -- the touch guard kept the row unchanged: return its id
    IF v_id IS NULL THEN
        SELECT id INTO v_id FROM public.identifier WHERE id_value = _id_value AND id_type = _id_type;
    END IF;

    RETURN v_id;
END
$fn$;
-- +migrate StatementEnd
