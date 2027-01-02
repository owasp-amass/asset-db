-- +migrate Up

-- ============================================================================
-- OWASP Amass: keep a certificate's public key hash and size (PostgreSQL)
--
-- tlscertificate_upsert_json names each attribute it keeps, and it did not
-- name public_key_sha256 and public_key_bits, so both were dropped without an
-- error: certificates of one key could not be found by it, and a key too
-- small could not be told. A certificate already stored gets them the next
-- time it is seen.
-- ============================================================================

-- +migrate StatementBegin
DO $do$
DECLARE
    was text := pg_get_functiondef('public.tlscertificate_upsert_json(jsonb)'::regprocedure);
    def text;
BEGIN
    def := regexp_replace(was, $re$('authority_key_id',\s+v_authority_key_id)(\s*\))$re$,
        $to$\1,
            'public_key_sha256',       NULLIF(_rec->>'public_key_sha256', ''),
            'public_key_bits',         NULLIF((_rec->>'public_key_bits')::integer, 0)\2$to$);
    IF def = was THEN
        RAISE EXCEPTION 'tlscertificate_upsert_json does not keep authority_key_id';
    END IF;
    EXECUTE def;
END
$do$;
-- +migrate StatementEnd

-- certificates of one key are searched by its hash (repository.ValueFinder)
CREATE INDEX IF NOT EXISTS idx_tlscertificate_public_key_sha256
  ON public.tlscertificate ((attrs->>'public_key_sha256'));

-- +migrate Down

DROP INDEX IF EXISTS public.idx_tlscertificate_public_key_sha256;

-- +migrate StatementBegin
DO $do$
BEGIN
    EXECUTE regexp_replace(pg_get_functiondef('public.tlscertificate_upsert_json(jsonb)'::regprocedure),
        $re$,\s+'public_key_sha256',[^\n]*\n[^\n]*'public_key_bits',[^\n]*$re$, '');
END
$do$;
-- +migrate StatementEnd
