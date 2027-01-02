-- +migrate Up

-- Certificates of one key are searched by its hash (repository.ValueFinder).
CREATE INDEX IF NOT EXISTS idx_tlscertificate_public_key_sha256
  ON tlscertificate (json_extract(attrs, '$.public_key_sha256'));

-- +migrate Down

DROP INDEX IF EXISTS idx_tlscertificate_public_key_sha256;
