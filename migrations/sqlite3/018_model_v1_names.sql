-- +migrate Up

-- ============================================================================
-- OWASP Amass: the names of Open Asset Model v1.0.0 (SQLite)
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
--   provider: the table, its indexes and triggers are renamed, and
--   bucket_name and bucket_exists become name and resource_exists.
-- * A street address no longer has a gln: an Identifier of that type holds
--   it. (An identifier's dates were already stored as created_date and
--   updated_date here.)
-- ============================================================================

-- an account whose program page is also stored as its profile: the
-- profile_page edge already says the same
DELETE FROM edge
WHERE label = 'program_page'
  AND EXISTS (SELECT 1 FROM edge d
              WHERE d.from_entity_id = edge.from_entity_id AND d.to_entity_id = edge.to_entity_id
                AND d.etype_id = edge.etype_id AND d.label = 'profile_page');
UPDATE edge
SET label = CASE label
  WHEN 'registrant' THEN 'registrant_contact'
  WHEN 'dmarc_reports_to' THEN 'reports_to'
  WHEN 'report_endpoint' THEN 'reports_to'
  WHEN 'cloud_account' THEN 'account_id'
  WHEN 'program_page' THEN 'profile_page'
  WHEN 'username_seed' THEN 'shares_username'
  WHEN 'bucket' THEN 'cloud_resource'
  END
WHERE label IN ('registrant', 'dmarc_reports_to', 'report_endpoint', 'cloud_account', 'program_page', 'username_seed', 'bucket');
-- the update trigger would mark each edge as seen now, so it is set aside
DROP TRIGGER IF EXISTS trg_edge_au;
-- the relation's label is also held in the stored relation
UPDATE edge
SET content = json_set(content, '$.label', label)
WHERE label IN ('registrant_contact', 'reports_to', 'account_id', 'profile_page', 'shares_username', 'cloud_resource')
  AND json_extract(content, '$.label') IS NOT NULL AND json_extract(content, '$.label') <> label;
-- +migrate StatementBegin
CREATE TRIGGER IF NOT EXISTS trg_edge_au
AFTER UPDATE OF content ON edge
BEGIN
  UPDATE edge SET updated_at = CURRENT_TIMESTAMP WHERE edge_id = NEW.edge_id;
END;
-- +migrate StatementEnd

DROP TRIGGER IF EXISTS trg_storagebucket_au;
DROP TRIGGER IF EXISTS trg_storagebucket_ai;
DROP INDEX IF EXISTS idx_storagebucket_provider;
DROP INDEX IF EXISTS idx_storagebucket_bucket_name;
DROP INDEX IF EXISTS idx_storagebucket_updated_at;

ALTER TABLE storagebucket RENAME TO cloudresource;
ALTER TABLE cloudresource RENAME COLUMN bucket_name TO name;
ALTER TABLE cloudresource RENAME COLUMN bucket_exists TO resource_exists;
UPDATE entity_type_lu SET name = 'cloudresource' WHERE name = 'storagebucket';
UPDATE entity SET table_name = 'cloudresource' WHERE table_name = 'storagebucket';
-- work still queued names the type it is for
UPDATE work_item SET kind = 'CloudResource' WHERE kind = 'StorageBucket';

CREATE INDEX IF NOT EXISTS idx_cloudresource_updated_at ON cloudresource (updated_at);
CREATE INDEX IF NOT EXISTS idx_cloudresource_name ON cloudresource (name);
CREATE INDEX IF NOT EXISTS idx_cloudresource_provider ON cloudresource (provider);

-- +migrate StatementBegin
CREATE TRIGGER IF NOT EXISTS trg_cloudresource_ai
AFTER INSERT ON cloudresource
BEGIN
  INSERT INTO entity(etype_id, natural_key, table_name, row_id)
  VALUES ((SELECT id FROM entity_type_lu WHERE name='cloudresource' LIMIT 1), NEW.unique_id, 'cloudresource', NEW.id)
  ON CONFLICT(etype_id, row_id) DO UPDATE SET updated_at = CURRENT_TIMESTAMP;
END;
-- +migrate StatementEnd

-- +migrate StatementBegin
CREATE TRIGGER IF NOT EXISTS trg_cloudresource_au
AFTER UPDATE ON cloudresource
BEGIN
  INSERT INTO entity(etype_id, natural_key, table_name, row_id)
  VALUES ((SELECT id FROM entity_type_lu WHERE name='cloudresource' LIMIT 1), NEW.unique_id, 'cloudresource', NEW.id)
  ON CONFLICT(etype_id, row_id) DO UPDATE SET updated_at = CURRENT_TIMESTAMP;
END;
-- +migrate StatementEnd

-- the update trigger would mark each address as seen now, so it is set aside
DROP TRIGGER IF EXISTS trg_streetaddress_au;
UPDATE streetaddress SET attrs = json_remove(attrs, '$.gln') WHERE json_extract(attrs, '$.gln') IS NOT NULL;
-- +migrate StatementBegin
CREATE TRIGGER IF NOT EXISTS trg_streetaddress_au
AFTER UPDATE ON streetaddress
BEGIN
  INSERT INTO entity(etype_id, natural_key, table_name, row_id)
  VALUES ((SELECT id FROM entity_type_lu WHERE name='streetaddress' LIMIT 1), NEW.street_address_norm, 'streetaddress', NEW.id)
  ON CONFLICT(etype_id, row_id) DO UPDATE SET updated_at = CURRENT_TIMESTAMP;
END;
-- +migrate StatementEnd

-- a reader that keeps what it read starts over: these changes leave the
-- entities' and edges' times as they were
UPDATE graph_change SET deletions = deletions + 1 WHERE id = 1;

-- +migrate Down

DROP TRIGGER IF EXISTS trg_cloudresource_au;
DROP TRIGGER IF EXISTS trg_cloudresource_ai;
DROP INDEX IF EXISTS idx_cloudresource_provider;
DROP INDEX IF EXISTS idx_cloudresource_name;
DROP INDEX IF EXISTS idx_cloudresource_updated_at;

UPDATE work_item SET kind = 'StorageBucket' WHERE kind = 'CloudResource';
UPDATE entity SET table_name = 'storagebucket' WHERE table_name = 'cloudresource';
UPDATE entity_type_lu SET name = 'storagebucket' WHERE name = 'cloudresource';
ALTER TABLE cloudresource RENAME COLUMN resource_exists TO bucket_exists;
ALTER TABLE cloudresource RENAME COLUMN name TO bucket_name;
ALTER TABLE cloudresource RENAME TO storagebucket;

CREATE INDEX IF NOT EXISTS idx_storagebucket_updated_at ON storagebucket (updated_at);
CREATE INDEX IF NOT EXISTS idx_storagebucket_bucket_name ON storagebucket (bucket_name);
CREATE INDEX IF NOT EXISTS idx_storagebucket_provider ON storagebucket (provider);

-- +migrate StatementBegin
CREATE TRIGGER IF NOT EXISTS trg_storagebucket_ai
AFTER INSERT ON storagebucket
BEGIN
  INSERT INTO entity(etype_id, natural_key, table_name, row_id)
  VALUES ((SELECT id FROM entity_type_lu WHERE name='storagebucket' LIMIT 1), NEW.unique_id, 'storagebucket', NEW.id)
  ON CONFLICT(etype_id, row_id) DO UPDATE SET updated_at = CURRENT_TIMESTAMP;
END;
-- +migrate StatementEnd

-- +migrate StatementBegin
CREATE TRIGGER IF NOT EXISTS trg_storagebucket_au
AFTER UPDATE ON storagebucket
BEGIN
  INSERT INTO entity(etype_id, natural_key, table_name, row_id)
  VALUES ((SELECT id FROM entity_type_lu WHERE name='storagebucket' LIMIT 1), NEW.unique_id, 'storagebucket', NEW.id)
  ON CONFLICT(etype_id, row_id) DO UPDATE SET updated_at = CURRENT_TIMESTAMP;
END;
-- +migrate StatementEnd

-- what an edge comes from says which label it had
UPDATE edge
SET label = CASE label
  WHEN 'registrant_contact' THEN 'registrant'
  WHEN 'account_id' THEN 'cloud_account'
  WHEN 'shares_username' THEN 'username_seed'
  WHEN 'cloud_resource' THEN 'bucket'
  WHEN 'profile_page' THEN 'program_page'
  WHEN 'reports_to' THEN CASE (SELECT table_name FROM entity WHERE entity_id = edge.from_entity_id)
    WHEN 'service' THEN 'report_endpoint' ELSE 'dmarc_reports_to' END
  END
WHERE label IN ('reports_to', 'shares_username', 'cloud_resource')
   OR (label = 'registrant_contact' AND from_entity_id IN
       (SELECT entity_id FROM entity WHERE table_name IN ('autnumrecord', 'ipnetrecord')))
   OR (label = 'account_id' AND from_entity_id IN (SELECT entity_id FROM entity WHERE table_name = 'identifier'))
   OR (label = 'profile_page' AND from_entity_id IN
       (SELECT e.entity_id FROM entity e JOIN account a ON a.id = e.row_id
        WHERE e.table_name = 'account' AND a.account_type = 'bug_bounty_program'));
DROP TRIGGER IF EXISTS trg_edge_au;
UPDATE edge
SET content = json_set(content, '$.label', label)
WHERE label IN ('registrant', 'dmarc_reports_to', 'report_endpoint', 'cloud_account', 'program_page', 'username_seed', 'bucket')
  AND json_extract(content, '$.label') IS NOT NULL AND json_extract(content, '$.label') <> label;
-- +migrate StatementBegin
CREATE TRIGGER IF NOT EXISTS trg_edge_au
AFTER UPDATE OF content ON edge
BEGIN
  UPDATE edge SET updated_at = CURRENT_TIMESTAMP WHERE edge_id = NEW.edge_id;
END;
-- +migrate StatementEnd

UPDATE graph_change SET deletions = deletions + 1 WHERE id = 1;
