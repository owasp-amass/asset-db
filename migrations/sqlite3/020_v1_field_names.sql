-- +migrate Up

-- ============================================================================
-- OWASP Amass: one name for one thing in Open Asset Model v1.0.0 (SQLite)
--
-- Nothing is collected again: every asset, relation and property keeps its
-- ID, its times and its data.
--
-- * A data source is data_source in every property: who collected it (stored
--   as source), and the source itself of a SourceProperty (stored as name).
--   The database, feed or tool that reported a vulnerability, stored as
--   data_source, is reported_by. tag_source, part of a property's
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

DROP INDEX IF EXISTS entity_tag_identity_uidx;
DROP INDEX IF EXISTS edge_tag_identity_uidx;

UPDATE entity_tag SET content = json_remove(json_set(content, '$.reported_by',
    coalesce(json_extract(content, '$.data_source'), ''), '$.data_source', json_extract(content, '$.source')), '$.source')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty') AND json_type(content, '$.source') IS NOT NULL;
UPDATE entity_tag SET content = json_remove(json_set(content, '$.reported_by',
    coalesce(json_extract(content, '$.data_source'), '')), '$.data_source')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty') AND json_type(content, '$.reported_by') IS NULL;
UPDATE entity_tag SET content = json_remove(json_set(content, '$.data_source', json_extract(content, '$.source')), '$.source')
WHERE ttype_id IN (SELECT id FROM tag_type_lu
    WHERE name IN ('simpleproperty', 'dnsrecordproperty', 'httpresponseproperty'))
  AND json_type(content, '$.source') IS NOT NULL;
UPDATE entity_tag SET content = json_remove(json_set(content, '$.data_source', json_extract(content, '$.name')), '$.name')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'sourceproperty') AND json_type(content, '$.name') IS NOT NULL;
UPDATE edge_tag SET content = json_remove(json_set(content, '$.reported_by',
    coalesce(json_extract(content, '$.data_source'), ''), '$.data_source', json_extract(content, '$.source')), '$.source')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty') AND json_type(content, '$.source') IS NOT NULL;
UPDATE edge_tag SET content = json_remove(json_set(content, '$.reported_by',
    coalesce(json_extract(content, '$.data_source'), '')), '$.data_source')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty') AND json_type(content, '$.reported_by') IS NULL;
UPDATE edge_tag SET content = json_remove(json_set(content, '$.data_source', json_extract(content, '$.source')), '$.source')
WHERE ttype_id IN (SELECT id FROM tag_type_lu
    WHERE name IN ('simpleproperty', 'dnsrecordproperty', 'httpresponseproperty'))
  AND json_type(content, '$.source') IS NOT NULL;
UPDATE edge_tag SET content = json_remove(json_set(content, '$.data_source', json_extract(content, '$.name')), '$.name')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'sourceproperty') AND json_type(content, '$.name') IS NOT NULL;

ALTER TABLE entity_tag DROP COLUMN tag_source;
ALTER TABLE entity_tag ADD COLUMN tag_source TEXT GENERATED ALWAYS AS
  (CAST(coalesce(json_extract(content, '$.data_source'), '') AS TEXT)) VIRTUAL;
ALTER TABLE edge_tag DROP COLUMN tag_source;
ALTER TABLE edge_tag ADD COLUMN tag_source TEXT GENERATED ALWAYS AS
  (CAST(coalesce(json_extract(content, '$.data_source'), '') AS TEXT)) VIRTUAL;
CREATE UNIQUE INDEX entity_tag_identity_uidx
  ON entity_tag (entity_id, ttype_id, property_name, property_value, tag_source);
CREATE UNIQUE INDEX edge_tag_identity_uidx
  ON edge_tag (edge_id, ttype_id, property_name, property_value, tag_source);

UPDATE entity_tag SET content = json_remove(json_set(content, '$.status_code', json_extract(content, '$.status')), '$.status')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'httpresponseproperty')
  AND json_type(content, '$.status') IS NOT NULL;
UPDATE edge_tag SET content = json_remove(json_set(content, '$.status_code', json_extract(content, '$.status')), '$.status')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'httpresponseproperty')
  AND json_type(content, '$.status') IS NOT NULL;

-- the update triggers would mark each row as seen now, so they are set aside
DROP TRIGGER IF EXISTS trg_edge_au;
DROP TRIGGER IF EXISTS trg_fundstransfer_au;
DROP TRIGGER IF EXISTS trg_phone_au;
DROP TRIGGER IF EXISTS trg_tlscertificate_au;
UPDATE edge SET content = json_remove(json_set(content, '$.port', json_extract(content, '$.port_number')), '$.port_number')
WHERE etype_id = (SELECT id FROM edge_type_lu WHERE name = 'portrelation')
  AND json_type(content, '$.port_number') IS NOT NULL;
UPDATE fundstransfer SET attrs = json_remove(json_set(attrs, '$.method', json_extract(attrs, '$.transfer_method')), '$.transfer_method')
WHERE json_type(attrs, '$.transfer_method') IS NOT NULL;
UPDATE phone SET attrs = json_remove(json_set(attrs, '$.extension', json_extract(attrs, '$.ext')), '$.ext')
WHERE json_type(attrs, '$.ext') IS NOT NULL;
UPDATE phone SET attrs = json_remove(json_set(attrs, '$.country', json_extract(attrs, '$.country_abbrev')), '$.country_abbrev')
WHERE json_type(attrs, '$.country_abbrev') IS NOT NULL;
UPDATE tlscertificate SET attrs = json_remove(json_set(attrs, '$.extended_key_usage', json_extract(attrs, '$.ext_key_usage')), '$.ext_key_usage')
WHERE json_type(attrs, '$.ext_key_usage') IS NOT NULL;
-- +migrate StatementBegin
CREATE TRIGGER IF NOT EXISTS trg_edge_au
AFTER UPDATE OF content ON edge
BEGIN
  UPDATE edge SET updated_at = CURRENT_TIMESTAMP WHERE edge_id = NEW.edge_id;
END;
-- +migrate StatementEnd
-- +migrate StatementBegin
CREATE TRIGGER IF NOT EXISTS trg_fundstransfer_au
AFTER UPDATE ON fundstransfer
BEGIN
  INSERT INTO entity(etype_id, natural_key, table_name, row_id)
  VALUES ((SELECT id FROM entity_type_lu WHERE name='fundstransfer' LIMIT 1), NEW.unique_id, 'fundstransfer', NEW.id)
  ON CONFLICT(etype_id, row_id) DO UPDATE SET updated_at = CURRENT_TIMESTAMP;
END;
-- +migrate StatementEnd
-- +migrate StatementBegin
CREATE TRIGGER IF NOT EXISTS trg_phone_au
AFTER UPDATE ON phone
BEGIN
  INSERT INTO entity(etype_id, natural_key, table_name, row_id)
  VALUES ((SELECT id FROM entity_type_lu WHERE name='phone' LIMIT 1), NEW.e164, 'phone', NEW.id)
  ON CONFLICT(etype_id, row_id) DO UPDATE SET updated_at = CURRENT_TIMESTAMP;
END;
-- +migrate StatementEnd
-- +migrate StatementBegin
CREATE TRIGGER IF NOT EXISTS trg_tlscertificate_au
AFTER UPDATE ON tlscertificate
BEGIN
  INSERT INTO entity(etype_id, natural_key, table_name, row_id)
  VALUES ((SELECT id FROM entity_type_lu WHERE name='tlscertificate' LIMIT 1), NEW.cert_key, 'tlscertificate', NEW.id)
  ON CONFLICT(etype_id, row_id) DO UPDATE SET natural_key = excluded.natural_key, updated_at = CURRENT_TIMESTAMP;
END;
-- +migrate StatementEnd

-- a reader that keeps what it read starts over: the times are as they were
UPDATE graph_change SET deletions = deletions + 1 WHERE id = 1;

-- +migrate Down

DROP INDEX IF EXISTS entity_tag_identity_uidx;
DROP INDEX IF EXISTS edge_tag_identity_uidx;

UPDATE entity_tag SET content = json_remove(json_set(content, '$.source', json_extract(content, '$.data_source'),
    '$.data_source', coalesce(json_extract(content, '$.reported_by'), '')), '$.reported_by')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty') AND json_type(content, '$.data_source') IS NOT NULL;
UPDATE entity_tag SET content = json_remove(json_set(content, '$.data_source', json_extract(content, '$.reported_by')),
    '$.reported_by')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty') AND json_type(content, '$.reported_by') IS NOT NULL;
UPDATE entity_tag SET content = json_remove(json_set(content, '$.source', json_extract(content, '$.data_source')), '$.data_source')
WHERE ttype_id IN (SELECT id FROM tag_type_lu
    WHERE name IN ('simpleproperty', 'dnsrecordproperty', 'httpresponseproperty'))
  AND json_type(content, '$.data_source') IS NOT NULL;
UPDATE entity_tag SET content = json_remove(json_set(content, '$.name', json_extract(content, '$.data_source')), '$.data_source')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'sourceproperty') AND json_type(content, '$.data_source') IS NOT NULL;
UPDATE edge_tag SET content = json_remove(json_set(content, '$.source', json_extract(content, '$.data_source'),
    '$.data_source', coalesce(json_extract(content, '$.reported_by'), '')), '$.reported_by')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty') AND json_type(content, '$.data_source') IS NOT NULL;
UPDATE edge_tag SET content = json_remove(json_set(content, '$.data_source', json_extract(content, '$.reported_by')),
    '$.reported_by')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty') AND json_type(content, '$.reported_by') IS NOT NULL;
UPDATE edge_tag SET content = json_remove(json_set(content, '$.source', json_extract(content, '$.data_source')), '$.data_source')
WHERE ttype_id IN (SELECT id FROM tag_type_lu
    WHERE name IN ('simpleproperty', 'dnsrecordproperty', 'httpresponseproperty'))
  AND json_type(content, '$.data_source') IS NOT NULL;
UPDATE edge_tag SET content = json_remove(json_set(content, '$.name', json_extract(content, '$.data_source')), '$.data_source')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'sourceproperty') AND json_type(content, '$.data_source') IS NOT NULL;

ALTER TABLE entity_tag DROP COLUMN tag_source;
ALTER TABLE entity_tag ADD COLUMN tag_source TEXT GENERATED ALWAYS AS
  (CAST(coalesce(json_extract(content, '$.source'), '') AS TEXT)) VIRTUAL;
ALTER TABLE edge_tag DROP COLUMN tag_source;
ALTER TABLE edge_tag ADD COLUMN tag_source TEXT GENERATED ALWAYS AS
  (CAST(coalesce(json_extract(content, '$.source'), '') AS TEXT)) VIRTUAL;
CREATE UNIQUE INDEX entity_tag_identity_uidx
  ON entity_tag (entity_id, ttype_id, property_name, property_value, tag_source);
CREATE UNIQUE INDEX edge_tag_identity_uidx
  ON edge_tag (edge_id, ttype_id, property_name, property_value, tag_source);

UPDATE entity_tag SET content = json_remove(json_set(content, '$.status', json_extract(content, '$.status_code')), '$.status_code')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'httpresponseproperty')
  AND json_type(content, '$.status_code') IS NOT NULL;
UPDATE edge_tag SET content = json_remove(json_set(content, '$.status', json_extract(content, '$.status_code')), '$.status_code')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'httpresponseproperty')
  AND json_type(content, '$.status_code') IS NOT NULL;

-- the update triggers would mark each row as seen now, so they are set aside
DROP TRIGGER IF EXISTS trg_edge_au;
DROP TRIGGER IF EXISTS trg_fundstransfer_au;
DROP TRIGGER IF EXISTS trg_phone_au;
DROP TRIGGER IF EXISTS trg_tlscertificate_au;
UPDATE edge SET content = json_remove(json_set(content, '$.port_number', json_extract(content, '$.port')), '$.port')
WHERE etype_id = (SELECT id FROM edge_type_lu WHERE name = 'portrelation')
  AND json_type(content, '$.port') IS NOT NULL;
UPDATE fundstransfer SET attrs = json_remove(json_set(attrs, '$.transfer_method', json_extract(attrs, '$.method')), '$.method')
WHERE json_type(attrs, '$.method') IS NOT NULL;
UPDATE phone SET attrs = json_remove(json_set(attrs, '$.ext', json_extract(attrs, '$.extension')), '$.extension')
WHERE json_type(attrs, '$.extension') IS NOT NULL;
UPDATE phone SET attrs = json_remove(json_set(attrs, '$.country_abbrev', json_extract(attrs, '$.country')), '$.country')
WHERE json_type(attrs, '$.country') IS NOT NULL;
UPDATE tlscertificate SET attrs = json_remove(json_set(attrs, '$.ext_key_usage', json_extract(attrs, '$.extended_key_usage')), '$.extended_key_usage')
WHERE json_type(attrs, '$.extended_key_usage') IS NOT NULL;
-- +migrate StatementBegin
CREATE TRIGGER IF NOT EXISTS trg_edge_au
AFTER UPDATE OF content ON edge
BEGIN
  UPDATE edge SET updated_at = CURRENT_TIMESTAMP WHERE edge_id = NEW.edge_id;
END;
-- +migrate StatementEnd
-- +migrate StatementBegin
CREATE TRIGGER IF NOT EXISTS trg_fundstransfer_au
AFTER UPDATE ON fundstransfer
BEGIN
  INSERT INTO entity(etype_id, natural_key, table_name, row_id)
  VALUES ((SELECT id FROM entity_type_lu WHERE name='fundstransfer' LIMIT 1), NEW.unique_id, 'fundstransfer', NEW.id)
  ON CONFLICT(etype_id, row_id) DO UPDATE SET updated_at = CURRENT_TIMESTAMP;
END;
-- +migrate StatementEnd
-- +migrate StatementBegin
CREATE TRIGGER IF NOT EXISTS trg_phone_au
AFTER UPDATE ON phone
BEGIN
  INSERT INTO entity(etype_id, natural_key, table_name, row_id)
  VALUES ((SELECT id FROM entity_type_lu WHERE name='phone' LIMIT 1), NEW.e164, 'phone', NEW.id)
  ON CONFLICT(etype_id, row_id) DO UPDATE SET updated_at = CURRENT_TIMESTAMP;
END;
-- +migrate StatementEnd
-- +migrate StatementBegin
CREATE TRIGGER IF NOT EXISTS trg_tlscertificate_au
AFTER UPDATE ON tlscertificate
BEGIN
  INSERT INTO entity(etype_id, natural_key, table_name, row_id)
  VALUES ((SELECT id FROM entity_type_lu WHERE name='tlscertificate' LIMIT 1), NEW.cert_key, 'tlscertificate', NEW.id)
  ON CONFLICT(etype_id, row_id) DO UPDATE SET natural_key = excluded.natural_key, updated_at = CURRENT_TIMESTAMP;
END;
-- +migrate StatementEnd

UPDATE graph_change SET deletions = deletions + 1 WHERE id = 1;
