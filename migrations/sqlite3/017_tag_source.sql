-- +migrate Up

-- ============================================================================
-- OWASP Amass: a tag is one row per collector (SQLite)
--
-- A property names who collected it (open-asset-model: the "source" field of
-- SimpleProperty, DNSRecordProperty, HTTPResponseProperty and VulnProperty).
-- The same name and value from two collectors are two tags, so what one
-- collector wrote can be told apart, and taken back, without touching what
-- another wrote. tag_source, a generated column, is that collector ('' for
-- a tag that names none, as every tag stored before), and the tables are
-- rebuilt with it in their identity, keeping every tag id.
--
-- A vulnerability's own data source (NVD, a scanner) was kept as "source";
-- it is "data_source" now, so the old key is moved before tag_source reads
-- the content.
-- ============================================================================

UPDATE entity_tag SET content = json_remove(json_set(content, '$.data_source', json_extract(content, '$.source')),
    '$.source')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty')
  AND json_type(content, '$.source') IS NOT NULL AND json_type(content, '$.data_source') IS NULL;
UPDATE edge_tag SET content = json_remove(json_set(content, '$.data_source', json_extract(content, '$.source')),
    '$.source')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty')
  AND json_type(content, '$.source') IS NOT NULL AND json_type(content, '$.data_source') IS NULL;

DROP INDEX IF EXISTS idx_entity_tag_property_name_value;

CREATE TABLE entity_tag_new (
  tag_id         INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f','now')),
  updated_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f','now')),
  entity_id      INTEGER NOT NULL REFERENCES entity(entity_id) ON DELETE CASCADE,
  ttype_id       INTEGER NOT NULL REFERENCES tag_type_lu(id),
  property_name  TEXT NOT NULL,
  property_value TEXT NOT NULL,
  content        TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(content)),
  tag_source     TEXT GENERATED ALWAYS AS
                   (CAST(coalesce(json_extract(content, '$.source'), '') AS TEXT)) VIRTUAL
);
INSERT INTO entity_tag_new (tag_id, created_at, updated_at, entity_id, ttype_id, property_name, property_value,
    content)
SELECT tag_id, created_at, updated_at, entity_id, ttype_id, property_name, property_value, content FROM entity_tag;

CREATE TABLE edge_tag_new (
  tag_id         INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f','now')),
  updated_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f','now')),
  edge_id        INTEGER NOT NULL REFERENCES edge(edge_id) ON DELETE CASCADE,
  ttype_id       INTEGER NOT NULL REFERENCES tag_type_lu(id),
  property_name  TEXT NOT NULL,
  property_value TEXT NOT NULL,
  content        TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(content)),
  tag_source     TEXT GENERATED ALWAYS AS
                   (CAST(coalesce(json_extract(content, '$.source'), '') AS TEXT)) VIRTUAL
);
INSERT INTO edge_tag_new (tag_id, created_at, updated_at, edge_id, ttype_id, property_name, property_value, content)
SELECT tag_id, created_at, updated_at, edge_id, ttype_id, property_name, property_value, content FROM edge_tag;

-- nothing references the tag tables, so dropping them deletes nothing else
DROP TABLE entity_tag;
DROP TABLE edge_tag;
ALTER TABLE entity_tag_new RENAME TO entity_tag;
ALTER TABLE edge_tag_new RENAME TO edge_tag;
DELETE FROM sqlite_sequence WHERE name IN ('entity_tag', 'edge_tag');
INSERT INTO sqlite_sequence (name, seq) SELECT 'entity_tag', coalesce(max(tag_id), 0) FROM entity_tag;
INSERT INTO sqlite_sequence (name, seq) SELECT 'edge_tag', coalesce(max(tag_id), 0) FROM edge_tag;

CREATE UNIQUE INDEX entity_tag_identity_uidx
  ON entity_tag (entity_id, ttype_id, property_name, property_value, tag_source);
CREATE INDEX IF NOT EXISTS idx_entity_tag_property_name_value ON entity_tag (property_name, property_value);
CREATE UNIQUE INDEX edge_tag_identity_uidx
  ON edge_tag (edge_id, ttype_id, property_name, property_value, tag_source);

-- +migrate Down

-- Back to one tag per name and value: of the tags differing only in their
-- collector, the oldest is kept, and the vulnerability's data source goes
-- back to "source".

DELETE FROM entity_tag WHERE tag_id NOT IN (
    SELECT min(tag_id) FROM entity_tag GROUP BY entity_id, ttype_id, property_name, property_value);
DELETE FROM edge_tag WHERE tag_id NOT IN (
    SELECT min(tag_id) FROM edge_tag GROUP BY edge_id, ttype_id, property_name, property_value);

UPDATE entity_tag SET content = json_remove(content, '$.source')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty');
UPDATE edge_tag SET content = json_remove(content, '$.source')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty');
UPDATE entity_tag SET content = json_remove(json_set(content, '$.source', json_extract(content, '$.data_source')),
    '$.data_source')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty')
  AND json_type(content, '$.data_source') IS NOT NULL;
UPDATE edge_tag SET content = json_remove(json_set(content, '$.source', json_extract(content, '$.data_source')),
    '$.data_source')
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty')
  AND json_type(content, '$.data_source') IS NOT NULL;

DROP INDEX IF EXISTS entity_tag_identity_uidx;
DROP INDEX IF EXISTS edge_tag_identity_uidx;
DROP INDEX IF EXISTS idx_entity_tag_property_name_value;

CREATE TABLE entity_tag_old (
  tag_id         INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f','now')),
  updated_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f','now')),
  entity_id      INTEGER NOT NULL REFERENCES entity(entity_id) ON DELETE CASCADE,
  ttype_id       INTEGER NOT NULL REFERENCES tag_type_lu(id),
  property_name  TEXT NOT NULL,
  property_value TEXT NOT NULL,
  content        TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(content)),
  UNIQUE (entity_id, ttype_id, property_name, property_value)
);
INSERT INTO entity_tag_old (tag_id, created_at, updated_at, entity_id, ttype_id, property_name, property_value,
    content)
SELECT tag_id, created_at, updated_at, entity_id, ttype_id, property_name, property_value, content FROM entity_tag;

CREATE TABLE edge_tag_old (
  tag_id         INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f','now')),
  updated_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f','now')),
  edge_id        INTEGER NOT NULL REFERENCES edge(edge_id) ON DELETE CASCADE,
  ttype_id       INTEGER NOT NULL REFERENCES tag_type_lu(id),
  property_name  TEXT NOT NULL,
  property_value TEXT NOT NULL,
  content        TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(content)),
  UNIQUE (edge_id, ttype_id, property_name, property_value)
);
INSERT INTO edge_tag_old (tag_id, created_at, updated_at, edge_id, ttype_id, property_name, property_value, content)
SELECT tag_id, created_at, updated_at, edge_id, ttype_id, property_name, property_value, content FROM edge_tag;

DROP TABLE entity_tag;
DROP TABLE edge_tag;
ALTER TABLE entity_tag_old RENAME TO entity_tag;
ALTER TABLE edge_tag_old RENAME TO edge_tag;
DELETE FROM sqlite_sequence WHERE name IN ('entity_tag', 'edge_tag');
INSERT INTO sqlite_sequence (name, seq) SELECT 'entity_tag', coalesce(max(tag_id), 0) FROM entity_tag;
INSERT INTO sqlite_sequence (name, seq) SELECT 'edge_tag', coalesce(max(tag_id), 0) FROM edge_tag;
CREATE INDEX IF NOT EXISTS idx_entity_tag_property_name_value ON entity_tag (property_name, property_value);
