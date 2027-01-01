-- +migrate Up

-- ============================================================================
-- OWASP Amass: a vulnerability's fields have their full names (SQLite)
--
-- Open Asset Model v1.0.0 writes the description, enumeration and reference
-- of a VulnProperty in full, as every other type does; they were stored as
-- desc, enum and ref. Each stored property keeps its ID and its times.
-- ============================================================================

UPDATE entity_tag
SET content = json_set(json_remove(content, '$.desc', '$.enum', '$.ref'),
    '$.description', coalesce(json_extract(content, '$.desc'), ''),
    '$.enumeration', coalesce(json_extract(content, '$.enum'), ''),
    '$.reference', coalesce(json_extract(content, '$.ref'), ''))
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty')
  AND json_type(content, '$.desc') IS NOT NULL;
UPDATE edge_tag
SET content = json_set(json_remove(content, '$.desc', '$.enum', '$.ref'),
    '$.description', coalesce(json_extract(content, '$.desc'), ''),
    '$.enumeration', coalesce(json_extract(content, '$.enum'), ''),
    '$.reference', coalesce(json_extract(content, '$.ref'), ''))
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty')
  AND json_type(content, '$.desc') IS NOT NULL;

-- a reader that keeps what it read starts over: the properties' times are as
-- they were
UPDATE graph_change SET deletions = deletions + 1 WHERE id = 1;

-- +migrate Down

UPDATE entity_tag
SET content = json_set(json_remove(content, '$.description', '$.enumeration', '$.reference'),
    '$.desc', coalesce(json_extract(content, '$.description'), ''),
    '$.enum', coalesce(json_extract(content, '$.enumeration'), ''),
    '$.ref', coalesce(json_extract(content, '$.reference'), ''))
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty')
  AND json_type(content, '$.description') IS NOT NULL;
UPDATE edge_tag
SET content = json_set(json_remove(content, '$.description', '$.enumeration', '$.reference'),
    '$.desc', coalesce(json_extract(content, '$.description'), ''),
    '$.enum', coalesce(json_extract(content, '$.enumeration'), ''),
    '$.ref', coalesce(json_extract(content, '$.reference'), ''))
WHERE ttype_id = (SELECT id FROM tag_type_lu WHERE name = 'vulnproperty')
  AND json_type(content, '$.description') IS NOT NULL;

UPDATE graph_change SET deletions = deletions + 1 WHERE id = 1;
