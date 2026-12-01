-- +migrate Up

-- ============================================================================
-- OWASP Amass: the HTTPResponseProperty tag type (SQLite)
--
-- What a web server answered a request for a URL (open-asset-model
-- url.HTTPResponseProperty): the status code and the response headers. A tag
-- of this type is named http_response and its value is the status with a
-- digest of the headers, so a URL keeps one tag for each answer it gave, and
-- the same answer seen again updates that tag.
-- ============================================================================

INSERT OR IGNORE INTO tag_type_lu(name) VALUES ('httpresponseproperty');

-- +migrate Down

DELETE FROM tag_type_lu WHERE name = 'httpresponseproperty'
  AND NOT EXISTS (SELECT 1 FROM entity_tag t WHERE t.ttype_id = tag_type_lu.id)
  AND NOT EXISTS (SELECT 1 FROM edge_tag t WHERE t.ttype_id = tag_type_lu.id);
