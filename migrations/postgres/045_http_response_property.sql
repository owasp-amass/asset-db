-- +migrate Up

-- ============================================================================
-- OWASP Amass: the HTTPResponseProperty tag type
--
-- What a web server answered a request for a URL (open-asset-model
-- url.HTTPResponseProperty): the status code and the response headers. A tag
-- of this type is named http_response and its value is the status with a
-- digest of the headers, so a URL keeps one tag for each answer it gave, and
-- the same answer seen again updates that tag.
-- ============================================================================

INSERT INTO public.tag_type_lu(name) VALUES ('httpresponseproperty')
ON CONFLICT DO NOTHING;

-- +migrate Down

DELETE FROM public.tag_type_lu l WHERE l.name = 'httpresponseproperty'
  AND NOT EXISTS (SELECT 1 FROM public.entity_tag t WHERE t.ttype_id = l.id)
  AND NOT EXISTS (SELECT 1 FROM public.edge_tag t WHERE t.ttype_id = l.id);
