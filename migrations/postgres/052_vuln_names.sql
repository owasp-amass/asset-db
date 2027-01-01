-- +migrate Up

-- ============================================================================
-- OWASP Amass: a vulnerability's fields have their full names (PostgreSQL)
--
-- Open Asset Model v1.0.0 writes the description, enumeration and reference
-- of a VulnProperty in full, as every other type does; they were stored as
-- desc, enum and ref. Each stored property keeps its ID and its times.
-- ============================================================================

UPDATE public.entity_tag
SET content = (content - 'desc' - 'enum' - 'ref')
    || jsonb_build_object('description', COALESCE(content->'desc', '""'::jsonb),
                          'enumeration', COALESCE(content->'enum', '""'::jsonb),
                          'reference', COALESCE(content->'ref', '""'::jsonb))
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'vulnproperty')
  AND content ?| ARRAY['desc', 'enum', 'ref'];
UPDATE public.edge_tag
SET content = (content - 'desc' - 'enum' - 'ref')
    || jsonb_build_object('description', COALESCE(content->'desc', '""'::jsonb),
                          'enumeration', COALESCE(content->'enum', '""'::jsonb),
                          'reference', COALESCE(content->'ref', '""'::jsonb))
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'vulnproperty')
  AND content ?| ARRAY['desc', 'enum', 'ref'];

-- a reader that keeps what it read starts over: the properties' times are as
-- they were
UPDATE public.graph_change SET deletions = deletions + 1 WHERE id = 1;

-- +migrate Down

UPDATE public.entity_tag
SET content = (content - 'description' - 'enumeration' - 'reference')
    || jsonb_build_object('desc', COALESCE(content->'description', '""'::jsonb),
                          'enum', COALESCE(content->'enumeration', '""'::jsonb),
                          'ref', COALESCE(content->'reference', '""'::jsonb))
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'vulnproperty')
  AND content ?| ARRAY['description', 'enumeration', 'reference'];
UPDATE public.edge_tag
SET content = (content - 'description' - 'enumeration' - 'reference')
    || jsonb_build_object('desc', COALESCE(content->'description', '""'::jsonb),
                          'enum', COALESCE(content->'enumeration', '""'::jsonb),
                          'ref', COALESCE(content->'reference', '""'::jsonb))
WHERE ttype_id = (SELECT id FROM public.tag_type_lu WHERE name = 'vulnproperty')
  AND content ?| ARRAY['description', 'enumeration', 'reference'];

UPDATE public.graph_change SET deletions = deletions + 1 WHERE id = 1;
