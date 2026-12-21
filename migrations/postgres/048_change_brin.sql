-- +migrate Up

-- ============================================================================
-- OWASP Amass: the change reader skips what was not written
--
-- The change reader (repository.ChangeReader) asks which entities changed
-- since its last read, by updated_at. The asset tables have an updated_at
-- index; entity, edge, entity_tag and edge_tag have none since 027, which
-- dropped them so a sighting can update a row in place (a HOT update)
-- without writing an index entry. Each read then scanned those four tables
-- whole.
--
-- A BRIN index keeps only the oldest and newest updated_at of each range of
-- pages, so a read skips every range nobody wrote to since then. Since
-- PostgreSQL 16 a BRIN index does not stop an update in place, so 027's
-- lean writes are kept; the index is a few pages, and autosummarize
-- summarizes the ranges new rows fill.
-- ============================================================================

CREATE INDEX IF NOT EXISTS idx_entity_updated_at_brin ON public.entity
  USING brin (updated_at) WITH (pages_per_range = 16, autosummarize = on);
CREATE INDEX IF NOT EXISTS idx_edge_updated_at_brin ON public.edge
  USING brin (updated_at) WITH (pages_per_range = 16, autosummarize = on);
CREATE INDEX IF NOT EXISTS idx_entity_tag_updated_at_brin ON public.entity_tag
  USING brin (updated_at) WITH (pages_per_range = 16, autosummarize = on);
CREATE INDEX IF NOT EXISTS idx_edge_tag_updated_at_brin ON public.edge_tag
  USING brin (updated_at) WITH (pages_per_range = 16, autosummarize = on);

-- +migrate Down

DROP INDEX IF EXISTS public.idx_edge_tag_updated_at_brin;
DROP INDEX IF EXISTS public.idx_entity_tag_updated_at_brin;
DROP INDEX IF EXISTS public.idx_edge_updated_at_brin;
DROP INDEX IF EXISTS public.idx_entity_updated_at_brin;
