-- +migrate Up

-- ============================================================================
-- OWASP Amass: the work still to do, apart from the work done
--
-- A queue keeps its done items, so most of a long run's items are done. A
-- claim and the counts of queued and leased items ask only for the items not
-- done (state 0 or 1), and this index holds only those, in claim order, so
-- they no longer read past every done item. The done items are counted from
-- idx_work_item_claim alone (repository.WorkQueue CountWorkByKind).
-- ============================================================================

CREATE INDEX IF NOT EXISTS idx_work_item_pending ON public.work_item (queue, kind, id)
  WHERE state < 2;

-- +migrate Down

DROP INDEX IF EXISTS public.idx_work_item_pending;
