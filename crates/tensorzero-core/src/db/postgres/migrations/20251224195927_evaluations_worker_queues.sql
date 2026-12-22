-- Set up durable queues for evaluations_topk and autopilot.
-- Regicide fork: schema-aware so this is a no-op when the operator skips
-- the durable migrator (TENSORZERO_SKIP_DURABLE_MIGRATIONS=1); the pinned
-- durable rev cannot apply on a fresh database.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'durable') THEN
    PERFORM durable.create_queue('evaluations_topk');
    PERFORM durable.create_queue('autopilot');
  END IF;
END $$;