-- Per-item repeat schedule. The escalating repeat ladder used to be one
-- tracker-wide setting (REMINDER_ESCALATION); an individual certificate or
-- token can now carry its own, e.g. "from 14 days out, every 3 days".
--   NULL        follow the tracker-wide ladder (every existing row)
--   []          no repeats at all: milestones only
--   [{...}, …]  this ladder replaces the tracker one for this item
-- Same shape as the API: [{"within_days": 14, "every_days": 3}].
-- Idempotent like the earlier migrations.

ALTER TABLE certificates ADD COLUMN IF NOT EXISTS reminder_escalation JSONB;
