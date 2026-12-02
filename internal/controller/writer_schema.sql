-- Additive on ordinary installations; schema version 2 is used only
-- for an explicitly prepared recovered writer. An older binary cannot
-- open a version-2 database as an ordinary version-1 Controller.
ALTER TABLE public.controller_identity ADD COLUMN IF NOT EXISTS writer_generation text NOT NULL DEFAULT '';
ALTER TABLE public.nodes ADD COLUMN IF NOT EXISTS writer_generation text NOT NULL DEFAULT '';
ALTER TABLE public.nodes ADD COLUMN IF NOT EXISTS contact_generation text NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS public.writer_transitions (
 generation text PRIMARY KEY,
 predecessor_key text NOT NULL,
 restore_operation text NOT NULL UNIQUE,
 prepared_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS public.writer_handover_receipts (
 generation text NOT NULL REFERENCES public.writer_transitions(generation),
 node text NOT NULL REFERENCES public.nodes(id),
 journal_sha256 text NOT NULL,
 manifest_sha256 text NOT NULL,
 certificate text NOT NULL,
 previous_generation text NOT NULL,
 accepted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(generation,node)
);
