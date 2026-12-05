-- Additive, independent of the existing admission row and native receipt.
-- Older compatible runtimes retain the admission/tombstone and never
-- interpret a manually reconciled operation as a new automatic admission.
CREATE TABLE IF NOT EXISTS agent_update_resolutions (
 operation text PRIMARY KEY REFERENCES agent_update_admissions(operation),
 resolution text NOT NULL
);
