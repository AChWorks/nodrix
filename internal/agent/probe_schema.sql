-- Monitoring configuration uses the existing resources, authority fences
-- and operation receipts. This metadata identifies the last committed
-- configuration revision and the exact local file definition adopted.
CREATE TABLE IF NOT EXISTS probe_config_state (
 resource text PRIMARY KEY REFERENCES resources(key),
 revision text NOT NULL,
 adopted_local text NOT NULL DEFAULT ''
);
