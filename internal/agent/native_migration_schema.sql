-- Exact prepared migrations are durable with the existing operation.
-- Paths and protected snapshot proofs never leave the owned Journal.
CREATE TABLE IF NOT EXISTS native_engine_migrations (
 operation text PRIMARY KEY REFERENCES operations(id), plan blob NOT NULL
);
-- One effective selected artifact per currently managed native resource.
-- History remains in the corresponding immutable admitted migration plan.
CREATE TABLE IF NOT EXISTS native_engine_selections (
 resource text PRIMARY KEY REFERENCES resources(key),
 operation text NOT NULL REFERENCES native_engine_migrations(operation),
 binding blob NOT NULL
);
