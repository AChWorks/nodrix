CREATE TABLE identity (
 singleton integer PRIMARY KEY CHECK(singleton=1), node text NOT NULL, epoch text NOT NULL
);
CREATE TABLE resources (
 key text PRIMARY KEY, fence integer NOT NULL DEFAULT 0 CHECK(fence>=0),
 local_authority integer NOT NULL DEFAULT 0, managed integer NOT NULL DEFAULT 0,
 spec blob, pending text
);
-- Keyset monitoring must not scan retired resource tombstones.
CREATE INDEX resources_managed_keys ON resources(key) WHERE managed=1;
-- Only unresolved resources participate in the hot dependency check.
CREATE INDEX resources_pending_keys ON resources(key) WHERE pending IS NOT NULL;
-- id is the internal source-qualified key; command and receipt retain wire IDs.
CREATE TABLE operations (
 seq integer PRIMARY KEY AUTOINCREMENT, id text NOT NULL UNIQUE,
 source text NOT NULL CHECK(source IN ('local','remote')), fingerprint text NOT NULL,
 command blob NOT NULL, state text NOT NULL CHECK(state IN ('pending','verified','rejected','uncertain')),
 receipt blob, sent integer NOT NULL DEFAULT 0
);
CREATE INDEX operations_outbox ON operations(seq) WHERE sent=0 AND receipt IS NOT NULL;
CREATE TABLE claims (
 key text PRIMARY KEY, resource text NOT NULL REFERENCES resources(key)
);

-- Reuse verified native operation history as the ownership revision.
-- No second authority table or per-sample history scan.
CREATE INDEX operations_ownership_revision ON operations(
 (json_extract(CAST(command AS TEXT),'$.resource.engine') || ':' || json_extract(CAST(command AS TEXT),'$.resource.instance')), seq DESC)
 WHERE state='verified' AND json_valid(CAST(command AS TEXT))
 AND json_extract(CAST(command AS TEXT),'$.action') IN ('ensure','adopt','remove','takeover','release','reconcile','route_switch','engine_migrate','certificate_apply','configuration_apply','stl_tune','start','stop','restart','detach');

-- Monitoring configuration uses the existing resources, authority fences
-- and operation receipts. This metadata identifies the last committed
-- configuration revision and the exact local file definition adopted.
CREATE TABLE probe_config_state (
 resource text PRIMARY KEY REFERENCES resources(key),
 revision text NOT NULL,
 adopted_local text NOT NULL DEFAULT ''
);

-- Stable admission identity across Agent restart, local configuration/store
-- selection changes and native backup. The actual protected plan and native
-- receipt belong to the existing deployment store; do not duplicate them here.
CREATE TABLE agent_update_admissions (
 operation text PRIMARY KEY, fingerprint text NOT NULL,
 store text NOT NULL, plan_sha256 text NOT NULL, failure text NOT NULL
);

-- Additive, independent of the existing admission row and native receipt.
-- Older compatible runtimes retain the admission/tombstone and never
-- interpret a manually reconciled operation as a new automatic admission.
CREATE TABLE agent_update_resolutions (
 operation text PRIMARY KEY REFERENCES agent_update_admissions(operation),
 resolution text NOT NULL
);

-- Exact native version and certificate application plans are durable with the existing operation.
-- Paths and protected snapshot proofs never leave the owned Journal.
CREATE TABLE native_engine_migrations (
 operation text PRIMARY KEY REFERENCES operations(id), plan blob NOT NULL
);
-- One effective selected artifact per currently managed native resource.
-- History remains in the corresponding admitted native plan and terminal outcome.
CREATE TABLE native_engine_selections (
 resource text PRIMARY KEY REFERENCES resources(key),
 operation text NOT NULL REFERENCES native_engine_migrations(operation),
 binding blob NOT NULL
);
