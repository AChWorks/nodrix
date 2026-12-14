CREATE TABLE IF NOT EXISTS identity (
 singleton integer PRIMARY KEY CHECK(singleton=1), node text NOT NULL, epoch text NOT NULL
);
CREATE TABLE IF NOT EXISTS resources (
 key text PRIMARY KEY, fence integer NOT NULL DEFAULT 0 CHECK(fence>=0),
 local_authority integer NOT NULL DEFAULT 0, managed integer NOT NULL DEFAULT 0,
 spec blob, pending text
);
-- Keyset monitoring must not scan retired resource tombstones.
CREATE INDEX IF NOT EXISTS resources_managed_keys ON resources(key) WHERE managed=1;
-- Only unresolved resources participate in the hot dependency check.
CREATE INDEX IF NOT EXISTS resources_pending_keys ON resources(key) WHERE pending IS NOT NULL;
-- id is the internal source-qualified key; command and receipt retain wire IDs.
CREATE TABLE IF NOT EXISTS operations (
 seq integer PRIMARY KEY AUTOINCREMENT, id text NOT NULL UNIQUE,
 source text NOT NULL CHECK(source IN ('local','remote')), fingerprint text NOT NULL,
 command blob NOT NULL, state text NOT NULL CHECK(state IN ('pending','verified','rejected','uncertain')),
 receipt blob, sent integer NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS operations_outbox ON operations(seq) WHERE sent=0 AND receipt IS NOT NULL;
CREATE TABLE IF NOT EXISTS claims (
 key text PRIMARY KEY, resource text NOT NULL REFERENCES resources(key)
);

-- Reuse verified native operation history as the ownership revision.
-- No second authority table or per-sample history scan.
DROP INDEX IF EXISTS operations_ownership_revision;
DROP INDEX IF EXISTS operations_ownership_revision_v2;
DROP INDEX IF EXISTS operations_ownership_revision_v3;
DROP INDEX IF EXISTS operations_ownership_revision_v4;
DROP INDEX IF EXISTS operations_ownership_revision_v5;
CREATE INDEX IF NOT EXISTS operations_ownership_revision_v6 ON operations(
 (json_extract(CAST(command AS TEXT),'$.resource.engine') || ':' || json_extract(CAST(command AS TEXT),'$.resource.instance')), seq DESC)
 WHERE state='verified' AND json_valid(CAST(command AS TEXT))
 AND json_extract(CAST(command AS TEXT),'$.action') IN ('ensure','adopt','remove','takeover','release','reconcile','route_switch','engine_migrate','certificate_apply','configuration_apply','stl_tune','start','stop','restart','detach');
DROP INDEX IF EXISTS operations_repair_revision;
