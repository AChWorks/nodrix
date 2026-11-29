CREATE TABLE IF NOT EXISTS controller_identity (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 epoch text NOT NULL, schema_version integer NOT NULL CHECK(schema_version=1)
);
CREATE TABLE IF NOT EXISTS nodes (
 id text PRIMARY KEY, certificate text NOT NULL UNIQUE,
 join_digest text NOT NULL, join_expires timestamptz NOT NULL,
 enrolled boolean NOT NULL DEFAULT false, revoked boolean NOT NULL DEFAULT false,
 last_seen timestamptz
);
-- NULL means inventory not reported yet. The same poll updates last_seen.
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS configured_adapters jsonb;
CREATE TABLE IF NOT EXISTS resource_authority (
 node text NOT NULL REFERENCES nodes(id), resource text NOT NULL,
 fence bigint NOT NULL CHECK(fence>=0), local_authority boolean NOT NULL,
 PRIMARY KEY(node,resource)
);
CREATE TABLE IF NOT EXISTS jobs (
 seq bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
 id text PRIMARY KEY, node text NOT NULL REFERENCES nodes(id),
 resource text NOT NULL, command jsonb NOT NULL, fingerprint text NOT NULL,
 state text NOT NULL CHECK(state IN ('queued','dispatched','verified','rejected','uncertain')),
 receipt jsonb, created_at timestamptz NOT NULL DEFAULT now(),
 finished_at timestamptz
);
CREATE INDEX IF NOT EXISTS jobs_pending ON jobs(node,resource,seq) WHERE state IN ('queued','dispatched');
CREATE TABLE IF NOT EXISTS desired (
 node text NOT NULL REFERENCES nodes(id), resource text NOT NULL,
 spec jsonb NOT NULL, present boolean NOT NULL, verified_fence bigint NOT NULL, operation_id text NOT NULL REFERENCES jobs(id),
 PRIMARY KEY(node,resource)
);
CREATE TABLE IF NOT EXISTS local_evidence (
 node text NOT NULL REFERENCES nodes(id), id text NOT NULL, command jsonb NOT NULL, receipt jsonb NOT NULL,
 received_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(node,id)
);

-- Observed authority return is independent from historical central desired intent.
-- Do not silently replay a stale desired row after an offline change.
CREATE TABLE IF NOT EXISTS returned_state (
 node text NOT NULL REFERENCES nodes(id), resource text NOT NULL,
 fence bigint NOT NULL, spec jsonb NOT NULL, present boolean NOT NULL,
 operation_id text NOT NULL, received_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(node,resource),
 FOREIGN KEY(node,operation_id) REFERENCES local_evidence(node,id)
);
