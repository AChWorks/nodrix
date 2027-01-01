CREATE TABLE controller_identity (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 epoch text NOT NULL, schema_version integer NOT NULL CHECK(schema_version IN (43,44)),
 -- Optional durable clock proof seed, not an enrollment credential.
 source_clock_seed bytea,
 writer_generation text NOT NULL DEFAULT ''
);

CREATE TABLE nodes (
 id text PRIMARY KEY, certificate text NOT NULL UNIQUE,
 -- Enrollment evidence stays immutable within a writer generation.
 active_certificate text,
 join_digest text NOT NULL, join_expires timestamptz,
 enrolled boolean NOT NULL DEFAULT false, revoked boolean NOT NULL DEFAULT false,
 last_seen timestamptz,
 -- NULL means no inventory reported.
 configured_adapters jsonb,
 agent_runtime jsonb,
 -- Retain the last valid loaded route across polls without an optional
 -- runtime report. This is dependency evidence only, never readiness.
 last_management_paths jsonb,
 probe_catalog jsonb,
 probe_catalog_digest text NOT NULL DEFAULT '',
 probe_catalog_at timestamptz,
 probe_catalog_poll bigint NOT NULL DEFAULT 0,
 probe_catalog_seq bigint NOT NULL DEFAULT 0,
 handoff_public_key bytea,
 handoff_key_writer text,
 writer_generation text NOT NULL DEFAULT '',
 contact_generation text NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX node_authentication ON nodes ((coalesce(active_certificate,certificate)));
-- One digest can never authorize two nodes, be re-enrolled after
-- retirement or be recycled as an unrelated manual recovery.
CREATE TABLE node_credentials (
 certificate text PRIMARY KEY, node text NOT NULL REFERENCES nodes(id),
 writer_generation text NOT NULL,
 previous text NOT NULL DEFAULT '', request_sha256 text NOT NULL DEFAULT '',
 issued_chain bytea, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 activated_at timestamptz, superseded_at timestamptz
);
CREATE UNIQUE INDEX node_pending_credential ON node_credentials(node)
 WHERE activated_at IS NULL AND superseded_at IS NULL;

CREATE TABLE resource_authority (
 node text NOT NULL REFERENCES nodes(id), resource text NOT NULL,
 fence bigint NOT NULL CHECK(fence>=0), local_authority boolean NOT NULL,
 PRIMARY KEY(node,resource)
);
CREATE TABLE jobs (
 seq bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
 id text PRIMARY KEY, node text NOT NULL REFERENCES nodes(id),
 resource text NOT NULL, command jsonb NOT NULL, fingerprint text NOT NULL,
 state text NOT NULL CHECK(state IN ('queued','dispatched','verified','rejected','uncertain')),
 receipt jsonb, created_at timestamptz NOT NULL DEFAULT now(),
 finished_at timestamptz,
 -- Cancellation records intent, not native outcome.
 cancel_requested boolean NOT NULL DEFAULT false,
 -- Recovery provenance on the first immutable route-plan preparation job.
 recovery_attempt jsonb,
 recovery_submission jsonb,
 recovery_completion jsonb,
 recovery_selection jsonb,
 -- Exact member records reviewed for this managed check revision only.
 probe_selection jsonb,
 path_ready_process text NOT NULL DEFAULT '',
 path_ready_until timestamptz
);
-- Generated native sources are private Controller runtime data. Public
-- operations retain only the selected reference, never these bytes.
CREATE TABLE creation_materials (
 reference text PRIMARY KEY, material bytea NOT NULL
);

CREATE INDEX jobs_recovery_scope ON jobs ((recovery_attempt->>'ScopeID'),seq DESC) WHERE recovery_attempt IS NOT NULL;
CREATE INDEX jobs_recovery_plan ON jobs ((recovery_attempt->>'PlanID')) WHERE recovery_attempt IS NOT NULL;
CREATE INDEX jobs_pending ON jobs(node,resource,seq) WHERE state IN ('queued','dispatched');
-- Uncertain reservations are independently unresolved; reuse the pending
-- index for queued/dispatched and avoid scanning settled history.
CREATE INDEX jobs_uncertain ON jobs(node,resource,seq) WHERE state='uncertain';
-- Retained exact lifecycle inspection resume by selected member; no new queue.
CREATE INDEX jobs_instance_inspect_seq ON jobs(node,resource,seq DESC)
 WHERE command->>'action'='inspect' AND command ? 'instance_lifecycle';
CREATE INDEX jobs_relay_resource_seq ON jobs(node,resource,seq DESC) WHERE resource LIKE 'relay:%';
CREATE INDEX jobs_probe_resource_seq ON jobs(node,resource,seq DESC) WHERE resource LIKE 'probe:%';
CREATE TABLE desired (
 node text NOT NULL REFERENCES nodes(id), resource text NOT NULL,
 spec jsonb NOT NULL, present boolean NOT NULL, verified_fence bigint NOT NULL, operation_id text NOT NULL REFERENCES jobs(id),
 PRIMARY KEY(node,resource)
);
CREATE TABLE local_evidence (
 node text NOT NULL REFERENCES nodes(id), id text NOT NULL, command jsonb NOT NULL, receipt jsonb NOT NULL,
 received_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(node,id)
);

-- Address review reads still-uncertain receipts and qualified positive
-- local evidence at the selected resource's current local authority fence.
CREATE INDEX local_evidence_uncertain ON local_evidence(node,id) WHERE receipt->>'state'='uncertain';
CREATE INDEX local_evidence_local_present ON local_evidence(node,(receipt->>'resource'),((receipt->>'current_fence')::bigint))
 WHERE receipt->>'state'='verified' AND receipt->>'local_authority'='true'
 AND (receipt->>'observed'='present' OR receipt->>'desired_lifecycle' IN ('active','stopped'));

-- Observed authority return is independent from historical central desired intent.
-- Do not silently replay a stale desired row after an offline change.
CREATE TABLE returned_state (
 node text NOT NULL REFERENCES nodes(id), resource text NOT NULL,
 fence bigint NOT NULL, spec jsonb NOT NULL, present boolean NOT NULL,
 operation_id text NOT NULL, received_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(node,resource),
 FOREIGN KEY(node,operation_id) REFERENCES local_evidence(node,id)
);

-- Advisory history, separate from management authority and receipts.
-- A retained stream frontier prevents resurrection even after future
-- history pruning; local allocation/drop counters are not remote loss.
CREATE TABLE telemetry_streams (
 node text NOT NULL REFERENCES nodes(id), epoch text NOT NULL, stream text NOT NULL,
 last_sequence bigint NOT NULL DEFAULT 0 CHECK(last_sequence>=0),
 dropped bigint NOT NULL DEFAULT 0 CHECK(dropped>=0 AND dropped<=last_sequence),
 accepted_sequence bigint NOT NULL DEFAULT 0 CHECK(accepted_sequence>=0 AND accepted_sequence<=last_sequence),
 reported_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(node,epoch,stream),
 pruned_count bigint NOT NULL DEFAULT 0 CHECK(pruned_count>=0 AND pruned_count<=accepted_sequence),
 last_pruned_at timestamptz,
 -- Independent retained-head proof for compact backup and exact retry.
 retained_head_sha256 text,
 retained_head_sequence bigint
);
CREATE TABLE telemetry_observations (
 node text NOT NULL, epoch text NOT NULL, stream text NOT NULL,
 sequence bigint NOT NULL CHECK(sequence>0), resource text NOT NULL,
 started_at timestamptz NOT NULL, observed_at timestamptz NOT NULL,
 received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 payload bytea NOT NULL, payload_sha256 text NOT NULL,
 PRIMARY KEY(node,epoch,stream,sequence),
 FOREIGN KEY(node,epoch,stream) REFERENCES telemetry_streams(node,epoch,stream),
 receipt_clock text,
 probe_dependency_key text,
 probe_scope_keys text[]
);

CREATE INDEX telemetry_resource_time ON telemetry_observations(node,epoch,resource,observed_at);
-- Derived lookup projection only; retained bytes and their exact digest
-- remain authoritative. Ordinary pruning removes the index entries too.
CREATE INDEX telemetry_probe_scope ON telemetry_observations(epoch,node,resource) WHERE resource LIKE 'probe:%';
CREATE INDEX telemetry_probe_dependency ON telemetry_observations(epoch,probe_dependency_key,node,resource) WHERE probe_dependency_key IS NOT NULL;
CREATE INDEX telemetry_probe_labels ON telemetry_observations USING gin(probe_scope_keys) WHERE probe_scope_keys IS NOT NULL;

-- History maintenance metadata. Do not prune stream identities:
-- the accepted frontier remains authoritative even with no retained rows.

CREATE INDEX telemetry_retention_time ON telemetry_observations(epoch,received_at,node,stream,sequence);
CREATE INDEX telemetry_node_history ON telemetry_observations(node,epoch,received_at,stream,sequence);

-- Internal historical incident lifecycle. Policy revisions are immutable;
-- per-native-domain checkpoint rows serialize only their own transitions.
-- No foreign key to raw observations: retention must not erase incident
-- decisions, and incidents must not pin or duplicate raw measurements.
CREATE TABLE incident_policy_revisions (
 policy_id text NOT NULL, revision text NOT NULL, definition jsonb NOT NULL,
 fingerprint text NOT NULL, PRIMARY KEY(policy_id,revision)
);
CREATE TABLE incident_domains (
 policy_id text NOT NULL, revision text NOT NULL, domain_key text NOT NULL,
 native_scope jsonb NOT NULL, origin_ns bigint NOT NULL CHECK(origin_ns>=0),
 version bigint NOT NULL DEFAULT 0 CHECK(version>=0), checkpoint bytea NOT NULL,
 PRIMARY KEY(policy_id,revision,domain_key),
 FOREIGN KEY(policy_id,revision) REFERENCES incident_policy_revisions(policy_id,revision)
);
CREATE TABLE incident_transitions (
 policy_id text NOT NULL, revision text NOT NULL, domain_key text NOT NULL,
 sequence bigint NOT NULL CHECK(sequence>0), event bytea NOT NULL,
 PRIMARY KEY(policy_id,revision,domain_key,sequence),
 FOREIGN KEY(policy_id,revision,domain_key) REFERENCES incident_domains(policy_id,revision,domain_key)
);

-- A coordinated workload reuses the durable jobs table. Only the current
-- advisory receiver preparation is stored separately from terminal receipts.
-- The run membership and immutable intent remain in its typed commands.

CREATE INDEX jobs_path_run ON jobs ((command->'path_workload'->>'run_id'),seq) WHERE command->>'action' IN ('path_measure','path_service_measure');
CREATE INDEX jobs_path_schedule ON jobs ((command->>'actor'),seq DESC) WHERE command->>'action' IN ('path_measure','path_service_measure');
-- Exact declared path dependency lookup uses only one command per
-- direction; the existing run index supplies the anchor/child history.
CREATE INDEX jobs_path_direction_dependency ON jobs USING gin ((command->'path_workload'->'direction') jsonb_path_ops)
 WHERE command->>'action' IN ('path_measure','path_service_measure') AND command->'path_workload'->>'role'='receiver';

-- Notification admission is an independent external-effect obligation,
-- not a second incident/measurement history. New selected transitions
-- and their outbox rows commit together; test rows have no incident FK.
CREATE TABLE alert_deliveries (
 id text PRIMARY KEY, activation text NOT NULL, channel text NOT NULL,
 destination_key text NOT NULL, writer_generation text NOT NULL,
 policy_id text, revision text, domain_key text, sequence bigint,
 message jsonb NOT NULL, state text NOT NULL, reason text NOT NULL DEFAULT '',
 last_resolution jsonb, provider_retry_until timestamptz,
 attempts bigint NOT NULL DEFAULT 0 CHECK(attempts>=0),
 next_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(policy_id,revision,domain_key,sequence)
  REFERENCES incident_transitions(policy_id,revision,domain_key,sequence) MATCH FULL,
 CHECK(state IN ('queued','retry_wait','sending','delivered','rejected','outcome_unknown','suppressed','held','dismissed'))
);
CREATE INDEX alert_due ON alert_deliveries(writer_generation,activation,channel,destination_key,next_at,id)
 WHERE state IN ('queued','retry_wait');
CREATE INDEX alert_path_snapshot ON alert_deliveries(destination_key,(message->'ObservedAt'),next_at,id)
 WHERE state IN ('queued','retry_wait') AND message ? 'Path';
CREATE INDEX alert_browse ON alert_deliveries(created_at DESC,id DESC);
CREATE INDEX alert_incident ON alert_deliveries((message->>'Incident'),created_at DESC,id DESC);
CREATE INDEX alert_provider_retry ON alert_deliveries(destination_key,provider_retry_until) WHERE provider_retry_until IS NOT NULL;
CREATE TABLE alert_delivery_attempts (
 delivery_id text NOT NULL REFERENCES alert_deliveries(id), attempt bigint NOT NULL CHECK(attempt>0),
 token text NOT NULL, started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 finished_at timestamptz, result jsonb,
 PRIMARY KEY(delivery_id,attempt)
);

-- Group identity lives in immutable native transition jobs. No parallel queue.
CREATE INDEX jobs_route_transition_plan ON jobs ((command->'route_transition'->>'plan_id'),seq)
 WHERE command->>'action' IN ('route_prepare','route_switch');
CREATE INDEX jobs_route_effect_scope ON jobs(node,(command->'resource'->'route'->>'destination'))
 WHERE resource LIKE 'route:%' AND command->>'action' IN ('ensure','adopt','remove','route_switch');

-- One explicit Agent deployment transition at a time per node/current writer.
-- This is separate from native resource claims and ordinary effect receipts:
-- the selected service may stop before it can send an ordinary receipt.
CREATE TABLE agent_updates (
 seq bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
 id text PRIMARY KEY, node text NOT NULL REFERENCES nodes(id),
 writer_generation text NOT NULL, request jsonb NOT NULL,
 fingerprint text NOT NULL,
 dispatched_at timestamptz, finished_at timestamptz,
 report jsonb, reconnect jsonb, reconnect_kind text,
 created_at timestamptz NOT NULL DEFAULT now(),
 resolution jsonb,
 reconnect_management_sha256 text,
 reconnect_telemetry_sha256 text,
 cancelled_at timestamptz
);
CREATE INDEX agent_updates_pending ON agent_updates(node,writer_generation,seq)
 WHERE finished_at IS NULL;

CREATE INDEX agent_updates_management_latest ON agent_updates(node,seq DESC)
 WHERE request ? 'management_change';
CREATE INDEX agent_updates_telemetry_latest ON agent_updates(node,seq DESC) WHERE request ? 'telemetry_change';

-- A staged rollout is an admission schedule only. Each effect and its
-- authenticated reconnect stay in agent_updates, including past retries.
CREATE TABLE agent_rollouts (
 id text PRIMARY KEY, writer_generation text NOT NULL, actor text NOT NULL,
 review_digest text NOT NULL, revision bigint NOT NULL,
 plan jsonb NOT NULL, running boolean NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX agent_rollouts_running ON agent_rollouts(writer_generation,id) WHERE running;

-- Optional, explicitly saved SSH bootstrap/recovery credentials. The
-- application-encryption key is independently selected outside PostgreSQL.
-- Neither an SSH connection grant nor routine Agent operation authority.
CREATE TABLE ssh_bootstrap_credentials (
 id text PRIMARY KEY,
 revision text NOT NULL,
 address text NOT NULL,
 account text NOT NULL,
 host_key_sha256 text NOT NULL,
 sealed bytea NOT NULL
);

-- Human account grants and distinct authority/session lifetimes.
CREATE TABLE human_accounts (
 id text PRIMARY KEY,
 revision text NOT NULL,
 grants jsonb NOT NULL,
 password_hash text NOT NULL,
 enabled boolean NOT NULL,
 api_enabled boolean NOT NULL,
 mcp_enabled boolean NOT NULL,
 authority_generation bigint NOT NULL DEFAULT 1,
 password_generation bigint NOT NULL DEFAULT 1,
 api_generation bigint NOT NULL DEFAULT 1,
 mcp_generation bigint NOT NULL DEFAULT 1,
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_by text NOT NULL,
 change_sha256 text NOT NULL
);

-- Independently authorized application clients, not OS users, Agent
-- certificates or human panel sessions. Only high-entropy bearer digests
-- are retained. Restored writer generations do not inherit active grants.
CREATE TABLE api_clients (
 id text PRIMARY KEY,
 revision text NOT NULL,
 writer_generation text NOT NULL,
 credential_sha256 text UNIQUE,
 grants jsonb NOT NULL,
 expires_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_by text NOT NULL,
 change_sha256 text NOT NULL,
 authority_generation bigint NOT NULL DEFAULT 1,
 human_account_id text REFERENCES human_accounts(id),
 human_channel text,
 CONSTRAINT nodrix_access_linked_binding CHECK (
  (human_account_id IS NULL AND human_channel IS NULL) OR
  (human_account_id IS NOT NULL AND human_channel IS NOT NULL AND human_channel IN ('api','mcp') AND grants='[]'::jsonb)
 )
);

-- Keep the lifetime of a delegated principal separate from credential and
-- grant revisions. The same database row owns continuity, including edits
-- across current-runtime restarts. Rotation or a grant edit while active
-- preserves the generation; revocation, expiry or a new writer ends it.

CREATE FUNCTION nodrix_access_continuity() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  NEW.authority_generation=1;
 ELSIF OLD.credential_sha256 IS NULL
   OR NEW.credential_sha256 IS NULL
   OR OLD.writer_generation IS DISTINCT FROM NEW.writer_generation
   OR OLD.expires_at<=clock_timestamp()
   OR NEW.expires_at<=clock_timestamp() THEN
  NEW.authority_generation=OLD.authority_generation+1;
 ELSE
  NEW.authority_generation=OLD.authority_generation;
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER nodrix_access_continuity BEFORE INSERT OR UPDATE ON api_clients
 FOR EACH ROW EXECUTE FUNCTION nodrix_access_continuity();

-- Human account grants are authoritative for every linked connection.
-- Channel and account generations record interruption of a reviewed
-- authority lifetime, independently of routine grant/password edits.

-- Changes in actual enablement and password identity, not ordinary
-- grant edits, end the corresponding authority/session lifetime.
CREATE FUNCTION nodrix_human_continuity() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  NEW.authority_generation=1; NEW.password_generation=1;
  NEW.api_generation=1; NEW.mcp_generation=1;
 ELSE
  NEW.authority_generation=OLD.authority_generation+CASE WHEN OLD.enabled IS DISTINCT FROM NEW.enabled THEN 1 ELSE 0 END;
  NEW.password_generation=OLD.password_generation+CASE WHEN OLD.password_hash IS DISTINCT FROM NEW.password_hash THEN 1 ELSE 0 END;
  NEW.api_generation=OLD.api_generation+CASE WHEN OLD.api_enabled IS DISTINCT FROM NEW.api_enabled THEN 1 ELSE 0 END;
  NEW.mcp_generation=OLD.mcp_generation+CASE WHEN OLD.mcp_enabled IS DISTINCT FROM NEW.mcp_enabled THEN 1 ELSE 0 END;
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER nodrix_human_continuity BEFORE INSERT OR UPDATE ON human_accounts
 FOR EACH ROW EXECUTE FUNCTION nodrix_human_continuity();

-- Keep one credential namespace and the existing credential-continuity
-- trigger. Linked credentials never own or retain copied grants.

CREATE INDEX api_clients_human_account_idx ON api_clients(human_account_id) WHERE human_account_id IS NOT NULL;

-- Optional Controller-only organizational metadata. It is separate from
-- node contact/enrollment and does not confer grants or native ownership.
CREATE TABLE node_metadata (
 node text PRIMARY KEY REFERENCES nodes(id),
 revision bigint NOT NULL CHECK(revision>0),
 labels jsonb NOT NULL,
 groups text[] NOT NULL,
 updated_by text NOT NULL,
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 change_sha256 text NOT NULL
);
CREATE INDEX node_metadata_groups ON node_metadata USING gin(groups);

-- Stable logical service identity and immutable binding revisions. These
-- are Controller intent/association records, not a second native executor
-- or a claim of current service health.
CREATE TABLE services (
 id text PRIMARY KEY,
 revision bigint NOT NULL CHECK(revision>0)
);
CREATE TABLE service_revisions (
 service text NOT NULL REFERENCES services(id),
 revision bigint NOT NULL CHECK(revision>0),
 writer_generation text NOT NULL,
 document jsonb NOT NULL,
 scope jsonb NOT NULL,
 change_sha256 text NOT NULL,
 actor text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(service,revision)
);

-- Internal creation workflow membership, not a second queue. Stage records
-- reference immutable ordinary job IDs/fingerprints and selected dependencies;
-- no native command or receipt is copied. Old readers can still execute
-- ordinary jobs and native full-database backups preserve these records.
CREATE TABLE creation_workflow_stages (
 workflow_id text NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 selection jsonb NOT NULL,
 selection_sha256 text NOT NULL,
 PRIMARY KEY(workflow_id,revision)
);
CREATE INDEX creation_workflow_operation_refs ON creation_workflow_stages
 USING gin ((selection->'operations') jsonb_path_ops);

-- Immutable, reviewed *remaining* creation intent. Ordinary jobs are still
-- the only effect queue. A plan revision is published atomically with its
-- first stage; later admitted stages reference the exact reviewed revision.
CREATE TABLE creation_workflow_plans (
 workflow_id text NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 admitted_through bigint NOT NULL CHECK(admitted_through>0),
 selection jsonb NOT NULL,
 selection_sha256 text NOT NULL,
 PRIMARY KEY(workflow_id,revision),
 -- Logical closure and deletion preserve reviewed intent and ordinary jobs.
 retirement jsonb,
 retirement_sha256 text,
 deletion jsonb,
 deletion_sha256 text
);

CREATE INDEX creation_workflow_delete_steps ON creation_workflow_plans
 USING gin ((deletion->'steps') jsonb_path_ops) WHERE deletion IS NOT NULL;
CREATE INDEX creation_workflow_delete_retry_refs ON creation_workflow_plans
 USING gin ((deletion->'retries') jsonb_path_ops) WHERE deletion ? 'retries';
CREATE INDEX creation_workflow_delete_pending ON creation_workflow_plans
 USING gin ((deletion#>'{review,targets}') jsonb_path_ops)
 WHERE deletion IS NOT NULL AND retirement IS NULL;
CREATE INDEX creation_workflow_plan_operation_refs ON creation_workflow_plans
 USING gin ((selection->'stages') jsonb_path_ops);
-- Runtime scheduling index only; the immutable plan and Job receipts
-- remain authoritative. Completed local-owner plans leave this index.
CREATE INDEX creation_workflow_owner_pending ON creation_workflow_plans(workflow_id,revision)
 WHERE selection->>'origin'='local-owner'
 AND CASE WHEN jsonb_typeof(selection->'stages')='array'
          AND jsonb_typeof(selection->'base_stage_revision')='number'
    THEN admitted_through::numeric < (selection->>'base_stage_revision')::numeric+jsonb_array_length(selection->'stages')
    ELSE false END;
-- The same worker drives authenticated configured human Web reviews.
CREATE INDEX creation_workflow_panel_pending ON creation_workflow_plans(workflow_id,revision)
 WHERE selection->>'origin'='panel-owner'
 AND CASE WHEN jsonb_typeof(selection->'stages')='array'
          AND jsonb_typeof(selection->'base_stage_revision')='number'
    THEN admitted_through::numeric < (selection->>'base_stage_revision')::numeric+jsonb_array_length(selection->'stages')
    ELSE false END;
CREATE INDEX creation_workflow_delegated_pending ON creation_workflow_plans(workflow_id,revision)
 WHERE selection->>'origin'='api-client'
 AND CASE WHEN jsonb_typeof(selection->'stages')='array'
          AND jsonb_typeof(selection->'base_stage_revision')='number'
    THEN admitted_through::numeric < (selection->>'base_stage_revision')::numeric+jsonb_array_length(selection->'stages')
    ELSE false END;
-- Pair-task browse only; durable reviewed intent is still the source.
CREATE INDEX creation_workflow_pair_selection ON creation_workflow_plans(workflow_id,revision)
 WHERE selection ? 'pair';

-- Logical operator-selected connection membership for existing/standalone
-- resources. Workflow-created connections are projected from their own
-- retained review; no copied native spec, receipt, grant or effect.
CREATE TABLE connection_revisions (
 id text NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 writer_generation text NOT NULL,
 document jsonb NOT NULL,
 change_sha256 text NOT NULL,
 actor text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(id,revision)
);

-- Name revisions belong to the existing workflow identity, not to a group or native effect.
CREATE TABLE connection_workflow_names (
 workflow_id text NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 writer_generation text NOT NULL,
 name text NOT NULL,
 change_sha256 text NOT NULL,
 actor text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(workflow_id,revision)
);

-- Recipient-bound protected file delivery. These are coordination
-- receipts, never native effects or credential plaintext. The public
-- key is advertised only by the authenticated enrolled Agent.

CREATE TABLE protected_handoffs (
 id text PRIMARY KEY,
 sender text NOT NULL REFERENCES nodes(id),
 recipient text NOT NULL REFERENCES nodes(id),
 writer_generation text NOT NULL,
 intent jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 recipient_key_sha256 text,
 ciphertext bytea,
 envelope_sha256 text,
 published_at timestamptz,
 received_at timestamptz,
 canceled_at timestamptz,
 CHECK(sender<>recipient)
);

CREATE INDEX protected_handoffs_sender_pending ON protected_handoffs(sender,writer_generation,id) WHERE published_at IS NULL AND canceled_at IS NULL;
CREATE INDEX protected_handoffs_recipient_pending ON protected_handoffs(recipient,writer_generation,id) WHERE received_at IS NULL AND canceled_at IS NULL;

CREATE TABLE public.writer_transitions (
 generation text PRIMARY KEY,
 predecessor_key text NOT NULL,
 restore_operation text NOT NULL UNIQUE,
 prepared_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE public.writer_handover_receipts (
 generation text NOT NULL REFERENCES public.writer_transitions(generation),
 node text NOT NULL REFERENCES public.nodes(id),
 journal_sha256 text NOT NULL,
 manifest_sha256 text NOT NULL,
 certificate text NOT NULL,
 previous_generation text NOT NULL,
 accepted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(generation,node),
 -- Exact retained generated pairing evidence, not inferred from desired rows.
 pairing_receipts jsonb NOT NULL DEFAULT '{}'::jsonb
);

-- The reservation commits before external IO. A delivery interrupted after
-- submission is never reissued by replaying a panel/API request.
CREATE TABLE external_checks (
 ordinal bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 writer_generation text NOT NULL, request_id text NOT NULL,
 kind text NOT NULL, connection_id text NOT NULL, revision bigint NOT NULL,
 actor text NOT NULL, change_sha256 text NOT NULL,
 provider text NOT NULL, method text NOT NULL, address text NOT NULL, port integer NOT NULL,
 started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 completed_at timestamptz, measurement jsonb,
 UNIQUE(writer_generation,request_id),
 CHECK ((measurement IS NULL) = (completed_at IS NULL))
);
CREATE INDEX external_checks_latest ON external_checks
 (writer_generation,kind,connection_id,revision,ordinal DESC);

-- Automatic public checks. Consent belongs to the selected writer and provider. Never
-- inherit a previous writer's schedule when restoring an installation.
CREATE TABLE automatic_policy (
 writer_generation text NOT NULL, provider text NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 enabled boolean NOT NULL, interval_seconds bigint NOT NULL CHECK(interval_seconds BETWEEN 1 AND 9223372036),
 actor text NOT NULL, change_sha256 text NOT NULL, updated_at timestamptz NOT NULL,
 next_slot timestamptz, retry_at timestamptz, failures integer NOT NULL DEFAULT 0,
 PRIMARY KEY(writer_generation,provider)
);

-- One latest reservation/result per provider and public endpoint, independent of manual
-- connection receipts. Commit the next slot before any provider request.
CREATE TABLE automatic_checks (
 writer_generation text NOT NULL, provider text NOT NULL,
 method text NOT NULL, address text NOT NULL, port integer NOT NULL,
 request_id text NOT NULL, started_at timestamptz NOT NULL,
 completed_at timestamptz, measurement jsonb,
 last_request_id text, last_started_at timestamptz, last_completed_at timestamptz, last_measurement jsonb,
 PRIMARY KEY(writer_generation,provider,method,address,port),
 FOREIGN KEY(writer_generation,provider) REFERENCES automatic_policy(writer_generation,provider),
 CHECK ((measurement IS NULL) = (completed_at IS NULL))
);
