-- Stable admission identity across Agent restart, local configuration/store
-- selection changes and native backup. The actual protected plan and native
-- receipt belong to the existing deployment store; do not duplicate them here.
CREATE TABLE IF NOT EXISTS agent_update_admissions (
 operation text PRIMARY KEY, fingerprint text NOT NULL,
 store text NOT NULL, plan_sha256 text NOT NULL, failure text NOT NULL
);
