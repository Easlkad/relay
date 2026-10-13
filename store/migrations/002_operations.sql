-- Secret rotation: during the grace period deliveries carry two signatures.
ALTER TABLE relay_endpoints
    ADD COLUMN previous_secret      text,
    ADD COLUMN previous_expires_at  timestamptz,
    -- Circuit breaker. circuit_open_until is NULL while closed; once it has
    -- passed the circuit is half-open and one attempt may claim the probe.
    ADD COLUMN consecutive_failures int NOT NULL DEFAULT 0,
    ADD COLUMN circuit_open_until   timestamptz,
    -- Openings since the last success; each one doubles the cooldown.
    ADD COLUMN circuit_opens        int NOT NULL DEFAULT 0,
    -- Lease of the attempt currently probing a half-open circuit.
    ADD COLUMN probe_until          timestamptz;

-- A manual resend starts a fresh retry budget: attempts beyond budget_start
-- count against the policy, earlier ones stay in the history.
ALTER TABLE relay_deliveries ADD COLUMN budget_start int NOT NULL DEFAULT 0;

ALTER TABLE relay_attempts ADD COLUMN after_resend boolean NOT NULL DEFAULT false;

-- Finds pending deliveries whose job may have been lost.
CREATE INDEX relay_deliveries_pending_idx ON relay_deliveries (coalesce(next_attempt_at, created_at)) WHERE state = 'pending';
