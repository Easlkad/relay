CREATE TABLE relay_endpoints (
    id          bigserial PRIMARY KEY,
    url         text NOT NULL,
    secret      text NOT NULL,
    -- '*' subscribes to every event type.
    event_types text[] NOT NULL CHECK (cardinality(event_types) > 0),
    active      boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE relay_events (
    id              bigserial PRIMARY KEY,
    -- Public message id, sent as webhook-id and shared by every delivery.
    public_id       text NOT NULL UNIQUE,
    type            text NOT NULL,
    -- Exact bytes sent to receivers; signatures cover this body.
    body            text NOT NULL,
    idempotency_key text UNIQUE,
    -- Detects reuse of an idempotency key with a different request.
    request_hash    bytea NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE relay_deliveries (
    id              bigserial PRIMARY KEY,
    event_id        bigint NOT NULL REFERENCES relay_events ON DELETE CASCADE,
    endpoint_id     bigint NOT NULL REFERENCES relay_endpoints ON DELETE CASCADE,
    state           text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'succeeded', 'dead')),
    attempts        int NOT NULL DEFAULT 0,
    next_attempt_at timestamptz,
    last_error      text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (event_id, endpoint_id)
);
CREATE INDEX relay_deliveries_endpoint_idx ON relay_deliveries (endpoint_id, id DESC);
CREATE INDEX relay_deliveries_state_idx ON relay_deliveries (state, id DESC);

CREATE TABLE relay_attempts (
    id          bigserial PRIMARY KEY,
    delivery_id bigint NOT NULL REFERENCES relay_deliveries ON DELETE CASCADE,
    attempt     int NOT NULL,
    started_at  timestamptz NOT NULL,
    duration_ms int NOT NULL,
    status_code int,
    error       text,
    response    text,
    -- What the attempt decided: success, retry or dead.
    outcome     text NOT NULL CHECK (outcome IN ('success', 'retry', 'dead')),
    UNIQUE (delivery_id, attempt)
);
