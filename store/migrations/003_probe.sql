-- Marks the attempt that probed a half-open circuit.
ALTER TABLE relay_attempts ADD COLUMN probe boolean NOT NULL DEFAULT false;
