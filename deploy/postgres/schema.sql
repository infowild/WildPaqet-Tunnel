-- Run once as the database owner. Grant USAGE and table SELECT/INSERT/UPDATE
-- to a dedicated non-owner WildControl login (see docs/V4-HA.md).
CREATE SCHEMA IF NOT EXISTS wildcontrol;
REVOKE ALL ON SCHEMA wildcontrol FROM PUBLIC;
CREATE TABLE IF NOT EXISTS wildcontrol.state (
    cluster text PRIMARY KEY,
    credentials bytea NOT NULL CHECK (octet_length(credentials) = 32),
    document bytea NOT NULL,
    version integer NOT NULL DEFAULT 1 CHECK (version = 1)
);
REVOKE ALL ON TABLE wildcontrol.state FROM PUBLIC;
