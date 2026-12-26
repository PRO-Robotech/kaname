-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
CREATE TABLE kaname.oauth_quota_pace (
    axis smallint NOT NULL CHECK (axis IN (1, 2)),
    key_digest bytea NOT NULL CHECK (octet_length(key_digest) = 32),
    generation uuid NOT NULL,
    tokens numeric NOT NULL CHECK (tokens >= 0),
    touched_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (axis, key_digest)
);
CREATE INDEX oauth_quota_pace_expiry ON kaname.oauth_quota_pace (expires_at);

CREATE TABLE kaname.oauth_quota_failed_proofs (
    key_digest bytea PRIMARY KEY CHECK (octet_length(key_digest) = 32),
    failures timestamptz[] NOT NULL CHECK (cardinality(failures) BETWEEN 1 AND 262144),
    expires_at timestamptz NOT NULL
);
CREATE INDEX oauth_quota_failed_proofs_expiry ON kaname.oauth_quota_failed_proofs (expires_at);

-- The same private key survives rollouts, pod loss and database promotion.
-- Digest the caller's key before sending it to PostgreSQL. Source addresses
-- are too small a key space for an unkeyed hash.
CREATE TABLE kaname.authority_oauth_quota_key (
    singleton boolean PRIMARY KEY CHECK (singleton),
    secret bytea NOT NULL CHECK (octet_length(secret) = 32)
);
ALTER TABLE kaname.authority_oauth_quota_key ALTER COLUMN secret SET STATISTICS 0;
INSERT INTO kaname.authority_oauth_quota_key (singleton, secret)
VALUES (true, uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid()));

-- +goose StatementBegin
DO $grants$
DECLARE
    role_row record;
BEGIN
    -- Remove any inherited default object ACLs on the private key relation.
    FOR role_row IN
        SELECT a.grantee, r.rolname
        FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        LEFT JOIN pg_roles r ON r.oid = a.grantee
        WHERE c.oid = 'kaname.authority_oauth_quota_key'::regclass AND a.grantee <> c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON kaname.authority_oauth_quota_key FROM %s CASCADE',
            CASE WHEN role_row.grantee = 0 THEN 'PUBLIC' ELSE quote_ident(role_row.rolname) END);
    END LOOP;

    -- Bootstrap already grants ordinary runtime tables on a fresh database.
    -- An established installation may reuse its existing Gen1 enrollment.
    FOR role_row IN
        SELECT r.rolname FROM pg_roles r
        JOIN kaname.authority_role_actor_login a ON r.oid = a.runtime_oid AND r.rolname = a.runtime_name
        WHERE a.singleton
    LOOP
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON kaname.oauth_quota_pace, kaname.oauth_quota_failed_proofs TO %I',
            role_row.rolname);
    END LOOP;
END
$grants$;

CREATE FUNCTION kaname.oauth_quota_key_v1() RETURNS bytea
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $key$
DECLARE
    caller name := coalesce(nullif(current_setting('role'), 'none'), session_user);
BEGIN
    IF NOT has_table_privilege(caller, 'kaname.oauth_quota_pace', 'INSERT')
       OR NOT has_table_privilege(caller, 'kaname.oauth_quota_failed_proofs', 'INSERT') THEN
        RAISE EXCEPTION 'OAuth quota key requires a quota writer' USING ERRCODE = '42501';
    END IF;
    RETURN (SELECT secret FROM kaname.authority_oauth_quota_key WHERE singleton);
END
$key$;
GRANT EXECUTE ON FUNCTION kaname.oauth_quota_key_v1() TO PUBLIC;

-- This statement serializes on one row. When the row does not exist, the
-- primary key orders the first writers. Compute time only after acquiring
-- the row, so a lock wait never consumes credit with a stale timestamp.
CREATE FUNCTION kaname.oauth_quota_pace_v1(p_axis smallint, p_key bytea, p_rate bigint, p_refund uuid)
RETURNS TABLE (wait_micros bigint, generation uuid)
LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, pg_temp AS $pace$
DECLARE
    bucket kaname.oauth_quota_pace%ROWTYPE;
    at_time timestamptz;
    available numeric;
BEGIN
    LOOP
        SELECT b.* INTO bucket FROM kaname.oauth_quota_pace b
        WHERE b.axis = p_axis AND b.key_digest = p_key FOR UPDATE;
        EXIT WHEN FOUND;
        IF p_refund IS NOT NULL THEN
            RETURN;
        END IF;
        at_time := clock_timestamp();
        INSERT INTO kaname.oauth_quota_pace AS b
            (axis, key_digest, generation, tokens, touched_at, expires_at)
        VALUES (p_axis, p_key, gen_random_uuid(), p_rate, at_time, at_time + interval '1 second')
        ON CONFLICT (axis, key_digest) DO NOTHING
        RETURNING b.* INTO bucket;
        EXIT WHEN FOUND;
    END LOOP;

    at_time := greatest(clock_timestamp(), bucket.touched_at);
    available := least(p_rate, bucket.tokens + extract(epoch FROM at_time - bucket.touched_at) * p_rate);
    IF p_refund IS NOT NULL THEN
        IF p_refund <> bucket.generation THEN
            RETURN;
        END IF;
        IF available >= p_rate - 1 THEN
            DELETE FROM kaname.oauth_quota_pace b WHERE b.axis = p_axis AND b.key_digest = p_key;
        ELSE
            UPDATE kaname.oauth_quota_pace b SET
                tokens = available + 1, touched_at = at_time, expires_at = at_time + interval '1 second'
            WHERE b.axis = p_axis AND b.key_digest = p_key;
        END IF;
        RETURN;
    END IF;

    IF available < 1 THEN
        wait_micros := greatest(1, ceil((1 - available) * 1000000 / p_rate))::bigint;
        RETURN NEXT;
        RETURN;
    END IF;

    -- Old refunds cannot increase the balance after it has become full and
    -- a new generation has begun, even if cleanup has not deleted the row.
    generation := CASE WHEN available = p_rate THEN gen_random_uuid() ELSE bucket.generation END;
    UPDATE kaname.oauth_quota_pace b SET
        generation = oauth_quota_pace_v1.generation,
        tokens = available - 1, touched_at = at_time, expires_at = at_time + interval '1 second'
    WHERE b.axis = p_axis AND b.key_digest = p_key;
    wait_micros := 0;
    RETURN NEXT;
END
$pace$;
GRANT EXECUTE ON FUNCTION kaname.oauth_quota_pace_v1(smallint,bytea,bigint,uuid) TO PUBLIC;

CREATE FUNCTION kaname.oauth_quota_record_proof_v1(p_key bytea, p_limit integer, p_window interval)
RETURNS void LANGUAGE plpgsql VOLATILE SET search_path = pg_catalog, pg_temp AS $record$
DECLARE
    history timestamptz[];
    at_time timestamptz;
BEGIN
    LOOP
        SELECT f.failures INTO history FROM kaname.oauth_quota_failed_proofs f
        WHERE f.key_digest = p_key FOR UPDATE;
        EXIT WHEN FOUND;
        at_time := clock_timestamp();
        INSERT INTO kaname.oauth_quota_failed_proofs (key_digest, failures, expires_at)
        VALUES (p_key, ARRAY[at_time], at_time + p_window)
        ON CONFLICT (key_digest) DO NOTHING;
        EXIT WHEN FOUND;
    END LOOP;
    at_time := greatest(clock_timestamp(), history[cardinality(history)]);
    -- Only the newest p_limit outcomes can affect the decision and its wait.
    SELECT ARRAY(
        SELECT f.failure
        FROM unnest(history[greatest(1, cardinality(history) - p_limit + 2):cardinality(history)])
            WITH ORDINALITY AS f(failure, position)
        WHERE f.failure > at_time - p_window
        ORDER BY f.position
    ) INTO history;
    UPDATE kaname.oauth_quota_failed_proofs
    SET failures = array_append(history, at_time), expires_at = at_time + p_window
    WHERE key_digest = p_key;
END
$record$;
GRANT EXECUTE ON FUNCTION kaname.oauth_quota_record_proof_v1(bytea,integer,interval) TO PUBLIC;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION kaname.oauth_quota_record_proof_v1(bytea,integer,interval);
DROP FUNCTION kaname.oauth_quota_pace_v1(smallint,bytea,bigint,uuid);
DROP FUNCTION kaname.oauth_quota_key_v1();
DROP TABLE kaname.authority_oauth_quota_key;
DROP TABLE kaname.oauth_quota_failed_proofs;
DROP TABLE kaname.oauth_quota_pace;
