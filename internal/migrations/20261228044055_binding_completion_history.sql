-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282
-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
-- Planning, application and acknowledgement run on different connections.
-- Preserve the exact population before another pass reuses its queue rows.
CREATE TABLE kaname.binding_reconcile_census (
    pass_id uuid NOT NULL,
    binding_id text NOT NULL,
    generation bigint,
    result text CHECK (result IN ('converged','deferred','failed')),
    observed_generation bigint,
    finished_at timestamptz,
    PRIMARY KEY (pass_id,binding_id),
    CHECK (generation IS NULL OR observed_generation IS NULL OR generation <= observed_generation)
);
CREATE INDEX binding_reconcile_census_finished ON kaname.binding_reconcile_census(finished_at)
    WHERE finished_at IS NOT NULL;
CREATE INDEX binding_reconcile_census_observation ON kaname.binding_reconcile_census(binding_id,observed_generation);

CREATE TABLE kaname.binding_reconcile_report (
    pass_id uuid PRIMARY KEY,
    trigger_name text NOT NULL,
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL,
    expected bigint NOT NULL,
    examined bigint NOT NULL,
    converged bigint NOT NULL,
    deferred bigint NOT NULL,
    failed bigint NOT NULL,
    witnessed bigint NOT NULL,
    fingerprint text NOT NULL
);
CREATE INDEX binding_reconcile_report_finished ON kaname.binding_reconcile_report(finished_at);

-- The primary key also distinguishes delayed delivery A, B, A from a new
-- event with an earlier sequence number. Sequence order is not commit order.
CREATE TABLE kaname.binding_reconcile_event (
    binding_id text NOT NULL,
    event_id bigint NOT NULL,
    generation bigint,
    reconciled boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (binding_id,event_id)
);
CREATE INDEX binding_reconcile_event_unconfirmed ON kaname.binding_reconcile_event(binding_id,generation)
    WHERE NOT reconciled;
CREATE INDEX binding_reconcile_event_age ON kaname.binding_reconcile_event(created_at);

CREATE TABLE kaname.binding_reconcile_completion (
    binding_id text NOT NULL,
    first_generation bigint NOT NULL CHECK (first_generation>0 AND first_generation<=generation),
    generation bigint NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('converged','deferred')),
    worker text NOT NULL,
    claimed_at timestamptz NOT NULL,
    completed_at timestamptz NOT NULL,
    recoveries bigint NOT NULL,
    PRIMARY KEY (binding_id,generation)
);
CREATE INDEX binding_reconcile_completion_age ON kaname.binding_reconcile_completion(completed_at);

-- Keep the archive populated during a rolling update, including for a pass
-- started by an earlier scheduler. No new lock on an IAM source is involved.
-- +goose StatementBegin
CREATE FUNCTION kaname.binding_reconcile_track_v1() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $track$
BEGIN
    IF NEW.pass_id IS NOT NULL THEN
        IF TG_OP='INSERT' OR OLD.pass_id IS DISTINCT FROM NEW.pass_id THEN
            INSERT INTO kaname.binding_reconcile_census(pass_id,binding_id,generation)
                VALUES (NEW.pass_id,NEW.binding_id,NEW.requested);
        ELSIF OLD.pass_result IS NULL AND NEW.pass_result IS NOT NULL THEN
            UPDATE kaname.binding_reconcile_census
                SET result=NEW.pass_result,observed_generation=OLD.lease_generation,finished_at=clock_timestamp()
                WHERE pass_id=NEW.pass_id AND binding_id=NEW.binding_id AND result IS NULL;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'binding census member missing during acknowledgement' USING ERRCODE='23514';
            END IF;
        END IF;
    END IF;
    IF TG_OP='UPDATE' AND NEW.completed>OLD.completed AND OLD.lease_generation=NEW.completed THEN
        INSERT INTO kaname.binding_reconcile_completion(binding_id,first_generation,generation,outcome,worker,claimed_at,completed_at,recoveries)
            VALUES (NEW.binding_id,OLD.completed+1,NEW.completed,
                CASE WHEN NEW.successes>OLD.successes THEN 'converged' ELSE 'deferred' END,
                OLD.holder,OLD.claimed_at,clock_timestamp(),NEW.recoveries);
        IF NEW.successes>OLD.successes THEN
            UPDATE kaname.binding_reconcile_event SET reconciled=true
                WHERE binding_id=NEW.binding_id AND generation<=NEW.completed AND NOT reconciled;
        END IF;
    END IF;
    RETURN NULL;
END
$track$;
-- +goose StatementEnd

CREATE TRIGGER binding_reconcile_track AFTER INSERT OR UPDATE OF pass_id,pass_result,completed
    ON kaname.binding_reconcile_work FOR EACH ROW EXECUTE FUNCTION kaname.binding_reconcile_track_v1();

-- Publish inside the same short transaction as the final schedule CAS.
-- No observer must survive a COMMIT for a report to become durable.
-- +goose StatementBegin
CREATE FUNCTION kaname.binding_reconcile_publish_v1() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $publish$
BEGIN
    INSERT INTO kaname.binding_reconcile_report
        (pass_id,trigger_name,started_at,finished_at,expected,examined,converged,deferred,failed,witnessed,fingerprint)
    SELECT NEW.pass_id,NEW.trigger_name,NEW.started_at,NEW.finished_at,NEW.size,count(*),
           count(*) FILTER (WHERE c.result='converged'),count(*) FILTER (WHERE c.result='deferred'),
           count(*) FILTER (WHERE c.result='failed'),
           count(*) FILTER (WHERE c.generation BETWEEN a.first_generation AND a.generation AND c.result=a.outcome),
           encode(sha256(convert_to(coalesce(json_agg(c.binding_id ORDER BY c.binding_id)::text,'[]'),'UTF8')),'hex')
    FROM kaname.binding_reconcile_census c
    LEFT JOIN kaname.binding_reconcile_completion a ON a.binding_id=c.binding_id AND a.generation=c.observed_generation
    WHERE c.pass_id=NEW.pass_id;
    RETURN NULL;
END
$publish$;
-- +goose StatementEnd
CREATE TRIGGER binding_reconcile_publish AFTER UPDATE OF finished_at ON kaname.binding_reconcile_schedule
    FOR EACH ROW WHEN (NEW.kind='converge' AND OLD.finished_at IS NULL AND NEW.finished_at IS NOT NULL)
    EXECUTE FUNCTION kaname.binding_reconcile_publish_v1();

-- Rows already being processed have no historical generation witness.
-- Never assign them a fabricated one. Their successors are fully witnessed.
INSERT INTO kaname.binding_reconcile_census(pass_id,binding_id,result,finished_at)
    SELECT w.pass_id,w.binding_id,w.pass_result,
           CASE WHEN w.pass_result IS NOT NULL THEN coalesce(s.finished_at,statement_timestamp()) END
    FROM kaname.binding_reconcile_work w JOIN kaname.binding_reconcile_schedule s ON s.pass_id=w.pass_id
    WHERE s.kind='converge';

-- +goose StatementBegin
DO $roles$
DECLARE actor record;
BEGIN
    FOR actor IN SELECT r.rolname FROM pg_catalog.pg_roles r
        JOIN kaname.authority_role_actor_login a ON r.oid=a.runtime_oid AND r.rolname=a.runtime_name
        WHERE a.singleton
    LOOP
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE kaname.binding_reconcile_census,
            kaname.binding_reconcile_event,kaname.binding_reconcile_completion,kaname.binding_reconcile_report TO %I', actor.rolname);
    END LOOP;
END
$roles$;
-- +goose StatementEnd

-- +goose Down
DROP TRIGGER binding_reconcile_publish ON kaname.binding_reconcile_schedule;
DROP FUNCTION kaname.binding_reconcile_publish_v1();
DROP TABLE kaname.binding_reconcile_report;
DROP TRIGGER binding_reconcile_track ON kaname.binding_reconcile_work;
DROP FUNCTION kaname.binding_reconcile_track_v1();
DROP TABLE kaname.binding_reconcile_completion;
DROP TABLE kaname.binding_reconcile_event;
DROP TABLE kaname.binding_reconcile_census;
