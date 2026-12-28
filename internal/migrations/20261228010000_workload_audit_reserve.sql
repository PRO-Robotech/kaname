-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/workload-federation-r4.md
-- PRO-Robotech/kaname#1186, PRO-Robotech/kaname#1199

-- +goose Up

-- The primary SIEM consumer activates this singleton once. Keeping the
-- admission state in PostgreSQL covers every replica and SQL-issued SA keys.
-- An installation with no SIEM consumer must not accumulate permanent debt.
CREATE TABLE kaname.workload_siem_budget (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    max_depth bigint NOT NULL CHECK (max_depth > 1),
    emergency_reserve bigint NOT NULL CHECK (emergency_reserve > 0 AND emergency_reserve < max_depth),
    pending bigint NOT NULL CHECK (pending >= 0)
);
REVOKE ALL ON kaname.workload_siem_budget FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION kaname.workload_siem_account_event() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    depth bigint;
    ordinary_limit bigint;
BEGIN
    -- Serialise admission on one row, inside the mutation's transaction.
    -- Count the whole primary backlog. Only throttle new R4 grants and trust
    -- expansion. Keep revocation, disable and freshness confirmations of
    -- unchanged keys available for tokens that are already in circulation.
    UPDATE kaname.workload_siem_budget
       SET pending = pending + 1
     WHERE singleton
     RETURNING pending, max_depth - emergency_reserve INTO depth, ordinary_limit;
    IF depth > ordinary_limit AND (
        NEW.event_type IN (
            'iam.workload_federation.token_exchanged',
            'iam.workload_federation.issuer_created',
            'iam.workload_federation.policy_prepared',
            'iam.workload_federation.keyset_published',
            'iam.workload_federation.binding_issued',
            'iam.workload_federation.iori_enrollment_confirmed'
        )
        OR (NEW.event_type IN ('iam.identity_provider.created', 'iam.identity_provider.enabled',
                               'iam.identity_provider.config_updated')
            AND NEW.event_payload->>'purpose' = 'WORKLOAD')
        OR (NEW.event_type = 'iam.sa_key.issued'
            AND NEW.event_payload->>'trust_format' = 'PROVIDER_REF')
    ) THEN
        RAISE EXCEPTION 'workload SIEM capacity reserved for revocation' USING ERRCODE = '53000';
    END IF;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.workload_siem_account_event() FROM PUBLIC;

CREATE TRIGGER workload_siem_account_event AFTER INSERT ON kaname.audit_outbox
FOR EACH ROW EXECUTE FUNCTION kaname.workload_siem_account_event();

-- +goose StatementBegin
CREATE FUNCTION kaname.workload_siem_account_receipt() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    -- "sent" requires a complete durable receipt. Neither retry metadata,
    -- another sink nor the log shipper can release a slot.
    IF TG_OP = 'UPDATE' AND NEW.status = OLD.status AND NEW.sink_name = OLD.sink_name THEN
        RETURN NULL;
    END IF;
    IF TG_OP <> 'INSERT' AND OLD.sink_name = 'siem' AND OLD.status = 'sent'
       AND EXISTS (SELECT FROM kaname.audit_outbox WHERE id = OLD.event_id) THEN
        UPDATE kaname.workload_siem_budget SET pending = pending + 1 WHERE singleton;
    END IF;
    IF TG_OP <> 'DELETE' AND NEW.sink_name = 'siem' AND NEW.status = 'sent' THEN
        UPDATE kaname.workload_siem_budget SET pending = pending - 1 WHERE singleton;
    END IF;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.workload_siem_account_receipt() FROM PUBLIC;

CREATE TRIGGER workload_siem_account_receipt
AFTER INSERT OR UPDATE OF status, sink_name OR DELETE ON kaname.audit_outbox_sink_deliveries
FOR EACH ROW EXECUTE FUNCTION kaname.workload_siem_account_receipt();

-- Reconcile once per retention statement, after foreign-key cascades. Take
-- the producer lock before reading the backlog so a concurrent commit cannot
-- be lost. Do not charge a deleted event when its receipt is also removed.
-- +goose StatementBegin
CREATE FUNCTION kaname.workload_siem_after_retention() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM 1 FROM kaname.workload_siem_budget WHERE singleton FOR UPDATE;
    IF FOUND THEN
        UPDATE kaname.workload_siem_budget
           SET pending = (
               SELECT count(*) FROM kaname.audit_outbox a
                WHERE NOT EXISTS (
                    SELECT FROM kaname.audit_outbox_sink_deliveries d
                     WHERE d.event_id = a.id AND d.sink_name = 'siem' AND d.status = 'sent'
                )
           )
         WHERE singleton;
    END IF;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.workload_siem_after_retention() FROM PUBLIC;

CREATE TRIGGER workload_siem_after_retention AFTER DELETE OR TRUNCATE ON kaname.audit_outbox
FOR EACH STATEMENT EXECUTE FUNCTION kaname.workload_siem_after_retention();

CREATE TRIGGER workload_siem_after_receipt_truncation AFTER TRUNCATE ON kaname.audit_outbox_sink_deliveries
FOR EACH STATEMENT EXECUTE FUNCTION kaname.workload_siem_after_retention();

-- +goose Down

DROP TRIGGER workload_siem_after_receipt_truncation ON kaname.audit_outbox_sink_deliveries;
DROP TRIGGER workload_siem_after_retention ON kaname.audit_outbox;
DROP FUNCTION kaname.workload_siem_after_retention();

DROP TRIGGER workload_siem_account_receipt ON kaname.audit_outbox_sink_deliveries;
DROP TRIGGER workload_siem_account_event ON kaname.audit_outbox;
DROP FUNCTION kaname.workload_siem_account_receipt();
DROP FUNCTION kaname.workload_siem_account_event();
DROP TABLE kaname.workload_siem_budget;
