-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The stock account predates the account creation command. Materialize the
-- same cluster pointer that Account.StructuralFacts emits for a new account.

-- +goose Up
SELECT kaname.authority_protocol_drain();
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $stock_parent$
DECLARE
    stock_account CONSTANT text := 'acc1a18042d81fb438d6';
    stock_owner CONSTANT text := 'usr1a18042d81fb438d6';
    parent_ref CONSTANT text := 'cluster:' || kaname.cluster_anchor();
    object_ref CONSTANT text := 'account:' || stock_account;
BEGIN
    IF NOT EXISTS (
        SELECT FROM ONLY kaname.accounts a
        JOIN ONLY kaname.relation_fact f ON (f.object_type, f.object_id, f.relation, f.subject)
            = ('account', a.id, 'owner', 'user:' || a.owner_user_id)
        WHERE (a.id, a.owner_user_id) = (stock_account, stock_owner)
          AND (f.condition_name, f.condition_params) = ('', '{}'::jsonb)
    ) THEN
        RAISE EXCEPTION 'stock system account parent source differs'
            USING ERRCODE = '23514', CONSTRAINT = 'stock_system_account_parent_source';
    END IF;

    IF EXISTS (
        SELECT FROM ONLY kaname.relation_fact f
        WHERE (f.object_type, f.object_id, f.relation) = ('account', stock_account, 'cluster')
          AND (f.subject, f.condition_name, f.condition_params) IS DISTINCT FROM (parent_ref, '', '{}'::jsonb)
    ) THEN
        RAISE EXCEPTION 'stock system account parent fact differs'
            USING ERRCODE = '23514', CONSTRAINT = 'stock_system_account_parent_fact';
    END IF;

    IF NOT EXISTS (
        SELECT FROM ONLY kaname.relation_fact f
        WHERE (f.object_type, f.object_id, f.relation, f.subject) = ('account', stock_account, 'cluster', parent_ref)
    ) THEN
        INSERT INTO kaname.fga_outbox (event_type, payload)
        VALUES ('fga.tuple.write', jsonb_build_object('user', parent_ref, 'relation', 'cluster', 'object', object_ref));
    END IF;

    IF NOT EXISTS (
        SELECT FROM ONLY kaname.relation_fact f
        WHERE (f.object_type, f.object_id, f.relation, f.subject) = ('account', stock_account, 'cluster', parent_ref)
          AND (f.condition_name, f.condition_params) = ('', '{}'::jsonb)
    ) THEN
        RAISE EXCEPTION 'stock system account parent journal did not fold'
            USING ERRCODE = '23514', CONSTRAINT = 'stock_system_account_parent_fact';
    END IF;
END;
$stock_parent$;
-- +goose StatementEnd

-- +goose Down
-- The structural pointer is established account state.
SELECT 1;
