-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- kaname#1043: the stock account predates the native Account.Create producer.
-- Its immutable owner and protected binding were seeded by 0001_initial.sql.
-- The account name can change independently of both IDs.
-- docs/engineering/acceptance/service-account-creation-is-its-own-right.md, R1:
-- the account owner's standing rights include creation under that account.
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
DO $stock_owner$
DECLARE
    stock_account CONSTANT text := 'acc1a18042d81fb438d6';
    stock_owner CONSTANT text := 'usr1a18042d81fb438d6';
    stock_binding CONSTANT text := 'acb13303edeb2b3605c8';
    object_ref CONSTANT text := 'account:' || stock_account;
    subject_ref CONSTANT text := 'user:' || stock_owner;
    fact_exists boolean;
    ledger_exists boolean;
BEGIN
    IF NOT EXISTS (
        SELECT FROM ONLY kaname.accounts a JOIN ONLY kaname.users u ON u.id = a.owner_user_id
         WHERE a.id = stock_account AND u.id = stock_owner
    ) OR NOT EXISTS (
        SELECT FROM ONLY kaname.access_bindings b
        JOIN ONLY kaname.roles r ON r.id = b.role_id
         WHERE b.id = stock_binding AND r.id = 'rol72122ce96bfec66e2' AND r.live
           AND (b.subject_type, b.subject_id, b.resource_type, b.resource_id) = ('user', stock_owner, 'account', stock_account)
           AND b.status = 'ACTIVE' AND b.scope = 2 AND b.deletion_protection
           AND b.expires_at IS NULL AND b.revoked_at IS NULL AND b.narrowed_at IS NULL
           AND b.target = '{"allInScope":true}'::jsonb AND b.target_digest = 'all'
           AND b.granted_relation = '' AND NOT b.is_system
    ) OR (SELECT count(*) FROM ONLY kaname.access_binding_subjects s WHERE s.binding_id = stock_binding) <> 1
      OR NOT EXISTS (
        SELECT FROM ONLY kaname.access_binding_subjects s WHERE s.binding_id = stock_binding
          AND (s.subject_type, s.subject_id, s.resource_type, s.resource_id, s.ordinal) = ('user', stock_owner, 'account', stock_account, 0)
    ) THEN
        RAISE EXCEPTION 'stock system account ownership source differs'
            USING ERRCODE = '23514', CONSTRAINT = 'stock_system_account_owner_source';
    END IF;

    IF EXISTS (
        SELECT FROM ONLY kaname.relation_fact f
         WHERE (f.object_type, f.object_id, f.relation) = ('account', stock_account, 'owner')
           AND (f.subject, f.condition_name, f.condition_params) IS DISTINCT FROM (subject_ref, '', '{}'::jsonb)
    ) OR EXISTS (
        SELECT FROM ONLY kaname.access_binding_emitted_tuples l
         WHERE (l.object, l.relation) = (object_ref, 'owner')
           AND (l.binding_id, l.fga_user, l.source, l.member_object_type, l.member_object_id)
               IS DISTINCT FROM (stock_binding, subject_ref, 'binding', '', '')
    ) THEN
        RAISE EXCEPTION 'stock system account owner fact differs'
            USING ERRCODE = '23514', CONSTRAINT = 'stock_system_account_owner_fact';
    END IF;

    fact_exists := EXISTS (
        SELECT FROM ONLY kaname.relation_fact f
         WHERE (f.object_type, f.object_id, f.relation, f.subject) = ('account', stock_account, 'owner', subject_ref)
    );
    ledger_exists := EXISTS (
        SELECT FROM ONLY kaname.access_binding_emitted_tuples l WHERE (l.object, l.relation) = (object_ref, 'owner')
    );
    IF ledger_exists AND NOT fact_exists THEN
        RAISE EXCEPTION 'stock system account owner ledger has no folded fact'
            USING ERRCODE = '23514', CONSTRAINT = 'stock_system_account_owner_fact';
    END IF;

    -- The regular owner binding ledger makes the structural owner revocable.
    IF NOT ledger_exists THEN
        INSERT INTO kaname.access_binding_emitted_tuples (binding_id, fga_user, relation, object, source)
        VALUES (stock_binding, subject_ref, 'owner', object_ref, 'binding');
        IF NOT FOUND THEN
            RAISE EXCEPTION 'stock system account owner ledger was not written'
                USING ERRCODE = '23514', CONSTRAINT = 'stock_system_account_owner_fact';
        END IF;
    END IF;
    IF NOT fact_exists THEN
        INSERT INTO kaname.fga_outbox (event_type, payload)
        VALUES ('fga.tuple.write', jsonb_build_object('user', subject_ref, 'relation', 'owner', 'object', object_ref));
    END IF;
    IF NOT EXISTS (
        SELECT FROM ONLY kaname.relation_fact f
         WHERE (f.object_type, f.object_id, f.relation, f.subject) = ('account', stock_account, 'owner', subject_ref)
           AND f.condition_name = '' AND f.condition_params = '{}'::jsonb
    ) THEN
        RAISE EXCEPTION 'stock system account owner journal did not fold'
            USING ERRCODE = '23514', CONSTRAINT = 'stock_system_account_owner_fact';
    END IF;
END;
$stock_owner$;
-- +goose StatementEnd

-- +goose Down
-- Retain the established structural owner and revoke ledger on rollback.
SELECT 1;
