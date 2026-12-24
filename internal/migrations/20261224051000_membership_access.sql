-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1197

-- +goose Up
SELECT kaname.authority_protocol_drain();

-- The pair and the operation have separate lifetimes. Keep one immutable
-- record per transition, including its scope for a later replay. This
-- private journal does not publish an administrative command to the runtime.
CREATE TABLE kaname_history.membership_changes (
    operation_id text PRIMARY KEY CHECK (operation_id<>''),
    operator_id text NOT NULL CHECK (operator_id<>''),
    request_key bytea NOT NULL CHECK (octet_length(request_key)=32),
    account_id text NOT NULL,
    user_id text NOT NULL,
    membership_id text NOT NULL,
    incarnation uuid NOT NULL,
    suspended boolean NOT NULL,
    reason text NOT NULL CHECK (reason=CASE WHEN suspended THEN 'ABUSE' ELSE 'ABUSE_RESOLVED' END),
    before_revision bigint NOT NULL CHECK (before_revision>=0),
    revision bigint NOT NULL CHECK (revision=before_revision+1),
    confirmed_at timestamptz NOT NULL,
    UNIQUE (operator_id,request_key),
    UNIQUE (account_id,user_id,revision)
);
-- +goose StatementBegin
DO $acl$
DECLARE grantee name;
BEGIN
    REVOKE ALL ON TABLE kaname_history.membership_changes FROM PUBLIC;
    FOR grantee IN
        SELECT DISTINCT roles.rolname
        FROM pg_catalog.pg_class c
        CROSS JOIN LATERAL pg_catalog.aclexplode(c.relacl) acl
        JOIN pg_catalog.pg_roles roles ON roles.oid = acl.grantee
        WHERE c.oid = 'kaname_history.membership_changes'::regclass
          AND roles.oid <> c.relowner
    LOOP
        EXECUTE pg_catalog.format('REVOKE ALL ON TABLE kaname_history.membership_changes FROM %I', grantee);
    END LOOP;
END
$acl$;
-- +goose StatementEnd

-- A pause narrows the next page. A resume expands it, including any
-- independent target reached through an affected group. Fall back only
-- for this user if the dependency set is not bounded.
-- +goose StatementBegin
CREATE FUNCTION kaname_history.membership_expansion(owner_key text,person text)
RETURNS void LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    grp text;
    affected record;
    fact record;
    target_owner text;
    n integer := 0;
    owners text[] := ARRAY[owner_key];
    subject_key text := ':user:' || person;
BEGIN
    <<member_groups>>
    FOR grp IN
        SELECT g.id FROM ONLY kaname.groups g
        JOIN ONLY kaname.group_members m ON m.group_id=g.id
         WHERE g.account_id=owner_key AND m.member_type='user' AND m.member_id=person
         ORDER BY g.id LIMIT 257
    LOOP
        n:=n+1;
        SELECT * INTO STRICT affected FROM kaname.authority_group_member_scopes(grp,'user',person);
        IF affected.global_scope OR n>256 OR cardinality(owners)+cardinality(affected.accounts)>512 THEN
            owners:=NULL;
            EXIT;
        END IF;
        owners:=owners || affected.accounts;
        -- The relation reader also follows direct group facts, with or
        -- without the canonical #member suffix. They can exist without
        -- an AccessBinding. The subject index bounds both lookups.
        FOR fact IN
            SELECT f.object_type,f.object_id FROM ONLY kaname.relation_fact f
            WHERE f.subject IN ('group:' || grp,'group:' || grp || '#member')
            LIMIT 257
        LOOP
            n:=n+1;
            target_owner:=kaname.authority_policy_object_account(fact.object_type,fact.object_id);
            IF n>256 OR target_owner IS NULL OR cardinality(owners)>=512 THEN
                owners:=NULL;
                EXIT member_groups;
            END IF;
            owners:=array_append(owners,target_owner);
        END LOOP;
    END LOOP;
    -- ListSubjects walks the recipients, not the grants of its viewer.
    -- Its second marker is reserved and never names a principal.
    INSERT INTO kaname_history.page_changes(xid,scope)
        SELECT pg_current_xact_id(),prefix || suffix
        FROM (
            SELECT 'member-account:' || x AS prefix FROM unnest(owners) x
            UNION ALL
            SELECT CASE WHEN owners IS NULL THEN 'member-global' ELSE 'member-all' END
        ) paths
        CROSS JOIN unnest(ARRAY[subject_key,':reverse']) suffix
    ON CONFLICT DO NOTHING;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname_history.membership_expansion(text,text) FROM PUBLIC;

-- Storage primitive for a separately admitted, protected decision. No
-- runtime grants, no SECURITY DEFINER and no standalone public entry point.
-- The writer holds the global authority barrier before considering grants.
-- Reacquiring that transaction lock must not introduce another wait.
-- +goose StatementBegin
CREATE FUNCTION kaname_history.record_membership_access(
    actor text, key_digest bytea, op text, m_id text, owner_key text, person text,
    generation_key uuid, expected bigint, pause boolean, reason_code text)
RETURNS text LANGUAGE plpgsql VOLATILE STRICT SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    prior kaname_history.membership_changes%ROWTYPE;
    state kaname_history.membership_access%ROWTYPE;
    decision_time timestamptz;
BEGIN
    IF current_setting('transaction_isolation')<>'read committed' OR
       NOT pg_try_advisory_xact_lock(1262569283,0) OR NOT pg_try_advisory_xact_lock(1262569292,0) THEN
        RAISE EXCEPTION 'Retry protected membership decision' USING ERRCODE='40001';
    END IF;
    IF actor='' OR op='' OR octet_length(key_digest)<>32 OR expected<0 OR
       reason_code IS DISTINCT FROM (CASE WHEN pause THEN 'ABUSE' ELSE 'ABUSE_RESOLVED' END) THEN
        RAISE EXCEPTION 'Invalid membership transition' USING ERRCODE='22023';
    END IF;
    PERFORM FROM ONLY kaname.accounts a
        JOIN ONLY kaname.authority_account_access_state s ON s.account_id=a.id AND NOT s.suspended
        JOIN ONLY kaname.memberships m ON m.account_id=a.id AND m.user_id=person
        JOIN ONLY kaname_history.membership_instances i ON i.account_id=a.id AND i.user_id=person
            AND i.membership_id=m.id AND i.generation=generation_key
        WHERE a.id=owner_key AND a.owner_user_id IS DISTINCT FROM person AND m.id=m_id AND m.state='ACTIVE'
        FOR SHARE OF a,s,i NOWAIT FOR UPDATE OF m NOWAIT;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'No eligible active membership' USING ERRCODE='55000';
    END IF;

    SELECT * INTO prior FROM ONLY kaname_history.membership_changes e
        WHERE e.operator_id=actor AND e.request_key=key_digest;
    IF FOUND THEN
        IF (prior.membership_id,prior.account_id,prior.user_id,prior.incarnation,
            prior.before_revision,prior.suspended,prior.reason) IS DISTINCT FROM
           (m_id,owner_key,person,generation_key,expected,pause,reason_code) THEN
            RAISE EXCEPTION 'Different membership decision under the same key' USING ERRCODE='22023';
        END IF;
        RETURN prior.operation_id;
    END IF;
    SELECT * INTO state FROM ONLY kaname_history.membership_access s
        WHERE s.account_id=owner_key AND s.user_id=person FOR UPDATE NOWAIT;
    IF coalesce(state.revision,0)<>expected OR coalesce(state.suspended,false)=pause THEN
        RAISE EXCEPTION 'Stale membership transition' USING ERRCODE='55000';
    END IF;
    decision_time:=clock_timestamp();
    INSERT INTO kaname_history.membership_access
        (account_id,user_id,membership_id,incarnation,suspended,revision,reason,confirmed_at,operation_id)
    VALUES(owner_key,person,m_id,generation_key,pause,expected+1,reason_code,decision_time,op)
    ON CONFLICT (account_id,user_id) DO UPDATE SET
        membership_id=excluded.membership_id, incarnation=excluded.incarnation,
        admission=excluded.admission, suspended=excluded.suspended, revision=excluded.revision,
        reason=excluded.reason, confirmed_at=excluded.confirmed_at, operation_id=excluded.operation_id;
    INSERT INTO kaname_history.membership_changes
        (operation_id,operator_id,request_key,account_id,user_id,membership_id,incarnation,
         suspended,reason,before_revision,revision,confirmed_at)
    VALUES(op,actor,key_digest,owner_key,person,m_id,generation_key,pause,reason_code,expected,expected+1,decision_time);
    IF NOT pause THEN
        PERFORM kaname_history.membership_expansion(owner_key,person);
    END IF;
    RETURN op;
END $$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname_history.record_membership_access(text,bytea,text,text,text,text,uuid,bigint,boolean,text) FROM PUBLIC;

-- +goose Down
SELECT kaname.authority_protocol_drain();
-- +goose StatementBegin
DO $guard$
BEGIN
    IF EXISTS (SELECT FROM ONLY kaname_history.membership_changes) THEN
        RAISE EXCEPTION 'Retire membership transition receipts before downgrade' USING ERRCODE='55000';
    END IF;
END
$guard$;
-- +goose StatementEnd
DROP FUNCTION kaname_history.record_membership_access(text,bytea,text,text,text,text,uuid,bigint,boolean,text);
DROP FUNCTION kaname_history.membership_expansion(text,text);
DROP TABLE kaname_history.membership_changes;
