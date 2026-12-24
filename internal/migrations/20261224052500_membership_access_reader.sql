-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1197

-- +goose Up
-- The owner reads the private rows. The role seat receives only the explicitly
-- installed function entry points and keeps its existing table privileges.
-- +goose StatementBegin
CREATE FUNCTION kaname_history.require_membership_reader(discovery boolean) RETURNS jsonb
LANGUAGE plpgsql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $reader$
DECLARE
    owner_session boolean := session_user=current_user;
    proof jsonb;
    frame_oid oid;
    frame record;
BEGIN
    PERFORM kaname.authority_protocol_require_owner();
    IF current_setting('role') NOT IN ('none',session_user) OR pg_is_in_recovery() THEN
        RAISE EXCEPTION 'Membership reader unavailable' USING ERRCODE='42501';
    END IF;
    IF NOT owner_session THEN
        IF kaname_history.membership_writer_ready() IS DISTINCT FROM true THEN
            RAISE EXCEPTION 'Membership writer enrollment required' USING ERRCODE='42501';
        END IF;
    END IF;
    IF discovery THEN
        IF current_setting('transaction_read_only')<>'on'
           OR current_setting('transaction_isolation') NOT IN ('repeatable read','serializable') THEN
            RAISE EXCEPTION 'Membership discovery snapshot required' USING ERRCODE='42501';
        END IF;
        RETURN NULL;
    END IF;
    IF current_setting('transaction_read_only')<>'off' OR current_setting('transaction_isolation')<>'read committed'
       OR (SELECT count(DISTINCT classid) FROM pg_catalog.pg_locks
           WHERE pid=pg_backend_pid() AND locktype='advisory' AND mode='ExclusiveLock' AND granted
             AND classid IN (1262569283::oid,1262569292::oid) AND objid=0 AND objsubid=2)<>2 THEN
        RAISE EXCEPTION 'Held global membership decision required' USING ERRCODE='42501';
    END IF;
    IF owner_session THEN
        RETURN NULL;
    END IF;
    proof:=kaname.authority_protocol_attestation();
    frame_oid:=pg_catalog.to_regclass('pg_temp.kaname_membership_work');
    IF proof->>'mode' IS DISTINCT FROM 'global' OR proof->>'kind' IS DISTINCT FROM 'identity'
       OR NOT coalesce((proof->>'writer_contract',proof->>'purpose') IN
           (('1','participant'),('2','decision')),false)
       OR proof->>'consumer_finalized' IS DISTINCT FROM 'true'
       OR (proof->>'invoker_oid')::oid IS DISTINCT FROM session_user::regrole::oid
       OR (proof->>'backend')::integer IS DISTINCT FROM pg_backend_pid()
       OR (proof->>'transaction_id')::xid8 IS DISTINCT FROM pg_current_xact_id_if_assigned()
       OR NOT EXISTS (SELECT FROM pg_catalog.pg_class c
           WHERE c.oid=frame_oid AND c.relowner=current_user::regrole
             AND c.relnamespace=pg_my_temp_schema() AND c.relkind='r' AND c.relpersistence='t'
             AND NOT(c.relhasrules OR c.relhastriggers OR c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition)
             AND NOT EXISTS (SELECT FROM pg_catalog.pg_inherits i WHERE c.oid IN (i.inhrelid,i.inhparent))
             AND NOT EXISTS (SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>c.relowner)
             AND NOT EXISTS (SELECT FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attacl IS NOT NULL)) THEN
        RAISE EXCEPTION 'Held global membership decision required' USING ERRCODE='42501';
    END IF;
    SELECT w.identity,w.arguments,w.session_ref,w.issuance_ref INTO frame FROM ONLY pg_temp.kaname_membership_work w
     WHERE w.singleton;
    IF NOT FOUND OR (frame.identity-ARRAY['decision_at','consumer_finalized']) IS DISTINCT FROM
                    (proof-ARRAY['decision_at','consumer_finalized'])
       OR ((frame.identity->>'decision_at')::timestamptz < (proof->>'decision_at')::timestamptz) IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'Held global membership decision required' USING ERRCODE='42501';
    END IF;
    RETURN jsonb_build_object('arguments',frame.arguments,'session',frame.session_ref,
        'issuance',frame.issuance_ref,'decision_at',proof->>'decision_at');
END;
$reader$;
-- +goose StatementEnd

-- A discovery or replay with no expected user and revision receives only
-- the current pair. The exact resume comparison additionally reads the
-- pause witness and the account owner. A retained restriction is keyed
-- by account and user even if its incarnation is no longer current.
-- +goose StatementBegin
CREATE FUNCTION kaname.membership_access_read_pair(
    p_membership text,p_account text,p_user text,p_revision bigint,p_discovery boolean
) RETURNS TABLE(user_id text,incarnation uuid,revision bigint,account_revision bigint,suspended boolean,
    account_owner text,pause_incarnation uuid,pause_admission uuid,snapshot_at timestamptz)
LANGUAGE plpgsql STABLE SECURITY DEFINER ROWS 1 SET search_path=pg_catalog,pg_temp AS $pair$
DECLARE
    witness jsonb;
BEGIN
    IF p_membership IS NULL OR p_membership='' OR p_account IS NULL OR p_account='' OR p_discovery IS NULL
       OR (p_user IS NULL)<>(p_revision IS NULL) OR p_user='' OR p_revision<0 THEN
        RETURN;
    END IF;
    witness:=kaname_history.require_membership_reader(p_discovery);
    IF witness IS NOT NULL AND (
       (witness#>>'{arguments,membership}',witness#>>'{arguments,account}') IS DISTINCT FROM (p_membership,p_account)
       OR (p_user IS NOT NULL AND
           (witness#>>'{arguments,person}',(witness#>>'{arguments,revision}')::bigint) IS DISTINCT FROM (p_user,p_revision))) THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT m.user_id,i.generation,coalesce(s.revision,0),x.revision,coalesce(s.suspended,false),
           CASE WHEN p_user IS NOT NULL THEN a.owner_user_id END,
           CASE WHEN p_user IS NOT NULL AND s.membership_id=m.id THEN s.incarnation END,
           CASE WHEN p_user IS NOT NULL AND s.membership_id=m.id THEN s.admission END,
           statement_timestamp()
      FROM ONLY kaname.memberships m
      JOIN ONLY kaname.accounts a ON a.id=m.account_id AND a.owner_user_id<>m.user_id
      JOIN ONLY kaname.authority_account_access_state x ON x.account_id=a.id AND NOT x.suspended
      JOIN ONLY kaname_history.membership_instances i ON i.account_id=a.id AND i.user_id=m.user_id AND i.membership_id=m.id
      LEFT JOIN ONLY kaname_history.membership_access s ON s.account_id=a.id AND s.user_id=m.user_id
     WHERE m.id=p_membership AND a.id=p_account AND m.state='ACTIVE'
       AND (p_user IS NULL OR (m.user_id=p_user AND coalesce(s.revision,0)=p_revision));
END;
$pair$;
-- +goose StatementEnd

-- Keep the login, issuance and factor checks together on the held snapshot.
-- The operation stamp already checks the exact issuance and target account.
-- The caller separately compares its stored admission stamp to the command.
-- +goose StatementBegin
CREATE FUNCTION kaname.membership_access_session_current(
    p_actor text,p_session text,p_issuance text,p_account text,p_scope text,p_at timestamptz
) RETURNS boolean LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $session$
DECLARE
    witness jsonb;
BEGIN
    witness:=kaname_history.require_membership_reader(false);
    IF witness IS NOT NULL AND
       (witness#>>'{arguments,actor}',witness->>'session',witness->>'issuance',witness#>>'{arguments,account}',
        witness#>>'{arguments,scope_mode}',(witness->>'decision_at')::timestamptz) IS DISTINCT FROM
       (p_actor,p_session,p_issuance,p_account,p_scope,p_at) THEN
        RETURN false;
    END IF;
    RETURN p_actor<>'' AND p_session<>'' AND p_issuance<>'' AND p_account<>''
       AND p_scope IN ('global','account') AND isfinite(p_at) AND p_at<=statement_timestamp()
       AND EXISTS (
           SELECT FROM kaname.operation_live_session(p_actor,p_session,NULL) l
            WHERE l.session_id=p_session AND l.scope_mode=p_scope
              AND (p_scope='global' OR l.account_id=p_account))
       AND kaname.operation_session_stamp('kaname.membership-access',p_actor,p_session,p_issuance,p_account) IS NOT NULL
       AND kaname.account_access_factor_current(p_actor,p_session,p_at);
END;
$session$;
-- +goose StatementEnd

-- The executor has no direct access to operation_live_instances. Read
-- the same bounded ownership projection as decisionScopeRows, including
-- external parent edges. No operation, generation or user data is returned.
-- +goose StatementBegin
CREATE FUNCTION kaname.membership_access_fact_scopes(kinds text[],ids text[])
RETURNS TABLE(active boolean,account_id text,global boolean)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER ROWS 256 SET search_path=pg_catalog,pg_temp AS $scopes$
DECLARE witness jsonb;
BEGIN
    witness:=kaname_history.require_membership_reader(false);
    IF cardinality(kinds) NOT BETWEEN 1 AND 256 OR cardinality(kinds)<>cardinality(ids)
       OR array_ndims(kinds)<>1 OR array_ndims(ids)<>1
       OR (witness IS NOT NULL AND ((witness#>>'{arguments,pause}') IS DISTINCT FROM 'false'
           OR (witness#>>'{arguments,step}') NOT IN ('admit','apply'))) THEN
        RAISE EXCEPTION 'Held membership restoration required' USING ERRCODE='42501';
    END IF;
    RETURN QUERY SELECT paths.active,paths.account_id,paths.global FROM (
   SELECT q.ordinal, CASE
     WHEN q.kind='cluster' THEN q.id IN (kaname.cluster_anchor(),'*')
     WHEN q.kind='iam_fgaproxy' THEN q.id='system'
     WHEN q.id IN ('','*') THEN false
     WHEN q.kind='membership' THEN membership.account_id IS NOT NULL
     WHEN q.native IS NOT NULL THEN t.generation IS NOT NULL AND (
       t.account_id IS NULL OR EXISTS (
         SELECT FROM kaname.active_account_ids a WHERE a.account_id=t.account_id))
     ELSE external.active
   END AS active,
   coalesce(t.account_id,membership.account_id,external.account_id,'') AS account_id,
   CASE q.kind
     WHEN 'cluster' THEN q.id IN (kaname.cluster_anchor(),'*')
     WHEN 'iam_fgaproxy' THEN q.id='system'
     ELSE t.generation IS NOT NULL AND t.account_id IS NULL
   END AS global
   FROM (
     SELECT question.*, CASE kind
       WHEN 'account' THEN 'iam.account'
       WHEN 'project' THEN 'iam.project'
       WHEN 'iam_group' THEN 'iam.group'
       WHEN 'group' THEN 'iam.group'
       WHEN 'iam_service_account' THEN 'iam.serviceAccount'
       WHEN 'service_account' THEN 'iam.serviceAccount'
       WHEN 'iam_role' THEN 'iam.role'
       WHEN 'iam_access_binding' THEN 'iam.accessBinding'
       WHEN 'iam_user' THEN 'iam.user'
       WHEN 'user' THEN 'iam.user'
     END AS native
     FROM unnest($1::text[],$2::text[]) WITH ORDINALITY AS question(kind,id,ordinal)
   ) q
   LEFT JOIN LATERAL kaname.operation_live_target(q.native,nullif(nullif(q.id,''),'*')) t ON true
   LEFT JOIN LATERAL (
       SELECT m.account_id FROM ONLY kaname.memberships m
       JOIN kaname.active_account_ids a ON a.account_id=m.account_id
       WHERE q.kind='membership' AND q.id NOT IN ('','*') AND m.id=q.id
   ) membership ON true
   CROSS JOIN LATERAL (
       SELECT count(*)>0 AS active,
              CASE WHEN count(DISTINCT a.account_id)=1 THEN min(a.account_id) END AS account_id
       FROM kaname.catalog_resource c
       JOIN kaname.resource_mirror m ON m.object_type=c.dotted AND m.object_id=q.id
       CROSS JOIN LATERAL (
         SELECT array_remove(array_agg(DISTINCT e.parent_id) FILTER (WHERE e.parent_type='project'),NULL) projects,
                array_remove(array_agg(DISTINCT e.parent_id) FILTER (WHERE e.parent_type='account'),NULL) accounts
         FROM kaname.resource_parent_edge e
         WHERE e.object_type=c.object_type AND e.object_id=m.object_id
       ) edges
       LEFT JOIN kaname.projects p ON p.id=coalesce(nullif(m.parent_project_id,''),edges.projects[1])
       JOIN kaname.active_account_ids a ON a.account_id=coalesce(p.account_id,nullif(m.parent_account_id,''),edges.accounts[1])
       WHERE q.native IS NULL AND q.kind NOT IN ('cluster','iam_fgaproxy','membership') AND q.id NOT IN ('','*')
         AND c.object_type=q.kind AND c.live AND c.module<>'iam'
         AND (coalesce(nullif(m.parent_project_id,''),edges.projects[1]) IS NULL OR p.id IS NOT NULL)
         AND m.parent_account_id IN ('',a.account_id)
         AND (edges.accounts IS NULL OR edges.accounts=ARRAY[a.account_id])
         AND (edges.projects IS NULL OR edges.projects=ARRAY[p.id])
   ) external
    ) paths ORDER BY paths.ordinal;
END;
$scopes$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $acl$
DECLARE
    entry regprocedure;
    recipient name;
BEGIN
    FOREACH entry IN ARRAY ARRAY[
        'kaname_history.require_membership_reader(boolean)'::regprocedure,
        'kaname.membership_access_fact_scopes(text[],text[])'::regprocedure,
        'kaname.membership_access_read_pair(text,text,text,bigint,boolean)'::regprocedure,
        'kaname.membership_access_session_current(text,text,text,text,text,timestamptz)'::regprocedure
    ] LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',entry);
        FOR recipient IN
            SELECT DISTINCT r.rolname FROM pg_catalog.pg_proc p
              CROSS JOIN LATERAL pg_catalog.aclexplode(p.proacl) a
              JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
             WHERE p.oid=entry AND a.grantee<>p.proowner
        LOOP
            EXECUTE format('REVOKE ALL ON FUNCTION %s FROM %I',entry,recipient);
        END LOOP;
    END LOOP;
END;
$acl$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION kaname.membership_access_fact_scopes(text[],text[]);
DROP FUNCTION kaname.membership_access_session_current(text,text,text,text,text,timestamptz);
DROP FUNCTION kaname.membership_access_read_pair(text,text,text,bigint,boolean);
DROP FUNCTION kaname_history.require_membership_reader(boolean);
