-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1061
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- Both writers hold the authority barrier. A single member can have
-- several owners including the retained scope of a registration. Resolve
-- the member by its dotted type and ID, never by a recipient's membership.
-- +goose StatementBegin
CREATE FUNCTION kaname.account_reconcile_scopes(targets jsonb)
RETURNS TABLE(kind text, target text, held boolean, cost integer)
LANGUAGE sql STABLE STRICT SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
    WITH members AS MATERIALIZED (
        SELECT DISTINCT m."ObjectType" AS typ,m."ObjectID" AS id
        FROM jsonb_to_recordset(targets) AS m("ObjectType" text,"ObjectID" text)
        WHERE m."ObjectType"<>'iam.user'
    ), external AS MATERIALIZED (
        SELECT m.*,c.object_type FROM members m
        JOIN kaname.catalog_resource c ON c.dotted=m.typ AND c.module<>'iam'
    ), owners AS (
        SELECT m.typ,m.id,t.account_id AS account FROM members m
        CROSS JOIN LATERAL kaname.operation_live_target(m.typ,m.id) t
        WHERE m.typ LIKE 'iam.%'
        UNION ALL
        SELECT m.typ,m.id,nullif(r.parent_account_id,'') FROM members m
        JOIN kaname.resource_mirror r ON r.object_type=m.typ AND r.object_id=m.id
        UNION ALL
        SELECT m.typ,m.id,p.account_id FROM members m
        JOIN kaname.resource_mirror r ON r.object_type=m.typ AND r.object_id=m.id
        JOIN ONLY kaname.projects p ON p.id=r.parent_project_id
        UNION ALL
        SELECT m.typ,m.id,r.account_id FROM external m
        JOIN kaname.resource_registration_scope r ON r.object_type=m.object_type AND r.object_id=m.id
        UNION ALL
        SELECT m.typ,m.id,CASE WHEN e.parent_type='account' THEN e.parent_id ELSE p.account_id END
        FROM external m JOIN kaname.resource_parent_edge e ON e.object_type=m.object_type AND e.object_id=m.id
        LEFT JOIN ONLY kaname.projects p ON e.parent_type='project' AND p.id=e.parent_id
        WHERE e.parent_type IN ('account','project')
    )
    SELECT m.typ,m.id,bool_or(o.account IS NOT NULL AND a.account_id IS NULL),count(*)::integer
    FROM members m LEFT JOIN owners o ON o.typ=m.typ AND o.id=m.id
    LEFT JOIN kaname.active_account_ids a ON a.account_id=o.account
    GROUP BY m.typ,m.id
$$;
-- +goose StatementEnd

-- V3 has certified the complete census, the runtime spool and the maximum
-- of effects. Only the owner can derive the subset, before refreshing the
-- decision clock. Local mirror obligations continue through V3 unchanged.
-- +goose StatementBegin
CREATE FUNCTION kaname.authority_cluster_binding_finalize_v4(p_binding text,p_rows integer,p_reads integer)
RETURNS TABLE(decision_at timestamptz,deferred integer[],logical_rows integer,logical_reads integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    invoker oid;
    snapshot jsonb;
    program jsonb;
    proof jsonb;
    blocked jsonb;
    ordinals integer[];
BEGIN
    SELECT oid INTO STRICT invoker FROM pg_catalog.pg_roles
     WHERE rolname=coalesce(nullif(current_setting('role'),'none'),session_user);
    IF NOT has_function_privilege(invoker,'kaname.authority_binding_stage_sequence_finalize_v3(text)','EXECUTE')
       OR NOT has_function_privilege(invoker,'kaname.authority_binding_epoch_lock(text[],jsonb)','EXECUTE') THEN
        RAISE EXCEPTION 'binding participant required' USING ERRCODE='42501';
    END IF;
    snapshot:=kaname._authority_binding_stage_snapshot_v3();
    program:=kaname._authority_sequence_store_v3();
    proof:=kaname.authority_protocol_attestation();
    IF proof->>'mode' IS DISTINCT FROM 'global' OR snapshot->>'consumed' IS DISTINCT FROM 'true'
       OR snapshot->>'binding_id' IS DISTINCT FROM p_binding OR snapshot->'accounts' IS DISTINCT FROM 'null'::jsonb
       OR snapshot->'mirror' IS DISTINCT FROM 'null'::jsonb OR program->'selected' IS DISTINCT FROM 'null'::jsonb
       OR program#>>'{frozen,kind}' IS DISTINCT FROM 'binding.stage'
       OR program#>>'{frozen,binding}' IS DISTINCT FROM p_binding
       OR program#>'{frozen,epochs}' IS DISTINCT FROM snapshot->'epochs'
       OR NOT EXISTS (SELECT FROM ONLY kaname.access_bindings b WHERE b.id=p_binding
                      AND b.scope=1 AND b.resource_type='cluster' AND b.resource_id=kaname.cluster_anchor()) THEN
        RAISE EXCEPTION 'prepared cluster binding required' USING ERRCODE='42501';
    END IF;
    IF p_rows IS NULL OR p_rows NOT BETWEEN 1 AND 100000 OR p_reads IS NULL OR p_reads NOT BETWEEN 2 AND 4096 THEN
        RAISE EXCEPTION 'cluster binding budget required' USING ERRCODE='54000';
    END IF;

    -- Each new tuple is accompanied by its ledger record, including
    -- completion for a single subject. Also cover pending members. Keep
    -- pure withdrawals eligible and defer the entire coordinate on a grant.
    WITH grants AS MATERIALIZED (
        SELECT DISTINCT c->>'coordinate' AS pos, coalesce(item->'Member',
            jsonb_build_object('ObjectType',item->'ObjectType','ObjectID',item->'ObjectID')) AS member
        FROM jsonb_array_elements(snapshot->'commands') c
        CROSS JOIN LATERAL jsonb_array_elements(CASE c#>>'{body,Kind}'
            WHEN 'members' THEN c#>'{body,Members}' WHEN 'record' THEN c#>'{body,Refs}'
            ELSE '[]'::jsonb END) item
        WHERE item->>'VerificationStatus' IS DISTINCT FROM 'REJECTED'
    ), owners AS MATERIALIZED (
        SELECT * FROM kaname.account_reconcile_scopes((SELECT jsonb_agg(member) FROM grants))
    )
    SELECT coalesce(jsonb_object_agg(g.pos,true) FILTER (WHERE o.held),'{}'::jsonb),
           1+coalesce(sum(o.cost),0)::integer
    INTO blocked,logical_rows FROM grants g JOIN owners o
        ON o.kind=g.member->>'ObjectType' AND o.target=g.member->>'ObjectID';
    logical_reads:=2;
    IF logical_rows>p_rows THEN
        RAISE EXCEPTION 'cluster binding owner budget exceeded' USING ERRCODE='54000';
    END IF;
    decision_at:=kaname.authority_binding_epoch_lock(NULL,snapshot->'epochs');
    IF decision_at IS NULL OR decision_at<=(program->>'staged_decision_at')::timestamptz THEN
        RAISE EXCEPTION 'cluster binding clock was not refreshed' USING ERRCODE='42501';
    END IF;
    deferred:=ARRAY[]::integer[];
    ordinals:=ARRAY[]::integer[];
    IF program#>>'{frozen,expires_at}' IS NULL OR (program#>>'{frozen,expires_at}')::timestamptz>decision_at THEN
        SELECT ARRAY(SELECT (c->>'command')::integer FROM jsonb_array_elements(snapshot->'commands') c
                     WHERE blocked ? (c->>'coordinate')) INTO deferred;
        SELECT ARRAY(SELECT (e->>'ordinal')::integer FROM jsonb_array_elements(program->'maximum') e
                     WHERE NOT blocked ? (e#>>'{origin,coordinate}') ORDER BY (e->>'ordinal')::integer) INTO ordinals;
    END IF;
    PERFORM kaname._authority_sequence_select_v3(ordinals,decision_at);
    PERFORM kaname._authority_binding_mirror_finalize_v3(p_binding);
    RETURN NEXT;
END $$;
-- +goose StatementEnd

-- The extra entry point checks both existing EXECUTE grants for the
-- original invoker before reading the private participant state.
GRANT EXECUTE ON FUNCTION kaname.authority_cluster_binding_finalize_v4(text,integer,integer) TO PUBLIC;
GRANT EXECUTE ON FUNCTION kaname.account_reconcile_scopes(jsonb) TO PUBLIC;

-- +goose Down
SELECT kaname.authority_protocol_drain();
LOCK TABLE kaname.authority_account_access_state IN SHARE ROW EXCLUSIVE MODE;
-- +goose StatementBegin
DO $guard$
BEGIN
    IF EXISTS (SELECT FROM ONLY kaname.authority_account_access_state WHERE suspended) THEN
        RAISE EXCEPTION 'Cannot remove write protection during account suspension' USING ERRCODE='55000';
    END IF;
END
$guard$;
-- +goose StatementEnd
DROP FUNCTION kaname.authority_cluster_binding_finalize_v4(text,integer,integer);
DROP FUNCTION kaname.account_reconcile_scopes(jsonb);
