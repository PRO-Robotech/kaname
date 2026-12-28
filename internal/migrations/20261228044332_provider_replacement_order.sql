-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- PRO-Robotech/kaname#1282, PRO-Robotech/kaname#1288
-- Приёмка: docs/engineering/acceptance/workload-federation-r4.md (SAKey.Issue, PROVIDER_REF)

-- Drain protected issuers while updating the preparation, execution and
-- readiness routines. Preserve the admitted commands and their privileges.
-- A contested replacement row aborts before the previous writer requests
-- the credential write lock. Execution rechecks the trust deadlines.
-- +goose Up
SET LOCAL lock_timeout = '10s';
SELECT kaname.authority_protocol_require_owner();
SELECT pg_catalog.pg_advisory_xact_lock(1262569283,0);

-- +goose StatementBegin
DO $replacement$
DECLARE
    edit record;
    fragment text[];
    source text;
    definition text;
    attributes jsonb;
    revised text;
BEGIN
    FOR edit IN SELECT * FROM (VALUES
        (1, 'kaname.authority_sa_key_issue_prewait_v1(jsonb,jsonb,text,text,text,oid,text,text,text,text,bigint,text)'::regprocedure,
            '451e938979631e3d43d84c1205af4917d474b613d50b717540eb209075066bad', 'b9b2bd364e7280821fd8eb4717aa0708f67ed4dd46ce7bda9d76909009bde0f7',
            'v', 'void'::regtype,
            ARRAY[ARRAY[$fragment$        LOCK TABLE ONLY kaname.federated_subject_bindings IN SHARE ROW EXCLUSIVE MODE;
        IF v_replaces<>'' THEN
            PERFORM 1 FROM ONLY kaname.federated_subject_bindings b
                WHERE b.credential_id=v_replaces AND b.sva_id=image.sva_id
                  AND b.provider_id=v_provider_id AND b.subject=v_subject FOR UPDATE;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'SA credential replacement target mismatch' USING ERRCODE='22023',CONSTRAINT='sa_key_provider_ref_replacement_mismatch';
            END IF;$fragment$, $fragment$        IF v_replaces<>'' THEN
            -- Old exchanges hold this credential before touching the binding
            -- and requesting their write lock on the credential relation.
            BEGIN
                PERFORM 1 FROM ONLY kaname.service_account_oauth_clients c
                    WHERE c.id=v_replaces AND c.sva_id=image.sva_id
                      AND c.credential_kind='FEDERATED' AND c.trust_format='PROVIDER_REF'
                      AND EXISTS (SELECT FROM ONLY kaname.federated_subject_bindings b
                                  WHERE b.credential_id=c.id AND b.sva_id=c.sva_id
                                    AND b.provider_id=v_provider_id AND b.subject=v_subject)
                    FOR UPDATE OF c NOWAIT;
                IF NOT FOUND THEN
                    RAISE EXCEPTION 'SA credential replacement target mismatch' USING ERRCODE='22023',CONSTRAINT='sa_key_provider_ref_replacement_mismatch';
                END IF;
            EXCEPTION WHEN lock_not_available THEN
                RAISE EXCEPTION 'SA credential replacement credential is busy'
                    USING ERRCODE='40001',CONSTRAINT='sa_key_provider_ref_replacement_credential_busy';
            END;
        END IF;
        LOCK TABLE ONLY kaname.federated_subject_bindings IN SHARE ROW EXCLUSIVE MODE;
        IF v_replaces<>'' THEN
            -- Old revokers start at the binding. Roll back before waiting.
            BEGIN
                PERFORM 1 FROM ONLY kaname.federated_subject_bindings b
                    WHERE b.credential_id=v_replaces AND b.sva_id=image.sva_id
                      AND b.provider_id=v_provider_id AND b.subject=v_subject FOR UPDATE NOWAIT;
                IF NOT FOUND THEN
                    RAISE EXCEPTION 'SA credential replacement target mismatch' USING ERRCODE='22023',CONSTRAINT='sa_key_provider_ref_replacement_mismatch';
                END IF;
            EXCEPTION WHEN lock_not_available THEN
                RAISE EXCEPTION 'SA credential replacement binding is busy'
                    USING ERRCODE='40001',CONSTRAINT='sa_key_provider_ref_replacement_busy';
            END;$fragment$]]),
        (2, 'kaname.authority_sa_key_issue_execute_v1(timestamptz)'::regprocedure,
            '7380045512e2c49f9fbacf7960d2dba6c8ee104e4d63c837197be0f46bf84a70', 'ab6642c7336572374ad1ad57adba2bf7f3322333844fef2b6b804fc5751d6adf',
            'v', 'kaname.service_account_oauth_clients'::regtype,
            ARRAY[ARRAY[$fragment$    IF (held.image).expires_at IS NOT NULL AND (held.image).expires_at<=p_decision THEN
        RAISE EXCEPTION 'SA credential lifetime ended before issuance' USING ERRCODE='22023';
    END IF;$fragment$, $fragment$    IF (held.image).trust_format='PROVIDER_REF' THEN
        DECLARE issued kaname.service_account_oauth_clients;
        BEGIN
            -- The earlier checks precede quota and policy waits. Reconfirm the
            -- current snapshot and all five deadlines before any credential write.
            IF NOT EXISTS (
                SELECT FROM ONLY kaname.external_issuers i
                JOIN ONLY kaname.external_issuer_policies p
                  ON p.provider_id=i.id AND p.account_id=i.account_id
                JOIN ONLY kaname.external_issuer_keyset_snapshots s
                  ON s.provider_id=p.provider_id AND s.policy_version=p.version AND s.generation=p.active_generation
                WHERE i.id=(held.trust->>'provider_id') AND i.purpose='WORKLOAD' AND i.state='ACTIVE'
                  AND p.version=(held.trust->>'policy_version')::bigint AND p.digest=(held.trust->>'policy_digest')
                  AND p.active_generation>0
                  AND COALESCE(LEAST(i.not_after,p.not_after,s.stale_after,
                      NULLIF(held.trust->>'not_after','')::timestamptz,(held.image).expires_at)>clock_timestamp(),true)
            ) THEN
                RAISE EXCEPTION 'SA credential provider reference inactive at issuance'
                    USING ERRCODE='55000',CONSTRAINT='sa_key_provider_ref_chain_inactive';
            END IF;
            issued:=kaname._authority_sa_key_insert_exact_v1(held.image,held.trust,held.audit,held.actor_id,'iam.sa_key.issued');
            -- The mandatory audit trigger may wait for the SIEM budget after
            -- both writes. Check the actual pair before returning a receipt.
            IF NOT EXISTS (
                SELECT FROM ONLY kaname.federated_subject_bindings b
                JOIN ONLY kaname.external_issuers i ON i.id=b.provider_id AND i.account_id=b.account_id
                JOIN ONLY kaname.external_issuer_policies p
                  ON p.provider_id=b.provider_id AND p.version=b.policy_version
                 AND p.account_id=b.account_id AND p.digest=b.policy_digest
                JOIN ONLY kaname.external_issuer_keyset_snapshots s
                  ON s.provider_id=p.provider_id AND s.policy_version=p.version AND s.generation=p.active_generation
                WHERE b.credential_id=issued.id AND b.sva_id=issued.sva_id
                  AND b.provider_id=(held.trust->>'provider_id') AND b.subject=(held.trust->>'subject')
                  AND i.purpose='WORKLOAD' AND i.state='ACTIVE' AND p.active_generation>0
                  AND COALESCE(LEAST(i.not_after,p.not_after,s.stale_after,b.not_after,issued.expires_at)>clock_timestamp(),true)
            ) THEN
                RAISE EXCEPTION 'SA credential provider reference inactive after audit'
                    USING ERRCODE='55000',CONSTRAINT='sa_key_provider_ref_chain_inactive';
            END IF;
            RETURN NEXT issued;
            RETURN;
        END;
    ELSIF (held.image).expires_at IS NOT NULL AND (held.image).expires_at<=p_decision THEN
        RAISE EXCEPTION 'SA credential lifetime ended before issuance' USING ERRCODE='22023';
    END IF;$fragment$]]),
        (3, 'kaname.authority_sa_key_issue_ready_v1(oid,text,text,text,text,bigint,text)'::regprocedure,
            'cc8811def1f89d40e6f4d3652fd27f15a8f3b802d78ec786a0893707083942ad', 'f191a979652588e8576de1744c900346eeab1722fd6e10293dfe6ef31cdd60d2',
            's', 'boolean'::regtype,
            ARRAY[ARRAY['451e938979631e3d43d84c1205af4917d474b613d50b717540eb209075066bad', 'b9b2bd364e7280821fd8eb4717aa0708f67ed4dd46ce7bda9d76909009bde0f7'],
                  ARRAY['7380045512e2c49f9fbacf7960d2dba6c8ee104e4d63c837197be0f46bf84a70', 'ab6642c7336572374ad1ad57adba2bf7f3322333844fef2b6b804fc5751d6adf']])
    ) AS changes(position, routine, expected, result, volatility, returns_type, fragments) ORDER BY position
    LOOP
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid), to_jsonb(p)-'prosrc'
          INTO source, definition, attributes
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
          JOIN pg_catalog.pg_language l ON l.oid=p.prolang
         WHERE p.oid=edit.routine AND p.proowner=current_user::regrole
           AND n.nspname='kaname' AND n.nspowner=p.proowner AND l.lanname='plpgsql'
           AND p.prokind='f' AND p.prosecdef AND NOT (p.proisstrict OR p.proleakproof)
           AND p.provolatile::text=edit.volatility AND p.prorettype=edit.returns_type AND p.proparallel='u'
           AND p.proretset=(edit.position=2)
           AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.pronargdefaults=0 AND p.provariadic=0
           AND p.prosupport=0 AND p.probin IS NULL AND p.prosqlbody IS NULL
           AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'];
        IF NOT FOUND OR encode(sha256(convert_to(source,'UTF8')),'hex') IS DISTINCT FROM edit.expected
           OR length(definition)-length(replace(definition,source,''))<>length(source) THEN
            RAISE EXCEPTION 'unexpected SA credential replacement predecessor %',edit.routine USING ERRCODE='55000';
        END IF;
        revised:=source;
        FOREACH fragment SLICE 1 IN ARRAY edit.fragments LOOP
            revised:=replace(revised,fragment[1],fragment[2]);
        END LOOP;
        IF encode(sha256(convert_to(revised,'UTF8')),'hex') IS DISTINCT FROM edit.result THEN
            RAISE EXCEPTION 'invalid SA credential replacement patch %',edit.routine USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,source,revised);
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')
              FROM pg_catalog.pg_proc p WHERE p.oid=edit.routine AND to_jsonb(p)-'prosrc'=attributes)
           IS DISTINCT FROM edit.result THEN
            RAISE EXCEPTION 'invalid SA credential replacement installation %',edit.routine USING ERRCODE='55000';
        END IF;
    END LOOP;
END
$replacement$;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_require_owner();

-- +goose StatementBegin
DO $replacement_drain$
BEGIN
    IF NOT pg_catalog.pg_try_advisory_xact_lock(1262569283,0) THEN
        RAISE EXCEPTION 'provider replacement authority is busy' USING ERRCODE='55P03';
    END IF;
END
$replacement_drain$;
-- +goose StatementEnd

-- +goose StatementBegin
DO $replacement$
DECLARE
    edit record;
    fragment text[];
    source text;
    definition text;
    attributes jsonb;
    revised text;
BEGIN
    FOR edit IN SELECT * FROM (VALUES
        (1, 'kaname.authority_sa_key_issue_prewait_v1(jsonb,jsonb,text,text,text,oid,text,text,text,text,bigint,text)'::regprocedure,
            'b9b2bd364e7280821fd8eb4717aa0708f67ed4dd46ce7bda9d76909009bde0f7', '451e938979631e3d43d84c1205af4917d474b613d50b717540eb209075066bad',
            'v', 'void'::regtype,
            ARRAY[ARRAY[$fragment$        IF v_replaces<>'' THEN
            -- Old exchanges hold this credential before touching the binding
            -- and requesting their write lock on the credential relation.
            BEGIN
                PERFORM 1 FROM ONLY kaname.service_account_oauth_clients c
                    WHERE c.id=v_replaces AND c.sva_id=image.sva_id
                      AND c.credential_kind='FEDERATED' AND c.trust_format='PROVIDER_REF'
                      AND EXISTS (SELECT FROM ONLY kaname.federated_subject_bindings b
                                  WHERE b.credential_id=c.id AND b.sva_id=c.sva_id
                                    AND b.provider_id=v_provider_id AND b.subject=v_subject)
                    FOR UPDATE OF c NOWAIT;
                IF NOT FOUND THEN
                    RAISE EXCEPTION 'SA credential replacement target mismatch' USING ERRCODE='22023',CONSTRAINT='sa_key_provider_ref_replacement_mismatch';
                END IF;
            EXCEPTION WHEN lock_not_available THEN
                RAISE EXCEPTION 'SA credential replacement credential is busy'
                    USING ERRCODE='40001',CONSTRAINT='sa_key_provider_ref_replacement_credential_busy';
            END;
        END IF;
        LOCK TABLE ONLY kaname.federated_subject_bindings IN SHARE ROW EXCLUSIVE MODE;
        IF v_replaces<>'' THEN
            -- Old revokers start at the binding. Roll back before waiting.
            BEGIN
                PERFORM 1 FROM ONLY kaname.federated_subject_bindings b
                    WHERE b.credential_id=v_replaces AND b.sva_id=image.sva_id
                      AND b.provider_id=v_provider_id AND b.subject=v_subject FOR UPDATE NOWAIT;
                IF NOT FOUND THEN
                    RAISE EXCEPTION 'SA credential replacement target mismatch' USING ERRCODE='22023',CONSTRAINT='sa_key_provider_ref_replacement_mismatch';
                END IF;
            EXCEPTION WHEN lock_not_available THEN
                RAISE EXCEPTION 'SA credential replacement binding is busy'
                    USING ERRCODE='40001',CONSTRAINT='sa_key_provider_ref_replacement_busy';
            END;$fragment$, $fragment$        LOCK TABLE ONLY kaname.federated_subject_bindings IN SHARE ROW EXCLUSIVE MODE;
        IF v_replaces<>'' THEN
            PERFORM 1 FROM ONLY kaname.federated_subject_bindings b
                WHERE b.credential_id=v_replaces AND b.sva_id=image.sva_id
                  AND b.provider_id=v_provider_id AND b.subject=v_subject FOR UPDATE;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'SA credential replacement target mismatch' USING ERRCODE='22023',CONSTRAINT='sa_key_provider_ref_replacement_mismatch';
            END IF;$fragment$]]),
        (2, 'kaname.authority_sa_key_issue_execute_v1(timestamptz)'::regprocedure,
            'ab6642c7336572374ad1ad57adba2bf7f3322333844fef2b6b804fc5751d6adf', '7380045512e2c49f9fbacf7960d2dba6c8ee104e4d63c837197be0f46bf84a70',
            'v', 'kaname.service_account_oauth_clients'::regtype,
            ARRAY[ARRAY[$fragment$    IF (held.image).trust_format='PROVIDER_REF' THEN
        DECLARE issued kaname.service_account_oauth_clients;
        BEGIN
            -- The earlier checks precede quota and policy waits. Reconfirm the
            -- current snapshot and all five deadlines before any credential write.
            IF NOT EXISTS (
                SELECT FROM ONLY kaname.external_issuers i
                JOIN ONLY kaname.external_issuer_policies p
                  ON p.provider_id=i.id AND p.account_id=i.account_id
                JOIN ONLY kaname.external_issuer_keyset_snapshots s
                  ON s.provider_id=p.provider_id AND s.policy_version=p.version AND s.generation=p.active_generation
                WHERE i.id=(held.trust->>'provider_id') AND i.purpose='WORKLOAD' AND i.state='ACTIVE'
                  AND p.version=(held.trust->>'policy_version')::bigint AND p.digest=(held.trust->>'policy_digest')
                  AND p.active_generation>0
                  AND COALESCE(LEAST(i.not_after,p.not_after,s.stale_after,
                      NULLIF(held.trust->>'not_after','')::timestamptz,(held.image).expires_at)>clock_timestamp(),true)
            ) THEN
                RAISE EXCEPTION 'SA credential provider reference inactive at issuance'
                    USING ERRCODE='55000',CONSTRAINT='sa_key_provider_ref_chain_inactive';
            END IF;
            issued:=kaname._authority_sa_key_insert_exact_v1(held.image,held.trust,held.audit,held.actor_id,'iam.sa_key.issued');
            -- The mandatory audit trigger may wait for the SIEM budget after
            -- both writes. Check the actual pair before returning a receipt.
            IF NOT EXISTS (
                SELECT FROM ONLY kaname.federated_subject_bindings b
                JOIN ONLY kaname.external_issuers i ON i.id=b.provider_id AND i.account_id=b.account_id
                JOIN ONLY kaname.external_issuer_policies p
                  ON p.provider_id=b.provider_id AND p.version=b.policy_version
                 AND p.account_id=b.account_id AND p.digest=b.policy_digest
                JOIN ONLY kaname.external_issuer_keyset_snapshots s
                  ON s.provider_id=p.provider_id AND s.policy_version=p.version AND s.generation=p.active_generation
                WHERE b.credential_id=issued.id AND b.sva_id=issued.sva_id
                  AND b.provider_id=(held.trust->>'provider_id') AND b.subject=(held.trust->>'subject')
                  AND i.purpose='WORKLOAD' AND i.state='ACTIVE' AND p.active_generation>0
                  AND COALESCE(LEAST(i.not_after,p.not_after,s.stale_after,b.not_after,issued.expires_at)>clock_timestamp(),true)
            ) THEN
                RAISE EXCEPTION 'SA credential provider reference inactive after audit'
                    USING ERRCODE='55000',CONSTRAINT='sa_key_provider_ref_chain_inactive';
            END IF;
            RETURN NEXT issued;
            RETURN;
        END;
    ELSIF (held.image).expires_at IS NOT NULL AND (held.image).expires_at<=p_decision THEN
        RAISE EXCEPTION 'SA credential lifetime ended before issuance' USING ERRCODE='22023';
    END IF;$fragment$, $fragment$    IF (held.image).expires_at IS NOT NULL AND (held.image).expires_at<=p_decision THEN
        RAISE EXCEPTION 'SA credential lifetime ended before issuance' USING ERRCODE='22023';
    END IF;$fragment$]]),
        (3, 'kaname.authority_sa_key_issue_ready_v1(oid,text,text,text,text,bigint,text)'::regprocedure,
            'f191a979652588e8576de1744c900346eeab1722fd6e10293dfe6ef31cdd60d2', 'cc8811def1f89d40e6f4d3652fd27f15a8f3b802d78ec786a0893707083942ad',
            's', 'boolean'::regtype,
            ARRAY[ARRAY['b9b2bd364e7280821fd8eb4717aa0708f67ed4dd46ce7bda9d76909009bde0f7', '451e938979631e3d43d84c1205af4917d474b613d50b717540eb209075066bad'],
                  ARRAY['ab6642c7336572374ad1ad57adba2bf7f3322333844fef2b6b804fc5751d6adf', '7380045512e2c49f9fbacf7960d2dba6c8ee104e4d63c837197be0f46bf84a70']])
    ) AS changes(position, routine, expected, result, volatility, returns_type, fragments) ORDER BY position
    LOOP
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid), to_jsonb(p)-'prosrc'
          INTO source, definition, attributes
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
          JOIN pg_catalog.pg_language l ON l.oid=p.prolang
         WHERE p.oid=edit.routine AND p.proowner=current_user::regrole
           AND n.nspname='kaname' AND n.nspowner=p.proowner AND l.lanname='plpgsql'
           AND p.prokind='f' AND p.prosecdef AND NOT (p.proisstrict OR p.proleakproof)
           AND p.provolatile::text=edit.volatility AND p.prorettype=edit.returns_type AND p.proparallel='u'
           AND p.proretset=(edit.position=2)
           AND p.proargmodes IS NULL AND p.proallargtypes IS NULL AND p.pronargdefaults=0 AND p.provariadic=0
           AND p.prosupport=0 AND p.probin IS NULL AND p.prosqlbody IS NULL
           AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'];
        IF NOT FOUND OR encode(sha256(convert_to(source,'UTF8')),'hex') IS DISTINCT FROM edit.expected
           OR length(definition)-length(replace(definition,source,''))<>length(source) THEN
            RAISE EXCEPTION 'unexpected SA credential replacement predecessor %',edit.routine USING ERRCODE='55000';
        END IF;
        revised:=source;
        FOREACH fragment SLICE 1 IN ARRAY edit.fragments LOOP
            revised:=replace(revised,fragment[1],fragment[2]);
        END LOOP;
        IF encode(sha256(convert_to(revised,'UTF8')),'hex') IS DISTINCT FROM edit.result THEN
            RAISE EXCEPTION 'invalid SA credential replacement patch %',edit.routine USING ERRCODE='55000';
        END IF;
        EXECUTE replace(definition,source,revised);
        IF (SELECT encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')
              FROM pg_catalog.pg_proc p WHERE p.oid=edit.routine AND to_jsonb(p)-'prosrc'=attributes)
           IS DISTINCT FROM edit.result THEN
            RAISE EXCEPTION 'invalid SA credential replacement installation %',edit.routine USING ERRCODE='55000';
        END IF;
    END LOOP;
END
$replacement$;
-- +goose StatementEnd
