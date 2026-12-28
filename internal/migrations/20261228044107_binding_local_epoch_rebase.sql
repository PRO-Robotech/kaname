-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка: docs/engineering/acceptance/active-active-postgresql.md
-- +goose Up
SELECT kaname.authority_protocol_drain();

-- +goose StatementBegin
-- The first read-committed rebase can race a registration before we obtain
-- the account locks. Check that final interval while holding all point keys
-- and the ordinary fence. The original owner routine proves complete, sealed,
-- disjoint registration intervals and rejects every other change.
DO $install$
DECLARE
    original text;
    definition text;
    previous constant text:=$before$        IF actual IS DISTINCT FROM p_expected THEN
            RAISE EXCEPTION 'binding stage changed' USING ERRCODE='40001';
        END IF;$before$;
    revised constant text:=$after$        IF actual IS DISTINCT FROM p_expected THEN
            SELECT d.epochs, d.logical_rows, d.logical_reads
              INTO STRICT p_expected, remaining_rows, remaining_reads
              FROM kaname.authority_binding_stage_rebase_account_delta_v1(
                  snapshot->>'binding_id',p_accounts,p_expected,remaining_rows,remaining_reads) d;
            logical_rows:=logical_rows+remaining_rows;
            logical_reads:=logical_reads+remaining_reads;
        END IF;$after$;
BEGIN
    SELECT p.prosrc INTO STRICT original FROM pg_proc p
    WHERE p.oid='kaname.authority_binding_local_epoch_lock_v1(text[],jsonb,integer,integer)'::regprocedure
      AND p.proowner=current_user::regrole;
    IF encode(sha256(convert_to(original,'UTF8')),'hex') IS DISTINCT FROM
       '14b6802decb6e3b67a7ae12330abade4262d6f348448fb01b2795fe577e17065'
       OR length(original)-length(replace(original,previous,''))<>length(previous)
       OR NOT EXISTS(SELECT FROM pg_proc p
          WHERE p.oid='kaname.authority_binding_stage_rebase_account_delta_v1(text,text[],jsonb,integer,integer)'::regprocedure
            AND p.proowner=current_user::regrole AND p.prosecdef
            AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp']
            AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=
                '48058dcef2ccb0dc301a003107188ce75b1ac092e7b93475d1cdf4b9a031d8d1') THEN
        RAISE EXCEPTION 'local binding epoch rebase requires the original owner routines' USING ERRCODE='55000';
    END IF;
    definition:=replace(original,previous,revised);
    definition:=replace(definition,'authority_binding_local_epoch_lock_v1.decision_at','authority_binding_local_epoch_lock_v2.decision_at');
    definition:=replace(definition,'    RETURN NEXT;',E'    held_epochs:=p_expected;\n    RETURN NEXT;');
    EXECUTE format('CREATE FUNCTION kaname.authority_binding_local_epoch_lock_v2(
        p_accounts text[],p_expected jsonb,p_rows integer,p_reads integer)
        RETURNS TABLE(decision_at timestamptz,logical_rows integer,logical_reads integer,held_epochs jsonb)
        LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS %L',definition);
END;
$install$;
GRANT EXECUTE ON FUNCTION kaname.authority_binding_local_epoch_lock_v2(text[],jsonb,integer,integer) TO PUBLIC;
-- +goose StatementEnd

-- +goose Down
SELECT kaname.authority_protocol_drain();
DROP FUNCTION kaname.authority_binding_local_epoch_lock_v2(text[],jsonb,integer,integer);
