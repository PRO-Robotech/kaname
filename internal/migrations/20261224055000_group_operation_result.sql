-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/account-suspension-across-modules.md
-- PRO-Robotech/kaname#1197

-- +goose Up
-- Encodes the confirmed row as kaname.cloud.iam.v1.Group, without an Any envelope.
-- Keep the field numbers and timestamp granularity in sync with group.proto
-- and internal/dto/toproto/group.go.
-- +goose StatementBegin
CREATE FUNCTION kaname_history.group_operation_result(g kaname.groups) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    field record;
    part record;
    zero_byte constant bytea := decode('00','hex');
    result bytea := ''::bytea;
    payload bytea;
    text_bytes bytea;
    n bigint;
BEGIN
    IF g.id IS NULL OR g.id='' OR g.created_at IS NULL OR NOT isfinite(g.created_at) THEN
        RAISE EXCEPTION 'Missing or invalid Group result' USING ERRCODE='22023';
    END IF;
    IF EXISTS (SELECT FROM jsonb_each(g.labels) e WHERE jsonb_typeof(e.value) NOT IN ('string','null'))
       OR EXISTS (SELECT FROM jsonb_each(g.access_labels) e WHERE jsonb_typeof(e.value) NOT IN ('string','null')) THEN
        RAISE EXCEPTION 'Invalid Group result labels' USING ERRCODE='22023';
    END IF;

    FOR field IN
        SELECT f.number, f.value, f.map_key FROM (
            SELECT s.number, s.value, NULL::text AS map_key
            FROM (VALUES (1,g.id),(2,g.account_id),(3,g.name),(4,g.description)) s(number,value)
            WHERE s.value<>''
            UNION ALL SELECT 5, l.value, l.key FROM jsonb_each_text(g.labels) l
            UNION ALL SELECT 6, NULL::text, NULL::text
                WHERE g.created_at<>TIMESTAMPTZ '0001-01-01 00:00:00+00'
            UNION ALL SELECT 7, l.value, l.key FROM jsonb_each_text(g.access_labels) l
        ) f ORDER BY f.number, f.map_key COLLATE "C"
    LOOP
        payload := ''::bytea;
        IF field.number IN (5,7) THEN
            -- Each repeated map entry contains two length-delimited strings.
            FOR part IN SELECT p.tag, p.value
                FROM (VALUES (10,field.map_key),(18,coalesce(field.value,''))) p(tag,value)
                ORDER BY p.tag
            LOOP
                text_bytes := convert_to(part.value,'UTF8');
                payload := payload || set_byte(zero_byte,0,part.tag);
                n := octet_length(text_bytes);
                WHILE n>127 LOOP
                    payload := payload || set_byte(zero_byte,0,((n & 127) | 128)::integer);
                    n := n >> 7;
                END LOOP;
                payload := payload || set_byte(zero_byte,0,n::integer) || text_bytes;
            END LOOP;
        ELSIF field.number=6 THEN
            -- The Go mapper truncates to seconds. At the Unix epoch the
            -- timestamp is present with an empty body. Go's zero time is absent.
            n := floor(extract(epoch FROM g.created_at))::bigint;
            IF n<>0 THEN
                payload := decode('08','hex');
                WHILE n<0 OR n>127 LOOP
                    payload := payload || set_byte(zero_byte,0,((n & 127) | 128)::integer);
                    -- Protobuf int64 shifts the two's-complement value logically.
                    n := (n >> 7) & ((1::bigint << 57)-1);
                END LOOP;
                payload := payload || set_byte(zero_byte,0,n::integer);
            END IF;
        ELSE
            payload := convert_to(field.value,'UTF8');
        END IF;

        result := result || set_byte(zero_byte,0,field.number*8+2);
        n := octet_length(payload);
        WHILE n>127 LOOP
            result := result || set_byte(zero_byte,0,((n & 127) | 128)::integer);
            n := n >> 7;
        END LOOP;
        result := result || set_byte(zero_byte,0,n::integer) || payload;
    END LOOP;
    RETURN result;
END $$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION kaname_history.group_operation_result(kaname.groups) FROM PUBLIC;
-- +goose StatementBegin
DO $acl$
DECLARE role_name name;
BEGIN
    FOR role_name IN
        SELECT DISTINCT r.rolname FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a
        JOIN pg_roles r ON r.oid=a.grantee
        WHERE p.oid='kaname_history.group_operation_result(kaname.groups)'::regprocedure AND a.grantee<>p.proowner
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION kaname_history.group_operation_result(kaname.groups) FROM %I',role_name);
    END LOOP;
END $acl$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION kaname_history.group_operation_result(kaname.groups);
