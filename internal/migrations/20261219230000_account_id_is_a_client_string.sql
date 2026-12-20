-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
--
-- account_id_is_a_client_string — ИДЕНТИФИКАТОР АККАУНТА — СТРОКА, ЗАДАННАЯ
-- КЛИЕНТОМ (задача PRO-Robotech/kaname#1052).
--
-- Санкция: приёмка
-- `docs/engineering/acceptance/account-id-may-be-supplied-at-create.md`,
-- решения Р5 и Р6а, сценарии AID-14, AID-18, AID-32, AID-33, AID-35, AID-38,
-- AID-40 и AID-41. Доводы там; здесь — то, что нужно читателю СХЕМЫ.
--
-- =============================================================================
-- ЗАЧЕМ
-- =============================================================================
-- Администратор облака задаёт идентификатор аккаунта строкой, понятной людям
-- (логин площадки потребителя), а не только формой генератора. Два правила,
-- которые держала случайность генератора, теперь держит база:
--
--   - выданный идентификатор не выдаётся повторно (Р5) — для ВСЕЙ формы
--     аккаунта, а не только для формы генератора;
--   - строка обозначает не больше одного аккаунта (Р6а): идентификатор не
--     совпадает с именем или идентификатором другого живого аккаунта, имя — с
--     идентификатором другого живого аккаунта, и совпадение судится после
--     свёртки похожих знаков (`o` → `0`, `i` и `l` → `1`). Пара «имя ↔ имя
--     другого» по-прежнему сравнивается побайтово ключом `accounts_name_unique`.
--
-- =============================================================================
-- ФОРМА АККАУНТА — НОВОЙ ФУНКЦИЕЙ, ПРЕЖНЯЯ НЕ ТРОНУТА
-- =============================================================================
-- `account_id_has_account_form` — синтаксическая часть формы Р2 (а)–(г): от 3 до
-- 30 знаков; строчные латинские буквы, цифры и дефис, перечисленные ЯВНО, без
-- диапазонов; первая — буква, последняя — буква или цифра; двух дефисов подряд
-- нет. Резерв (д) схема не судит: строка резерва через контракт в таблицу не
-- попадает, её отвергает распознаватель службы до операции. Паритет функции с
-- распознавателем службы судит проба AID-33 по таблицам AID-05/AID-06.
--
-- Прежняя `account_id_has_generator_form` НЕ расширяется: её читает и правило
-- имени Р6 (`accounts_name_is_not_a_foreign_id`). Расширенная, она сделала бы
-- недопустимым почти всякое имя, а строки, уже лежащие в таблице, нарушали бы
-- проверку молча до первой своей правки.
--
-- =============================================================================
-- РЕЕСТР ВЫДАННЫХ — ВСЯ ФОРМА АККАУНТА
-- =============================================================================
-- Проверка реестра и отбор триггера на вставку аккаунта переходят на форму
-- аккаунта; обратное заполнение повторяется по тем же четырём источникам и на
-- уже внесённых строках не отказывает. Запись в обход службы с идентификатором
-- вне формы по-прежнему в реестр не вносится — граница редакции 3, а не
-- послабление.
--
-- =============================================================================
-- ПРАВИЛО Р6а — ТАБЛИЦА СТРОК АККАУНТОВ, НЕ BEFORE-ТРИГГЕР
-- =============================================================================
-- Правило несимметрично (пары с идентификатором — после свёртки, «имя ↔ имя» —
-- побайтово), поэтому одним индексом UNIQUE на `accounts` оно не выражается.
-- Носитель — таблица `authority_account_handles`, ключ которой — СВЁРНУТАЯ строка:
--
--   - строка идентификатора живого аккаунта — запись с `account_id`, ровно одна
--     на строку (первичный ключ): второй идентификатор и любое имя другого
--     аккаунта с той же свёрнутой строкой отвергаются ключом;
--   - строка имени — запись без `account_id` со счётом имён, которые в неё
--     свёртываются: имена разных аккаунтов одну запись делят, а на запись
--     идентификатора имя не ложится (отказ с тем же именем ключа);
--   - имя, свёртывающееся в собственный идентификатор, записи не заводит: это
--     умолчание, и собственная пара не конфликтует.
--
-- Записи ведёт триггер `AFTER INSERT OR DELETE OR UPDATE OF id, name` — после
-- строки, а не до неё. Вставка аккаунта пишет `ON CONFLICT DO NOTHING` без цели:
-- BEFORE-триггер внёс бы запись и для вставки, которую затем проглотил ключ
-- имени, и оставил бы в таблице сироту за несостоявшимся аккаунтом, а перебор
-- имени личного аккаунта той же транзакцией регистрации упирался бы в неё.
-- AFTER-триггер строки, которой нет, не видит.
--
-- Записи одной строки аккаунта трогаются в ПОРЯДКЕ СВЁРНУТЫХ СТРОК: две
-- транзакции, задевающие одни и те же строки, берут их блокировки одним
-- порядком и не встают в мёртвую взаимную блокировку. Решение принимается на
-- захваченной записи: незафиксированная запись другой транзакции сперва
-- дожидается своего исхода (ban #10 — проверки перед вставкой нет).
--
-- Только ЖИВЫЕ строки: удаление аккаунта и правка имени освобождают строку.
-- Повторную выдачу идентификатора держит реестр, а не эта таблица.
--
-- =============================================================================
-- НАРУШИТЕЛИ — ГРОМКИЙ ОТКАЗ ДО ЛЮБОЙ ПРАВКИ
-- =============================================================================
-- Живые аккаунты, чьё имя или идентификатор совпадает после свёртки с
-- идентификатором другого живого аккаунта, считаются до установки правила;
-- есть хоть один — накат отказывает текстом с правилом и числом строк и ничего
-- не меняет (одна транзакция). Ожидаемое число — 0.
--
-- Таблица аккаунтов захватывается первым оператором: вставка прежнего пода,
-- начатая до наката, фиксируется до захвата и видна заполнению; пришедшая после
-- захвата ждёт конца наката и проходит через новый триггер.
--
-- =============================================================================
-- ОТКАТ. Форма генератора восстанавливается лишь при совместимой истории.
-- Одна выдача вне этой формы, в том числе удалённому аккаунту, требует
-- исправления вперёд. Реестр остаётся на месте вместе со всеми ключами.

-- +goose Up

SELECT kaname.authority_protocol_drain();
LOCK TABLE kaname.accounts, kaname.issued_account_ids IN SHARE ROW EXCLUSIVE MODE;

-- +goose StatementBegin
CREATE FUNCTION kaname.account_id_has_account_form(v text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE
    AS $$
SELECT coalesce(
    length(v) BETWEEN 3 AND 30
    AND v ~ '^[abcdefghijklmnopqrstuvwxyz][abcdefghijklmnopqrstuvwxyz0123456789-]*[abcdefghijklmnopqrstuvwxyz0123456789]$'
    AND strpos(v, '--') = 0,
    false)
$$;
-- +goose StatementEnd

COMMENT ON FUNCTION kaname.account_id_has_account_form(text) IS
    'Синтаксическая часть формы идентификатора аккаунта (приёмка, Р2 (а)–(г)): 3–30 знаков; строчные латинские буквы, цифры и дефис; первая — буква, последняя — буква или цифра; без двух дефисов подряд. Резерв (д) судит распознаватель службы. Паритет с ним судит проба AID-33.';

-- +goose StatementBegin
CREATE FUNCTION kaname.account_handle_fold(v text) RETURNS text
    LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT
    AS $$
SELECT translate(v, 'oil', '011')
$$;
-- +goose StatementEnd

COMMENT ON FUNCTION kaname.account_handle_fold(text) IS
    'Свёртка похожих знаков правила Р6а: o → 0, i и l → 1. Та же свёртка в службе — domain.FoldLookAlike; паритет судит проба.';

-- Нарушители правила Р6а — до любой правки строения.
-- +goose StatementBegin
DO $$
DECLARE
    v_violators bigint;
BEGIN
    SELECT count(*) INTO v_violators
      FROM (
            SELECT a.id
              FROM kaname.accounts a
              JOIN kaname.accounts b
                ON kaname.account_handle_fold(b.id) = kaname.account_handle_fold(a.id) AND b.id <> a.id
            UNION
            SELECT a.id
              FROM kaname.accounts a
              JOIN kaname.accounts b
                ON kaname.account_handle_fold(b.id) = kaname.account_handle_fold(a.name) AND b.id <> a.id
           ) AS v;
    IF v_violators > 0 THEN
        RAISE EXCEPTION 'accounts handle check: % account(s) carry a name or id that matches another account''s id after look-alike folding; rename or remove them, then apply this migration', v_violators;
    END IF;
END $$;
-- +goose StatementEnd

-- Реестр выданных: проверка и отбор триггера — на форму аккаунта.
-- Р2. Внутренние ссылки, доступные через API, принимают также
-- идентификатор клиента. Реестр выдачи охватывает весь синтаксис,
-- включая внесённые напрямую значения зарезервированной формы.
-- +goose StatementBegin
CREATE FUNCTION kaname.account_id_is_assignable(v text) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT
    AS $$
SELECT kaname.account_id_has_account_form(v)
   AND v NOT IN ('rol000000000sysviewer','rol000000000sysadmin')
   AND (starts_with(v,'acc') OR v COLLATE "C" !~ '^[a-z0-9]{3}[0123456789abcdefghjkmnpqrstvwxyz]{17}$')
   AND v COLLATE "C" !~ '-[0123456789abcdefghjkmnpqrstvwxyz]{17}$'
   AND NOT starts_with(kaname.account_handle_fold(v),kaname.account_handle_fold('personal-cloud-'))
$$;
-- +goose StatementEnd

ALTER TABLE kaname.issued_account_ids DROP CONSTRAINT issued_account_ids_id_form_check;
ALTER TABLE kaname.issued_account_ids
    ADD CONSTRAINT issued_account_ids_id_form_check CHECK (kaname.account_id_has_account_form(id));

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname.issued_account_ids_record() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF kaname.account_id_has_account_form(NEW.id) THEN
        INSERT INTO kaname.issued_account_ids (id) VALUES (NEW.id);
    END IF;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd

INSERT INTO kaname.issued_account_ids (id)
SELECT src.id
  FROM (
        SELECT id FROM kaname.accounts
        UNION
        SELECT account_id FROM kaname.operations WHERE account_id IS NOT NULL
        UNION
        SELECT tenant_account_id FROM kaname.audit_outbox WHERE tenant_account_id IS NOT NULL
        UNION
        SELECT resource_id FROM kaname.resource_journal WHERE resource_kind = 'account'
       ) AS src
 WHERE kaname.account_id_has_account_form(src.id)
ON CONFLICT (id) DO NOTHING;

COMMENT ON TABLE kaname.issued_account_ids IS
    'Идентификаторы аккаунта, выданные когда-либо, во всей форме аккаунта (kaname#1052, Р5). Пополняет только триггер на вставку аккаунта; удаление аккаунта строку не трогает. Выданный идентификатор повторно не выдаётся.';

-- Правило Р6а.
CREATE TABLE kaname.authority_account_handles (
    handle text NOT NULL,
    account_id text,
    name_count integer NOT NULL,
    CONSTRAINT account_handles_pkey PRIMARY KEY (handle),
    CONSTRAINT account_handles_holder_check CHECK (
        (account_id IS NOT NULL AND name_count = 0)
        OR (account_id IS NULL AND name_count > 0))
);

COMMENT ON TABLE kaname.authority_account_handles IS
    'Строки живых аккаунтов после свёртки похожих знаков (kaname#1052, Р6а): запись с account_id — идентификатор, ровно один на строку; запись без account_id — имена, которые в неё свёртываются, со счётом. Ведёт только триггер на accounts.';

-- +goose StatementBegin
-- Р4. При конфликте точного имени ON CONFLICT DO NOTHING пропускает
-- AFTER. При конфликте двух свёрток имя может быть первым в порядке
-- блокировок. На этом входе только выбираем отказ, без резервирования.
-- Ключ реестра и ключ живых строк всё равно проверяются на фактической
-- вставке. Уже живой тот же ID сохраняет штатную семантику ON CONFLICT.
CREATE FUNCTION kaname.account_insert_conflict() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
    AS $$
BEGIN
    IF TG_RELID <> 'kaname.accounts'::regclass OR TG_NAME <> 'zz_account_insert_conflict'
       OR TG_WHEN <> 'BEFORE' OR TG_LEVEL <> 'ROW' OR TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'invalid account conflict trigger' USING ERRCODE = '42501';
    END IF;
    IF EXISTS (SELECT FROM ONLY kaname.authority_account_handles h
               WHERE h.handle = kaname.account_handle_fold(NEW.id)
                 AND h.account_id IS DISTINCT FROM NEW.id)
       OR (EXISTS (SELECT FROM ONLY kaname.accounts a WHERE a.name=NEW.name AND a.id<>NEW.id)
           AND EXISTS (SELECT FROM ONLY kaname.issued_account_ids i WHERE i.id=NEW.id)) THEN
        RAISE EXCEPTION 'account identifier already assigned'
            USING ERRCODE='23505', CONSTRAINT='account_id_unavailable', TABLE='accounts', SCHEMA='kaname';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION kaname.account_handles_follow() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
    AS $$
DECLARE
    v_old_id text;
    v_old_name text;
    v_new_id text;
    v_new_name text;
    v_op record;
    v_count integer;
BEGIN
    IF TG_RELID <> 'kaname.accounts'::regclass OR TG_NAME <> 'accounts_one_string_one_account_trg'
       OR TG_WHEN <> 'AFTER' OR TG_LEVEL <> 'ROW' THEN
        RAISE EXCEPTION 'invalid account handle trigger' USING ERRCODE = '42501';
    END IF;
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        v_old_id := OLD.id;
        v_old_name := OLD.name;
    END IF;
    IF TG_OP IN ('UPDATE', 'INSERT') THEN
        v_new_id := NEW.id;
        v_new_name := NEW.name;
    END IF;
    IF v_old_id IS NOT DISTINCT FROM v_new_id AND v_old_name IS NOT DISTINCT FROM v_new_name THEN
        RETURN NULL;
    END IF;
    -- Каждая строка аккаунта — шаг над своей записью; шаги исполняются в
    -- порядке свёрнутых строк (и снятие раньше записи на одной строке), чтобы
    -- встречные транзакции брали блокировки одним порядком.
    FOR v_op IN
        SELECT o.handle, o.kind, o.account_id
          FROM (
                SELECT kaname.account_handle_fold(v_old_id) AS handle, 'release_id'::text AS kind,
                       v_old_id AS account_id, 0 AS step
                 WHERE v_old_id IS NOT NULL AND v_old_id IS DISTINCT FROM v_new_id
                UNION ALL
                SELECT kaname.account_handle_fold(v_old_name), 'release_name', v_old_id, 1
                 WHERE v_old_id IS NOT NULL
                   AND (v_old_id IS DISTINCT FROM v_new_id OR v_old_name IS DISTINCT FROM v_new_name)
                   AND kaname.account_handle_fold(v_old_name) <> kaname.account_handle_fold(v_old_id)
                UNION ALL
                SELECT kaname.account_handle_fold(v_new_id), 'claim_id', v_new_id, 2
                 WHERE v_new_id IS NOT NULL AND v_new_id IS DISTINCT FROM v_old_id
                UNION ALL
                SELECT kaname.account_handle_fold(v_new_name), 'claim_name', v_new_id, 3
                 WHERE v_new_id IS NOT NULL
                   AND (v_old_id IS DISTINCT FROM v_new_id OR v_old_name IS DISTINCT FROM v_new_name)
                   AND kaname.account_handle_fold(v_new_name) <> kaname.account_handle_fold(v_new_id)
               ) AS o
         ORDER BY o.handle, o.step
    LOOP
        CASE v_op.kind
        WHEN 'claim_id' THEN
            -- Ключ отвергает и второй идентификатор, и имя другого аккаунта.
            INSERT INTO kaname.authority_account_handles (handle, account_id, name_count)
            VALUES (v_op.handle, v_op.account_id, 0);
        WHEN 'claim_name' THEN
            INSERT INTO kaname.authority_account_handles AS h (handle, account_id, name_count)
            VALUES (v_op.handle, NULL, 1)
            ON CONFLICT (handle) DO UPDATE SET name_count = h.name_count + 1
             WHERE h.account_id IS NULL;
            IF NOT FOUND THEN
                -- Запись строки — идентификатор другого живого аккаунта; она
                -- захвачена конфликтом и зафиксирована её владельцем.
                RAISE EXCEPTION 'account name conflicts with a live account ID'
                    USING ERRCODE = 'unique_violation',
                          CONSTRAINT = 'account_handles_name_key',
                          TABLE = 'authority_account_handles',
                          SCHEMA = 'kaname',
                          DETAIL = 'the name folds into the id of another live account';
            END IF;
        WHEN 'release_id' THEN
            DELETE FROM kaname.authority_account_handles
             WHERE handle = v_op.handle AND account_id = v_op.account_id;
        WHEN 'release_name' THEN
            SELECT name_count INTO v_count
              FROM kaname.authority_account_handles
             WHERE handle = v_op.handle AND account_id IS NULL
               FOR UPDATE;
            IF v_count = 1 THEN
                DELETE FROM kaname.authority_account_handles WHERE handle = v_op.handle AND account_id IS NULL;
            ELSIF v_count > 1 THEN
                UPDATE kaname.authority_account_handles SET name_count = name_count - 1
                 WHERE handle = v_op.handle AND account_id IS NULL;
            END IF;
        END CASE;
    END LOOP;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd

-- Включая права по умолчанию. Служба пишет только в accounts.
REVOKE ALL ON kaname.authority_account_handles FROM PUBLIC;
REVOKE ALL ON FUNCTION kaname.account_insert_conflict(), kaname.account_handles_follow() FROM PUBLIC;
-- +goose StatementBegin
DO $acl$
DECLARE role_name text;
BEGIN
    FOR role_name IN SELECT rolname FROM pg_roles WHERE rolname <> current_user LOOP
        EXECUTE format('REVOKE ALL ON kaname.authority_account_handles FROM %I', role_name);
        EXECUTE format('REVOKE ALL ON FUNCTION kaname.account_insert_conflict(), kaname.account_handles_follow() FROM %I', role_name);
    END LOOP;
END;
$acl$;
-- +goose StatementEnd

CREATE TRIGGER zz_account_insert_conflict
    BEFORE INSERT ON kaname.accounts
    FOR EACH ROW EXECUTE FUNCTION kaname.account_insert_conflict();

CREATE TRIGGER accounts_one_string_one_account_trg
    AFTER INSERT OR DELETE OR UPDATE OF id, name ON kaname.accounts
    FOR EACH ROW EXECUTE FUNCTION kaname.account_handles_follow();

INSERT INTO kaname.authority_account_handles (handle, account_id, name_count)
SELECT kaname.account_handle_fold(id), id, 0 FROM kaname.accounts;

INSERT INTO kaname.authority_account_handles (handle, account_id, name_count)
SELECT s.handle, NULL, count(*)
  FROM (
        SELECT kaname.account_handle_fold(name) AS handle, kaname.account_handle_fold(id) AS own
          FROM kaname.accounts
       ) AS s
 WHERE s.handle <> s.own
 GROUP BY s.handle;

ALTER TABLE kaname.authority_access_label_definition DROP CONSTRAINT authority_access_label_scope,
    ADD CONSTRAINT authority_access_label_scope CHECK ((((scope_kind = 'cluster'::text) AND (scope_id = 'cluster_root'::text)) OR ((scope_kind = 'account'::text) AND (kaname.account_id_is_assignable(scope_id))) OR ((scope_kind = 'project'::text) AND (scope_id ~ '^prj[a-zA-Z0-9_-]{1,61}$'::text))));
ALTER TABLE kaname.authority_invite_service_origin DROP CONSTRAINT authority_invite_service_origin_original_account_check,
    ADD CONSTRAINT authority_invite_service_origin_original_account_check CHECK ((kaname.account_id_is_assignable(original_account)));
ALTER TABLE kaname.authority_invite_service_origin_ticket DROP CONSTRAINT authority_invite_service_origin_ticket_original_account_check,
    ADD CONSTRAINT authority_invite_service_origin_ticket_original_account_check CHECK ((kaname.account_id_is_assignable(original_account)));

-- +goose StatementBegin
DO $account_id_contract$
DECLARE
    migrating_up constant boolean := true;
    patch record;
    pair jsonb;
    fn regprocedure;
    original text;
    replacement text;
    definition text;
    delimiter text;
    body_literal text;
    previous_fragment text;
    next_fragment text;
    expected_sha text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'account ID predecessor closure differs' USING ERRCODE='55000';
    END IF;

    FOR patch IN SELECT * FROM (VALUES
        (1, '_authority_access_label_generation_lifecycle_validate_v1(jsonb,jsonb)',
         'f5494f93fbe80be9fb8b22cff4f0a9a8e5bacb23e69aefbe99ef21af6a56ee31',
         '24063611f35a64d5ea7d1d4bda7b2bb66990657a5febbad55f93a8fd4040e8c3',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(raw->>'account_id','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(raw->>'account_id',''))$after$, 2),
            jsonb_build_array($before$coalesce(binding_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(binding_account,''))$after$, 1),
            jsonb_build_array($before$coalesce(role_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(role_account,''))$after$, 1))),
        (2, '_authority_account_create_intent_v1(jsonb)',
         '40e03d9815aacf00d50c2040248ac75dc35ec965bb2a6ae9fcfad4837ba2a6ee',
         '5bce901e29cbe003c05b49fd77fceb830171620ffad8f186d4e44540194f3cf6',
         jsonb_build_array(
            jsonb_build_array($before$OR NOT kaname.account_id_has_generator_form(p_intent#>>'{input,Account,ID}')$before$, $after$OR NOT coalesce(kaname.account_id_is_assignable(p_intent#>>'{input,Account,ID}'),false)$after$, 1))),
        (3, '_authority_binding_native_scope_v1(jsonb)',
         '19cfdc1f03ec0813beb64758c54213fea6e305accedca4cb257945b6c0acbd6b',
         'f39afcf84696086e23d33ff74ef11245773e58c0d3b1302a63f4e6ec31350983',
         jsonb_build_array(
            jsonb_build_array($before$anchor_id COLLATE "C" ~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$kaname.account_id_is_assignable(anchor_id)$after$, 1),
            jsonb_build_array($before$account_id COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(account_id)$after$, 1))),
        (4, '_authority_crud_aux_images_v3(jsonb,jsonb,jsonb,timestamp with time zone)',
         'f7cf945fa67c0bf19182121b6e31655f1939257dabac972618a15cd6fa9eda8b',
         '4aa6b9ec8fcb5f5aaef8291815efe79570904acc5c21e604ee021e147fc6ee53',
         jsonb_build_array(
            jsonb_build_array($before$kaname.account_id_has_generator_form(descriptor->>'id')$before$, $after$kaname.account_id_has_account_form(descriptor->>'id')$after$, 1))),
        (5, '_authority_crud_intent_v3(jsonb)',
         'ad308ec25a566a91e376feede2ec9ad979c5ff0ee6688ea0b19860576e2407f9',
         '52dbbfd57f64c902fbf089920d3bcdedf45ec2a6c4c1bdf5ac665062cecca809',
         jsonb_build_array(
            jsonb_build_array($before$OR coalesce(input->>'IDSource','') NOT IN ('generated','supplied')$before$, $after$OR (CASE input->>'IDSource'
          WHEN 'generated' THEN kaname.account_id_has_generator_form(input#>>'{Account,ID}')
          WHEN 'supplied' THEN kaname.account_id_is_assignable(input#>>'{Account,ID}')
          ELSE false END) IS DISTINCT FROM true$after$, 1))),
        (6, '_authority_crud_relation_wait_v3(jsonb,jsonb,jsonb,integer)',
         'e6cac2a3cf5577f8633e9c63e0db17337b15b71b4b02efebc54762bd69e9d31f',
         '13d0bc552b03f42f3f2dc18f80b36d1873212e2148ed366f902530962b2ce4af',
         jsonb_build_array(
            jsonb_build_array($before$'{"issued_account_ids":true,"project_resource_quotas":true,"identity_admission_windows":true}'$before$, $after$'{"issued_account_ids":true,"authority_account_handles":true,"project_resource_quotas":true,"identity_admission_windows":true}'$after$, 1),
            jsonb_build_array($before$ELSIF descriptor->>'command'='account.delete' THEN$before$, $after$ELSIF descriptor->>'command'='account.delete' THEN
  tables:=tables||'{"authority_account_handles":true}'::jsonb;$after$, 1),
            jsonb_build_array($before$'relation_fact','issued_account_ids','project_resource_quotas'$before$, $after$'relation_fact','issued_account_ids','authority_account_handles','project_resource_quotas'$after$, 1))),
        (7, '_authority_group_create_access_label_requirements_v1(text,jsonb,integer,integer)',
         '695213295fcec85d3c629e6ec34af6581fdb3c0a188032ad5ab56c9bc41576c8',
         'e136fd7f6fd2eac828ef0baa7fdfe36fa37620d28f626823e67f7d3c661feb04',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(p_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(p_account,''))$after$, 1))),
        (8, '_authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer)',
         '1ec92bde11d7a7e9b45961735cc967b2e61234588b4ae510129f682a0af2291f',
         '2a13a20891eb44e8c52a4f286813e0603a2709bc35dcaff3754bc08f650baab7',
         jsonb_build_array(
            jsonb_build_array($before$aid COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(aid)$after$, 1))),
        (9, '_authority_metadata_access_label_carry_v1(text,text,jsonb,integer,integer)',
         '1ad72a671f2522c1b9e3d59c24c06d9e3f281ba57ff6973f1250e2f5a7f3b5e8',
         '01a8008d44375ae7721a81ae9ffcca3514e113a9a656fcab0cb509f2026d08f3',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(retained#>>'{old_row,account_id}','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(retained#>>'{old_row,account_id}',''))$after$, 1))),
        (10, '_authority_metadata_access_label_hold_and_replay_v1(jsonb,boolean,integer,integer,integer)',
         'ace3b272dcd98248cde6deffeb01770ea9a815764412eec828c7fdc25535f703',
         '34a300eec80436537e24487b16fb4d998bb32943a96687aea59f6816a23656ea',
         jsonb_build_array(
            jsonb_build_array($before$LOCK TABLE kaname.accounts IN SHARE ROW EXCLUSIVE MODE;$before$, $after$LOCK TABLE kaname.accounts IN SHARE ROW EXCLUSIVE MODE;
   LOCK TABLE ONLY kaname.authority_account_handles IN ROW EXCLUSIVE MODE;$after$, 1))),
        (11, '_authority_metadata_access_label_source_locks_v1(jsonb,jsonb,jsonb,integer,boolean)',
         'b53eba92033fe1c3f1ff5f2d122d1eca9c63cb1cc17d739b65d29fa9ccc1fa1d',
         'c9e72be60a2468a2b8b8aec25c47479c07342d2f707f55f67e30906d4a58feeb',
         jsonb_build_array(
            jsonb_build_array($before$k !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(k)$after$, 1))),
        (12, '_authority_metadata_binding_census_v1(text,jsonb,jsonb,jsonb,integer,integer,integer)',
         '67df35fe24bb3a9d70b3aaa31a2b48c7983dff5fdae2b69fd848d5c3e0aabc1c',
         '3cb724df4df1669099c29337e83db2926810e68515f0b397182b162967492d91',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(census_account_id,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(census_account_id,''))$after$, 1))),
        (13, '_authority_metadata_binding_source_locks_v1(jsonb,jsonb,jsonb,integer,boolean)',
         'e8db9bc985bcc34549eba3e5dfd71b4bca7e24115f6eb171a3dd4b050cde461e',
         'a879698656376d16d406fd4420757060795de5a3a9c8d65e9614dfe0fccabbce',
         jsonb_build_array(
            jsonb_build_array($before$k !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(k)$after$, 1))),
        (14, '_authority_metadata_binding_target_hold_v1(text,text,integer,integer,integer)',
         '8f6fdb662129e04dc7e3443b6d066c4e96ecc4d74199c77ae9f2a645fddbe4c2',
         '7a3fcfbd59dd71c1c16250f9846e2f880d9c8e8e600cfa32babc5848dcc7c1a9',
         jsonb_build_array(
            jsonb_build_array($before$v_account COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(v_account)$after$, 1))),
        (15, '_authority_metadata_group_access_label_requirements_v1(integer,integer)',
         '5df4d8501029e9ade25c9e17cd5fd282e3f21bd02af0c712e28857388998decf',
         '13d2fad8778b06754e32d6eadde0b8cc6a75a2b2a6c0a215077165400f4d246c',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(v_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(v_account,''))$after$, 1))),
        (16, '_authority_metadata_group_command_v1()',
         '44105fcece36d70060155f19c10efd8032f49fe007eb71739e5b331c2c0b265e',
         'cbfc967719b2e5c69d53c519c9aeaaf72336c41bf3c84dfb8000c9d234b310fc',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(v_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(v_account,''))$after$, 1))),
        (17, '_authority_metadata_group_ordinary_command_v1()',
         '40c6026a982144a38155a2f786bafbbab52aa77aedbcd100397c8c55a6f01d0c',
         '126b2cd3caa6ad6102123b73ce5be6151ddcef2ac29cb6344cef0a1158367c20',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(cmd->>'account_id','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(cmd->>'account_id',''))$after$, 1))),
        (18, '_authority_metadata_group_target_hold_v1(text,text,integer,integer,integer)',
         '3a7c3ec73ffddeec6d3fb9a589d7115f9cc318aa3de33139b35fc2513ab1079c',
         'a8df3af81b460c7120e3b4784e04d0ff5e3e38ef0030f4342a583b64171c1127',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(v_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(v_account,''))$after$, 1))),
        (19, '_authority_metadata_group_target_v1(text,text,text,jsonb,text,text,integer,integer)',
         '0977408d91c4e84a00223197aa684bdf79234ae57a2a080c65949946037479df',
         'edc4ce3a35c01c7746656b77f876c6beb785e52098b6f1d1739c33e37e74bde6',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(v_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(v_account,''))$after$, 1))),
        (20, '_authority_metadata_user_census_v1(jsonb,integer,integer,integer)',
         '9da0a65cdb0d3f6263b2ad4f2ffebf5b5805d796b16994ee4f7f23294055e9cd',
         '0220652e4312c7e2eb497cc04bed4b5e8b3ebbd1500bc6ea77e8746514150e87',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(m#>>'{2,account_id}','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(m#>>'{2,account_id}',''))$after$, 1))),
        (21, '_authority_metadata_user_target_v1(text,text,text,jsonb,jsonb,text,text,integer,integer)',
         'c932ad24e3997f8fa4f0252aa81831f03bd25dc122c0b339ad33031427cbfb02',
         '8a136f7e3245dcc0eb95df2f80134e4420c522a4f4acd59ac1c084718a028d31',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(m#>>'{2,account_id}','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(m#>>'{2,account_id}',''))$after$, 1))),
        (22, '_authority_personal_bootstrap_frontier_v1(jsonb)',
         '847d3ad5fb794eabf980760e35b38efb406146f033096a1a9898809e63e46071',
         '94642272750d2587b19d1a019128aa657f79eff3535fece237a051f497aca377',
         jsonb_build_array(
            jsonb_build_array($before$ONLY kaname.account_admission_rate_limits, ONLY kaname.accounts,$before$, $after$ONLY kaname.account_admission_rate_limits, ONLY kaname.accounts, ONLY kaname.authority_account_handles,$after$, 1))),
        (23, '_authority_project_create_access_label_requirements_v1(text,jsonb,integer,integer)',
         'd3b57e0d4bfb89e47b8fc4cf0e26b95a7776d401f792a988b5093aba3b60fa1c',
         '2a78f45c3aa54e0f7462da9c294ea05b6fcdd30b1bb356a6045c8f0d9ef59be3',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(p_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(p_account,''))$after$, 1))),
        (24, '_authority_resource_access_label_requirements_v1(text,jsonb,jsonb,integer,integer)',
         '38c56887f8c63dcd7f16477a4cf33542da9ee3449cf1b41ab9f70496dda873eb',
         '772d601330dccd20c0d5eaae6bc5bd3b40d73237fac5dafccab26f54b852f883',
         jsonb_build_array(
            jsonb_build_array($before$account_id COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(account_id)$after$, 1))),
        (25, '_authority_resource_registration_intent_certificate_v2(jsonb,jsonb,jsonb,jsonb)',
         '55be1cfb5e39e5c2deb81e956ee56f4a13768c919fa3101c83152740d7d56cb5',
         'faf8e89f5db88f29640fa41937f083e57293ae5a4cb5fbcbb94baf791d35b1ce',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(command->>'parent_account_id','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(command->>'parent_account_id',''))$after$, 1))),
        (26, '_authority_role_gen1_refs_v1(jsonb,jsonb)',
         '6d6053bb6e412499e66b24d81a28aed65185cd2003f95c79ff611c181037d92b',
         'fafcc920cdb8d16cb755d7b6e748ad2a6cb73e5b8b2a7a5337a1d122f06757ac',
         jsonb_build_array(
            jsonb_build_array($before$account_id COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(account_id)$after$, 1))),
        (27, '_authority_role_move_external_copy_sources_hold_v1(text,text,jsonb,jsonb,text,text,integer,integer)',
         '46e5c2961173bfc399aed60bf270aab42d5c74215e7dc18d4be429356c1bca8e',
         'f390ddba317bee28fdfbf3967e2c0aa11ba830f3e9f7c4a8923f755c6d63351a',
         jsonb_build_array(
            jsonb_build_array($before$v_account COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(v_account)$after$, 1))),
        (28, '_authority_role_own_access_label_hold_v1(jsonb,jsonb,jsonb,integer,integer)',
         '4116cf306808b94ed9224d338f3ec964b17f9924d76a55f9f37740c9560ebbf4',
         '551b1911193bb31448c5c329302cac185ef78989215ba71f8a87b8fbfb601b94',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(account_id,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(account_id,''))$after$, 1))),
        (29, '_authority_user_unblock_prepare_v1(text,text,text,text,uuid,bigint,text)',
         'e0234ba3f2bcbb93475e736caa6897cff78ee73e692fa70c4273653ef0b6a871',
         '45e34fc6b55f3696e9927bec2ec2d83abb222e4dd55b15ef80a55f4e47ffa38b',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(x->>'speaker','') COLLATE "C" !~ '^account:acc[0-9abcdefghjkmnpqrstvwxyz]{17}$'$before$, $after$NOT starts_with(coalesce(x->>'speaker',''),'account:') OR NOT kaname.account_id_is_assignable(substr(x->>'speaker',9))$after$, 1))),
        (30, 'authority_group_create_gen1_enter_v1(text,text,text,text,text,text,text,jsonb,oid,text)',
         '36c5e650e126d273d33538489b04de6aeb0fc238d1b8da0d64a90c45d8a6de71',
         'c737005f259ef884c0b0c6cf7011d87c0c729c4f282e9c515c6d985ec46db542',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(p_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(p_account,''))$after$, 1))),
        (31, 'authority_invite_service_origin_issue_v1(text,text,text)',
         '7547b0bc7f6aca03302e822437447db397090fb4afdb69b1ae4cab3537d30c17',
         '83e90bdebd3b3229600cf02e56f5d6ebd6249aff8d7fa32bcb7cc1f49f8128fa',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(p_original_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(p_original_account,''))$after$, 1))),
        (32, 'authority_metadata_preflight_staged_v1(text,text,boolean,text,jsonb)',
         '2b7eb7bbe734d51412f01b37380a841512d2a74890c277d21990f7f39f14eb45',
         '3a06f9b4849d8496601e765ebdf3a1841c090a3b9771001486e439a2bef65be8',
         jsonb_build_array(
            jsonb_build_array($before$EXECUTE format('LOCK TABLE kaname.%I IN SHARE ROW EXCLUSIVE MODE',table_name);$before$, $after$EXECUTE format('LOCK TABLE kaname.%I IN SHARE ROW EXCLUSIVE MODE',table_name);
  LOCK TABLE ONLY kaname.authority_account_handles IN ROW EXCLUSIVE MODE;$after$, 1))),
        (33, 'authority_metadata_preflight_v5(text,text,boolean,text,jsonb)',
         '2157d1086670ee38d5766cf2c4ee28d37bf8dbb965af012bc7a681c7999cbefe',
         'fb7abbb31beeb2852dcf43761503f7d1fed95f48b3a08a5f63ddd1463895da59',
         jsonb_build_array(
            jsonb_build_array($before$EXECUTE format('LOCK TABLE kaname.%I IN SHARE ROW EXCLUSIVE MODE',table_name);$before$, $after$EXECUTE format('LOCK TABLE kaname.%I IN SHARE ROW EXCLUSIVE MODE',table_name);
  LOCK TABLE ONLY kaname.authority_account_handles IN ROW EXCLUSIVE MODE;$after$, 1))),
        (34, 'authority_project_create_gen1_prepare_v1(jsonb,text,text,text,text,text,text,jsonb,integer,integer,oid,text)',
         '0256edfd474a51f121160dc90af219e76488d75d9f24f8b95fddb07730deba79',
         '10a30ac2e1330c60ca2603ba5f4d662c254c256a37113c2fc9578250dba80c95',
         jsonb_build_array(
            jsonb_build_array($before$aid COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(aid)$after$, 1))),
        (35, 'authority_sa_create_enter_prepared_v1(text,text,text,text,jsonb,oid,text)',
         '111491270d45d5259b2a1929625aa51f6151eb8b805f3d6d1bdc5a30270a8c34',
         '8370ac0188305ff40cf804469f9f21a610355943e98fe3cc6e65fd751c058ac9',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(p_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(p_account,''))$after$, 1))),
        (36, 'authority_sa_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)',
         '291e98c63b50d48772d2ca19a73c408468fce3608ad9a2c8161723a8c2ff243f',
         'd5867b20c2b5af3bb8e9fe01311d3b1ec5d8b596f434bd68f714c5e15aab8094',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(aid,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(aid,''))$after$, 1))),
        (37, 'authority_user_unblock_full_prepare_v1(text,text,text,text,text,text,text,jsonb,oid,text,bigint,text)',
         'ab94c21a3f583ded7bd334c579ce0dfce53d882037211cb1fab1677a870719c7',
         '09d752003bbef68e9db99183d432868357528e71fe651ec9f13f97110df365a3',
         jsonb_build_array(
            jsonb_build_array($before$home COLLATE "C" !~ '^acc[0-9abcdefghjkmnpqrstvwxyz]{17}$'$before$, $after$NOT kaname.account_id_is_assignable(home)$after$, 1),
            jsonb_build_array($before$decode('1214','hex')||convert_to(home,'UTF8')$before$, $after$set_byte(decode('1200','hex'),1,octet_length(home))||convert_to(home,'UTF8')$after$, 1))),
        (38, '_authority_group_create_surface_v1(oid)',
         'ac13d4db9963d5fdd46b913736e57d3dea5ad6d27f57d519c4e7d5eb5b4fc06f',
         '49918250613e838befba2ed70698ff0a6a2d6017e171a7246c99c0f69efea09b',
         jsonb_build_array(
            jsonb_build_array($before$695213295fcec85d3c629e6ec34af6581fdb3c0a188032ad5ab56c9bc41576c8$before$, $after$e136fd7f6fd2eac828ef0baa7fdfe36fa37620d28f626823e67f7d3c661feb04$after$, 1),
            jsonb_build_array($before$1ec92bde11d7a7e9b45961735cc967b2e61234588b4ae510129f682a0af2291f$before$, $after$2a13a20891eb44e8c52a4f286813e0603a2709bc35dcaff3754bc08f650baab7$after$, 1))),
        (39, '_authority_invite_service_origin_ready_v1(kaname.authority_account_create_executor)',
         '414b6cbaf9d263239f47e8c91fbe63597c5b0c33bc375b8281b6f3115cbe7186',
         'f4b327f06347a50536d8e0d753085c173496a78b69a5cab53d4b6dacb461c06a',
         jsonb_build_array(
            jsonb_build_array($before$7547b0bc7f6aca03302e822437447db397090fb4afdb69b1ae4cab3537d30c17$before$, $after$83e90bdebd3b3229600cf02e56f5d6ebd6249aff8d7fa32bcb7cc1f49f8128fa$after$, 1))),
        (40, '_authority_user_unblock_enrollment_storage_v1()',
         '8ca70bab1f88ce72f909fa3bff8c1b77bad3a06433c1795e92ef046716e17ea2',
         '33675067f6b8fecb096fb55af225885df42a47c0d1d5b79e24bfa757712a711a',
         jsonb_build_array(
            jsonb_build_array($before$e0234ba3f2bcbb93475e736caa6897cff78ee73e692fa70c4273653ef0b6a871$before$, $after$45e34fc6b55f3696e9927bec2ec2d83abb222e4dd55b15ef80a55f4e47ffa38b$after$, 1))),
        (41, 'authority_access_label_storage_valid_v1()',
         '5890f9d992df7808a5f804c0604ecc06ffdf23bb1ac70f1dfb145d1bf365a490',
         '48a90547cb014ff108af5c63c756afd5e52c58494436f68c952eb3ce9b74a804',
         jsonb_build_array(
            jsonb_build_array($before$4116cf306808b94ed9224d338f3ec964b17f9924d76a55f9f37740c9560ebbf4$before$, $after$551b1911193bb31448c5c329302cac185ef78989215ba71f8a87b8fbfb601b94$after$, 1))),
        (42, 'authority_account_create_ready_v1(oid,text)',
         '83d1c0d65d81acf75f56555679e338f265af0a097a5f27ae9c7e9942265794d4',
         '31aeb23ac5271610562900e72463458a54855694b6bf4094a43e82ed4af3e438',
         jsonb_build_array(
            jsonb_build_array($before$40e03d9815aacf00d50c2040248ac75dc35ec965bb2a6ae9fcfad4837ba2a6ee$before$, $after$5bce901e29cbe003c05b49fd77fceb830171620ffad8f186d4e44540194f3cf6$after$, 1))),
        (43, 'authority_metadata_access_label_ready_v2(text)',
         '537fbd11cf334226ff829a0537b073296ff7c29a5964ef83d7b1f6b0ccb4b1fd',
         '784a5b119ead69b4dfe5c98b1a1d91b0e17edf85f10bc5992ddc95dbacb0802e',
         jsonb_build_array(
            jsonb_build_array($before$1ad72a671f2522c1b9e3d59c24c06d9e3f281ba57ff6973f1250e2f5a7f3b5e8$before$, $after$01a8008d44375ae7721a81ae9ffcca3514e113a9a656fcab0cb509f2026d08f3$after$, 1),
            jsonb_build_array($before$ace3b272dcd98248cde6deffeb01770ea9a815764412eec828c7fdc25535f703$before$, $after$34a300eec80436537e24487b16fb4d998bb32943a96687aea59f6816a23656ea$after$, 1),
            jsonb_build_array($before$b53eba92033fe1c3f1ff5f2d122d1eca9c63cb1cc17d739b65d29fa9ccc1fa1d$before$, $after$c9e72be60a2468a2b8b8aec25c47479c07342d2f707f55f67e30906d4a58feeb$after$, 1),
            jsonb_build_array($before$38c56887f8c63dcd7f16477a4cf33542da9ee3449cf1b41ab9f70496dda873eb$before$, $after$772d601330dccd20c0d5eaae6bc5bd3b40d73237fac5dafccab26f54b852f883$after$, 1))),
        (44, 'authority_sa_create_ready_v1(oid,text)',
         '57e21eb5a22ca142cfa3ed0c34e7d6b7957c9ee347121c942394115ee52d43ef',
         '813a5c4003edf84288bb3ed0ba84d5a26c7b786fbbeb7f74dda0bb7f38d8a69f',
         jsonb_build_array(
            jsonb_build_array($before$38c56887f8c63dcd7f16477a4cf33542da9ee3449cf1b41ab9f70496dda873eb$before$, $after$772d601330dccd20c0d5eaae6bc5bd3b40d73237fac5dafccab26f54b852f883$after$, 1),
            jsonb_build_array($before$111491270d45d5259b2a1929625aa51f6151eb8b805f3d6d1bdc5a30270a8c34$before$, $after$8370ac0188305ff40cf804469f9f21a610355943e98fe3cc6e65fd751c058ac9$after$, 1),
            jsonb_build_array($before$291e98c63b50d48772d2ca19a73c408468fce3608ad9a2c8161723a8c2ff243f$before$, $after$d5867b20c2b5af3bb8e9fe01311d3b1ec5d8b596f434bd68f714c5e15aab8094$after$, 1))),
        (45, 'authority_metadata_group_access_label_ready_v1()',
         '3653f3771c71c4d8860520716bd6609b1a8fdc4e7ba5977c5a55871b99f7f753',
         'fbc7e2467e5429f98647ee8c0bf570014de13058d95a6f6d85c6be34bcdb9ce6',
         jsonb_build_array(
            jsonb_build_array($before$537fbd11cf334226ff829a0537b073296ff7c29a5964ef83d7b1f6b0ccb4b1fd$before$, $after$784a5b119ead69b4dfe5c98b1a1d91b0e17edf85f10bc5992ddc95dbacb0802e$after$, 1))),
        (46, 'authority_metadata_group_access_label_ready_v2()',
         '7dd98365869cb93780efefc37e0022131c38cc447feba3e6ca025d167eb23036',
         'fc52c889d603891fc3976b7095c873e7d707e2663deddb346eb9cf21d4a3495b',
         jsonb_build_array(
            jsonb_build_array($before$537fbd11cf334226ff829a0537b073296ff7c29a5964ef83d7b1f6b0ccb4b1fd$before$, $after$784a5b119ead69b4dfe5c98b1a1d91b0e17edf85f10bc5992ddc95dbacb0802e$after$, 1))),
        (47, 'authority_personal_bootstrap_ready_v1()',
         '40349832220541d5fb562442d4a2f3a7ebb61c934dd4fd1b7210c5a98a093240',
         '4586070d6a0442f8cddf943e7a39038f4bcb3137dd325bcde59b67a0ede53f09',
         jsonb_build_array(
            jsonb_build_array($before$847d3ad5fb794eabf980760e35b38efb406146f033096a1a9898809e63e46071$before$, $after$94642272750d2587b19d1a019128aa657f79eff3535fece237a051f497aca377$after$, 1),
            jsonb_build_array($before$414b6cbaf9d263239f47e8c91fbe63597c5b0c33bc375b8281b6f3115cbe7186$before$, $after$f4b327f06347a50536d8e0d753085c173496a78b69a5cab53d4b6dacb461c06a$after$, 1))),
        (48, '_authority_metadata_group_exports_v1(oid,boolean)',
         '0629abdd9d97cdfbc737379d5cb442672937406b1588caf4e36addd62fdca083',
         '752665234bf1bab12e37a2a277db96d46c66e55be8b2895401abd071547c3d00',
         jsonb_build_array(
            jsonb_build_array($before$5df4d8501029e9ade25c9e17cd5fd282e3f21bd02af0c712e28857388998decf$before$, $after$13d2fad8778b06754e32d6eadde0b8cc6a75a2b2a6c0a215077165400f4d246c$after$, 1),
            jsonb_build_array($before$44105fcece36d70060155f19c10efd8032f49fe007eb71739e5b331c2c0b265e$before$, $after$cbfc967719b2e5c69d53c519c9aeaaf72336c41bf3c84dfb8000c9d234b310fc$after$, 1),
            jsonb_build_array($before$40c6026a982144a38155a2f786bafbbab52aa77aedbcd100397c8c55a6f01d0c$before$, $after$126b2cd3caa6ad6102123b73ce5be6151ddcef2ac29cb6344cef0a1158367c20$after$, 1),
            jsonb_build_array($before$3a7c3ec73ffddeec6d3fb9a589d7115f9cc318aa3de33139b35fc2513ab1079c$before$, $after$a8df3af81b460c7120e3b4784e04d0ff5e3e38ef0030f4342a583b64171c1127$after$, 1),
            jsonb_build_array($before$0977408d91c4e84a00223197aa684bdf79234ae57a2a080c65949946037479df$before$, $after$edc4ce3a35c01c7746656b77f876c6beb785e52098b6f1d1739c33e37e74bde6$after$, 1),
            jsonb_build_array($before$3653f3771c71c4d8860520716bd6609b1a8fdc4e7ba5977c5a55871b99f7f753$before$, $after$fbc7e2467e5429f98647ee8c0bf570014de13058d95a6f6d85c6be34bcdb9ce6$after$, 1))),
        (49, '_authority_project_create_gen1_dependencies_v1(oid)',
         'ff96e1661798525e2bb37430ee3c414e974f349929383b518ad5417a40151d26',
         'ca80415f2c75e958b4de887c8bae37713c011d6a222668fb2885a93ba2b56061',
         jsonb_build_array(
            jsonb_build_array($before$83d1c0d65d81acf75f56555679e338f265af0a097a5f27ae9c7e9942265794d4$before$, $after$31aeb23ac5271610562900e72463458a54855694b6bf4094a43e82ed4af3e438$after$, 1),
            jsonb_build_array($before$40349832220541d5fb562442d4a2f3a7ebb61c934dd4fd1b7210c5a98a093240$before$, $after$4586070d6a0442f8cddf943e7a39038f4bcb3137dd325bcde59b67a0ede53f09$after$, 1))),
        (50, '_authority_crud_storage_v3()',
         '62012a7a202ed8af860225f950843797eacce49768a775b5c07a0dcecda21c7f',
         'badaa53126f23ad2623f582d557beaedc467a3d7c611e71df9491c1c4b911dba',
         jsonb_build_array(
            jsonb_build_array($before$ ('resource_journal_project(text,jsonb)',$before$, $after$ ('account_id_has_account_form(text)','51cd6fbc63f7d6df1fe472ce9efdf7a7674d3c9bca8396bf263114375ef20cae',false,'i',false,'preserve'),
 ('account_handle_fold(text)','a5426818a3791d7b653187f4c644dcad3a5f5f881b2e1833a37f909e6777aa43',false,'i',false,'preserve'),
 ('account_id_is_assignable(text)','450ad799dfabc4e95eb9f7677875128284861a191c73d256cd8248bb1b95213e',false,'i',false,'preserve'),
 ('issued_account_ids_record()','86ffa700e923641d4ce5562bf1771f5aa67f368a6c4239e4e659af0fa01450bb',false,'v',false,'preserve'),
 ('account_handles_follow()','f3c1658a58042130c322cdcdb6a06bdb45f6ccae13007b71cafae0a4418b3971',true,'v',true,'private'),
 ('account_insert_conflict()','0c5aef3f762bb4fa6372815659a6a2865549aab3bf347ba76e32cbe27ab43084',true,'v',true,'private'),
 ('resource_journal_project(text,jsonb)',$after$, 1),
            jsonb_build_array($before$ IF kaname._authority_binding_named_target_storage_v1() IS DISTINCT FROM true THEN RETURN false;END IF;$before$, $after$ IF kaname._authority_binding_named_target_storage_v1() IS DISTINCT FROM true THEN RETURN false;END IF;
 -- Производная проекция не принимает записей от служебных ролей.
 IF NOT EXISTS (SELECT FROM pg_catalog.pg_class c WHERE c.oid=to_regclass('kaname.authority_account_handles')
    AND c.relowner=owner_oid AND c.relkind='r' AND c.relpersistence='p'
    AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relhasrules OR c.relispartition OR c.relhassubclass OR c.relhastriggers)
    AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>owner_oid)
    AND NOT EXISTS(SELECT FROM pg_attribute col CROSS JOIN LATERAL aclexplode(col.attacl) perm
                   WHERE col.attrelid=c.oid AND perm.grantee<>owner_oid)
    AND NOT EXISTS(SELECT FROM pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
    AND EXISTS(SELECT FROM pg_index i JOIN pg_attribute col ON col.attrelid=c.oid AND col.attname='handle'
               WHERE i.indrelid=c.oid AND i.indisprimary AND i.indisvalid AND i.indisready AND i.indimmediate
               AND i.indnkeyatts=1 AND i.indkey[0]=col.attnum))
 OR EXISTS (SELECT FROM (VALUES
    ('accounts_issued_account_ids_trg','issued_account_ids_record()',5),
    ('zz_account_insert_conflict','account_insert_conflict()',7),
    ('accounts_one_string_one_account_trg','account_handles_follow()',29)
 ) contract(tname,sig,kind)
 WHERE NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid='kaname.accounts'::regclass
    AND t.tgname=contract.tname AND t.tgfoid=to_regprocedure('kaname.'||contract.sig)
    AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=contract.kind
    AND t.tgqual IS NULL AND t.tgnargs=0
    AND (SELECT coalesce(array_agg(col.attname::text ORDER BY col.attname),ARRAY[]::text[])
         FROM unnest(t.tgattr::smallint[]) a(attnum)
         JOIN pg_attribute col ON col.attrelid=t.tgrelid AND col.attnum=a.attnum AND NOT col.attisdropped)
      =CASE WHEN contract.kind=29 THEN ARRAY['id','name'] ELSE ARRAY[]::text[] END)) THEN RETURN false;END IF;$after$, 1),
            jsonb_build_array($before$f5494f93fbe80be9fb8b22cff4f0a9a8e5bacb23e69aefbe99ef21af6a56ee31$before$, $after$24063611f35a64d5ea7d1d4bda7b2bb66990657a5febbad55f93a8fd4040e8c3$after$, 1),
            jsonb_build_array($before$40e03d9815aacf00d50c2040248ac75dc35ec965bb2a6ae9fcfad4837ba2a6ee$before$, $after$5bce901e29cbe003c05b49fd77fceb830171620ffad8f186d4e44540194f3cf6$after$, 1),
            jsonb_build_array($before$19cfdc1f03ec0813beb64758c54213fea6e305accedca4cb257945b6c0acbd6b$before$, $after$f39afcf84696086e23d33ff74ef11245773e58c0d3b1302a63f4e6ec31350983$after$, 1),
            jsonb_build_array($before$f7cf945fa67c0bf19182121b6e31655f1939257dabac972618a15cd6fa9eda8b$before$, $after$4aa6b9ec8fcb5f5aaef8291815efe79570904acc5c21e604ee021e147fc6ee53$after$, 1),
            jsonb_build_array($before$ad308ec25a566a91e376feede2ec9ad979c5ff0ee6688ea0b19860576e2407f9$before$, $after$52dbbfd57f64c902fbf089920d3bcdedf45ec2a6c4c1bdf5ac665062cecca809$after$, 1),
            jsonb_build_array($before$e6cac2a3cf5577f8633e9c63e0db17337b15b71b4b02efebc54762bd69e9d31f$before$, $after$13d0bc552b03f42f3f2dc18f80b36d1873212e2148ed366f902530962b2ce4af$after$, 1),
            jsonb_build_array($before$67df35fe24bb3a9d70b3aaa31a2b48c7983dff5fdae2b69fd848d5c3e0aabc1c$before$, $after$3cb724df4df1669099c29337e83db2926810e68515f0b397182b162967492d91$after$, 1),
            jsonb_build_array($before$e8db9bc985bcc34549eba3e5dfd71b4bca7e24115f6eb171a3dd4b050cde461e$before$, $after$a879698656376d16d406fd4420757060795de5a3a9c8d65e9614dfe0fccabbce$after$, 1),
            jsonb_build_array($before$8f6fdb662129e04dc7e3443b6d066c4e96ecc4d74199c77ae9f2a645fddbe4c2$before$, $after$7a3fcfbd59dd71c1c16250f9846e2f880d9c8e8e600cfa32babc5848dcc7c1a9$after$, 1),
            jsonb_build_array($before$44105fcece36d70060155f19c10efd8032f49fe007eb71739e5b331c2c0b265e$before$, $after$cbfc967719b2e5c69d53c519c9aeaaf72336c41bf3c84dfb8000c9d234b310fc$after$, 1),
            jsonb_build_array($before$d3b57e0d4bfb89e47b8fc4cf0e26b95a7776d401f792a988b5093aba3b60fa1c$before$, $after$2a78f45c3aa54e0f7462da9c294ea05b6fcdd30b1bb356a6045c8f0d9ef59be3$after$, 1),
            jsonb_build_array($before$55be1cfb5e39e5c2deb81e956ee56f4a13768c919fa3101c83152740d7d56cb5$before$, $after$faf8e89f5db88f29640fa41937f083e57293ae5a4cb5fbcbb94baf791d35b1ce$after$, 1),
            jsonb_build_array($before$46e5c2961173bfc399aed60bf270aab42d5c74215e7dc18d4be429356c1bca8e$before$, $after$f390ddba317bee28fdfbf3967e2c0aa11ba830f3e9f7c4a8923f755c6d63351a$after$, 1),
            jsonb_build_array($before$2b7eb7bbe734d51412f01b37380a841512d2a74890c277d21990f7f39f14eb45$before$, $after$3a06f9b4849d8496601e765ebdf3a1841c090a3b9771001486e439a2bef65be8$after$, 1),
            jsonb_build_array($before$2157d1086670ee38d5766cf2c4ee28d37bf8dbb965af012bc7a681c7999cbefe$before$, $after$fb7abbb31beeb2852dcf43761503f7d1fed95f48b3a08a5f63ddd1463895da59$after$, 1),
            jsonb_build_array($before$111491270d45d5259b2a1929625aa51f6151eb8b805f3d6d1bdc5a30270a8c34$before$, $after$8370ac0188305ff40cf804469f9f21a610355943e98fe3cc6e65fd751c058ac9$after$, 1),
            jsonb_build_array($before$291e98c63b50d48772d2ca19a73c408468fce3608ad9a2c8161723a8c2ff243f$before$, $after$d5867b20c2b5af3bb8e9fe01311d3b1ec5d8b596f434bd68f714c5e15aab8094$after$, 1),
            jsonb_build_array($before$83d1c0d65d81acf75f56555679e338f265af0a097a5f27ae9c7e9942265794d4$before$, $after$31aeb23ac5271610562900e72463458a54855694b6bf4094a43e82ed4af3e438$after$, 1),
            jsonb_build_array($before$57e21eb5a22ca142cfa3ed0c34e7d6b7957c9ee347121c942394115ee52d43ef$before$, $after$813a5c4003edf84288bb3ed0ba84d5a26c7b786fbbeb7f74dda0bb7f38d8a69f$after$, 1),
            jsonb_build_array($before$0629abdd9d97cdfbc737379d5cb442672937406b1588caf4e36addd62fdca083$before$, $after$752665234bf1bab12e37a2a277db96d46c66e55be8b2895401abd071547c3d00$after$, 1))),
        (51, 'authority_project_create_gen1_ready_v1(oid,text)',
         '724af29de88db286d5784027160d30d04a3cad184760b270e1517f782d53e9ff',
         'f7746b5cae1316ed78f7adeb34d9d25bc65c47bcb2570b883715af9d289cefb4',
         jsonb_build_array(
            jsonb_build_array($before$d3b57e0d4bfb89e47b8fc4cf0e26b95a7776d401f792a988b5093aba3b60fa1c$before$, $after$2a78f45c3aa54e0f7462da9c294ea05b6fcdd30b1bb356a6045c8f0d9ef59be3$after$, 1),
            jsonb_build_array($before$0256edfd474a51f121160dc90af219e76488d75d9f24f8b95fddb07730deba79$before$, $after$10a30ac2e1330c60ca2603ba5f4d662c254c256a37113c2fc9578250dba80c95$after$, 1),
            jsonb_build_array($before$ff96e1661798525e2bb37430ee3c414e974f349929383b518ad5417a40151d26$before$, $after$ca80415f2c75e958b4de887c8bae37713c011d6a222668fb2885a93ba2b56061$after$, 1))),
        (52, '_authority_full_contract_storage_v3()',
         'df0cff614858679884f5ce91c9a27e671bf005619c4dfdc1810ec9ea52017ad6',
         '0b6f78ded490ee2523126eb7ab06925797719c527fd9c5188a65e7b366d090fe',
         jsonb_build_array(
            jsonb_build_array($before$62012a7a202ed8af860225f950843797eacce49768a775b5c07a0dcecda21c7f$before$, $after$badaa53126f23ad2623f582d557beaedc467a3d7c611e71df9491c1c4b911dba$after$, 1))),
        (53, '_authority_metadata_user_exports_v1(oid,boolean)',
         '693bc46905f36667ebf4b66cdc186c1777a569807bd89e22d84360dee475b4eb',
         '56bc67069d90a16f2fa98b312c36e3c93ac874e76ce810941ac2211e6899ef48',
         jsonb_build_array(
            jsonb_build_array($before$9da0a65cdb0d3f6263b2ad4f2ffebf5b5805d796b16994ee4f7f23294055e9cd$before$, $after$0220652e4312c7e2eb497cc04bed4b5e8b3ebbd1500bc6ea77e8746514150e87$after$, 1),
            jsonb_build_array($before$c932ad24e3997f8fa4f0252aa81831f03bd25dc122c0b339ad33031427cbfb02$before$, $after$8a136f7e3245dcc0eb95df2f80134e4420c522a4f4acd59ac1c084718a028d31$after$, 1),
            jsonb_build_array($before$5890f9d992df7808a5f804c0604ecc06ffdf23bb1ac70f1dfb145d1bf365a490$before$, $after$48a90547cb014ff108af5c63c756afd5e52c58494436f68c952eb3ce9b74a804$after$, 1),
            jsonb_build_array($before$df0cff614858679884f5ce91c9a27e671bf005619c4dfdc1810ec9ea52017ad6$before$, $after$0b6f78ded490ee2523126eb7ab06925797719c527fd9c5188a65e7b366d090fe$after$, 1))),
        (54, 'authority_metadata_service_account_access_label_ready_v1()',
         'fd7a4be45e39a89070e52f73931fa1c0297700923681b36cc71207ee8d8c0a52',
         'f64c4845b2321b794c23a30ba59646c78ade8e87c34a8c379fb0b7c75bd51120',
         jsonb_build_array(
            jsonb_build_array($before$1ad72a671f2522c1b9e3d59c24c06d9e3f281ba57ff6973f1250e2f5a7f3b5e8$before$, $after$01a8008d44375ae7721a81ae9ffcca3514e113a9a656fcab0cb509f2026d08f3$after$, 1),
            jsonb_build_array($before$ace3b272dcd98248cde6deffeb01770ea9a815764412eec828c7fdc25535f703$before$, $after$34a300eec80436537e24487b16fb4d998bb32943a96687aea59f6816a23656ea$after$, 1),
            jsonb_build_array($before$38c56887f8c63dcd7f16477a4cf33542da9ee3449cf1b41ab9f70496dda873eb$before$, $after$772d601330dccd20c0d5eaae6bc5bd3b40d73237fac5dafccab26f54b852f883$after$, 1),
            jsonb_build_array($before$2b7eb7bbe734d51412f01b37380a841512d2a74890c277d21990f7f39f14eb45$before$, $after$3a06f9b4849d8496601e765ebdf3a1841c090a3b9771001486e439a2bef65be8$after$, 1),
            jsonb_build_array($before$2157d1086670ee38d5766cf2c4ee28d37bf8dbb965af012bc7a681c7999cbefe$before$, $after$fb7abbb31beeb2852dcf43761503f7d1fed95f48b3a08a5f63ddd1463895da59$after$, 1),
            jsonb_build_array($before$5890f9d992df7808a5f804c0604ecc06ffdf23bb1ac70f1dfb145d1bf365a490$before$, $after$48a90547cb014ff108af5c63c756afd5e52c58494436f68c952eb3ce9b74a804$after$, 1),
            jsonb_build_array($before$537fbd11cf334226ff829a0537b073296ff7c29a5964ef83d7b1f6b0ccb4b1fd$before$, $after$784a5b119ead69b4dfe5c98b1a1d91b0e17edf85f10bc5992ddc95dbacb0802e$after$, 1),
            jsonb_build_array($before$62012a7a202ed8af860225f950843797eacce49768a775b5c07a0dcecda21c7f$before$, $after$badaa53126f23ad2623f582d557beaedc467a3d7c611e71df9491c1c4b911dba$after$, 1),
            jsonb_build_array($before$df0cff614858679884f5ce91c9a27e671bf005619c4dfdc1810ec9ea52017ad6$before$, $after$0b6f78ded490ee2523126eb7ab06925797719c527fd9c5188a65e7b366d090fe$after$, 1))),
        (55, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '7f3e5ee13e208629423fd6ed498914b390dca12fb63e0963d4ce71257642e819',
         '1f8da7ec53b1530ebf3d92566db892485cc42dd5d88708a80bb5e58a647e1d8c',
         jsonb_build_array(
            jsonb_build_array($before$693bc46905f36667ebf4b66cdc186c1777a569807bd89e22d84360dee475b4eb$before$, $after$56bc67069d90a16f2fa98b312c36e3c93ac874e76ce810941ac2211e6899ef48$after$, 1)))
    ) AS changes(step, signature, before_sha, after_sha, replacements) ORDER BY step
    LOOP
        fn := ('kaname.' || patch.signature)::regprocedure;
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original, definition
        FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        expected_sha := CASE WHEN migrating_up THEN patch.before_sha ELSE patch.after_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex')
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'account ID predecessor differs: %', patch.signature USING ERRCODE='55000';
        END IF;

        expected_sha := CASE WHEN migrating_up THEN patch.after_sha ELSE patch.before_sha END;
        replacement := original;
        FOR pair IN SELECT value FROM pg_catalog.jsonb_array_elements(patch.replacements)
        LOOP
            previous_fragment := CASE WHEN migrating_up THEN pair->>0 ELSE pair->>1 END;
            next_fragment := CASE WHEN migrating_up THEN pair->>1 ELSE pair->>0 END;
            IF pg_catalog.length(replacement)-pg_catalog.length(pg_catalog.replace(replacement,previous_fragment,''))
                <> (pair->>2)::integer * pg_catalog.length(previous_fragment) THEN
                RAISE EXCEPTION 'account ID replacement location differs: %', patch.signature USING ERRCODE='55000';
            END IF;
            replacement := pg_catalog.replace(replacement,previous_fragment,next_fragment);
        END LOOP;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(replacement,'UTF8')),'hex')
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'account ID replacement differs: %', patch.signature USING ERRCODE='55000';
        END IF;
        delimiter := substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        body_literal := delimiter||original||delimiter;
        IF delimiter IS NULL OR pg_catalog.length(definition)-pg_catalog.length(pg_catalog.replace(definition,body_literal,''))
            <> pg_catalog.length(body_literal) THEN
            RAISE EXCEPTION 'account ID function delimiter differs: %', patch.signature USING ERRCODE='55000';
        END IF;
        EXECUTE pg_catalog.replace(definition,body_literal,pg_catalog.quote_literal(replacement));
        IF (SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole)
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'account ID installed body differs: %', patch.signature USING ERRCODE='55000';
        END IF;
    END LOOP;

    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'account ID replacement closure differs' USING ERRCODE='55000';
    END IF;
END;
$account_id_contract$;
-- +goose StatementEnd

-- +goose Down

SELECT kaname.authority_protocol_drain();
LOCK TABLE kaname.accounts, kaname.issued_account_ids IN SHARE ROW EXCLUSIVE MODE;

-- +goose StatementBegin
DO $guard$
BEGIN
    IF EXISTS (SELECT FROM kaname.issued_account_ids WHERE NOT kaname.account_id_has_generator_form(id)) THEN
        RAISE EXCEPTION 'cannot restore generator-only account IDs: issued history contains client IDs'
            USING ERRCODE = '55000';
    END IF;
END;
$guard$;
-- +goose StatementEnd

ALTER TABLE kaname.authority_access_label_definition DROP CONSTRAINT authority_access_label_scope,
    ADD CONSTRAINT authority_access_label_scope CHECK ((((scope_kind = 'cluster'::text) AND (scope_id = 'cluster_root'::text)) OR ((scope_kind = 'account'::text) AND (scope_id ~ '^acc[a-zA-Z0-9_-]{1,61}$'::text)) OR ((scope_kind = 'project'::text) AND (scope_id ~ '^prj[a-zA-Z0-9_-]{1,61}$'::text))));
ALTER TABLE kaname.authority_invite_service_origin DROP CONSTRAINT authority_invite_service_origin_original_account_check,
    ADD CONSTRAINT authority_invite_service_origin_original_account_check CHECK (((original_account COLLATE "C") ~ '^acc[a-zA-Z0-9_-]{1,61}$'::text));
ALTER TABLE kaname.authority_invite_service_origin_ticket DROP CONSTRAINT authority_invite_service_origin_ticket_original_account_check,
    ADD CONSTRAINT authority_invite_service_origin_ticket_original_account_check CHECK (((original_account COLLATE "C") ~ '^acc[a-zA-Z0-9_-]{1,61}$'::text));

-- +goose StatementBegin
DO $account_id_contract$
DECLARE
    migrating_up constant boolean := false;
    patch record;
    pair jsonb;
    fn regprocedure;
    original text;
    replacement text;
    definition text;
    delimiter text;
    body_literal text;
    previous_fragment text;
    next_fragment text;
    expected_sha text;
BEGIN
    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'account ID predecessor closure differs' USING ERRCODE='55000';
    END IF;

    FOR patch IN SELECT * FROM (VALUES
        (1, '_authority_access_label_generation_lifecycle_validate_v1(jsonb,jsonb)',
         'f5494f93fbe80be9fb8b22cff4f0a9a8e5bacb23e69aefbe99ef21af6a56ee31',
         '24063611f35a64d5ea7d1d4bda7b2bb66990657a5febbad55f93a8fd4040e8c3',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(raw->>'account_id','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(raw->>'account_id',''))$after$, 2),
            jsonb_build_array($before$coalesce(binding_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(binding_account,''))$after$, 1),
            jsonb_build_array($before$coalesce(role_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(role_account,''))$after$, 1))),
        (2, '_authority_account_create_intent_v1(jsonb)',
         '40e03d9815aacf00d50c2040248ac75dc35ec965bb2a6ae9fcfad4837ba2a6ee',
         '5bce901e29cbe003c05b49fd77fceb830171620ffad8f186d4e44540194f3cf6',
         jsonb_build_array(
            jsonb_build_array($before$OR NOT kaname.account_id_has_generator_form(p_intent#>>'{input,Account,ID}')$before$, $after$OR NOT coalesce(kaname.account_id_is_assignable(p_intent#>>'{input,Account,ID}'),false)$after$, 1))),
        (3, '_authority_binding_native_scope_v1(jsonb)',
         '19cfdc1f03ec0813beb64758c54213fea6e305accedca4cb257945b6c0acbd6b',
         'f39afcf84696086e23d33ff74ef11245773e58c0d3b1302a63f4e6ec31350983',
         jsonb_build_array(
            jsonb_build_array($before$anchor_id COLLATE "C" ~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$kaname.account_id_is_assignable(anchor_id)$after$, 1),
            jsonb_build_array($before$account_id COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(account_id)$after$, 1))),
        (4, '_authority_crud_aux_images_v3(jsonb,jsonb,jsonb,timestamp with time zone)',
         'f7cf945fa67c0bf19182121b6e31655f1939257dabac972618a15cd6fa9eda8b',
         '4aa6b9ec8fcb5f5aaef8291815efe79570904acc5c21e604ee021e147fc6ee53',
         jsonb_build_array(
            jsonb_build_array($before$kaname.account_id_has_generator_form(descriptor->>'id')$before$, $after$kaname.account_id_has_account_form(descriptor->>'id')$after$, 1))),
        (5, '_authority_crud_intent_v3(jsonb)',
         'ad308ec25a566a91e376feede2ec9ad979c5ff0ee6688ea0b19860576e2407f9',
         '52dbbfd57f64c902fbf089920d3bcdedf45ec2a6c4c1bdf5ac665062cecca809',
         jsonb_build_array(
            jsonb_build_array($before$OR coalesce(input->>'IDSource','') NOT IN ('generated','supplied')$before$, $after$OR (CASE input->>'IDSource'
          WHEN 'generated' THEN kaname.account_id_has_generator_form(input#>>'{Account,ID}')
          WHEN 'supplied' THEN kaname.account_id_is_assignable(input#>>'{Account,ID}')
          ELSE false END) IS DISTINCT FROM true$after$, 1))),
        (6, '_authority_crud_relation_wait_v3(jsonb,jsonb,jsonb,integer)',
         'e6cac2a3cf5577f8633e9c63e0db17337b15b71b4b02efebc54762bd69e9d31f',
         '13d0bc552b03f42f3f2dc18f80b36d1873212e2148ed366f902530962b2ce4af',
         jsonb_build_array(
            jsonb_build_array($before$'{"issued_account_ids":true,"project_resource_quotas":true,"identity_admission_windows":true}'$before$, $after$'{"issued_account_ids":true,"authority_account_handles":true,"project_resource_quotas":true,"identity_admission_windows":true}'$after$, 1),
            jsonb_build_array($before$ELSIF descriptor->>'command'='account.delete' THEN$before$, $after$ELSIF descriptor->>'command'='account.delete' THEN
  tables:=tables||'{"authority_account_handles":true}'::jsonb;$after$, 1),
            jsonb_build_array($before$'relation_fact','issued_account_ids','project_resource_quotas'$before$, $after$'relation_fact','issued_account_ids','authority_account_handles','project_resource_quotas'$after$, 1))),
        (7, '_authority_group_create_access_label_requirements_v1(text,jsonb,integer,integer)',
         '695213295fcec85d3c629e6ec34af6581fdb3c0a188032ad5ab56c9bc41576c8',
         'e136fd7f6fd2eac828ef0baa7fdfe36fa37620d28f626823e67f7d3c661feb04',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(p_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(p_account,''))$after$, 1))),
        (8, '_authority_group_create_prewait_v1(jsonb,text,text,text,integer,integer)',
         '1ec92bde11d7a7e9b45961735cc967b2e61234588b4ae510129f682a0af2291f',
         '2a13a20891eb44e8c52a4f286813e0603a2709bc35dcaff3754bc08f650baab7',
         jsonb_build_array(
            jsonb_build_array($before$aid COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(aid)$after$, 1))),
        (9, '_authority_metadata_access_label_carry_v1(text,text,jsonb,integer,integer)',
         '1ad72a671f2522c1b9e3d59c24c06d9e3f281ba57ff6973f1250e2f5a7f3b5e8',
         '01a8008d44375ae7721a81ae9ffcca3514e113a9a656fcab0cb509f2026d08f3',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(retained#>>'{old_row,account_id}','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(retained#>>'{old_row,account_id}',''))$after$, 1))),
        (10, '_authority_metadata_access_label_hold_and_replay_v1(jsonb,boolean,integer,integer,integer)',
         'ace3b272dcd98248cde6deffeb01770ea9a815764412eec828c7fdc25535f703',
         '34a300eec80436537e24487b16fb4d998bb32943a96687aea59f6816a23656ea',
         jsonb_build_array(
            jsonb_build_array($before$LOCK TABLE kaname.accounts IN SHARE ROW EXCLUSIVE MODE;$before$, $after$LOCK TABLE kaname.accounts IN SHARE ROW EXCLUSIVE MODE;
   LOCK TABLE ONLY kaname.authority_account_handles IN ROW EXCLUSIVE MODE;$after$, 1))),
        (11, '_authority_metadata_access_label_source_locks_v1(jsonb,jsonb,jsonb,integer,boolean)',
         'b53eba92033fe1c3f1ff5f2d122d1eca9c63cb1cc17d739b65d29fa9ccc1fa1d',
         'c9e72be60a2468a2b8b8aec25c47479c07342d2f707f55f67e30906d4a58feeb',
         jsonb_build_array(
            jsonb_build_array($before$k !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(k)$after$, 1))),
        (12, '_authority_metadata_binding_census_v1(text,jsonb,jsonb,jsonb,integer,integer,integer)',
         '67df35fe24bb3a9d70b3aaa31a2b48c7983dff5fdae2b69fd848d5c3e0aabc1c',
         '3cb724df4df1669099c29337e83db2926810e68515f0b397182b162967492d91',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(census_account_id,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(census_account_id,''))$after$, 1))),
        (13, '_authority_metadata_binding_source_locks_v1(jsonb,jsonb,jsonb,integer,boolean)',
         'e8db9bc985bcc34549eba3e5dfd71b4bca7e24115f6eb171a3dd4b050cde461e',
         'a879698656376d16d406fd4420757060795de5a3a9c8d65e9614dfe0fccabbce',
         jsonb_build_array(
            jsonb_build_array($before$k !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(k)$after$, 1))),
        (14, '_authority_metadata_binding_target_hold_v1(text,text,integer,integer,integer)',
         '8f6fdb662129e04dc7e3443b6d066c4e96ecc4d74199c77ae9f2a645fddbe4c2',
         '7a3fcfbd59dd71c1c16250f9846e2f880d9c8e8e600cfa32babc5848dcc7c1a9',
         jsonb_build_array(
            jsonb_build_array($before$v_account COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(v_account)$after$, 1))),
        (15, '_authority_metadata_group_access_label_requirements_v1(integer,integer)',
         '5df4d8501029e9ade25c9e17cd5fd282e3f21bd02af0c712e28857388998decf',
         '13d2fad8778b06754e32d6eadde0b8cc6a75a2b2a6c0a215077165400f4d246c',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(v_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(v_account,''))$after$, 1))),
        (16, '_authority_metadata_group_command_v1()',
         '44105fcece36d70060155f19c10efd8032f49fe007eb71739e5b331c2c0b265e',
         'cbfc967719b2e5c69d53c519c9aeaaf72336c41bf3c84dfb8000c9d234b310fc',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(v_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(v_account,''))$after$, 1))),
        (17, '_authority_metadata_group_ordinary_command_v1()',
         '40c6026a982144a38155a2f786bafbbab52aa77aedbcd100397c8c55a6f01d0c',
         '126b2cd3caa6ad6102123b73ce5be6151ddcef2ac29cb6344cef0a1158367c20',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(cmd->>'account_id','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(cmd->>'account_id',''))$after$, 1))),
        (18, '_authority_metadata_group_target_hold_v1(text,text,integer,integer,integer)',
         '3a7c3ec73ffddeec6d3fb9a589d7115f9cc318aa3de33139b35fc2513ab1079c',
         'a8df3af81b460c7120e3b4784e04d0ff5e3e38ef0030f4342a583b64171c1127',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(v_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(v_account,''))$after$, 1))),
        (19, '_authority_metadata_group_target_v1(text,text,text,jsonb,text,text,integer,integer)',
         '0977408d91c4e84a00223197aa684bdf79234ae57a2a080c65949946037479df',
         'edc4ce3a35c01c7746656b77f876c6beb785e52098b6f1d1739c33e37e74bde6',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(v_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(v_account,''))$after$, 1))),
        (20, '_authority_metadata_user_census_v1(jsonb,integer,integer,integer)',
         '9da0a65cdb0d3f6263b2ad4f2ffebf5b5805d796b16994ee4f7f23294055e9cd',
         '0220652e4312c7e2eb497cc04bed4b5e8b3ebbd1500bc6ea77e8746514150e87',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(m#>>'{2,account_id}','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(m#>>'{2,account_id}',''))$after$, 1))),
        (21, '_authority_metadata_user_target_v1(text,text,text,jsonb,jsonb,text,text,integer,integer)',
         'c932ad24e3997f8fa4f0252aa81831f03bd25dc122c0b339ad33031427cbfb02',
         '8a136f7e3245dcc0eb95df2f80134e4420c522a4f4acd59ac1c084718a028d31',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(m#>>'{2,account_id}','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(m#>>'{2,account_id}',''))$after$, 1))),
        (22, '_authority_personal_bootstrap_frontier_v1(jsonb)',
         '847d3ad5fb794eabf980760e35b38efb406146f033096a1a9898809e63e46071',
         '94642272750d2587b19d1a019128aa657f79eff3535fece237a051f497aca377',
         jsonb_build_array(
            jsonb_build_array($before$ONLY kaname.account_admission_rate_limits, ONLY kaname.accounts,$before$, $after$ONLY kaname.account_admission_rate_limits, ONLY kaname.accounts, ONLY kaname.authority_account_handles,$after$, 1))),
        (23, '_authority_project_create_access_label_requirements_v1(text,jsonb,integer,integer)',
         'd3b57e0d4bfb89e47b8fc4cf0e26b95a7776d401f792a988b5093aba3b60fa1c',
         '2a78f45c3aa54e0f7462da9c294ea05b6fcdd30b1bb356a6045c8f0d9ef59be3',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(p_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(p_account,''))$after$, 1))),
        (24, '_authority_resource_access_label_requirements_v1(text,jsonb,jsonb,integer,integer)',
         '38c56887f8c63dcd7f16477a4cf33542da9ee3449cf1b41ab9f70496dda873eb',
         '772d601330dccd20c0d5eaae6bc5bd3b40d73237fac5dafccab26f54b852f883',
         jsonb_build_array(
            jsonb_build_array($before$account_id COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(account_id)$after$, 1))),
        (25, '_authority_resource_registration_intent_certificate_v2(jsonb,jsonb,jsonb,jsonb)',
         '55be1cfb5e39e5c2deb81e956ee56f4a13768c919fa3101c83152740d7d56cb5',
         'faf8e89f5db88f29640fa41937f083e57293ae5a4cb5fbcbb94baf791d35b1ce',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(command->>'parent_account_id','') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(command->>'parent_account_id',''))$after$, 1))),
        (26, '_authority_role_gen1_refs_v1(jsonb,jsonb)',
         '6d6053bb6e412499e66b24d81a28aed65185cd2003f95c79ff611c181037d92b',
         'fafcc920cdb8d16cb755d7b6e748ad2a6cb73e5b8b2a7a5337a1d122f06757ac',
         jsonb_build_array(
            jsonb_build_array($before$account_id COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(account_id)$after$, 1))),
        (27, '_authority_role_move_external_copy_sources_hold_v1(text,text,jsonb,jsonb,text,text,integer,integer)',
         '46e5c2961173bfc399aed60bf270aab42d5c74215e7dc18d4be429356c1bca8e',
         'f390ddba317bee28fdfbf3967e2c0aa11ba830f3e9f7c4a8923f755c6d63351a',
         jsonb_build_array(
            jsonb_build_array($before$v_account COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(v_account)$after$, 1))),
        (28, '_authority_role_own_access_label_hold_v1(jsonb,jsonb,jsonb,integer,integer)',
         '4116cf306808b94ed9224d338f3ec964b17f9924d76a55f9f37740c9560ebbf4',
         '551b1911193bb31448c5c329302cac185ef78989215ba71f8a87b8fbfb601b94',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(account_id,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(account_id,''))$after$, 1))),
        (29, '_authority_user_unblock_prepare_v1(text,text,text,text,uuid,bigint,text)',
         'e0234ba3f2bcbb93475e736caa6897cff78ee73e692fa70c4273653ef0b6a871',
         '45e34fc6b55f3696e9927bec2ec2d83abb222e4dd55b15ef80a55f4e47ffa38b',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(x->>'speaker','') COLLATE "C" !~ '^account:acc[0-9abcdefghjkmnpqrstvwxyz]{17}$'$before$, $after$NOT starts_with(coalesce(x->>'speaker',''),'account:') OR NOT kaname.account_id_is_assignable(substr(x->>'speaker',9))$after$, 1))),
        (30, 'authority_group_create_gen1_enter_v1(text,text,text,text,text,text,text,jsonb,oid,text)',
         '36c5e650e126d273d33538489b04de6aeb0fc238d1b8da0d64a90c45d8a6de71',
         'c737005f259ef884c0b0c6cf7011d87c0c729c4f282e9c515c6d985ec46db542',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(p_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(p_account,''))$after$, 1))),
        (31, 'authority_invite_service_origin_issue_v1(text,text,text)',
         '7547b0bc7f6aca03302e822437447db397090fb4afdb69b1ae4cab3537d30c17',
         '83e90bdebd3b3229600cf02e56f5d6ebd6249aff8d7fa32bcb7cc1f49f8128fa',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(p_original_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(p_original_account,''))$after$, 1))),
        (32, 'authority_metadata_preflight_staged_v1(text,text,boolean,text,jsonb)',
         '2b7eb7bbe734d51412f01b37380a841512d2a74890c277d21990f7f39f14eb45',
         '3a06f9b4849d8496601e765ebdf3a1841c090a3b9771001486e439a2bef65be8',
         jsonb_build_array(
            jsonb_build_array($before$EXECUTE format('LOCK TABLE kaname.%I IN SHARE ROW EXCLUSIVE MODE',table_name);$before$, $after$EXECUTE format('LOCK TABLE kaname.%I IN SHARE ROW EXCLUSIVE MODE',table_name);
  LOCK TABLE ONLY kaname.authority_account_handles IN ROW EXCLUSIVE MODE;$after$, 1))),
        (33, 'authority_metadata_preflight_v5(text,text,boolean,text,jsonb)',
         '2157d1086670ee38d5766cf2c4ee28d37bf8dbb965af012bc7a681c7999cbefe',
         'fb7abbb31beeb2852dcf43761503f7d1fed95f48b3a08a5f63ddd1463895da59',
         jsonb_build_array(
            jsonb_build_array($before$EXECUTE format('LOCK TABLE kaname.%I IN SHARE ROW EXCLUSIVE MODE',table_name);$before$, $after$EXECUTE format('LOCK TABLE kaname.%I IN SHARE ROW EXCLUSIVE MODE',table_name);
  LOCK TABLE ONLY kaname.authority_account_handles IN ROW EXCLUSIVE MODE;$after$, 1))),
        (34, 'authority_project_create_gen1_prepare_v1(jsonb,text,text,text,text,text,text,jsonb,integer,integer,oid,text)',
         '0256edfd474a51f121160dc90af219e76488d75d9f24f8b95fddb07730deba79',
         '10a30ac2e1330c60ca2603ba5f4d662c254c256a37113c2fc9578250dba80c95',
         jsonb_build_array(
            jsonb_build_array($before$aid COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(aid)$after$, 1))),
        (35, 'authority_sa_create_enter_prepared_v1(text,text,text,text,jsonb,oid,text)',
         '111491270d45d5259b2a1929625aa51f6151eb8b805f3d6d1bdc5a30270a8c34',
         '8370ac0188305ff40cf804469f9f21a610355943e98fe3cc6e65fd751c058ac9',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(p_account,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(p_account,''))$after$, 1))),
        (36, 'authority_sa_create_prewait_v1(jsonb,text,text,text,integer,integer,oid,text)',
         '291e98c63b50d48772d2ca19a73c408468fce3608ad9a2c8161723a8c2ff243f',
         'd5867b20c2b5af3bb8e9fe01311d3b1ec5d8b596f434bd68f714c5e15aab8094',
         jsonb_build_array(
            jsonb_build_array($before$coalesce(aid,'') COLLATE "C" !~ '^acc[a-zA-Z0-9_-]{1,61}$'$before$, $after$NOT kaname.account_id_is_assignable(coalesce(aid,''))$after$, 1))),
        (37, 'authority_user_unblock_full_prepare_v1(text,text,text,text,text,text,text,jsonb,oid,text,bigint,text)',
         'ab94c21a3f583ded7bd334c579ce0dfce53d882037211cb1fab1677a870719c7',
         '09d752003bbef68e9db99183d432868357528e71fe651ec9f13f97110df365a3',
         jsonb_build_array(
            jsonb_build_array($before$home COLLATE "C" !~ '^acc[0-9abcdefghjkmnpqrstvwxyz]{17}$'$before$, $after$NOT kaname.account_id_is_assignable(home)$after$, 1),
            jsonb_build_array($before$decode('1214','hex')||convert_to(home,'UTF8')$before$, $after$set_byte(decode('1200','hex'),1,octet_length(home))||convert_to(home,'UTF8')$after$, 1))),
        (38, '_authority_group_create_surface_v1(oid)',
         'ac13d4db9963d5fdd46b913736e57d3dea5ad6d27f57d519c4e7d5eb5b4fc06f',
         '49918250613e838befba2ed70698ff0a6a2d6017e171a7246c99c0f69efea09b',
         jsonb_build_array(
            jsonb_build_array($before$695213295fcec85d3c629e6ec34af6581fdb3c0a188032ad5ab56c9bc41576c8$before$, $after$e136fd7f6fd2eac828ef0baa7fdfe36fa37620d28f626823e67f7d3c661feb04$after$, 1),
            jsonb_build_array($before$1ec92bde11d7a7e9b45961735cc967b2e61234588b4ae510129f682a0af2291f$before$, $after$2a13a20891eb44e8c52a4f286813e0603a2709bc35dcaff3754bc08f650baab7$after$, 1))),
        (39, '_authority_invite_service_origin_ready_v1(kaname.authority_account_create_executor)',
         '414b6cbaf9d263239f47e8c91fbe63597c5b0c33bc375b8281b6f3115cbe7186',
         'f4b327f06347a50536d8e0d753085c173496a78b69a5cab53d4b6dacb461c06a',
         jsonb_build_array(
            jsonb_build_array($before$7547b0bc7f6aca03302e822437447db397090fb4afdb69b1ae4cab3537d30c17$before$, $after$83e90bdebd3b3229600cf02e56f5d6ebd6249aff8d7fa32bcb7cc1f49f8128fa$after$, 1))),
        (40, '_authority_user_unblock_enrollment_storage_v1()',
         '8ca70bab1f88ce72f909fa3bff8c1b77bad3a06433c1795e92ef046716e17ea2',
         '33675067f6b8fecb096fb55af225885df42a47c0d1d5b79e24bfa757712a711a',
         jsonb_build_array(
            jsonb_build_array($before$e0234ba3f2bcbb93475e736caa6897cff78ee73e692fa70c4273653ef0b6a871$before$, $after$45e34fc6b55f3696e9927bec2ec2d83abb222e4dd55b15ef80a55f4e47ffa38b$after$, 1))),
        (41, 'authority_access_label_storage_valid_v1()',
         '5890f9d992df7808a5f804c0604ecc06ffdf23bb1ac70f1dfb145d1bf365a490',
         '48a90547cb014ff108af5c63c756afd5e52c58494436f68c952eb3ce9b74a804',
         jsonb_build_array(
            jsonb_build_array($before$4116cf306808b94ed9224d338f3ec964b17f9924d76a55f9f37740c9560ebbf4$before$, $after$551b1911193bb31448c5c329302cac185ef78989215ba71f8a87b8fbfb601b94$after$, 1))),
        (42, 'authority_account_create_ready_v1(oid,text)',
         '83d1c0d65d81acf75f56555679e338f265af0a097a5f27ae9c7e9942265794d4',
         '31aeb23ac5271610562900e72463458a54855694b6bf4094a43e82ed4af3e438',
         jsonb_build_array(
            jsonb_build_array($before$40e03d9815aacf00d50c2040248ac75dc35ec965bb2a6ae9fcfad4837ba2a6ee$before$, $after$5bce901e29cbe003c05b49fd77fceb830171620ffad8f186d4e44540194f3cf6$after$, 1))),
        (43, 'authority_metadata_access_label_ready_v2(text)',
         '537fbd11cf334226ff829a0537b073296ff7c29a5964ef83d7b1f6b0ccb4b1fd',
         '784a5b119ead69b4dfe5c98b1a1d91b0e17edf85f10bc5992ddc95dbacb0802e',
         jsonb_build_array(
            jsonb_build_array($before$1ad72a671f2522c1b9e3d59c24c06d9e3f281ba57ff6973f1250e2f5a7f3b5e8$before$, $after$01a8008d44375ae7721a81ae9ffcca3514e113a9a656fcab0cb509f2026d08f3$after$, 1),
            jsonb_build_array($before$ace3b272dcd98248cde6deffeb01770ea9a815764412eec828c7fdc25535f703$before$, $after$34a300eec80436537e24487b16fb4d998bb32943a96687aea59f6816a23656ea$after$, 1),
            jsonb_build_array($before$b53eba92033fe1c3f1ff5f2d122d1eca9c63cb1cc17d739b65d29fa9ccc1fa1d$before$, $after$c9e72be60a2468a2b8b8aec25c47479c07342d2f707f55f67e30906d4a58feeb$after$, 1),
            jsonb_build_array($before$38c56887f8c63dcd7f16477a4cf33542da9ee3449cf1b41ab9f70496dda873eb$before$, $after$772d601330dccd20c0d5eaae6bc5bd3b40d73237fac5dafccab26f54b852f883$after$, 1))),
        (44, 'authority_sa_create_ready_v1(oid,text)',
         '57e21eb5a22ca142cfa3ed0c34e7d6b7957c9ee347121c942394115ee52d43ef',
         '813a5c4003edf84288bb3ed0ba84d5a26c7b786fbbeb7f74dda0bb7f38d8a69f',
         jsonb_build_array(
            jsonb_build_array($before$38c56887f8c63dcd7f16477a4cf33542da9ee3449cf1b41ab9f70496dda873eb$before$, $after$772d601330dccd20c0d5eaae6bc5bd3b40d73237fac5dafccab26f54b852f883$after$, 1),
            jsonb_build_array($before$111491270d45d5259b2a1929625aa51f6151eb8b805f3d6d1bdc5a30270a8c34$before$, $after$8370ac0188305ff40cf804469f9f21a610355943e98fe3cc6e65fd751c058ac9$after$, 1),
            jsonb_build_array($before$291e98c63b50d48772d2ca19a73c408468fce3608ad9a2c8161723a8c2ff243f$before$, $after$d5867b20c2b5af3bb8e9fe01311d3b1ec5d8b596f434bd68f714c5e15aab8094$after$, 1))),
        (45, 'authority_metadata_group_access_label_ready_v1()',
         '3653f3771c71c4d8860520716bd6609b1a8fdc4e7ba5977c5a55871b99f7f753',
         'fbc7e2467e5429f98647ee8c0bf570014de13058d95a6f6d85c6be34bcdb9ce6',
         jsonb_build_array(
            jsonb_build_array($before$537fbd11cf334226ff829a0537b073296ff7c29a5964ef83d7b1f6b0ccb4b1fd$before$, $after$784a5b119ead69b4dfe5c98b1a1d91b0e17edf85f10bc5992ddc95dbacb0802e$after$, 1))),
        (46, 'authority_metadata_group_access_label_ready_v2()',
         '7dd98365869cb93780efefc37e0022131c38cc447feba3e6ca025d167eb23036',
         'fc52c889d603891fc3976b7095c873e7d707e2663deddb346eb9cf21d4a3495b',
         jsonb_build_array(
            jsonb_build_array($before$537fbd11cf334226ff829a0537b073296ff7c29a5964ef83d7b1f6b0ccb4b1fd$before$, $after$784a5b119ead69b4dfe5c98b1a1d91b0e17edf85f10bc5992ddc95dbacb0802e$after$, 1))),
        (47, 'authority_personal_bootstrap_ready_v1()',
         '40349832220541d5fb562442d4a2f3a7ebb61c934dd4fd1b7210c5a98a093240',
         '4586070d6a0442f8cddf943e7a39038f4bcb3137dd325bcde59b67a0ede53f09',
         jsonb_build_array(
            jsonb_build_array($before$847d3ad5fb794eabf980760e35b38efb406146f033096a1a9898809e63e46071$before$, $after$94642272750d2587b19d1a019128aa657f79eff3535fece237a051f497aca377$after$, 1),
            jsonb_build_array($before$414b6cbaf9d263239f47e8c91fbe63597c5b0c33bc375b8281b6f3115cbe7186$before$, $after$f4b327f06347a50536d8e0d753085c173496a78b69a5cab53d4b6dacb461c06a$after$, 1))),
        (48, '_authority_metadata_group_exports_v1(oid,boolean)',
         '0629abdd9d97cdfbc737379d5cb442672937406b1588caf4e36addd62fdca083',
         '752665234bf1bab12e37a2a277db96d46c66e55be8b2895401abd071547c3d00',
         jsonb_build_array(
            jsonb_build_array($before$5df4d8501029e9ade25c9e17cd5fd282e3f21bd02af0c712e28857388998decf$before$, $after$13d2fad8778b06754e32d6eadde0b8cc6a75a2b2a6c0a215077165400f4d246c$after$, 1),
            jsonb_build_array($before$44105fcece36d70060155f19c10efd8032f49fe007eb71739e5b331c2c0b265e$before$, $after$cbfc967719b2e5c69d53c519c9aeaaf72336c41bf3c84dfb8000c9d234b310fc$after$, 1),
            jsonb_build_array($before$40c6026a982144a38155a2f786bafbbab52aa77aedbcd100397c8c55a6f01d0c$before$, $after$126b2cd3caa6ad6102123b73ce5be6151ddcef2ac29cb6344cef0a1158367c20$after$, 1),
            jsonb_build_array($before$3a7c3ec73ffddeec6d3fb9a589d7115f9cc318aa3de33139b35fc2513ab1079c$before$, $after$a8df3af81b460c7120e3b4784e04d0ff5e3e38ef0030f4342a583b64171c1127$after$, 1),
            jsonb_build_array($before$0977408d91c4e84a00223197aa684bdf79234ae57a2a080c65949946037479df$before$, $after$edc4ce3a35c01c7746656b77f876c6beb785e52098b6f1d1739c33e37e74bde6$after$, 1),
            jsonb_build_array($before$3653f3771c71c4d8860520716bd6609b1a8fdc4e7ba5977c5a55871b99f7f753$before$, $after$fbc7e2467e5429f98647ee8c0bf570014de13058d95a6f6d85c6be34bcdb9ce6$after$, 1))),
        (49, '_authority_project_create_gen1_dependencies_v1(oid)',
         'ff96e1661798525e2bb37430ee3c414e974f349929383b518ad5417a40151d26',
         'ca80415f2c75e958b4de887c8bae37713c011d6a222668fb2885a93ba2b56061',
         jsonb_build_array(
            jsonb_build_array($before$83d1c0d65d81acf75f56555679e338f265af0a097a5f27ae9c7e9942265794d4$before$, $after$31aeb23ac5271610562900e72463458a54855694b6bf4094a43e82ed4af3e438$after$, 1),
            jsonb_build_array($before$40349832220541d5fb562442d4a2f3a7ebb61c934dd4fd1b7210c5a98a093240$before$, $after$4586070d6a0442f8cddf943e7a39038f4bcb3137dd325bcde59b67a0ede53f09$after$, 1))),
        (50, '_authority_crud_storage_v3()',
         '62012a7a202ed8af860225f950843797eacce49768a775b5c07a0dcecda21c7f',
         'badaa53126f23ad2623f582d557beaedc467a3d7c611e71df9491c1c4b911dba',
         jsonb_build_array(
            jsonb_build_array($before$ ('resource_journal_project(text,jsonb)',$before$, $after$ ('account_id_has_account_form(text)','51cd6fbc63f7d6df1fe472ce9efdf7a7674d3c9bca8396bf263114375ef20cae',false,'i',false,'preserve'),
 ('account_handle_fold(text)','a5426818a3791d7b653187f4c644dcad3a5f5f881b2e1833a37f909e6777aa43',false,'i',false,'preserve'),
 ('account_id_is_assignable(text)','450ad799dfabc4e95eb9f7677875128284861a191c73d256cd8248bb1b95213e',false,'i',false,'preserve'),
 ('issued_account_ids_record()','86ffa700e923641d4ce5562bf1771f5aa67f368a6c4239e4e659af0fa01450bb',false,'v',false,'preserve'),
 ('account_handles_follow()','f3c1658a58042130c322cdcdb6a06bdb45f6ccae13007b71cafae0a4418b3971',true,'v',true,'private'),
 ('account_insert_conflict()','0c5aef3f762bb4fa6372815659a6a2865549aab3bf347ba76e32cbe27ab43084',true,'v',true,'private'),
 ('resource_journal_project(text,jsonb)',$after$, 1),
            jsonb_build_array($before$ IF kaname._authority_binding_named_target_storage_v1() IS DISTINCT FROM true THEN RETURN false;END IF;$before$, $after$ IF kaname._authority_binding_named_target_storage_v1() IS DISTINCT FROM true THEN RETURN false;END IF;
 -- Производная проекция не принимает записей от служебных ролей.
 IF NOT EXISTS (SELECT FROM pg_catalog.pg_class c WHERE c.oid=to_regclass('kaname.authority_account_handles')
    AND c.relowner=owner_oid AND c.relkind='r' AND c.relpersistence='p'
    AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relhasrules OR c.relispartition OR c.relhassubclass OR c.relhastriggers)
    AND NOT EXISTS(SELECT FROM aclexplode(coalesce(c.relacl,acldefault('r',c.relowner))) a WHERE a.grantee<>owner_oid)
    AND NOT EXISTS(SELECT FROM pg_attribute col CROSS JOIN LATERAL aclexplode(col.attacl) perm
                   WHERE col.attrelid=c.oid AND perm.grantee<>owner_oid)
    AND NOT EXISTS(SELECT FROM pg_inherits WHERE inhrelid=c.oid OR inhparent=c.oid)
    AND EXISTS(SELECT FROM pg_index i JOIN pg_attribute col ON col.attrelid=c.oid AND col.attname='handle'
               WHERE i.indrelid=c.oid AND i.indisprimary AND i.indisvalid AND i.indisready AND i.indimmediate
               AND i.indnkeyatts=1 AND i.indkey[0]=col.attnum))
 OR EXISTS (SELECT FROM (VALUES
    ('accounts_issued_account_ids_trg','issued_account_ids_record()',5),
    ('zz_account_insert_conflict','account_insert_conflict()',7),
    ('accounts_one_string_one_account_trg','account_handles_follow()',29)
 ) contract(tname,sig,kind)
 WHERE NOT EXISTS(SELECT FROM pg_trigger t WHERE t.tgrelid='kaname.accounts'::regclass
    AND t.tgname=contract.tname AND t.tgfoid=to_regprocedure('kaname.'||contract.sig)
    AND NOT t.tgisinternal AND t.tgenabled='O' AND t.tgtype=contract.kind
    AND t.tgqual IS NULL AND t.tgnargs=0
    AND (SELECT coalesce(array_agg(col.attname::text ORDER BY col.attname),ARRAY[]::text[])
         FROM unnest(t.tgattr::smallint[]) a(attnum)
         JOIN pg_attribute col ON col.attrelid=t.tgrelid AND col.attnum=a.attnum AND NOT col.attisdropped)
      =CASE WHEN contract.kind=29 THEN ARRAY['id','name'] ELSE ARRAY[]::text[] END)) THEN RETURN false;END IF;$after$, 1),
            jsonb_build_array($before$f5494f93fbe80be9fb8b22cff4f0a9a8e5bacb23e69aefbe99ef21af6a56ee31$before$, $after$24063611f35a64d5ea7d1d4bda7b2bb66990657a5febbad55f93a8fd4040e8c3$after$, 1),
            jsonb_build_array($before$40e03d9815aacf00d50c2040248ac75dc35ec965bb2a6ae9fcfad4837ba2a6ee$before$, $after$5bce901e29cbe003c05b49fd77fceb830171620ffad8f186d4e44540194f3cf6$after$, 1),
            jsonb_build_array($before$19cfdc1f03ec0813beb64758c54213fea6e305accedca4cb257945b6c0acbd6b$before$, $after$f39afcf84696086e23d33ff74ef11245773e58c0d3b1302a63f4e6ec31350983$after$, 1),
            jsonb_build_array($before$f7cf945fa67c0bf19182121b6e31655f1939257dabac972618a15cd6fa9eda8b$before$, $after$4aa6b9ec8fcb5f5aaef8291815efe79570904acc5c21e604ee021e147fc6ee53$after$, 1),
            jsonb_build_array($before$ad308ec25a566a91e376feede2ec9ad979c5ff0ee6688ea0b19860576e2407f9$before$, $after$52dbbfd57f64c902fbf089920d3bcdedf45ec2a6c4c1bdf5ac665062cecca809$after$, 1),
            jsonb_build_array($before$e6cac2a3cf5577f8633e9c63e0db17337b15b71b4b02efebc54762bd69e9d31f$before$, $after$13d0bc552b03f42f3f2dc18f80b36d1873212e2148ed366f902530962b2ce4af$after$, 1),
            jsonb_build_array($before$67df35fe24bb3a9d70b3aaa31a2b48c7983dff5fdae2b69fd848d5c3e0aabc1c$before$, $after$3cb724df4df1669099c29337e83db2926810e68515f0b397182b162967492d91$after$, 1),
            jsonb_build_array($before$e8db9bc985bcc34549eba3e5dfd71b4bca7e24115f6eb171a3dd4b050cde461e$before$, $after$a879698656376d16d406fd4420757060795de5a3a9c8d65e9614dfe0fccabbce$after$, 1),
            jsonb_build_array($before$8f6fdb662129e04dc7e3443b6d066c4e96ecc4d74199c77ae9f2a645fddbe4c2$before$, $after$7a3fcfbd59dd71c1c16250f9846e2f880d9c8e8e600cfa32babc5848dcc7c1a9$after$, 1),
            jsonb_build_array($before$44105fcece36d70060155f19c10efd8032f49fe007eb71739e5b331c2c0b265e$before$, $after$cbfc967719b2e5c69d53c519c9aeaaf72336c41bf3c84dfb8000c9d234b310fc$after$, 1),
            jsonb_build_array($before$d3b57e0d4bfb89e47b8fc4cf0e26b95a7776d401f792a988b5093aba3b60fa1c$before$, $after$2a78f45c3aa54e0f7462da9c294ea05b6fcdd30b1bb356a6045c8f0d9ef59be3$after$, 1),
            jsonb_build_array($before$55be1cfb5e39e5c2deb81e956ee56f4a13768c919fa3101c83152740d7d56cb5$before$, $after$faf8e89f5db88f29640fa41937f083e57293ae5a4cb5fbcbb94baf791d35b1ce$after$, 1),
            jsonb_build_array($before$46e5c2961173bfc399aed60bf270aab42d5c74215e7dc18d4be429356c1bca8e$before$, $after$f390ddba317bee28fdfbf3967e2c0aa11ba830f3e9f7c4a8923f755c6d63351a$after$, 1),
            jsonb_build_array($before$2b7eb7bbe734d51412f01b37380a841512d2a74890c277d21990f7f39f14eb45$before$, $after$3a06f9b4849d8496601e765ebdf3a1841c090a3b9771001486e439a2bef65be8$after$, 1),
            jsonb_build_array($before$2157d1086670ee38d5766cf2c4ee28d37bf8dbb965af012bc7a681c7999cbefe$before$, $after$fb7abbb31beeb2852dcf43761503f7d1fed95f48b3a08a5f63ddd1463895da59$after$, 1),
            jsonb_build_array($before$111491270d45d5259b2a1929625aa51f6151eb8b805f3d6d1bdc5a30270a8c34$before$, $after$8370ac0188305ff40cf804469f9f21a610355943e98fe3cc6e65fd751c058ac9$after$, 1),
            jsonb_build_array($before$291e98c63b50d48772d2ca19a73c408468fce3608ad9a2c8161723a8c2ff243f$before$, $after$d5867b20c2b5af3bb8e9fe01311d3b1ec5d8b596f434bd68f714c5e15aab8094$after$, 1),
            jsonb_build_array($before$83d1c0d65d81acf75f56555679e338f265af0a097a5f27ae9c7e9942265794d4$before$, $after$31aeb23ac5271610562900e72463458a54855694b6bf4094a43e82ed4af3e438$after$, 1),
            jsonb_build_array($before$57e21eb5a22ca142cfa3ed0c34e7d6b7957c9ee347121c942394115ee52d43ef$before$, $after$813a5c4003edf84288bb3ed0ba84d5a26c7b786fbbeb7f74dda0bb7f38d8a69f$after$, 1),
            jsonb_build_array($before$0629abdd9d97cdfbc737379d5cb442672937406b1588caf4e36addd62fdca083$before$, $after$752665234bf1bab12e37a2a277db96d46c66e55be8b2895401abd071547c3d00$after$, 1))),
        (51, 'authority_project_create_gen1_ready_v1(oid,text)',
         '724af29de88db286d5784027160d30d04a3cad184760b270e1517f782d53e9ff',
         'f7746b5cae1316ed78f7adeb34d9d25bc65c47bcb2570b883715af9d289cefb4',
         jsonb_build_array(
            jsonb_build_array($before$d3b57e0d4bfb89e47b8fc4cf0e26b95a7776d401f792a988b5093aba3b60fa1c$before$, $after$2a78f45c3aa54e0f7462da9c294ea05b6fcdd30b1bb356a6045c8f0d9ef59be3$after$, 1),
            jsonb_build_array($before$0256edfd474a51f121160dc90af219e76488d75d9f24f8b95fddb07730deba79$before$, $after$10a30ac2e1330c60ca2603ba5f4d662c254c256a37113c2fc9578250dba80c95$after$, 1),
            jsonb_build_array($before$ff96e1661798525e2bb37430ee3c414e974f349929383b518ad5417a40151d26$before$, $after$ca80415f2c75e958b4de887c8bae37713c011d6a222668fb2885a93ba2b56061$after$, 1))),
        (52, '_authority_full_contract_storage_v3()',
         'df0cff614858679884f5ce91c9a27e671bf005619c4dfdc1810ec9ea52017ad6',
         '0b6f78ded490ee2523126eb7ab06925797719c527fd9c5188a65e7b366d090fe',
         jsonb_build_array(
            jsonb_build_array($before$62012a7a202ed8af860225f950843797eacce49768a775b5c07a0dcecda21c7f$before$, $after$badaa53126f23ad2623f582d557beaedc467a3d7c611e71df9491c1c4b911dba$after$, 1))),
        (53, '_authority_metadata_user_exports_v1(oid,boolean)',
         '693bc46905f36667ebf4b66cdc186c1777a569807bd89e22d84360dee475b4eb',
         '56bc67069d90a16f2fa98b312c36e3c93ac874e76ce810941ac2211e6899ef48',
         jsonb_build_array(
            jsonb_build_array($before$9da0a65cdb0d3f6263b2ad4f2ffebf5b5805d796b16994ee4f7f23294055e9cd$before$, $after$0220652e4312c7e2eb497cc04bed4b5e8b3ebbd1500bc6ea77e8746514150e87$after$, 1),
            jsonb_build_array($before$c932ad24e3997f8fa4f0252aa81831f03bd25dc122c0b339ad33031427cbfb02$before$, $after$8a136f7e3245dcc0eb95df2f80134e4420c522a4f4acd59ac1c084718a028d31$after$, 1),
            jsonb_build_array($before$5890f9d992df7808a5f804c0604ecc06ffdf23bb1ac70f1dfb145d1bf365a490$before$, $after$48a90547cb014ff108af5c63c756afd5e52c58494436f68c952eb3ce9b74a804$after$, 1),
            jsonb_build_array($before$df0cff614858679884f5ce91c9a27e671bf005619c4dfdc1810ec9ea52017ad6$before$, $after$0b6f78ded490ee2523126eb7ab06925797719c527fd9c5188a65e7b366d090fe$after$, 1))),
        (54, 'authority_metadata_service_account_access_label_ready_v1()',
         'fd7a4be45e39a89070e52f73931fa1c0297700923681b36cc71207ee8d8c0a52',
         'f64c4845b2321b794c23a30ba59646c78ade8e87c34a8c379fb0b7c75bd51120',
         jsonb_build_array(
            jsonb_build_array($before$1ad72a671f2522c1b9e3d59c24c06d9e3f281ba57ff6973f1250e2f5a7f3b5e8$before$, $after$01a8008d44375ae7721a81ae9ffcca3514e113a9a656fcab0cb509f2026d08f3$after$, 1),
            jsonb_build_array($before$ace3b272dcd98248cde6deffeb01770ea9a815764412eec828c7fdc25535f703$before$, $after$34a300eec80436537e24487b16fb4d998bb32943a96687aea59f6816a23656ea$after$, 1),
            jsonb_build_array($before$38c56887f8c63dcd7f16477a4cf33542da9ee3449cf1b41ab9f70496dda873eb$before$, $after$772d601330dccd20c0d5eaae6bc5bd3b40d73237fac5dafccab26f54b852f883$after$, 1),
            jsonb_build_array($before$2b7eb7bbe734d51412f01b37380a841512d2a74890c277d21990f7f39f14eb45$before$, $after$3a06f9b4849d8496601e765ebdf3a1841c090a3b9771001486e439a2bef65be8$after$, 1),
            jsonb_build_array($before$2157d1086670ee38d5766cf2c4ee28d37bf8dbb965af012bc7a681c7999cbefe$before$, $after$fb7abbb31beeb2852dcf43761503f7d1fed95f48b3a08a5f63ddd1463895da59$after$, 1),
            jsonb_build_array($before$5890f9d992df7808a5f804c0604ecc06ffdf23bb1ac70f1dfb145d1bf365a490$before$, $after$48a90547cb014ff108af5c63c756afd5e52c58494436f68c952eb3ce9b74a804$after$, 1),
            jsonb_build_array($before$537fbd11cf334226ff829a0537b073296ff7c29a5964ef83d7b1f6b0ccb4b1fd$before$, $after$784a5b119ead69b4dfe5c98b1a1d91b0e17edf85f10bc5992ddc95dbacb0802e$after$, 1),
            jsonb_build_array($before$62012a7a202ed8af860225f950843797eacce49768a775b5c07a0dcecda21c7f$before$, $after$badaa53126f23ad2623f582d557beaedc467a3d7c611e71df9491c1c4b911dba$after$, 1),
            jsonb_build_array($before$df0cff614858679884f5ce91c9a27e671bf005619c4dfdc1810ec9ea52017ad6$before$, $after$0b6f78ded490ee2523126eb7ab06925797719c527fd9c5188a65e7b366d090fe$after$, 1))),
        (55, 'authority_metadata_user_install_v1(regrole,regrole,boolean)',
         '7f3e5ee13e208629423fd6ed498914b390dca12fb63e0963d4ce71257642e819',
         '1f8da7ec53b1530ebf3d92566db892485cc42dd5d88708a80bb5e58a647e1d8c',
         jsonb_build_array(
            jsonb_build_array($before$693bc46905f36667ebf4b66cdc186c1777a569807bd89e22d84360dee475b4eb$before$, $after$56bc67069d90a16f2fa98b312c36e3c93ac874e76ce810941ac2211e6899ef48$after$, 1)))
    ) AS changes(step, signature, before_sha, after_sha, replacements) ORDER BY step
    LOOP
        fn := ('kaname.' || patch.signature)::regprocedure;
        SELECT p.prosrc, pg_catalog.pg_get_functiondef(p.oid) INTO STRICT original, definition
        FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole;
        expected_sha := CASE WHEN migrating_up THEN patch.before_sha ELSE patch.after_sha END;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(original,'UTF8')),'hex')
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'account ID predecessor differs: %', patch.signature USING ERRCODE='55000';
        END IF;

        expected_sha := CASE WHEN migrating_up THEN patch.after_sha ELSE patch.before_sha END;
        replacement := original;
        FOR pair IN SELECT value FROM pg_catalog.jsonb_array_elements(patch.replacements)
        LOOP
            previous_fragment := CASE WHEN migrating_up THEN pair->>0 ELSE pair->>1 END;
            next_fragment := CASE WHEN migrating_up THEN pair->>1 ELSE pair->>0 END;
            IF pg_catalog.length(replacement)-pg_catalog.length(pg_catalog.replace(replacement,previous_fragment,''))
                <> (pair->>2)::integer * pg_catalog.length(previous_fragment) THEN
                RAISE EXCEPTION 'account ID replacement location differs: %', patch.signature USING ERRCODE='55000';
            END IF;
            replacement := pg_catalog.replace(replacement,previous_fragment,next_fragment);
        END LOOP;
        IF pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(replacement,'UTF8')),'hex')
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'account ID replacement differs: %', patch.signature USING ERRCODE='55000';
        END IF;
        delimiter := substring(left(definition,strpos(definition,original)-1) FROM '([$][[:alnum:]_]*[$])$');
        body_literal := delimiter||original||delimiter;
        IF delimiter IS NULL OR pg_catalog.length(definition)-pg_catalog.length(pg_catalog.replace(definition,body_literal,''))
            <> pg_catalog.length(body_literal) THEN
            RAISE EXCEPTION 'account ID function delimiter differs: %', patch.signature USING ERRCODE='55000';
        END IF;
        EXECUTE pg_catalog.replace(definition,body_literal,pg_catalog.quote_literal(replacement));
        IF (SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')
            FROM pg_catalog.pg_proc p WHERE p.oid=fn AND p.proowner=current_user::regrole)
            IS DISTINCT FROM expected_sha THEN
            RAISE EXCEPTION 'account ID installed body differs: %', patch.signature USING ERRCODE='55000';
        END IF;
    END LOOP;

    IF kaname._authority_full_contract_storage_v3() IS DISTINCT FROM true THEN
        RAISE EXCEPTION 'account ID replacement closure differs' USING ERRCODE='55000';
    END IF;
END;
$account_id_contract$;
-- +goose StatementEnd

DROP TRIGGER zz_account_insert_conflict ON kaname.accounts;
DROP FUNCTION kaname.account_insert_conflict();
DROP TRIGGER accounts_one_string_one_account_trg ON kaname.accounts;
DROP FUNCTION kaname.account_handles_follow();
DROP TABLE kaname.authority_account_handles;

ALTER TABLE kaname.issued_account_ids DROP CONSTRAINT issued_account_ids_id_form_check;
ALTER TABLE kaname.issued_account_ids
    ADD CONSTRAINT issued_account_ids_id_form_check CHECK (kaname.account_id_has_generator_form(id));

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kaname.issued_account_ids_record() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF kaname.account_id_has_generator_form(NEW.id) THEN
        INSERT INTO kaname.issued_account_ids (id) VALUES (NEW.id);
    END IF;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd

COMMENT ON TABLE kaname.issued_account_ids IS
    'Идентификаторы аккаунта, выданные когда-либо. Пополняет только триггер на вставку аккаунта; удаление аккаунта строку не трогает. Выданный идентификатор повторно не выдаётся.';

DROP FUNCTION kaname.account_id_is_assignable(text);
DROP FUNCTION kaname.account_handle_fold(text);
DROP FUNCTION kaname.account_id_has_account_form(text);
