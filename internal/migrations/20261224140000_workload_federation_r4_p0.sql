-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later
-- Приёмка: docs/engineering/acceptance/workload-federation-r4.md
-- PRO-Robotech/kaname#1185, PRO-Robotech/kaname#1186

-- Р4 · Федерация рабочих нагрузок P0 (kaname#1185-core + kaname#1186-core, ADR-0003).
--
-- Добавляет нормализованный реестр внешних издателей аккаунта, неизменяемые
-- версии политик, локальные снимки JWKS, аварийные запреты ключей (отдельно от
-- штатной ротации), ссылочные привязки PROVIDER_REF с составными FK-границами
-- аккаунта и удостоверения, барьеры переназначения субъекта и транзакционный
-- журнал версионированных событий инвалидации.
--
-- Столбец `trust_format` в `kaname.service_account_oauth_clients` объявлен
-- допускающим NULL с DEFAULT 'INLINE', чтобы не менять тела и SHA-256
-- закреплённых функций `authority_sa_key_issue_*_v1` и `authority_sa_key_bootstrap_v1`
-- (которые собирают запись через `jsonb_populate_record` без этого столбца),
-- при этом для `PROVIDER_REF` требуется явное `trust_format = 'PROVIDER_REF'`,
-- закреплённое составным внешним ключом из `kaname.federated_subject_bindings`.

-- +goose Up

LOCK TABLE kaname.service_account_oauth_clients IN ACCESS EXCLUSIVE MODE;

ALTER TABLE kaname.service_account_oauth_clients
    ADD COLUMN trust_format text DEFAULT 'INLINE'::text,
    DROP CONSTRAINT service_account_oauth_clients_credential_shape_ck,
    ADD CONSTRAINT service_account_oauth_clients_trust_format_ck CHECK (
        trust_format IS NULL OR trust_format = ANY (ARRAY['INLINE'::text, 'PROVIDER_REF'::text])
    ),
    ADD CONSTRAINT service_account_oauth_clients_credential_shape_ck CHECK (
        CASE credential_kind
            WHEN 'KEYPAIR'::text THEN (
                (trust_format IS NULL OR trust_format = 'INLINE'::text)
                AND (secret_hash = '\x'::bytea)
            )
            WHEN 'SECRET'::text THEN (
                (trust_format IS NULL OR trust_format = 'INLINE'::text)
                AND (octet_length(secret_hash) = 32)
                AND (public_key_pem = ''::text)
                AND (key_algorithm = ''::text)
                AND (trusted_subjects = '[]'::jsonb)
                AND (expires_at IS NOT NULL)
            )
            WHEN 'FEDERATED'::text THEN (
                (secret_hash = '\x'::bytea)
                AND (public_key_pem = ''::text)
                AND CASE coalesce(trust_format, 'INLINE'::text)
                    WHEN 'INLINE'::text THEN (trusted_subjects <> '[]'::jsonb)
                    WHEN 'PROVIDER_REF'::text THEN ((key_algorithm = ''::text) AND (trusted_subjects = '[]'::jsonb))
                    ELSE false
                END
            )
            ELSE false
        END
    ),
    ADD CONSTRAINT service_account_oauth_clients_provider_ref_fk_uq UNIQUE (id, sva_id, credential_kind, trust_format);

COMMENT ON COLUMN kaname.service_account_oauth_clients.trust_format IS
    'Формат доверия удостоверения: INLINE (встроенный список субъектов или KEYPAIR/SECRET) либо PROVIDER_REF (ссылка на kaname.federated_subject_bindings). NULL эквивалентен INLINE для совместимости с закреплённым v1-писателем.';

CREATE TABLE kaname.external_issuers (
    id text NOT NULL,
    account_id text NOT NULL,
    name text NOT NULL,
    issuer text COLLATE "C" NOT NULL,
    profile text NOT NULL,
    assertion_audience text COLLATE "C" NOT NULL,
    state text NOT NULL DEFAULT 'PENDING_KEYS'::text,
    not_after timestamptz,
    etag text NOT NULL,
    object_revision bigint NOT NULL DEFAULT 1,
    disabled_at timestamptz,
    retired_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT external_issuers_pkey PRIMARY KEY (id),
    CONSTRAINT external_issuers_id_check CHECK (id ~ '^wip_[a-zA-Z0-9_-]{3,60}$'::text),
    CONSTRAINT external_issuers_account_fk FOREIGN KEY (account_id) REFERENCES kaname.accounts (id) ON DELETE RESTRICT,
    CONSTRAINT external_issuers_name_check CHECK (name ~ '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$'::text),
    CONSTRAINT external_issuers_issuer_check CHECK (length(issuer) BETWEEN 1 AND 512 AND issuer ~ '^https://'::text),
    CONSTRAINT external_issuers_profile_check CHECK (
        profile = ANY (ARRAY['KUBERNETES'::text, 'IORI'::text, 'GITHUB_ACTIONS'::text, 'GITLAB_CI'::text])
    ),
    CONSTRAINT external_issuers_assertion_audience_check CHECK (length(assertion_audience) BETWEEN 1 AND 512),
    CONSTRAINT external_issuers_state_check CHECK (
        state = ANY (ARRAY['PENDING_KEYS'::text, 'ACTIVE'::text, 'DISABLED'::text, 'RETIRED'::text])
    ),
    CONSTRAINT external_issuers_etag_check CHECK (length(etag) BETWEEN 1 AND 128),
    CONSTRAINT external_issuers_revision_check CHECK (object_revision >= 1),
    CONSTRAINT external_issuers_not_after_ck CHECK (not_after IS NULL OR not_after > created_at),
    CONSTRAINT external_issuers_state_timestamps_ck CHECK (
        (state <> 'DISABLED'::text OR disabled_at IS NOT NULL)
        AND (state <> 'RETIRED'::text OR retired_at IS NOT NULL)
    ),
    CONSTRAINT external_issuers_account_name_uq UNIQUE (account_id, name),
    CONSTRAINT external_issuers_id_account_uq UNIQUE (id, account_id),
    CONSTRAINT external_issuers_assertion_audience_uq UNIQUE (assertion_audience)
);
REVOKE ALL ON kaname.external_issuers FROM PUBLIC;

CREATE TABLE kaname.external_issuer_policies (
    provider_id text NOT NULL,
    version bigint NOT NULL,
    account_id text NOT NULL,
    digest text COLLATE "C" NOT NULL,
    trust_mode text NOT NULL,
    source_config jsonb NOT NULL DEFAULT '{}'::jsonb,
    allowed_algorithms text[] NOT NULL,
    max_jwt_lifetime_seconds integer NOT NULL,
    max_access_token_ttl_seconds integer NOT NULL DEFAULT 300,
    claim_rules jsonb NOT NULL DEFAULT '{}'::jsonb,
    not_after timestamptz,
    active_generation bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT external_issuer_policies_pkey PRIMARY KEY (provider_id, version),
    CONSTRAINT external_issuer_policies_version_check CHECK (version >= 1),
    CONSTRAINT external_issuer_policies_provider_account_fk FOREIGN KEY (provider_id, account_id)
        REFERENCES kaname.external_issuers (id, account_id) ON DELETE RESTRICT,
    CONSTRAINT external_issuer_policies_digest_check CHECK (digest ~ '^sha256:[0-9a-f]{64}$'::text),
    CONSTRAINT external_issuer_policies_trust_mode_check CHECK (
        trust_mode = ANY (ARRAY['MANAGED_PUSH'::text, 'OIDC_JWKS'::text, 'PINNED'::text])
    ),
    CONSTRAINT external_issuer_policies_source_config_ck CHECK (jsonb_typeof(source_config) = 'object'::text),
    CONSTRAINT external_issuer_policies_algorithms_ck CHECK (
        cardinality(allowed_algorithms) >= 1
        AND allowed_algorithms <@ ARRAY['ES256'::text, 'RS256'::text, 'EdDSA'::text]
    ),
    CONSTRAINT external_issuer_policies_max_jwt_lifetime_ck CHECK (max_jwt_lifetime_seconds BETWEEN 60 AND 86400),
    CONSTRAINT external_issuer_policies_max_access_ttl_ck CHECK (max_access_token_ttl_seconds BETWEEN 1 AND 300),
    CONSTRAINT external_issuer_policies_claim_rules_ck CHECK (jsonb_typeof(claim_rules) = 'object'::text),
    CONSTRAINT external_issuer_policies_not_after_ck CHECK (not_after IS NULL OR not_after > created_at),
    CONSTRAINT external_issuer_policies_active_generation_ck CHECK (active_generation >= 0),
    CONSTRAINT external_issuer_policies_provider_version_account_uq UNIQUE (provider_id, version, account_id)
);
REVOKE ALL ON kaname.external_issuer_policies FROM PUBLIC;

CREATE TABLE kaname.external_issuer_keys (
    id text NOT NULL,
    provider_id text NOT NULL,
    kid text COLLATE "C" NOT NULL,
    thumbprint_sha256 text COLLATE "C" NOT NULL,
    algorithm text NOT NULL,
    public_key_pem text NOT NULL,
    not_before timestamptz,
    not_after timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT external_issuer_keys_pkey PRIMARY KEY (id),
    CONSTRAINT external_issuer_keys_id_check CHECK (id ~ '^wik_[a-zA-Z0-9_-]{3,60}$'::text),
    CONSTRAINT external_issuer_keys_provider_fk FOREIGN KEY (provider_id)
        REFERENCES kaname.external_issuers (id) ON DELETE RESTRICT,
    CONSTRAINT external_issuer_keys_kid_check CHECK (length(kid) BETWEEN 1 AND 128),
    CONSTRAINT external_issuer_keys_thumbprint_check CHECK (thumbprint_sha256 ~ '^[0-9a-f]{64}$'::text),
    CONSTRAINT external_issuer_keys_algorithm_check CHECK (
        algorithm = ANY (ARRAY['ES256'::text, 'RS256'::text, 'EdDSA'::text])
    ),
    CONSTRAINT external_issuer_keys_pem_check CHECK (length(public_key_pem) BETWEEN 1 AND 16384),
    CONSTRAINT external_issuer_keys_interval_ck CHECK (
        not_before IS NULL OR not_after IS NULL OR not_after > not_before
    ),
    CONSTRAINT external_issuer_keys_provider_kid_uq UNIQUE (provider_id, kid),
    CONSTRAINT external_issuer_keys_provider_id_uq UNIQUE (provider_id, id)
);
REVOKE ALL ON kaname.external_issuer_keys FROM PUBLIC;
CREATE INDEX external_issuer_keys_provider_thumbprint_idx
    ON kaname.external_issuer_keys (provider_id, thumbprint_sha256);

CREATE TABLE kaname.external_issuer_keyset_snapshots (
    provider_id text NOT NULL,
    policy_version bigint NOT NULL,
    generation bigint NOT NULL,
    checksum_sha256 text COLLATE "C" NOT NULL,
    confirmed_at timestamptz NOT NULL,
    stale_after timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT external_issuer_keyset_snapshots_pkey PRIMARY KEY (provider_id, policy_version, generation),
    CONSTRAINT external_issuer_keyset_snapshots_generation_ck CHECK (generation >= 1),
    CONSTRAINT external_issuer_keyset_snapshots_policy_fk FOREIGN KEY (provider_id, policy_version)
        REFERENCES kaname.external_issuer_policies (provider_id, version) ON DELETE RESTRICT,
    CONSTRAINT external_issuer_keyset_snapshots_checksum_ck CHECK (checksum_sha256 ~ '^[0-9a-f]{64}$'::text),
    CONSTRAINT external_issuer_keyset_snapshots_stale_ck CHECK (stale_after IS NULL OR stale_after > confirmed_at)
);
REVOKE ALL ON kaname.external_issuer_keyset_snapshots FROM PUBLIC;

CREATE TABLE kaname.external_issuer_keyset_snapshot_keys (
    provider_id text NOT NULL,
    policy_version bigint NOT NULL,
    generation bigint NOT NULL,
    key_id text NOT NULL,
    CONSTRAINT external_issuer_keyset_snapshot_keys_pkey PRIMARY KEY (provider_id, policy_version, generation, key_id),
    CONSTRAINT external_issuer_keyset_snapshot_keys_snap_fk FOREIGN KEY (provider_id, policy_version, generation)
        REFERENCES kaname.external_issuer_keyset_snapshots (provider_id, policy_version, generation) ON DELETE CASCADE,
    CONSTRAINT external_issuer_keyset_snapshot_keys_key_fk FOREIGN KEY (provider_id, key_id)
        REFERENCES kaname.external_issuer_keys (provider_id, id) ON DELETE RESTRICT
);
REVOKE ALL ON kaname.external_issuer_keyset_snapshot_keys FROM PUBLIC;

CREATE TABLE kaname.external_issuer_key_revocations (
    id text NOT NULL,
    provider_id text NOT NULL,
    key_id text NOT NULL,
    thumbprint_sha256 text COLLATE "C" NOT NULL,
    reason text NOT NULL DEFAULT ''::text,
    revoked_by text NOT NULL,
    revoked_at timestamptz NOT NULL DEFAULT now(),
    retain_until timestamptz NOT NULL,
    CONSTRAINT external_issuer_key_revocations_pkey PRIMARY KEY (id),
    CONSTRAINT external_issuer_key_revocations_id_check CHECK (id ~ '^wkr_[a-zA-Z0-9_-]{3,60}$'::text),
    CONSTRAINT external_issuer_key_revocations_provider_fk FOREIGN KEY (provider_id)
        REFERENCES kaname.external_issuers (id) ON DELETE RESTRICT,
    CONSTRAINT external_issuer_key_revocations_key_fk FOREIGN KEY (provider_id, key_id)
        REFERENCES kaname.external_issuer_keys (provider_id, id) ON DELETE RESTRICT,
    CONSTRAINT external_issuer_key_revocations_thumbprint_ck CHECK (thumbprint_sha256 ~ '^[0-9a-f]{64}$'::text),
    CONSTRAINT external_issuer_key_revocations_reason_ck CHECK (length(reason) <= 256),
    CONSTRAINT external_issuer_key_revocations_revoked_by_ck CHECK (length(revoked_by) BETWEEN 1 AND 128),
    CONSTRAINT external_issuer_key_revocations_retain_ck CHECK (retain_until >= revoked_at),
    CONSTRAINT external_issuer_key_revocations_provider_key_uq UNIQUE (provider_id, key_id)
);
REVOKE ALL ON kaname.external_issuer_key_revocations FROM PUBLIC;
CREATE INDEX external_issuer_key_revocations_provider_thumbprint_idx
    ON kaname.external_issuer_key_revocations (provider_id, thumbprint_sha256);

CREATE TABLE kaname.federated_subject_bindings (
    credential_id text NOT NULL,
    provider_id text NOT NULL,
    policy_version bigint NOT NULL,
    policy_digest text COLLATE "C" NOT NULL,
    account_id text NOT NULL,
    sva_id text NOT NULL,
    subject text COLLATE "C" NOT NULL,
    profile_constraints jsonb NOT NULL DEFAULT '{}'::jsonb,
    credential_kind text NOT NULL DEFAULT 'FEDERATED'::text,
    trust_format text NOT NULL DEFAULT 'PROVIDER_REF'::text,
    not_after timestamptz,
    object_revision bigint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT federated_subject_bindings_pkey PRIMARY KEY (credential_id),
    CONSTRAINT federated_subject_bindings_policy_digest_ck CHECK (policy_digest ~ '^sha256:[0-9a-f]{64}$'::text),
    CONSTRAINT federated_subject_bindings_subject_ck CHECK (length(subject) BETWEEN 1 AND 512),
    CONSTRAINT federated_subject_bindings_constraints_ck CHECK (jsonb_typeof(profile_constraints) = 'object'::text),
    CONSTRAINT federated_subject_bindings_kind_ck CHECK (credential_kind = 'FEDERATED'::text),
    CONSTRAINT federated_subject_bindings_format_ck CHECK (trust_format = 'PROVIDER_REF'::text),
    CONSTRAINT federated_subject_bindings_revision_ck CHECK (object_revision >= 1),
    CONSTRAINT federated_subject_bindings_not_after_ck CHECK (not_after IS NULL OR not_after > created_at),
    CONSTRAINT federated_subject_bindings_provider_subject_uq UNIQUE (provider_id, subject),
    CONSTRAINT federated_subject_bindings_credential_fk FOREIGN KEY (credential_id, sva_id, credential_kind, trust_format)
        REFERENCES kaname.service_account_oauth_clients (id, sva_id, credential_kind, trust_format) ON DELETE CASCADE,
    CONSTRAINT federated_subject_bindings_provider_account_fk FOREIGN KEY (provider_id, account_id)
        REFERENCES kaname.external_issuers (id, account_id) ON DELETE RESTRICT,
    CONSTRAINT federated_subject_bindings_policy_fk FOREIGN KEY (provider_id, policy_version, account_id)
        REFERENCES kaname.external_issuer_policies (provider_id, version, account_id) ON DELETE RESTRICT,
    CONSTRAINT federated_subject_bindings_sa_account_fk FOREIGN KEY (sva_id)
        REFERENCES kaname.service_accounts (id) ON DELETE RESTRICT
);
REVOKE ALL ON kaname.federated_subject_bindings FROM PUBLIC;
CREATE INDEX federated_subject_bindings_sva_idx
    ON kaname.federated_subject_bindings (sva_id);
CREATE INDEX federated_subject_bindings_provider_policy_idx
    ON kaname.federated_subject_bindings (provider_id, policy_version);

-- +goose StatementBegin
CREATE FUNCTION kaname.federated_subject_bindings_sa_account_guard_v1() RETURNS trigger
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fsb_sa_acc$
DECLARE
    v_sa_account_id text;
BEGIN
    SELECT account_id INTO v_sa_account_id
      FROM kaname.service_accounts
     WHERE id = NEW.sva_id;
    IF v_sa_account_id IS DISTINCT FROM NEW.account_id THEN
        RAISE EXCEPTION 'kaname.federated_subject_bindings: service account % belongs to account %, not %',
            NEW.sva_id, v_sa_account_id, NEW.account_id
            USING ERRCODE = '23503',
                  CONSTRAINT = 'federated_subject_bindings_sa_account_fk';
    END IF;
    RETURN NEW;
END;
$fsb_sa_acc$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kaname.federated_subject_bindings_sa_account_guard_v1() FROM PUBLIC;

CREATE TRIGGER federated_subject_bindings_sa_account_guard
    BEFORE INSERT OR UPDATE OF sva_id, account_id ON kaname.federated_subject_bindings
    FOR EACH ROW
    EXECUTE FUNCTION kaname.federated_subject_bindings_sa_account_guard_v1();

CREATE TABLE kaname.federation_subject_fences (
    provider_id text NOT NULL,
    subject text COLLATE "C" NOT NULL,
    previous_sva_id text NOT NULL,
    min_iat timestamptz NOT NULL,
    retain_until timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT federation_subject_fences_pkey PRIMARY KEY (provider_id, subject),
    CONSTRAINT federation_subject_fences_provider_fk FOREIGN KEY (provider_id)
        REFERENCES kaname.external_issuers (id) ON DELETE RESTRICT,
    CONSTRAINT federation_subject_fences_subject_ck CHECK (length(subject) BETWEEN 1 AND 512),
    CONSTRAINT federation_subject_fences_prev_sa_ck CHECK (length(previous_sva_id) BETWEEN 1 AND 128),
    CONSTRAINT federation_subject_fences_retain_ck CHECK (retain_until >= min_iat)
);
REVOKE ALL ON kaname.federation_subject_fences FROM PUBLIC;

CREATE TABLE kaname.federation_invalidation_events (
    seq bigserial NOT NULL,
    event_id text NOT NULL,
    kind text NOT NULL,
    account_id text NOT NULL,
    object_id text NOT NULL,
    object_revision bigint NOT NULL,
    committed_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT federation_invalidation_events_pkey PRIMARY KEY (seq),
    CONSTRAINT federation_invalidation_events_event_id_uq UNIQUE (event_id),
    CONSTRAINT federation_invalidation_events_event_id_ck CHECK (
        event_id ~ '^evt_[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{20,30}$'::text
    ),
    CONSTRAINT federation_invalidation_events_kind_ck CHECK (
        kind = ANY (ARRAY[
            'FEDERATION_BINDING_REVOKED'::text,
            'FEDERATION_KEY_REVOKED'::text,
            'FEDERATION_PROVIDER_DISABLED'::text,
            'FEDERATION_SA_DISABLED'::text,
            'FEDERATION_KEYSET_PUBLISHED'::text
        ])
    ),
    CONSTRAINT federation_invalidation_events_account_fk FOREIGN KEY (account_id)
        REFERENCES kaname.accounts (id) ON DELETE CASCADE,
    CONSTRAINT federation_invalidation_events_object_id_ck CHECK (length(object_id) BETWEEN 1 AND 128),
    CONSTRAINT federation_invalidation_events_revision_ck CHECK (object_revision >= 1)
);
REVOKE ALL ON kaname.federation_invalidation_events FROM PUBLIC;
CREATE INDEX federation_invalidation_events_account_seq_idx
    ON kaname.federation_invalidation_events (account_id, seq);
CREATE INDEX federation_invalidation_events_object_rev_idx
    ON kaname.federation_invalidation_events (object_id, object_revision);

-- +goose Down

LOCK TABLE kaname.service_account_oauth_clients IN ACCESS EXCLUSIVE MODE;

-- +goose StatementBegin
DO $$
DECLARE
    v_provider_ref bigint;
BEGIN
    SELECT count(*) INTO v_provider_ref
      FROM kaname.service_account_oauth_clients
     WHERE trust_format = 'PROVIDER_REF';
    IF v_provider_ref > 0 THEN
        RAISE EXCEPTION 'kaname.service_account_oauth_clients: активных строк PROVIDER_REF: %', v_provider_ref;
    END IF;
END $$;
-- +goose StatementEnd

DROP TABLE kaname.federation_invalidation_events;
DROP TABLE kaname.federation_subject_fences;
DROP TABLE kaname.federated_subject_bindings;
DROP FUNCTION kaname.federated_subject_bindings_sa_account_guard_v1();
DROP TABLE kaname.external_issuer_key_revocations;
DROP TABLE kaname.external_issuer_keyset_snapshot_keys;
DROP TABLE kaname.external_issuer_keyset_snapshots;
DROP TABLE kaname.external_issuer_keys;
DROP TABLE kaname.external_issuer_policies;
DROP TABLE kaname.external_issuers;

ALTER TABLE kaname.service_account_oauth_clients
    DROP CONSTRAINT service_account_oauth_clients_provider_ref_fk_uq,
    DROP CONSTRAINT service_account_oauth_clients_credential_shape_ck,
    DROP CONSTRAINT service_account_oauth_clients_trust_format_ck,
    DROP COLUMN trust_format,
    ADD CONSTRAINT service_account_oauth_clients_credential_shape_ck CHECK (
        CASE credential_kind
            WHEN 'KEYPAIR'::text THEN (secret_hash = '\x'::bytea)
            WHEN 'SECRET'::text THEN ((octet_length(secret_hash) = 32) AND (public_key_pem = ''::text) AND (key_algorithm = ''::text) AND (trusted_subjects = '[]'::jsonb) AND (expires_at IS NOT NULL))
            WHEN 'FEDERATED'::text THEN ((secret_hash = '\x'::bytea) AND (public_key_pem = ''::text) AND (trusted_subjects <> '[]'::jsonb))
            ELSE false
        END
    );
