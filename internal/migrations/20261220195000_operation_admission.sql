-- Copyright (c) PRO-Robotech
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Приёмка #1248, `docs/engineering/acceptance/operation-history-is-scoped-to-its-resource.md`.
-- OH-01, OH-05, OH-08, OH-10, OH-11, OH-13, OH-15.

-- +goose Up
-- There is intentionally no backfill. Neither operations.resource_id nor
-- operations.account_id proves what was accepted, who owned it or which
-- generation existed. Retention of the operation also bounds this record.
CREATE TABLE kaname.operation_admissions (
    operation_id text PRIMARY KEY REFERENCES kaname.operations(id) ON DELETE CASCADE,
    issued_at timestamptz NOT NULL,
    principal_type text NOT NULL CHECK (principal_type IN ('user','service_account')),
    principal_id text NOT NULL CHECK (principal_id <> ''),
    metadata_type text NOT NULL CHECK (metadata_type <> ''),
    target_type text NOT NULL CHECK (target_type <> ''),
    target_id text NOT NULL CHECK (target_id <> ''),
    target_generation uuid,
    account_id text,
    account_generation uuid,
    project_id text,
    project_generation uuid,
    proposed boolean NOT NULL,
    mirror boolean NOT NULL,
    CHECK (account_id IS NULL OR account_id <> ''),
    CHECK (project_id IS NULL OR project_id <> ''),
    CHECK ((account_id IS NULL) = (account_generation IS NULL)),
    CHECK ((project_id IS NULL) = (project_generation IS NULL)),
    CHECK (project_id IS NULL OR account_id IS NOT NULL),
    CHECK (NOT (mirror AND proposed)),
    CHECK (mirror OR target_type IN ('iam.account','iam.project','iam.serviceAccount',
        'iam.group','iam.user','iam.role','iam.accessBinding','iam.cluster')),
    CHECK (target_generation IS NOT NULL OR proposed OR mirror OR target_type = 'iam.cluster'),
    CHECK (NOT mirror OR (target_generation IS NULL AND account_id IS NOT NULL))
);

CREATE INDEX operation_history_target ON kaname.operation_admissions
    (target_type,target_id,target_generation,issued_at DESC,operation_id DESC)
    WHERE target_generation IS NOT NULL;
CREATE INDEX operation_history_author ON kaname.operation_admissions
    (target_type,target_id,target_generation,principal_type,principal_id,issued_at DESC,operation_id DESC)
    WHERE target_generation IS NOT NULL;
CREATE INDEX operation_history_account ON kaname.operation_admissions
    (account_id,account_generation,issued_at DESC,operation_id DESC)
    WHERE account_id IS NOT NULL;

-- +goose Down
DROP TABLE kaname.operation_admissions;
