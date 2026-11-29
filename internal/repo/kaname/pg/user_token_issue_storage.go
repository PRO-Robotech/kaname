// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"context"
	"crypto/sha256"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

// На всю попытку берётся один ID события. Обе стадии и emit выполняются на
// захваченной TX. Полномочия и окончательные часы остаются у владельца writer.
type userTokenIssueStorage struct {
	tx                pgx.Tx
	budget            *relverdict.AdministrativeReadBudget
	actor             domain.Subject
	owner             domain.UserID
	credential        domain.UserOAuthClientID
	kind              domain.CredentialKind
	algorithm         string
	digest            []byte
	audit             domain.AuditEventID
	reserved, emitted bool
}

func (a *userTokenIssueAuthority) waitStorage(ctx context.Context, tx pgx.Tx, budget *relverdict.AdministrativeReadBudget, row domain.UserOAuthClient) (*userTokenIssueStorage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if a == nil || tx == nil || a.bundle.Validate() != nil || a.owner != row.UserID || row.ID.Validate() != nil {
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	subject, ok := authzguard.PrincipalSubject(ctx)
	if !ok || subject != string(a.actor.Type)+":"+string(a.actor.ID) {
		return nil, iamerr.ErrPermissionDenied
	}
	lane := shared.CreatedByLaneForUserToken(string(a.actor.ID), a.actor.Type == domain.SubjectTypeServiceAccount, string(row.UserID))
	if row.CreatedByUserID == "" || lane.ValidateRequested(string(row.CreatedByUserID)) != nil {
		return nil, iamerr.ErrPermissionDenied
	}
	switch row.CredentialKind {
	case domain.CredentialKindSecret:
		if len(row.SecretHash) != sha256.Size || row.KeyAlgorithm != "" {
			return nil, kaname.ErrInvalidAuthorityFencePlan
		}
	case domain.CredentialKindKeypair:
		if len(row.SecretHash) != 0 {
			return nil, kaname.ErrInvalidAuthorityFencePlan
		}
	default:
		return nil, kaname.ErrInvalidAuthorityFencePlan
	}
	// Четыре функции с ABI, ACL и триггером, участники, квота, аудит и одна строка временной таблицы.
	if err := chargeNativePolicyBudget(budget, 64, 80); err != nil {
		return nil, err
	}
	s := &userTokenIssueStorage{tx: tx, budget: budget, actor: a.actor, owner: row.UserID, credential: row.ID, kind: row.CredentialKind, algorithm: row.KeyAlgorithm, digest: bytes.Clone(row.SecretHash), audit: domain.AuditEventID(newAuditEventID())}
	args, err := s.imageArgs(row)
	if err != nil {
		return nil, err
	}
	// Составное значение содержит те же 13 полей, что и UserOAuthClientRepo.Insert. PostgreSQL приводит часы и JSON
	// к типам таблицы перед фиксацией отпечатка.
	const prepareImage = `SELECT kaname._authority_user_token_issue_prepare_image_v1(` + userTokenIssueImageParameters + `)`
	if _, err := tx.Exec(ctx, prepareImage, args...); err != nil {
		return nil, err
	}
	return s, nil
}

// #nosec G101 -- SQL placeholders and type casts for a composite row. Credential values are bound at execution.
const userTokenIssueImageParameters = `$1,$2,
 ROW($3::text,$4::text,$5::text,$6::text,$7::timestamptz,$8::timestamptz,$9::timestamptz,
     $10::text,$11::text,$12::text,$13::jsonb,$14::text,coalesce($15::bytea,''::bytea))::kaname.user_oauth_clients,$16`

func (s *userTokenIssueStorage) imageArgs(row domain.UserOAuthClient) ([]any, error) {
	labels, err := marshalLabels(row.Labels)
	if err != nil {
		return nil, err
	}
	return []any{string(s.actor.Type), string(s.actor.ID), string(row.ID), string(row.UserID),
		string(row.Description), string(row.CreatedByUserID), row.CreatedAt.UTC(), nullableTimePtr(row.ExpiresAt), nullableTimePtr(row.LastUsedAt),
		row.PublicKeyPEM, row.KeyAlgorithm, string(row.Name), labels, string(row.CredentialKind), bytes.Clone(row.SecretHash), string(s.audit)}, nil
}

// Вызывается ПОСЛЕ блокирующих стадий и до final clock. Писатель получает
// 40001 на чужом ключе и перезапускает всю попытку, включая старые ожидания.
func (s *userTokenIssueStorage) reserveCredential(ctx context.Context) error {
	if s == nil || s.tx == nil || s.reserved {
		return kaname.ErrInvalidAuthorityFencePlan
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	subject, ok := authzguard.PrincipalSubject(ctx)
	if !ok || subject != string(s.actor.Type)+":"+string(s.actor.ID) {
		return iamerr.ErrPermissionDenied
	}
	if err := chargeNativePolicyBudget(s.budget, 2, 5); err != nil {
		return err
	}
	_, err := s.tx.Exec(ctx, `SELECT kaname._authority_user_token_unique_reserve_v1($1,$2,$3)`, string(s.credential), string(s.kind), s.digest)
	if err == nil {
		s.reserved = true
	}
	return err
}

func (s *userTokenIssueStorage) emit(ctx context.Context) error {
	if s == nil || s.tx == nil || !s.reserved || s.emitted {
		return kaname.ErrInvalidAuthorityFencePlan
	}
	subject, ok := authzguard.PrincipalSubject(ctx)
	if !ok || subject != string(s.actor.Type)+":"+string(s.actor.ID) {
		return iamerr.ErrPermissionDenied
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := chargeNativePolicyBudget(s.budget, 7, 11); err != nil {
		return err
	}
	// Rollback к savepoint мог освободить резервации, сохранив объект Go.
	// Проверяем реальные удержанные ключи до emit, без повторного захвата.
	if _, err := s.tx.Exec(ctx, `SELECT kaname._authority_resource_preheld_key_v2(space,key_value COLLATE "C",true)
FROM kaname._authority_user_token_unique_keys_v1($1,$2,$3)
UNION ALL SELECT kaname._authority_resource_preheld_key_v2(1262569298,$4,true)`, string(s.credential), string(s.kind), s.digest, string(s.audit)); err != nil {
		return err
	}
	// В начале резервации PK и digest были свободны; только эта TX могла
	// добавить строку с удержанным ID. Аудит сверяет именно результат INSERT.
	var inserted bool
	err := s.tx.QueryRow(ctx, `SELECT kaname._authority_user_token_issue_matches_image_v1($1,$2,$3,$4)`,
		string(s.actor.Type), string(s.actor.ID), string(s.credential), string(s.audit)).Scan(&inserted)
	if err != nil {
		return err
	}
	if !inserted {
		return kaname.ErrSourceUnconfirmed
	}
	event := shared.UserTokenIssuedAuditEvent(string(s.actor.ID), s.owner, s.credential, s.algorithm)
	if err = insertAuditEventWithIDTx(ctx, s.tx, event, s.audit); err != nil {
		return err
	}
	s.emitted = true
	return nil
}
