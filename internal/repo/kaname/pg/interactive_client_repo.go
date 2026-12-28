// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

// interactive_client_repo.go — pgx adapter for the InteractiveClient resource
// (IAM-INT-1). Standalone reader/writer structs wired from the composition root,
// the same shape ClusterReader / ClusterAdminGrantWriter use — this resource is
// cluster-scoped admin surface and does not belong to the tenant CQRS root.

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/types/known/anypb"

	interactiveclient "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/interactive_client"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// interactiveClientCols — the column list every read shares, so a column added
// to one query cannot silently go missing from another.
//
// The verification value of the secret (`secret_verifier`) is NOT here and must
// not be added (kaname#405): every statement that returns this list — Get,
// List, Update, `Insert RETURNING`, `Delete RETURNING` — feeds the domain
// entity, the echo of a removed resource and the journals. The value is read by
// the ceremony's own reader (`OAuthCeremonyRepo.ClientSecretVerifier`) into its
// own type, and nowhere else.
const interactiveClientCols = `id, created_at, name, description, labels,
	redirect_uris, post_logout_redirect_uris,
	client_id, audiences, grant_types, token_endpoint_auth_method, status`

// interactiveClientsTable — имя таблицы реестра клиентов, как его называет
// сервер в отказе. Переводчик отказов сверяет таблицу, а не одно имя
// ограничения.
const interactiveClientsTable = "interactive_clients"

// interactiveClientProducedValueChecks — ограничения-проверки таблицы клиентов,
// судящие значения, которых вызывающий НЕ присылает (kaname#317). Срабатывание
// любого из них — дефект службы либо производителя клиента: отказ ввода
// обвинял бы вызывающего в том, чего он не делал и не может исправить.
//
// Решение принято по вопросу «чьё это значение», по каждому ограничению:
//
//   - id_form_ck — идентификатор чеканит служба;
//   - status_ck — состояние ставит служба;
//   - auth_method_ck — способ приходит от производителя клиента, поле
//     output-only и неизменяемо;
//   - secret_verifier_method_ck, secret_verifier_form_ck,
//     secret_verifier_stamp_ck — материал секрета и момент его установки
//     производит служба, способ — производитель.
//
// Остальные проверки таблицы решены иначе, и решение названо: форму имени
// отводит в ту же полосу платформенный предикат (`pgfault.CheckLaneOf`), а
// перечни адресов возврата присылает вызывающий — они остаются полосой ввода.
// Полноту перечня против живой схемы судит проба
// `TestIntegration_InteractiveClientChecksAreAllAdjudicated`: проверка,
// заведённая без решения, её краснит.
var interactiveClientProducedValueChecks = map[string]struct{}{
	"interactive_clients_id_form_ck":                {},
	"interactive_clients_status_ck":                 {},
	"interactive_clients_auth_method_ck":            {},
	"interactive_clients_secret_verifier_method_ck": {},
	"interactive_clients_secret_verifier_form_ck":   {},
	"interactive_clients_secret_verifier_stamp_ck":  {},
}

// isInteractiveClientProducedValueCheck — «отказ таблицы клиентов по значению,
// которого вызывающий не присылал?».
func isInteractiveClientProducedValueCheck(table, constraint string) bool {
	if table != interactiveClientsTable {
		return false
	}
	_, ok := interactiveClientProducedValueChecks[constraint]
	return ok
}

// InteractiveClientRepo — reads and writes kaname.interactive_clients.
type InteractiveClientRepo struct {
	pool     *pgxpool.Pool
	mutation interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}
	admission *interactiveClientMutation
}

// NewInteractiveClientRepo — constructor. Composition root: cmd/kaname/wiring.go.
func NewInteractiveClientRepo(pool *pgxpool.Pool) *InteractiveClientRepo {
	return &InteractiveClientRepo{pool: pool, mutation: pool}
}

type interactiveClientMutation struct {
	verb string
	id   domain.InteractiveClientID
	used bool
}

func interactiveClientOperationTarget(metadata *anypb.Any) (interactiveClientMutation, error) {
	if metadata == nil {
		return interactiveClientMutation{}, iamerr.ErrUnavailable
	}
	msg, err := metadata.UnmarshalNew()
	if err != nil {
		return interactiveClientMutation{}, iamerr.ErrUnavailable
	}
	switch m := msg.(type) {
	case *iamv1.CreateInteractiveClientMetadata:
		return interactiveClientMutation{verb: "create", id: domain.InteractiveClientID(m.GetInteractiveClientId())}, nil
	case *iamv1.UpdateInteractiveClientMetadata:
		return interactiveClientMutation{verb: "update", id: domain.InteractiveClientID(m.GetInteractiveClientId())}, nil
	case *iamv1.DeleteInteractiveClientMetadata:
		return interactiveClientMutation{verb: "delete", id: domain.InteractiveClientID(m.GetInteractiveClientId())}, nil
	default:
		return interactiveClientMutation{}, iamerr.ErrUnavailable
	}
}

func (r *InteractiveClientRepo) allowClientMutation(verb string, id domain.InteractiveClientID) bool {
	if r.admission == nil {
		return true
	}
	if r.admission.used || r.admission.verb != verb || r.admission.id != id {
		return false
	}
	r.admission.used = true
	return true
}

// CommitClientOperation exposes only the writer scoped to this transaction.
// No provider call, credential minting or second pool checkout under its locks.
func (r *InteractiveClientRepo) CommitClientOperation(ctx context.Context, op operations.Operation, apply func(interactiveclient.ClientMutations) (*anypb.Any, error)) error {
	attempt, _ := shared.OperationExecutionFromContext(ctx)
	bound, ok := attempt.(*operationExecution)
	caller := operations.PrincipalFromContext(ctx)
	if !ok || bound.id != op.ID || caller.ID != op.Principal.ID || caller.Type != op.Principal.Type {
		return iamerr.ErrUnavailable
	}
	admission, err := interactiveClientOperationTarget(op.Metadata)
	if err != nil || admission.id == "" {
		return iamerr.ErrUnavailable
	}
	return pgx.BeginTxFunc(ctx, r.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		reply, err := apply(&InteractiveClientRepo{mutation: tx, admission: &admission})
		if err != nil {
			return err
		}
		if !admission.used {
			return iamerr.ErrUnavailable
		}
		// Check the exact admission last, without waiting while holding the client.
		var matched bool
		err = tx.QueryRow(ctx, `SELECT true FROM ONLY kaname.operations
			WHERE id=$1 AND execution_token=$2 AND NOT done AND resource_id=$3
			  AND principal_type=$4 AND principal_id=$5 AND metadata_type=$6 AND metadata_data=$7
			FOR NO KEY UPDATE NOWAIT`, op.ID, bound.token, admission.id, op.Principal.Type, op.Principal.ID,
			op.Metadata.TypeUrl, op.Metadata.Value).Scan(&matched)
		if errors.Is(err, pgx.ErrNoRows) {
			return iamerr.ErrUnavailable
		}
		if err != nil {
			return err
		}
		return shared.RecordOperationResult(ctx, tx, nil, reply)
	})
}

// Get — direct-read lane: this is iam's OWN resource, so a well-formed id with
// no row is NOT_FOUND with the contract tone, never a peer-lane code.
func (r *InteractiveClientRepo) Get(ctx context.Context, id domain.InteractiveClientID) (domain.InteractiveClient, error) {
	const q = `SELECT ` + interactiveClientCols + ` FROM interactive_clients WHERE id = $1`
	out, err := scanInteractiveClient(r.pool.QueryRow(ctx, q, string(id)))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.InteractiveClient{}, iamerr.Wrapf(iamerr.ErrNotFound, "InteractiveClient %s not found", id)
	}
	if err != nil {
		return domain.InteractiveClient{}, mapErr(err, "", string(id))
	}
	return out, nil
}

// List — cursor page over (created_at, id) ASC, the platform ordering.
//
// The cursor CODEC stays here, in the adapter, rather than in the use-case: it
// is a storage detail (it encodes a row's sort key), and the platform already
// keeps one implementation of it in this package. Returning the next token from
// the same place that produced the rows also removes the failure mode where a
// caller re-derives the cursor from a page it has already truncated.
//
// A malformed token is INVALID_ARGUMENT and never an empty page: the use-case
// validates the format up front so the answer does not depend on grant state,
// and this decode is the authoritative backstop behind it.
func (r *InteractiveClientRepo) List(
	ctx context.Context, limit int, pageToken, nameFilter string,
) ([]domain.InteractiveClient, string, error) {
	var (
		afterTS time.Time
		afterID string
	)
	if pageToken != "" {
		ts, id, err := decodePageToken(pageToken)
		if err != nil {
			return nil, "", iamerr.Wrapf(iamerr.ErrInvalidArg, "Illegal argument page_token")
		}
		afterTS, afterID = ts, id
	}

	const q = `SELECT ` + interactiveClientCols + ` FROM interactive_clients
		WHERE ($3::timestamptz IS NULL OR (created_at, id) > ($3, $4))
		  AND ($2 = '' OR name = $2)
		ORDER BY created_at ASC, id ASC
		LIMIT $1`
	var after any
	if !afterTS.IsZero() {
		after = afterTS
	}
	// limit+1: "is there a next page" is answered by the data, not by comparing
	// the returned slice with the bound it was just cut to.
	rows, err := r.pool.Query(ctx, q, limit+1, nameFilter, after, afterID)
	if err != nil {
		return nil, "", mapErr(err, "", "")
	}
	defer rows.Close()

	out := make([]domain.InteractiveClient, 0, limit+1)
	for rows.Next() {
		c, err := scanInteractiveClient(rows)
		if err != nil {
			return nil, "", mapErr(err, "", "")
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, "", mapErr(err, "", "")
	}

	var next string
	if len(out) > limit {
		out = out[:limit]
		last := out[limit-1]
		next = encodePageToken(last.CreatedAt, string(last.ID))
	}
	return out, next, nil
}

// Insert — records a client whose registration succeeded, together with the
// verification value of its secret (kaname#405, Р5).
//
// A 23505 on interactive_clients_name_uk becomes ALREADY_EXISTS: the uniqueness
// is the database's promise, so two concurrent Creates naming one client produce
// one row and one refusal rather than a second silent winner.
//
// ОДИН ОПЕРАТОР — СТРОКА, МАТЕРИАЛ И МОМЕНТ ЕГО УСТАНОВКИ. Проверочное значение
// кладётся тем же `INSERT`, что строка, а не отдельной записью следом: второй
// оператор открыл бы окно «клиент со способом секретом есть, предъявить
// нечего», а сбой между двумя операторами оставил бы клиента, которого нельзя
// доказать никогда. Несостоявшаяся вставка (имя занято, гонка) не оставляет ни
// строки, ни материала. Нулевой материал — «секрета нет»: колонка получает своё
// пустое значение, момент — NULL (согласие держит
// `interactive_clients_secret_verifier_stamp_ck`). Одноместность записи держит
// гейт `TestInteractiveClientSecretMaterialHasOneWriter`.
//
// Материал уходит в базу АРГУМЕНТОМ оператора и в этом файле больше нигде не
// участвует; назад он не читается — `interactiveClientCols` колонки материала не
// называет, поэтому в домен, эхо ресурса и журналы он не попадает. Разрешение
// на выход `domain.LoginVerifier.Reveal` дано ЭТОМУ оператору гейтом
// `internal/check` `TestLoginVerifierStaysInside`.
func (r *InteractiveClientRepo) Insert(ctx context.Context, c domain.InteractiveClient, material domain.LoginVerifier) (domain.InteractiveClient, error) {
	if !r.allowClientMutation("create", c.ID) {
		return domain.InteractiveClient{}, iamerr.ErrUnavailable
	}
	labels, err := json.Marshal(nonNilLabels(c.Labels))
	if err != nil {
		return domain.InteractiveClient{}, iamerr.Wrapf(iamerr.ErrInternal, "marshal labels")
	}
	const q = `INSERT INTO interactive_clients (
			id, name, description, labels,
			redirect_uris, post_logout_redirect_uris,
			client_id, audiences, grant_types, token_endpoint_auth_method, status,
			secret_verifier, secret_verifier_set_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,
			$12::text, CASE WHEN $12::text = '' THEN NULL ELSE now() END)
		RETURNING ` + interactiveClientCols
	out, err := scanInteractiveClient(r.mutation.QueryRow(ctx, q,
		string(c.ID), string(c.Name), string(c.Description), labels,
		nonNilStrings(c.RedirectURIs), nonNilStrings(c.PostLogoutRedirectURIs),
		c.ClientID, nonNilStrings(c.Audiences), nonNilStrings(c.GrantTypes),
		c.TokenEndpointAuthMethod, string(c.Status),
		material.Reveal(),
	))
	if err != nil {
		return domain.InteractiveClient{}, mapErr(err, "InteractiveClient", string(c.Name))
	}
	return out, nil
}

// Update — applies the mutable fields. The statement is a single UPDATE …
// RETURNING so the "does it still exist" question and the write are one act; a
// zero-row result is the absence, not a race we lost after checking.
func (r *InteractiveClientRepo) Update(ctx context.Context, c domain.InteractiveClient) (domain.InteractiveClient, error) {
	if !r.allowClientMutation("update", c.ID) {
		return domain.InteractiveClient{}, iamerr.ErrUnavailable
	}
	labels, err := json.Marshal(nonNilLabels(c.Labels))
	if err != nil {
		return domain.InteractiveClient{}, iamerr.Wrapf(iamerr.ErrInternal, "marshal labels")
	}
	const q = `UPDATE interactive_clients
		SET name = $2, description = $3, labels = $4,
		    redirect_uris = $5, post_logout_redirect_uris = $6
		WHERE id = $1
		RETURNING ` + interactiveClientCols
	out, err := scanInteractiveClient(r.mutation.QueryRow(ctx, q,
		string(c.ID), string(c.Name), string(c.Description), labels,
		nonNilStrings(c.RedirectURIs), nonNilStrings(c.PostLogoutRedirectURIs),
	))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.InteractiveClient{}, iamerr.Wrapf(iamerr.ErrNotFound, "InteractiveClient %s not found", c.ID)
	}
	if err != nil {
		return domain.InteractiveClient{}, mapErr(err, "InteractiveClient", string(c.Name))
	}
	return out, nil
}

// Delete — removes the row and reports whether one was there.
//
// The boolean exists so the use-case can be idempotent WITHOUT the repo
// pretending: deleting an absent client is a success at the RPC level (scenario
// 09), and the caller still needs to know whether a provider-side removal is
// owed. Collapsing the two here would have made "already gone" and "just
// removed" indistinguishable to the only code that must tell them apart.
func (r *InteractiveClientRepo) Delete(ctx context.Context, id domain.InteractiveClientID) (domain.InteractiveClient, bool, error) {
	if !r.allowClientMutation("delete", id) {
		return domain.InteractiveClient{}, false, iamerr.ErrUnavailable
	}
	const q = `DELETE FROM interactive_clients WHERE id = $1 RETURNING ` + interactiveClientCols
	out, err := scanInteractiveClient(r.mutation.QueryRow(ctx, q, string(id)))
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.InteractiveClient{}, false, nil
	}
	if err != nil {
		return domain.InteractiveClient{}, false, mapErr(err, "InteractiveClient.Delete", string(id))
	}
	return out, true, nil
}

func scanInteractiveClient(row pgx.Row) (domain.InteractiveClient, error) {
	var (
		c      domain.InteractiveClient
		labels []byte
	)
	if err := row.Scan(
		(*string)(&c.ID), &c.CreatedAt, (*string)(&c.Name), (*string)(&c.Description), &labels,
		&c.RedirectURIs, &c.PostLogoutRedirectURIs,
		&c.ClientID, &c.Audiences, &c.GrantTypes, &c.TokenEndpointAuthMethod,
		(*string)(&c.Status),
	); err != nil {
		return domain.InteractiveClient{}, err
	}
	if len(labels) > 0 {
		m := domain.Labels{}
		if err := json.Unmarshal(labels, &m); err != nil {
			return domain.InteractiveClient{}, err
		}
		c.Labels = m
	}
	return c, nil
}

// nonNilStrings — pgx encodes a nil slice as NULL, and the columns are NOT NULL.
// An empty list is a legitimate value (no post-logout targets); NULL is not.
//
// The candidate narrowing of the visible-page lists (kacho#645) uses it for the other
// direction — a `= ANY($N)` predicate. There `x = ANY(NULL)` is NULL, which a
// WHERE clause drops, so a nil slice would already refuse every row; that is the
// answer wanted, but it would be right by accident of three-valued logic. Passing
// an EMPTY array says the same thing on purpose: a set that contains nothing.
func nonNilStrings(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

func nonNilLabels(l domain.Labels) domain.Labels {
	if l == nil {
		return domain.Labels{}
	}
	return l
}
