// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	coreerrors "github.com/PRO-Robotech/corelib/errors"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/PRO-Robotech/corelib/validate"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmap"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

var _ shared.AuditOperations = (*OperationRepo)(nil)
var _ shared.ResourceOperations = (*OperationRepo)(nil)

var operationObjects = func() map[string]string {
	objects := make(map[string]string)
	for _, kind := range shared.OperationListTargets() {
		if object, known := authzmap.FGAObjectType(kind); known {
			objects[kind] = object
		}
	}
	return objects
}()

type operationPage struct {
	surface, visibility, observation                 string
	revision                                         int64
	digest, catalog                                  string
	login                                            authzguard.OperationLogin
	target                                           domain.ResourceRef
	generation, accountGeneration, projectGeneration string
	account                                          string
	mode                                             string
}

const (
	ownOperations     = "own"
	historyOperations = "history"
	accountOperations = "account"
	clusterOperations = "cluster"
)

// A request pin takes precedence. Outside a published installation beginRead
// accepts only the static startup model and verifies that the primary is current.
func (r *OperationRepo) operationReader(ctx context.Context) (*publicReader, error) {
	var plans *authzmodel.Plans
	if _, pinned := authzsnapshot.FromContext(ctx); !pinned {
		var err error
		plans, err = authzmodel.Shared()
		if err != nil {
			return nil, unavailableOperationProof()
		}
	}
	reader, err := NewPrimaryAccountDecisions(r.pool, plans).openPublicReader(ctx)
	if err != nil {
		return nil, unavailableOperationProof()
	}
	return reader, nil
}

func (r *publicReader) beginPage(ctx context.Context, target domain.ResourceRef, mode string) (operationPage, error) {
	var empty operationPage
	login, ok, err := authzguard.ResolveOperationLogin(ctx, r)
	if err != nil {
		return empty, unavailableOperationProof()
	}
	if !ok {
		return empty, authzguard.PermissionDenied()
	}
	page := operationPage{login: login, target: target, mode: mode}
	if model, ok := authzsnapshot.FromContext(ctx); ok {
		page.revision, page.digest, page.catalog = model.Revision, model.Digest, model.CatalogID
	}
	if mode == clusterOperations {
		if !login.Scope.Global {
			return empty, authzguard.PermissionDenied()
		}
		page.visibility, err = pageVisibility(ctx, r.tx, accountPageVisibilitySQL, nil)
		if err != nil {
			return empty, unavailableOperationProof()
		}
		return page, nil
	}
	if operationObjects[target.Type] == "" || target.ID == "" {
		return empty, authzguard.PermissionDenied()
	}
	err = r.tx.QueryRow(ctx, `SELECT generation::text,coalesce(account_id,''),
  coalesce(account_generation::text,''),coalesce(project_generation::text,'')
  FROM kaname.operation_live_target($1,$2) t
  WHERE t.account_id IS NULL OR EXISTS (
    SELECT FROM kaname.active_account_ids enabled WHERE enabled.account_id=t.account_id
  )`, target.Type, target.ID).Scan(&page.generation, &page.account, &page.accountGeneration, &page.projectGeneration)
	if errors.Is(err, pgx.ErrNoRows) {
		return empty, authzguard.PermissionDenied()
	}
	if err != nil {
		return empty, unavailableOperationProof()
	}
	if !login.Scope.Allows(domain.AccountID(page.account)) {
		return empty, authzguard.PermissionDenied()
	}
	if page.account != "" {
		page.visibility, err = pageVisibility(ctx, r.tx, accountPageVisibilitySQL, []string{page.account})
		if err != nil {
			return empty, unavailableOperationProof()
		}
	}
	if mode == historyOperations {
		if login.Principal.Type != "user" {
			return empty, authzguard.PermissionDenied()
		}
		err = r.tx.QueryRow(ctx, `SELECT coalesce(kaname.operation_history_visibility($1,$2,$3),'')`,
			target.Type, target.ID, login.Principal.ID).Scan(&page.observation)
		if err != nil {
			return empty, unavailableOperationProof()
		}
		if page.observation == "" {
			return empty, authzguard.PermissionDenied()
		}
	}
	return page, nil
}

func (r *OperationRepo) ResourceOperationsPage(ctx context.Context, authority shared.OperationListChecker, target domain.ResourceRef, allAuthors bool, size int64, token string) ([]operations.Operation, string, error) {
	mode := ownOperations
	if allAuthors {
		mode = historyOperations
	}
	reader, err := r.operationReader(ctx)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = reader.Rollback(ctx) }()
	p, err := reader.beginPage(ctx, target, mode)
	if err != nil {
		return nil, "", err
	}
	if allAuthors {
		return reader.readOperationPage(ctx, p, size, token)
	}
	if authority == nil {
		return nil, "", unavailableOperationProof()
	}
	checker := authority.OperationListRelations(reader)
	if checker == nil {
		return nil, "", unavailableOperationProof()
	}
	allowed, err := authzguard.AllowsVerb(ctx, checker, "v_list", operationObjects[target.Type], target.ID)
	if err != nil {
		return nil, "", unavailableOperationProof()
	}
	if !allowed {
		return nil, "", authzguard.PermissionDenied()
	}
	return reader.readOperationPage(ctx, p, size, token)
}

// List is the storage adapter for callers that already checked their own
// authority. Public and internal API cursors are not interchangeable with it.
func (r *OperationRepo) List(ctx context.Context, f operations.ListFilter) ([]operations.Operation, string, error) {
	return r.auditPage(ctx, "", f, nil)
}

func (r *OperationRepo) AuditOperationsPage(ctx context.Context, method string, f operations.ListFilter, authorize shared.AuditAuthority) ([]operations.Operation, string, error) {
	if authorize == nil {
		return nil, "", unavailableOperationProof()
	}
	switch method {
	case iamv1.AccountService_ListAllOperations_FullMethodName:
		if f.AccountID == "" {
			return nil, "", authzguard.PermissionDenied()
		}
	case iamv1.InternalOperationsService_ListIamOperations_FullMethodName:
	default:
		return nil, "", authzguard.PermissionDenied()
	}
	return r.auditPage(ctx, method, f, authorize)
}

func (r *OperationRepo) auditPage(ctx context.Context, method string, f operations.ListFilter, authorize shared.AuditAuthority) ([]operations.Operation, string, error) {
	listError := func(err error) error {
		if authorize == nil {
			return err
		}
		return shared.MapOperationsListErr(err)
	}
	if f.ResourceID != "" {
		return nil, "", authzguard.PermissionDenied()
	}
	mode := clusterOperations
	var target domain.ResourceRef
	if f.AccountID != "" {
		mode = accountOperations
		target = domain.ResourceRef{Type: "iam.account", ID: f.AccountID}
	}
	reader, err := r.operationReader(ctx)
	if err != nil {
		return nil, "", listError(err)
	}
	defer func() { _ = reader.Rollback(ctx) }()
	p, err := reader.beginPage(ctx, target, mode)
	if err != nil {
		return nil, "", listError(err)
	}
	p.surface = method
	if authorize != nil {
		if err := authorize(ctx, shared.BorrowReader(reader), reader); err != nil {
			return nil, "", err
		}
	}
	rows, next, err := reader.readOperationPage(ctx, p, f.PageSize, f.PageToken)
	return rows, next, listError(err)
}

const operationPagePrefix = "oh2."

// The digest binds a cursor to a view; it is not an authorization token.
// Every page independently checks current authority and generation. No
// identity, session or credential is carried in clear text in the token.
func (p operationPage) token(c pagetoken.Cursor) string {
	body := pagetoken.Encode(c)
	identity := p.login.CredentialID
	if p.login.Session != "" {
		identity = string(p.login.Session)
	}
	view, _ := json.Marshal([]any{operationPagePrefix, p.surface, p.revision, p.digest, p.catalog, p.account, p.visibility, p.observation, p.mode, p.target.Type, p.target.ID, p.generation, p.accountGeneration, p.projectGeneration,
		p.login.Principal.Type, p.login.Principal.ID, identity, string(p.login.Scope.AccountID), body})
	digest := sha256.Sum256(view)
	return operationPagePrefix + base64.RawURLEncoding.EncodeToString(digest[:]) + "." + body
}

func (p operationPage) decode(raw string) (*pagetoken.Cursor, error) {
	if raw == "" {
		return nil, nil
	}
	invalid := coreerrors.InvalidArgument().
		AddFieldViolation("page_token", "page_token is invalid or malformed").
		Err()
	if len(raw) > 1024 {
		return nil, invalid
	}
	rest, ok := strings.CutPrefix(raw, operationPagePrefix)
	if !ok {
		return nil, invalid
	}
	_, body, ok := strings.Cut(rest, ".")
	if !ok {
		return nil, invalid
	}
	c, ok := pagetoken.Decode(body)
	if !ok || c == nil || c.ID == "" || c.CreatedAt.IsZero() || p.token(*c) != raw {
		return nil, invalid
	}
	return c, nil
}

// Visibility predicates run before keyset pagination. The page scan never
// reads raw descriptions, identities, error strings, details or Any payloads.
const operationPageSQL = `
WITH permitted AS MATERIALIZED (
 SELECT true AS valid WHERE
  (@mode<>'history' OR (@kind='user' AND kaname.operation_history_allowed(@type,@target,@person)))
  AND (@account='' OR EXISTS (SELECT FROM kaname.active_account_ids enabled WHERE enabled.account_id=@account))
  AND (@mode='cluster' OR EXISTS (
   SELECT FROM kaname.operation_live_target(@type,@target) t
    WHERE t.generation::text=@generation AND coalesce(t.account_generation::text,'')=@ag
      AND coalesce(t.project_generation::text,'')=@pg))
  AND ((@session='' AND @global) OR EXISTS (
   SELECT FROM kaname.operation_live_session(@person,@session,NULL) l
    WHERE (@global AND l.scope_mode='global') OR
        (NOT @global AND l.scope_mode='account' AND l.account_id=@account AND l.generation::text=@ag)))
)
SELECT x.id,x.issued_at,x.modified_at,x.done,x.error_code,x.metadata_type,x.response_type
 FROM permitted p LEFT JOIN LATERAL (
  SELECT o.id,a.issued_at,o.modified_at,o.done,o.error_code,a.metadata_type,o.response_type
   FROM ONLY kaname.operation_admissions a
   JOIN ONLY kaname.operations o ON o.id=a.operation_id AND o.created_at=a.issued_at
      AND o.principal_id=a.principal_id AND o.principal_type=a.principal_type AND o.metadata_type=a.metadata_type
  WHERE p.valid AND (
      @mode='cluster' OR
      (@mode='account' AND a.account_id=@account AND a.account_generation=nullif(@ag,'')::uuid) OR
      ((@mode='history' OR (@mode='own' AND a.principal_type=@kind AND a.principal_id=@person))
        AND a.target_type=@type AND a.target_id=@target AND a.target_generation=nullif(@generation,'')::uuid
        AND a.account_generation IS NOT DISTINCT FROM nullif(@ag,'')::uuid
        AND a.project_generation IS NOT DISTINCT FROM nullif(@pg,'')::uuid))
   AND (@mode<>'cluster' OR ` + operationAccountVisible + `)
   AND (@after_id='' OR (a.issued_at,a.operation_id)<(@after_time,@after_id))
  ORDER BY a.issued_at DESC,a.operation_id DESC LIMIT @limit
 ) x ON true
 ORDER BY x.issued_at DESC,x.id DESC`

func (r *publicReader) readOperationPage(ctx context.Context, p operationPage, size int64, token string) ([]operations.Operation, string, error) {
	limit, err := validate.PageSize("page_size", size)
	if err != nil {
		return nil, "", err
	}
	c, err := p.decode(token)
	if err != nil {
		return nil, "", err
	}
	var after pagetoken.Cursor
	if c != nil {
		after = *c
	}
	rows, err := r.tx.Query(ctx, operationPageSQL, pgx.NamedArgs{
		"session": string(p.login.Session), "global": p.login.Scope.Global,
		"kind": p.login.Principal.Type, "person": p.login.Principal.ID, "account": p.account,
		"mode": p.mode, "type": p.target.Type, "target": p.target.ID, "generation": p.generation,
		"ag": p.accountGeneration, "pg": p.projectGeneration, "after_id": after.ID,
		"after_time": after.CreatedAt, "limit": limit + 1,
	})
	if err != nil {
		return nil, "", unavailableOperationProof()
	}
	defer rows.Close()
	seen := false
	out := make([]operations.Operation, 0, limit)
	for rows.Next() {
		seen = true
		var id, metadataType, responseType *string
		var created, modified *time.Time
		var done *bool
		var code *int32
		if err := rows.Scan(&id, &created, &modified, &done, &code, &metadataType, &responseType); err != nil {
			return nil, "", unavailableOperationProof()
		}
		if id == nil {
			continue
		}
		if done == nil || created == nil || modified == nil || metadataType == nil {
			return nil, "", unavailableOperationProof()
		}
		op := operations.Operation{ID: *id, CreatedAt: *created, ModifiedAt: *modified, Done: *done, Metadata: &anypb.Any{TypeUrl: *metadataType}}
		if code != nil {
			op.Error = &rpcstatus.Status{Code: *code}
		}
		if responseType != nil {
			op.Response = &anypb.Any{TypeUrl: *responseType}
		}
		out = append(out, op)
	}
	if rows.Err() != nil {
		return nil, "", unavailableOperationProof()
	}
	if !seen {
		return nil, "", authzguard.PermissionDenied()
	}
	if int64(len(out)) > limit {
		last := out[limit-1]
		return out[:limit], p.token(pagetoken.Cursor{CreatedAt: last.CreatedAt, ID: last.ID}), nil
	}
	return out, "", nil
}
