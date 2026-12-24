// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

// PublicViews pins decisions and public rows to a primary snapshot. Internal
// maintenance and write transactions must still see suspended dependencies.
func (r *PrimaryAccountDecisions) PublicViews(repo kaname.Repository) kaname.Repository {
	return &publicViews{Repository: repo, decisions: r}
}

type publicViews struct {
	kaname.Repository
	decisions *PrimaryAccountDecisions
}

func (v *publicViews) Reader(ctx context.Context) (kaname.Reader, error) {
	return v.OpenResourceSnapshot(ctx)
}

func (v *publicViews) OpenResourceSnapshot(ctx context.Context) (kaname.ResourceSnapshot, error) {
	rd, err := v.decisions.openPublicReader(ctx)
	if err != nil {
		return nil, err
	}
	return rd, nil
}

func (r *PrimaryAccountDecisions) openPublicReader(ctx context.Context) (*publicReader, error) {
	d, _, err := r.beginRead(ctx)
	if err != nil {
		return nil, err
	}
	return &publicReader{readTx: &readTx{tx: d.tx, view: true}, Client: d.Client}, nil
}

// Even a cluster administrator may only enumerate an active target.
// A missing target must give the same answer as a suspended one.
func (r *PrimaryAccountDecisions) OpenActiveExpansion(ctx context.Context, kind, id string) (kaname.PrincipalSnapshot, error) {
	rd, err := r.openPublicReader(ctx)
	if err != nil {
		return nil, err
	}
	login, verified, err := authzguard.ResolveReadLogin(ctx, rd)
	var active, global bool
	var owner domain.AccountID
	if err == nil && verified {
		err = rd.tx.QueryRow(ctx, "SELECT active, account_id, global FROM ("+decisionScopeRows+") scopes",
			[]string{kind}, []string{id}, domain.ClusterSingletonID).Scan(&active, &owner, &global)
	}
	// A global resource may still be read by an authorized global principal.
	// The catalog exceptions for boolean Check do not grant enumeration.
	if err != nil || !active || !(login.Allows(owner) || global && login.Account == "") {
		if cleanup := rollbackInstallation(ctx, rd.tx); cleanup != nil || err != nil {
			return nil, errors.Join(iamerr.ErrUnavailable, err, cleanup)
		}
		return nil, iamerr.ErrPermissionDenied
	}
	return rd, nil
}

type publicReader struct {
	*readTx
	*authzcascade.Client
}

// Admission and relation queries use the same pgx transaction.
func (*publicReader) RequiresSerialChecks() bool { return true }

// Apply scope predicates in SQL, before ORDER BY, LIMIT, counts or lookahead.
// Scope is resolved from the target itself, never a user's default account.
type publicView bool

func (v publicView) and(predicate string) string {
	if !v {
		return ""
	}
	return " AND " + predicate
}
func (v publicView) where(predicate string, conditions ...string) []string {
	if !v {
		return conditions
	}
	return append(conditions, predicate)
}

const activeAccount = "account_id IN (SELECT account_id FROM kaname.active_account_ids)"
const activeGroup = "group_id IN (SELECT id FROM kaname.groups WHERE " + activeAccount + ")"
const activeRole = `(
 (cluster_id=(SELECT id FROM ONLY kaname.clusters) AND account_id IS NULL AND project_id IS NULL)
 OR (cluster_id IS NULL AND project_id IS NULL AND ` + activeAccount + `)
 OR (cluster_id IS NULL AND EXISTS (
   SELECT FROM kaname.projects p JOIN kaname.active_account_ids a ON a.account_id=p.account_id
    WHERE p.id=roles.project_id AND (roles.account_id IS NULL OR roles.account_id=p.account_id))))`

// A binding's target determines its account even when the role is global.
const activeBinding = `(
 (scope=1 AND resource_type='cluster' AND resource_id=(SELECT id FROM ONLY kaname.clusters))
 OR (scope=2 AND resource_type='account' AND resource_id IN (SELECT account_id FROM kaname.active_account_ids))
 OR (scope=3 AND resource_type='project' AND resource_id IN (
     SELECT id FROM kaname.projects WHERE ` + activeAccount + `)))`
const activeBindingChild = "binding_id IN (SELECT id FROM kaname.access_bindings WHERE " + activeBinding + ")"
