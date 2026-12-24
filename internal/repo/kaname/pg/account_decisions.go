// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// Decision scopes are looked up on the same primary snapshot as the verdict.
// A person's former home is never evidence of their current account. A named
// cluster role or binding can genuinely have no account. A missing row cannot.
const decisionScopes = `
 ARRAY(
   SELECT CASE
     WHEN q.kind='cluster' THEN q.id IN ($3::text,'*')
     WHEN q.kind='iam_fgaproxy' THEN q.id='system'
     WHEN q.id IN ('','*') THEN false
     WHEN q.kind='membership' THEN EXISTS (
       SELECT FROM ONLY kaname.memberships m
       JOIN kaname.active_account_ids a ON a.account_id=m.account_id
       WHERE m.id=q.id)
     WHEN q.native IS NOT NULL THEN EXISTS (
       SELECT FROM kaname.operation_live_target(q.native,q.id) t
        WHERE t.account_id IS NULL OR EXISTS (
          SELECT FROM kaname.active_account_ids a WHERE a.account_id=t.account_id))
     ELSE EXISTS (
       SELECT FROM kaname.catalog_resource c
       JOIN kaname.resource_mirror m ON m.object_type=c.dotted AND m.object_id=q.id
       CROSS JOIN LATERAL (
         SELECT array_remove(array_agg(DISTINCT e.parent_id) FILTER (WHERE e.parent_type='project'),NULL) projects,
                array_remove(array_agg(DISTINCT e.parent_id) FILTER (WHERE e.parent_type='account'),NULL) accounts
         FROM kaname.resource_parent_edge e
         WHERE e.object_type=c.object_type AND e.object_id=m.object_id
       ) edges
       LEFT JOIN kaname.projects p ON p.id=coalesce(nullif(m.parent_project_id,''),edges.projects[1])
       JOIN kaname.active_account_ids a ON a.account_id=coalesce(p.account_id,nullif(m.parent_account_id,''),edges.accounts[1])
       WHERE c.object_type=q.kind AND c.live AND c.module<>'iam'
         AND (coalesce(nullif(m.parent_project_id,''),edges.projects[1]) IS NULL OR p.id IS NOT NULL)
         AND m.parent_account_id IN ('',a.account_id)
         AND (edges.accounts IS NULL OR edges.accounts=ARRAY[a.account_id])
         AND (edges.projects IS NULL OR edges.projects=ARRAY[p.id])
     )
   END
   FROM (
     SELECT question.*, CASE kind
       WHEN 'account' THEN 'iam.account'
       WHEN 'project' THEN 'iam.project'
       WHEN 'iam_group' THEN 'iam.group'
       WHEN 'group' THEN 'iam.group'
       WHEN 'iam_service_account' THEN 'iam.serviceAccount'
       WHEN 'service_account' THEN 'iam.serviceAccount'
       WHEN 'iam_role' THEN 'iam.role'
       WHEN 'iam_access_binding' THEN 'iam.accessBinding'
       WHEN 'iam_user' THEN 'iam.user'
       WHEN 'user' THEN 'iam.user'
     END AS native
     FROM unnest($1::text[],$2::text[]) WITH ORDINALITY AS question(kind,id,ordinal)
   ) q ORDER BY q.ordinal
 )`

// An installed publication requires a matching request pin. The static
// startup path may only run its compiled model before a publication exists.
type PrimaryAccountDecisions struct {
	primary *pgxpool.Pool
	static  *authzmodel.Plans
}

func NewPrimaryAccountDecisions(primary *pgxpool.Pool, static *authzmodel.Plans) *PrimaryAccountDecisions {
	return &PrimaryAccountDecisions{primary: primary, static: static}
}

// A repository without an explicit static model requires a publication.
func (r *Repository) WithAccountDecisions(ctx context.Context, targets []service.ResourceRef, read func(service.DecisionReader, time.Time, []bool) error) error {
	if r == nil {
		return iamerr.ErrUnavailable
	}
	return NewPrimaryAccountDecisions(r.master, nil).WithAccountDecisions(ctx, targets, read)
}

type primaryDecisionReader struct {
	*authzcascade.Client
	tx pgx.Tx
}

// Admission and relation queries use the same pgx transaction.
func (primaryDecisionReader) RequiresSerialChecks() bool { return true }

// UserAbsent checks physical absence on the same primary snapshot as
// the decision. A missing live-target witness alone is insufficient.
func (r primaryDecisionReader) UserAbsent(ctx context.Context, id string) (bool, error) {
	var absent bool
	if err := r.tx.QueryRow(ctx, "SELECT NOT EXISTS (SELECT FROM ONLY kaname.users WHERE id=$1)", id).Scan(&absent); err != nil {
		return false, errors.Join(iamerr.ErrUnavailable, err)
	}
	return absent, nil
}

func (r primaryDecisionReader) LiveSessionOf(ctx context.Context, id domain.HumanSessionID, person domain.UserID, at time.Time) (domain.HumanSession, bool, error) {
	return liveSessionOf(ctx, r.tx, id, person, at)
}

// beginRead pins the published model, relation checks and resource rows to
// one snapshot. On success the caller owns the read transaction.
func (r *PrimaryAccountDecisions) beginRead(ctx context.Context) (primaryDecisionReader, time.Time, error) {
	if r == nil || r.primary == nil {
		return primaryDecisionReader{}, time.Time{}, iamerr.ErrUnavailable
	}
	snapshot, pinned := authzsnapshot.FromContext(ctx)
	plans := r.static
	if pinned {
		plans = snapshot.Plans
	}
	if plans == nil {
		return primaryDecisionReader{}, time.Time{}, iamerr.ErrUnavailable
	}
	tx, e := r.primary.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if e != nil {
		return primaryDecisionReader{}, time.Time{}, errors.Join(iamerr.ErrUnavailable, e)
	}
	var at time.Time
	var valid bool
	if pinned {
		e = tx.QueryRow(ctx, `SELECT transaction_timestamp(), EXISTS(SELECT 1`+activePublicationHead+`
 AND head.revision=$2 AND head.digest=$3 AND bundle.catalog_id=$4)`, granteffect.ProjectorVersion, snapshot.Revision, snapshot.Digest, snapshot.CatalogID).Scan(&at, &valid)
	} else {
		e = tx.QueryRow(ctx, `SELECT transaction_timestamp(), NOT pg_is_in_recovery()
 AND NOT EXISTS(SELECT FROM ONLY kaname.publication_model_revision)`).Scan(&at, &valid)
	}
	if e != nil || !valid {
		return primaryDecisionReader{}, time.Time{}, errors.Join(iamerr.ErrUnavailable, e, rollbackInstallation(ctx, tx))
	}
	reader := primaryDecisionReader{Client: authzcascade.WrapAdmitted(relverdict.NewTransactionAsker(tx, plans, at), personmarks.NewTransaction(tx)), tx: tx}
	return reader, at, nil
}

func (r *PrimaryAccountDecisions) WithAccountDecisions(ctx context.Context, targets []service.ResourceRef, read func(service.DecisionReader, time.Time, []bool) error) (err error) {
	if r == nil || r.primary == nil || read == nil || len(targets) == 0 || len(targets) > 100 {
		return iamerr.ErrUnavailable
	}
	reader, at, e := r.beginRead(ctx)
	if e != nil {
		return e
	}
	tx := reader.tx
	defer func() {
		if e := rollbackInstallation(ctx, tx); e != nil {
			err = errors.Join(iamerr.ErrUnavailable, err, e)
		}
	}()
	kinds, ids := make([]string, len(targets)), make([]string, len(targets))
	for i, x := range targets {
		kinds[i], ids[i] = x.Type, x.ID
	}
	var active []bool
	e = tx.QueryRow(ctx, "SELECT "+decisionScopes, kinds, ids, domain.ClusterSingletonID).Scan(&active)
	if e != nil || len(active) != len(targets) {
		return errors.Join(iamerr.ErrUnavailable, e)
	}
	if err = read(reader, at, active); err != nil {
		return err
	}
	return ctx.Err()
}

// WithObjectDecision keeps the scope verdict, object check and any
// administrator fallback inside a single primary transaction.
func (r *PrimaryAccountDecisions) WithObjectDecision(ctx context.Context, object string, read func(authzguard.RelationChecker, bool) (bool, error)) (bool, error) {
	kind, id, ok := strings.Cut(object, ":")
	if !ok || kind == "" || id == "" || read == nil {
		return false, nil
	}
	var allowed bool
	err := r.WithAccountDecisions(ctx, []service.ResourceRef{{Type: kind, ID: id}}, func(reader service.DecisionReader, _ time.Time, active []bool) error {
		var e error
		allowed, e = read(reader, active[0])
		return e
	})
	if err != nil {
		return false, err
	}
	return allowed, nil
}

// Check is used for delegated access to another person's decisions.
func (r *PrimaryAccountDecisions) Check(ctx context.Context, subject, relation, object string) (bool, error) {
	return r.WithObjectDecision(ctx, object, func(reader authzguard.RelationChecker, active bool) (bool, error) {
		if !active {
			return false, nil
		}
		return reader.Check(ctx, subject, relation, object)
	})
}
