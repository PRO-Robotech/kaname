// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/hierarchy"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
)

type RegistrationSnapshotReader struct{ primary *pgxpool.Pool }

func NewRegistrationSnapshotReader(primary *pgxpool.Pool) *RegistrationSnapshotReader {
	return &RegistrationSnapshotReader{primary: primary}
}

var _ kaname.RegistrationSnapshotReader = (*RegistrationSnapshotReader)(nil)

func (r *RegistrationSnapshotReader) ReadRegistrationSnapshot(ctx context.Context, query kaname.RegistrationRead) (_ *kaname.RegistrationSnapshot, err error) {
	published, ok := authzsnapshot.FromContext(ctx)
	if !ok || r == nil || r.primary == nil {
		return nil, authzsnapshot.ErrUnconfirmed
	}
	tx, err := r.primary.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rollbackInstallation(ctx, tx)) }()

	var observedAt time.Time
	err = tx.QueryRow(ctx, `SELECT statement_timestamp() `+activePublicationHead+`
	  AND head.revision = $2 AND head.digest = $3 AND bundle.catalog_id = $4`,
		granteffect.ProjectorVersion, published.Revision, published.Digest, published.CatalogID).Scan(&observedAt)
	if err != nil {
		return nil, err
	}

	var accountID string
	err = tx.QueryRow(ctx, `SELECT p.account_id FROM ONLY kaname.projects p
	  JOIN ONLY kaname.accounts a ON a.id = p.account_id WHERE p.id = $1`, query.ProjectID).Scan(&accountID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if query.AccountID != "" && query.AccountID != accountID {
		return nil, nil
	}
	var allowed bool
	if query.ReaderID == "" {
		allowed, err = registrationAccountAllowed(ctx, tx, published, observedAt, accountID, query.Service)
	} else {
		allowed, err = registrationProjectAllowed(ctx, tx, published, observedAt, query.ProjectID, query.ReaderID)
	}
	if err != nil || !allowed {
		return nil, err
	}
	if (kaname.RegistrationModelPin{Revision: published.Revision, Digest: published.Digest}) != query.Model {
		return nil, authzsnapshot.ErrUnconfirmed
	}
	snapshot := &kaname.RegistrationSnapshot{
		Target: query.Target, AccountID: accountID, ProjectID: query.ProjectID,
		Ancestors: query.Ancestors, Version: query.Version, Model: query.Model, ObservedAt: observedAt,
	}
	if query.Target.Type == "project" {
		snapshot.Ancestors = []kaname.RegistrationTarget{{Type: "account", ID: accountID}}
		return snapshot, ctx.Err()
	}
	live, err := registrationHierarchyMatches(ctx, tx, query)
	if err != nil || !live {
		return nil, err
	}
	return snapshot, ctx.Err()
}

// The installation assignment and native relation must both be current in the
// same transaction as the target. A broader role or cluster writer is insufficient.
func registrationAccountAllowed(ctx context.Context, tx pgx.Tx, published *authzsnapshot.Snapshot, observedAt time.Time, accountID, service string) (bool, error) {
	rows, err := tx.Query(ctx, `SELECT assignment_id FROM ONLY kaname.registration_account_writer_assignment
	  WHERE account_id = $1 AND module = $2 AND removed_at IS NULL LIMIT 2`, accountID, service)
	if err != nil {
		return false, err
	}
	assignments, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(assignments) != 1 {
		return false, err
	}
	actor := authzguard.ServiceAccountIDForService(service)
	var eligible, unsupported bool
	if err = tx.QueryRow(ctx, resourceInstallationWitnessSQL, service, accountID, assignments[0], actor, observedAt).
		Scan(new(string), new(string), &eligible, new(int), &unsupported); err != nil || !eligible || unsupported {
		return false, err
	}
	return relverdict.NewTransactionAsker(tx, published.Plans, observedAt).Allowed(
		ctx, "service_account:"+actor, "account", accountID, "fga_writer", nil)
}

// registrationProjectAllowed requires the reader's own active binding targeting
// exactly the Project. It checks that binding and v_get in the same snapshot as
// the resolved scope and registration.
func registrationProjectAllowed(ctx context.Context, tx pgx.Tx, published *authzsnapshot.Snapshot, observedAt time.Time, projectID string, readerID domain.ServiceAccountID) (bool, error) {
	target, err := relverdict.EncodeTarget(domain.AccessTarget{Resources: []domain.ResourceRef{{Type: "iam.project", ID: projectID}}})
	if err != nil {
		return false, err
	}
	var assigned bool
	err = tx.QueryRow(ctx, `SELECT EXISTS (
        SELECT 1 FROM ONLY kaname.service_accounts sa
        JOIN ONLY kaname.access_binding_subjects s ON s.subject_id = sa.id AND s.subject_type = 'service_account'
        JOIN ONLY kaname.access_bindings b ON b.id = s.binding_id
        JOIN ONLY kaname.roles r ON r.id = b.role_id AND r.name = 'iam.project.view' AND r.is_system AND r.live
        WHERE sa.id = $1 AND sa.enabled
          AND s.resource_type = 'project' AND s.resource_id = $2
          AND b.resource_type = 'project' AND b.resource_id = $2
          AND b.status = 'ACTIVE' AND b.revoked_at IS NULL AND (b.expires_at IS NULL OR b.expires_at > $3)
          AND b.target = $4::jsonb
    )`, readerID, projectID, observedAt, target).Scan(&assigned)
	if err != nil || !assigned {
		return false, err
	}
	return relverdict.NewTransactionAsker(tx, published.Plans, observedAt).Allowed(
		ctx, "service_account:"+string(readerID), "project", projectID, "v_get", nil)
}

func registrationHierarchyMatches(ctx context.Context, tx pgx.Tx, query kaname.RegistrationRead) (bool, error) {
	if len(query.Ancestors) < 2 || len(query.Ancestors) > hierarchy.MaxStoredParentLinks {
		return false, nil
	}
	ancestors := make([]string, len(query.Ancestors))
	for i, ancestor := range query.Ancestors {
		ancestors[i] = ancestor.String()
	}
	match, err := registrationFootprintMatches(ctx, tx, query.Target, query.Module, query.ProjectID, query.AccountID, query.Version, ancestors)
	if err != nil || !match {
		return false, err
	}
	for i, parent := range query.Ancestors[:len(query.Ancestors)-2] {
		match, err = registrationFootprintMatches(ctx, tx, parent, "", query.ProjectID, query.AccountID, time.Time{}, ancestors[i+1:])
		if err != nil || !match {
			return false, err
		}
	}
	return true, nil
}

func registrationFootprintMatches(ctx context.Context, tx pgx.Tx, target kaname.RegistrationTarget, owner, projectID, accountID string, version time.Time, ancestors []string) (bool, error) {
	var expectedVersion any
	if !version.IsZero() {
		expectedVersion = version
	}
	var matched bool
	err := tx.QueryRow(ctx, registrationFootprintSQL, target.Type, target.ID, owner, projectID, accountID, expectedVersion,
		ancestors, hierarchy.MaxStoredParentLinks+1).Scan(&matched)
	return matched, err
}

// The mirror uses the catalog dictionary. Scope, edges and relation facts use
// the model dictionary. Registration stores only the supplied subsequence of
// the canonical path. Relation facts prove each immediate link independently,
// including when registration omitted that link or supplied no edges. A replay
// with an unchanged projection can advance the mirror version alone.
const registrationFootprintSQL = `
SELECT EXISTS (
  SELECT 1 FROM ONLY kaname.catalog_resource c
  JOIN ONLY kaname.catalog_module cm ON cm.module = c.module AND cm.live
  JOIN ONLY kaname.resource_mirror m ON m.object_type = c.dotted AND m.object_id = $2
  LEFT JOIN ONLY kaname.object_project_binding b ON b.object_type = c.object_type AND b.object_id = m.object_id
  CROSS JOIN LATERAL (
    SELECT array_agg(p.parent_type || ':' || p.parent_id ORDER BY p.depth) refs,
           array_agg(p.depth ORDER BY p.depth) depths,
           bool_and(p.source_version <= m.source_version) versions
    FROM (SELECT parent_type, parent_id, depth, source_version FROM ONLY kaname.resource_parent_edge p
          WHERE p.object_type = c.object_type AND p.object_id = m.object_id LIMIT $8) p
  ) e
  WHERE c.object_type = $1 AND c.live AND ($3 = '' OR c.module = $3)
    AND ($6::timestamptz IS NULL OR m.source_version = $6)
    AND m.parent_project_id IN ('', $4) AND m.parent_account_id IN ('', $5)
    AND (b.project_id = $4 OR b.project_id IS NULL AND NOT c.permanent_project)
    AND EXISTS (SELECT FROM ONLY kaname.resource_registration_scope s
                WHERE s.object_type = c.object_type AND s.object_id = m.object_id
                  AND (s.project_id, s.account_id) = ($4, $5))
    AND NOT EXISTS (SELECT FROM ONLY kaname.resource_registration_scope s
                    WHERE s.object_type = c.object_type AND s.object_id = m.object_id
                      AND (s.project_id, s.account_id) <> ($4, $5))
    AND coalesce(e.versions, true)
    AND coalesce(e.refs, ARRAY[]::text[]) = ARRAY(
      SELECT h.ref FROM unnest($7::text[]) WITH ORDINALITY h(ref, position)
      WHERE h.ref = ANY(e.refs) ORDER BY h.position
    )
    AND coalesce(e.depths, ARRAY[]::integer[]) =
        ARRAY(SELECT generate_series(1, coalesce(cardinality(e.refs), 0)))
    AND EXISTS (SELECT FROM ONLY kaname.relation_fact f
                JOIN LATERAL unnest(c.parent_names, c.parent_types) AS p(name, type) ON p.name = f.relation
                WHERE f.object_type = c.object_type AND f.object_id = m.object_id AND f.condition_name = ''
                  AND f.subject = ($7::text[])[1] AND p.type = split_part(f.subject, ':', 1)
                  AND f.source_version <= m.source_version)
    AND NOT EXISTS (SELECT FROM ONLY kaname.relation_fact f
                    WHERE f.object_type = c.object_type AND f.object_id = m.object_id
                      AND f.relation = ANY(c.parent_names)
                      AND (f.subject <> ($7::text[])[1] OR f.condition_name <> '' OR f.source_version > m.source_version))
)`
