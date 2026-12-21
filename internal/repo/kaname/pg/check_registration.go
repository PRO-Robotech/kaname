// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
)

var errIORIRegistrationUnconfirmed = errors.New("Iori registration source is unconfirmed")

var _ kaname.RegistrationSnapshotReader = (*Repository)(nil)

type ioriRegistration struct {
	projectID string
	accountID string
	version   time.Time
	ancestors []kaname.RegistrationTarget
	outcome   kaname.RegistrationOutcome
}

func (r *Repository) ReadRegistrationSnapshot(ctx context.Context, query kaname.RegistrationRead) (result kaname.RegistrationReadResult, err error) {
	admission, err := r.OpenIORIHistory(ctx)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, admission.Close(ctx)) }()
	observed, err := readRegistrationSnapshot(ctx, admission.Transaction(), query)
	if err != nil {
		return result, err
	}
	if err := admission.Confirm(ctx); err != nil {
		return result, err
	}
	return observed, nil
}

func readRegistrationSnapshot(ctx context.Context, tx pgx.Tx, query kaname.RegistrationRead) (kaname.RegistrationReadResult, error) {
	observedAt, projectAccount, err := readRegistrationPublicationAndProjectAccount(ctx, tx, query)
	if err != nil {
		return kaname.RegistrationReadResult{}, err
	}
	if projectAccount == nil {
		return registrationOutcome(kaname.RegistrationMissingOrMismatch), nil
	}
	account := *projectAccount
	if account != query.AccountID {
		return registrationOutcome(kaname.RegistrationPermissionDenied), nil
	}
	if query.Target.Type == "project" && query.Target.ID == query.ProjectID {
		return registrationSnapshot(query, observedAt, ioriRegistration{projectID: query.ProjectID,
			accountID: account, ancestors: []kaname.RegistrationTarget{{Type: "account", ID: account}},
			outcome: kaname.RegistrationConfirmed}, false), nil
	}
	object, err := readIORIRegistration(ctx, tx, query.Target)
	if err != nil {
		return kaname.RegistrationReadResult{}, err
	}
	if object.projectID != "" && (object.projectID != query.ProjectID || object.accountID != account) {
		return registrationOutcome(kaname.RegistrationPermissionDenied), nil
	}
	switch object.outcome {
	case kaname.RegistrationConfirmed:
		if !object.version.Equal(query.SourceVersion) || !slices.Equal(object.ancestors, query.Ancestors) {
			return registrationOutcome(kaname.RegistrationMissingOrMismatch), nil
		}
	case kaname.RegistrationNeverRegistered:
		if query.Target.Type != "iori_secret" && query.Target.Type != "iori_config" {
			return registrationOutcome(kaname.RegistrationMissingOrMismatch), nil
		}
		object.projectID, object.accountID = query.ProjectID, account
		object.version, object.ancestors = query.SourceVersion, query.Ancestors
	default:
		return registrationOutcome(object.outcome), nil
	}
	live, err := registrationAncestorsLive(ctx, tx, query.Target, object)
	if err != nil {
		return kaname.RegistrationReadResult{}, err
	}
	if !live {
		return registrationOutcome(kaname.RegistrationMissingOrMismatch), nil
	}
	return registrationSnapshot(query, observedAt, object, true), nil
}

// ReadIORIObjectScope supplies the immutable Project anchor and actual Account
// for the separately authorized Iori Check caller. No caller supplies a scope.
func (r *Repository) ReadIORIObjectScope(ctx context.Context, objectType, objectID string) (projectID, accountID string, active bool, err error) {
	target, ok := kaname.NewRegistrationTarget(objectType, objectID)
	if !ok || target.Type == "account" {
		return "", "", false, nil
	}
	admission, err := r.OpenIORIHistory(ctx)
	if err != nil {
		return "", "", false, err
	}
	defer func() { err = errors.Join(err, admission.Close(ctx)) }()
	project, account, live, err := readIORIObjectScope(ctx, admission.Transaction(), target)
	if err != nil {
		return "", "", false, err
	}
	if err := admission.Confirm(ctx); err != nil {
		return "", "", false, err
	}
	return project, account, live, nil
}

func readIORIObjectScope(ctx context.Context, tx pgx.Tx, target kaname.RegistrationTarget) (projectID, accountID string, active bool, err error) {
	model, _, err := registrationPublication(ctx, tx)
	if err != nil {
		return "", "", false, err
	}
	if pinned, ok := authzsnapshot.FromContext(ctx); ok && (pinned.Revision != model.Revision || pinned.Digest != model.Digest) {
		return "", "", false, errIORIRegistrationUnconfirmed
	}
	if target.Type == "project" {
		return activeRegistrationProject(ctx, tx, target.ID)
	}
	object, err := readIORIRegistration(ctx, tx, target)
	if err != nil || object.outcome != kaname.RegistrationConfirmed {
		return "", "", false, err
	}
	projectID, accountID, active, err = activeRegistrationProject(ctx, tx, object.projectID)
	if err != nil || !active {
		return "", "", false, err
	}
	if accountID != object.accountID {
		return "", "", false, errIORIRegistrationUnconfirmed
	}
	live, err := registrationAncestorsLive(ctx, tx, target, object)
	if err != nil || !live {
		return "", "", false, err
	}
	return projectID, accountID, true, nil
}

func activeRegistrationProject(ctx context.Context, tx pgx.Tx, projectID string) (string, string, bool, error) {
	accountID, err := registrationProjectAccount(ctx, tx, projectID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return projectID, accountID, true, nil
}

const registrationProjectAccountSelect = `SELECT p.account_id FROM ONLY kaname.projects p
	JOIN ONLY kaname.accounts a ON a.id = p.account_id
 JOIN kaname.active_account_ids ok ON ok.account_id=a.id WHERE p.id = `

func registrationProjectAccount(ctx context.Context, tx pgx.Tx, projectID string) (string, error) {
	var account string
	err := tx.QueryRow(ctx, registrationProjectAccountSelect+`$1`, projectID).Scan(&account)
	return account, err
}

func readRegistrationPublicationAndProjectAccount(ctx context.Context, tx pgx.Tx, input kaname.RegistrationRead) (time.Time, *string, error) {
	// Evaluate the native project lookup only under the exact active model.
	// A NULL project account under that model denotes absence.
	const query = `SELECT head.revision, head.digest, statement_timestamp(),
		CASE WHEN head.revision = $3 AND head.digest = $4
			THEN (` + registrationProjectAccountSelect + `$2)
		END` + activePublicationHead
	var model kaname.RegistrationModelPin
	var observedAt time.Time
	var account *string
	err := tx.QueryRow(ctx, query, granteffect.ProjectorVersion, input.ProjectID, input.Model.Revision, input.Model.Digest).
		Scan(&model.Revision, &model.Digest, &observedAt, &account)
	if err != nil || model != input.Model {
		return time.Time{}, nil, errors.Join(errIORIRegistrationUnconfirmed, err)
	}
	return observedAt, account, nil
}

func registrationPublication(ctx context.Context, tx pgx.Tx) (model kaname.RegistrationModelPin, observedAt time.Time, err error) {
	err = tx.QueryRow(ctx, `SELECT head.revision, head.digest, statement_timestamp()`+activePublicationHead,
		granteffect.ProjectorVersion).Scan(&model.Revision, &model.Digest, &observedAt)
	return model, observedAt, err
}

type ioriRegistrationSources struct {
	boundProject                     *string
	journalProject, journalAccount   *string
	journalVersion, retired          pgtype.Timestamptz
	mirrorProject, mirrorAccount     *string
	mirrorVersion                    pgtype.Timestamptz
	refs                             []string
	depths                           []int32
	edgesMatchVersion                bool
	matchingScope, otherScope        bool
	matchingPointer, otherPointer    bool
	standingRetirement, ownerReceipt bool
}

// The keyed rows come from the same primary snapshot. Legacy receipts and
// relation-specific tombstones can contradict an absence, but cannot prove it.
const ioriRegistrationSource = `
SELECT b.project_id, j.project_id, j.account_id, j.source_version, j.retired_through,
       m.parent_project_id, m.parent_account_id, m.source_version,
       COALESCE(e.refs, ARRAY[]::text[]), COALESCE(e.depths, ARRAY[]::integer[]), COALESCE(e.exact_version, false),
       EXISTS (SELECT FROM ONLY kaname.resource_registration_scope s
               WHERE s.object_type = c.object_type AND s.object_id = $2
                 AND (s.project_id, s.account_id) = (m.parent_project_id, m.parent_account_id)),
       EXISTS (SELECT FROM ONLY kaname.resource_registration_scope s
               WHERE s.object_type = c.object_type AND s.object_id = $2
                 AND (s.project_id, s.account_id) IS DISTINCT FROM (m.parent_project_id, m.parent_account_id)),
       EXISTS (SELECT FROM ONLY kaname.relation_fact f
               WHERE f.object_type = c.object_type AND f.object_id = $2 AND f.relation = $3
                 AND f.subject = e.refs[1] AND f.source_version = m.source_version AND f.condition_name = ''),
       EXISTS (SELECT FROM ONLY kaname.relation_fact f
               WHERE f.object_type = c.object_type AND f.object_id = $2 AND f.relation IN ('project','parent')
                 AND (f.relation, f.subject, f.source_version, f.condition_name)
                     IS DISTINCT FROM ($3, e.refs[1], m.source_version, '')),
       EXISTS (SELECT FROM ONLY kaname.resource_registration_retirement f
               WHERE f.object_type = c.object_type AND f.object_id = $2 AND f.relation IN ('project','parent')),
       EXISTS (SELECT FROM ONLY kaname.producer_source_receipt q
               WHERE q.object_type = c.object_type AND q.object_id = $2)
FROM ONLY kaname.catalog_resource c
JOIN ONLY kaname.catalog_module cm ON cm.module = c.module AND cm.live
LEFT JOIN ONLY kaname.object_project_binding b ON b.object_type = c.object_type AND b.object_id = $2
LEFT JOIN LATERAL kaname.iori_registration_lifecycle_read(c.dotted,$2) j ON true
LEFT JOIN ONLY kaname.resource_mirror m ON m.object_type = c.dotted AND m.object_id = $2
LEFT JOIN LATERAL (
    SELECT array_agg(p.parent_type || ':' || p.parent_id ORDER BY p.depth, p.parent_type, p.parent_id) refs,
           array_agg(p.depth ORDER BY p.depth, p.parent_type, p.parent_id) depths,
           bool_and(p.source_version = m.source_version) exact_version
    FROM (SELECT parent_type, parent_id, depth, source_version FROM ONLY kaname.resource_parent_edge p
          WHERE p.object_type = c.object_type AND p.object_id = $2
          ORDER BY depth, parent_type, parent_id LIMIT 5) p
) e ON true
WHERE c.object_type = $1 AND c.dotted = 'iori.' || substring($1 FROM 6)
  AND c.module = 'iori' AND c.live AND c.permanent_project`

// Load the synthetic parent only after its original incarnation gate. The
// closed branch returns one closed verdict. An open gate with a missing
// catalogue row still yields ErrNoRows, as in the separate registration read.
const ioriOpenParentRegistrationSource = `
WITH barrier AS MATERIALIZED (
	SELECT kaname.iori_registration_parent_open($4,$2,$5,$6,$7) AS open
)
SELECT true, parent.* FROM (` + ioriRegistrationSource + `
	AND (SELECT open FROM barrier)
) parent
UNION ALL SELECT false, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
	NULL, NULL, false, false, false, false, false, false, false
WHERE NOT (SELECT open FROM barrier)`

func readIORIRegistration(ctx context.Context, tx pgx.Tx, object kaname.RegistrationTarget) (ioriRegistration, error) {
	s, err := scanIORIRegistrationSources(tx.QueryRow(ctx, ioriRegistrationSource,
		object.Type, object.ID, registrationPointerRelation(object)))
	if err != nil {
		return ioriRegistration{}, err
	}
	return classifyIORIRegistration(object, s)
}

func readIORIOpenParent(ctx context.Context, tx pgx.Tx, parent, child kaname.RegistrationTarget,
	childVersion time.Time,
) (ioriRegistration, bool, error) {
	var open bool
	s, err := scanIORIRegistrationSources(tx.QueryRow(ctx, ioriOpenParentRegistrationSource,
		parent.Type, parent.ID, registrationPointerRelation(parent), registrationCatalogType(parent),
		registrationCatalogType(child), child.ID, childVersion), &open)
	if err != nil || !open {
		return ioriRegistration{}, false, err
	}
	object, err := classifyIORIRegistration(parent, s)
	return object, true, err
}

func registrationPointerRelation(object kaname.RegistrationTarget) string {
	if object.Type == "iori_application" {
		return "project"
	}
	return "parent"
}

func scanIORIRegistrationSources(row pgx.Row, verdict ...any) (ioriRegistrationSources, error) {
	var s ioriRegistrationSources
	err := row.Scan(append(verdict,
		&s.boundProject, &s.journalProject, &s.journalAccount, &s.journalVersion, &s.retired,
		&s.mirrorProject, &s.mirrorAccount, &s.mirrorVersion, &s.refs, &s.depths, &s.edgesMatchVersion,
		&s.matchingScope, &s.otherScope, &s.matchingPointer, &s.otherPointer, &s.standingRetirement, &s.ownerReceipt)...)
	return s, err
}

func classifyIORIRegistration(object kaname.RegistrationTarget, s ioriRegistrationSources) (ioriRegistration, error) {
	if s.journalProject == nil {
		if s.boundProject != nil || s.mirrorProject != nil || len(s.refs) != 0 || s.matchingScope || s.otherScope ||
			s.matchingPointer || s.otherPointer || s.standingRetirement || s.ownerReceipt {
			return ioriRegistration{}, errIORIRegistrationUnconfirmed
		}
		return ioriRegistration{outcome: kaname.RegistrationNeverRegistered}, nil
	}
	if s.journalAccount == nil || s.boundProject == nil || *s.boundProject != *s.journalProject ||
		!finiteRegistrationVersion(s.journalVersion) {
		return ioriRegistration{}, errIORIRegistrationUnconfirmed
	}
	proved := ioriRegistration{projectID: *s.journalProject, accountID: *s.journalAccount, version: s.journalVersion.Time}
	if s.retired.Valid {
		if !finiteRegistrationVersion(s.retired) || s.retired.Time.Before(proved.version) ||
			s.mirrorProject != nil || len(s.refs) != 0 || s.matchingPointer || s.otherPointer {
			return ioriRegistration{}, errIORIRegistrationUnconfirmed
		}
		proved.outcome = kaname.RegistrationMissingOrMismatch
		return proved, nil
	}
	if s.mirrorProject == nil || s.mirrorAccount == nil || *s.mirrorProject != proved.projectID ||
		*s.mirrorAccount != proved.accountID || !finiteRegistrationVersion(s.mirrorVersion) ||
		!s.mirrorVersion.Time.Equal(proved.version) || !s.edgesMatchVersion || !s.matchingScope || s.otherScope ||
		!s.matchingPointer || s.otherPointer || s.standingRetirement {
		return ioriRegistration{}, errIORIRegistrationUnconfirmed
	}
	ancestors, ok := registrationAncestors(object, s.refs, s.depths)
	if !ok || ancestors[len(ancestors)-2].ID != proved.projectID || ancestors[len(ancestors)-1].ID != proved.accountID {
		return ioriRegistration{}, errIORIRegistrationUnconfirmed
	}
	proved.ancestors, proved.outcome = ancestors, kaname.RegistrationConfirmed
	return proved, nil
}

func finiteRegistrationVersion(t pgtype.Timestamptz) bool {
	return t.Valid && t.InfinityModifier == pgtype.Finite && t.Time.Nanosecond() == 0 && t.Time.After(time.Time{})
}

func registrationAncestors(object kaname.RegistrationTarget, refs []string, depths []int32) ([]kaname.RegistrationTarget, bool) {
	types := object.AncestorTypes()
	if len(types) < 2 || len(refs) != len(types) || len(depths) != len(refs) {
		return nil, false
	}
	ancestors := make([]kaname.RegistrationTarget, len(types))
	for i, ref := range refs {
		target, ok := kaname.ParseRegistrationTarget(ref)
		if !ok || target.Type != types[i] || depths[i] != int32(i+1) {
			return nil, false
		}
		ancestors[i] = target
	}
	return ancestors, true
}

func registrationAncestorsLive(ctx context.Context, tx pgx.Tx, target kaname.RegistrationTarget, object ioriRegistration) (bool, error) {
	child, childVersion := target, object.version
	// The last entry is the native Account already proven by the joined primary
	// read. Check the close barrier for each parent, including the native Project.
	for i, ancestor := range object.ancestors[:len(object.ancestors)-1] {
		if ancestor.Type == "project" {
			var open bool
			err := tx.QueryRow(ctx, `SELECT kaname.iori_registration_parent_open($1,$2,$3,$4,$5)`,
				registrationCatalogType(ancestor), ancestor.ID, registrationCatalogType(child), child.ID, childVersion).Scan(&open)
			return err == nil && open, err
		}
		parent, open, err := readIORIOpenParent(ctx, tx, ancestor, child, childVersion)
		if err != nil || !open {
			return false, err
		}
		if parent.outcome != kaname.RegistrationConfirmed || parent.projectID != object.projectID ||
			parent.accountID != object.accountID || !slices.Equal(parent.ancestors, object.ancestors[i+1:]) {
			return false, nil
		}
		child, childVersion = ancestor, parent.version
	}
	return false, errIORIRegistrationUnconfirmed
}

func registrationCatalogType(target kaname.RegistrationTarget) string {
	if target.Type == "project" {
		return "iam.project"
	}
	return "iori." + strings.TrimPrefix(target.Type, "iori_")
}

func registrationOutcome(outcome kaname.RegistrationOutcome) kaname.RegistrationReadResult {
	return kaname.RegistrationReadResult{Outcome: outcome}
}

func registrationSnapshot(query kaname.RegistrationRead, observedAt time.Time, object ioriRegistration, complete bool) kaname.RegistrationReadResult {
	return kaname.RegistrationReadResult{Outcome: object.outcome, Snapshot: &kaname.RegistrationSnapshot{
		Target: query.Target, AccountID: object.accountID, ProjectID: object.projectID,
		Ancestors: object.ancestors, SourceVersion: object.version, Model: query.Model, ObservedAt: observedAt,
		Active: object.outcome == kaname.RegistrationConfirmed, HistoryComplete: complete,
	}}
}
