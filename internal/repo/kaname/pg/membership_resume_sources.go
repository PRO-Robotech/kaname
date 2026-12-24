// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
)

type membershipResumeTarget struct {
	membership  domain.MembershipID
	account     domain.AccountID
	user        domain.UserID
	incarnation string // optional at discovery, required by the signed execution receipt
	revision    int64
}

type membershipResumeSources struct {
	population       grantsource.MembershipResumePopulation
	accountOwner     domain.UserID
	accountRevision  int64
	pauseIncarnation string
	pauseAdmission   string
	materialized     serviceAccountRestoreMaterialized
	standing         []restoreStandingFact
	structural       map[restoreStandingFact]bool
	cluster          *serviceAccountStateClusterGrant
}

type membershipAccessPair struct {
	witness          membershipAccessWitness
	accountOwner     domain.UserID
	pauseIncarnation string
	pauseAdmission   string
	snapshotAt       time.Time
}

// Lookup by public coordinate alone yields only the active pair and its
// current revisions. The exact resume lookup also requests the pause witness.
const membershipAccessReadPairSQL = `SELECT user_id,incarnation::text,revision,account_revision,suspended,
 coalesce(account_owner,''),coalesce(pause_incarnation::text,''),coalesce(pause_admission::text,''),snapshot_at
 FROM kaname.membership_access_read_pair($1,$2,nullif($3::text,''),$4,$5)`

func readMembershipAccessWitness(ctx context.Context, tx pgx.Tx, membership domain.MembershipID, account domain.AccountID, discovery bool) (membershipAccessWitness, error) {
	pair, err := readMembershipAccessPair(ctx, tx, membership, account, "", nil, discovery)
	return pair.witness, err
}

func readMembershipAccessPair(ctx context.Context, tx pgx.Tx, membership domain.MembershipID, account domain.AccountID,
	user domain.UserID, revision *int64, discovery bool,
) (membershipAccessPair, error) {
	var out membershipAccessPair
	if tx == nil || !nativeQuestionToken(string(membership)) || !domain.IsAccountID(string(account)) ||
		((user == "") != (revision == nil)) || (revision != nil && (*revision < 0 || !nativeQuestionToken(string(user)))) {
		return out, kaname.ErrSourceUnconfirmed
	}
	w := &out.witness
	w.pair.MembershipID, w.pair.AccountID = membership, account
	err := tx.QueryRow(ctx, membershipAccessReadPairSQL, membership, account, user, revision, discovery).Scan(
		&w.pair.UserID, &w.pair.Incarnation, &w.pair.Revision, &w.accountRevision, &w.suspended,
		&out.accountOwner, &out.pauseIncarnation, &out.pauseAdmission, &out.snapshotAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return membershipAccessPair{}, kaname.ErrAuthorityClassificationChanged
	}
	if err != nil {
		var sqlErr *pgconn.PgError
		if errors.As(err, &sqlErr) && sqlErr.Code == "42501" {
			return membershipAccessPair{}, fmt.Errorf("%w: membership reader requires a protected snapshot", kaname.ErrSourceUnconfirmed)
		}
		return membershipAccessPair{}, err
	}
	if w.pair.UserID == "" || w.pair.Incarnation == "" || w.pair.Revision < 0 || w.accountRevision < 0 ||
		out.snapshotAt.IsZero() || (revision != nil && (w.pair.Revision != *revision || w.pair.UserID != user)) {
		return membershipAccessPair{}, kaname.ErrSourceUnconfirmed
	}
	return out, nil
}

func discoverMembershipResumeSources(ctx context.Context, tx pgx.Tx, target membershipResumeTarget, budget *relverdict.AdministrativeReadBudget) (*membershipResumeSources, error) {
	sources, err := readMembershipResumeSources(ctx, tx, target, time.Time{}, budget)
	if errors.Is(err, kaname.ErrAuthorityClassificationChanged) {
		return nil, fmt.Errorf("%w: membership resume pair or revision", kaname.ErrSourceUnconfirmed)
	}
	return sources, err
}

func readMembershipResumeSources(ctx context.Context, tx pgx.Tx, target membershipResumeTarget, cutoff time.Time,
	budget *relverdict.AdministrativeReadBudget,
) (*membershipResumeSources, error) {
	if tx == nil || !nativeQuestionToken(string(target.membership)) || !domain.IsAccountID(string(target.account)) ||
		!nativeQuestionToken(string(target.user)) || target.revision <= 0 {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, 5, 1); err != nil {
		return nil, err
	}
	read, err := readMembershipAccessPair(ctx, tx, target.membership, target.account, target.user, &target.revision, cutoff.IsZero())
	if err != nil {
		return nil, err
	}
	pair := read.witness.pair
	if !read.witness.suspended || read.accountOwner == "" || read.pauseIncarnation == "" || read.pauseAdmission == "" ||
		(target.incarnation != "" && pair.Incarnation != target.incarnation) {
		return nil, kaname.ErrAuthorityClassificationChanged
	}
	out := &membershipResumeSources{
		accountOwner: read.accountOwner, accountRevision: read.witness.accountRevision,
		pauseIncarnation: read.pauseIncarnation, pauseAdmission: read.pauseAdmission,
	}
	if cutoff.IsZero() {
		cutoff = read.snapshotAt
	}
	reader := &serviceAccountRestoreReader{readTx: readTx{tx: tx}, budget: budget}
	out.population, err = grantsource.CaptureMembershipResumePopulation(ctx, reader, pair, cutoff)
	if err != nil {
		return nil, fmt.Errorf("membership resume binding sources: %w", err)
	}
	subject := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(pair.UserID)}
	out.materialized, err = captureNamedRestoreMaterialized(ctx, tx, subject, out.population.Groups, budget)
	if err != nil {
		return nil, fmt.Errorf("membership resume materialized sources: %w", err)
	}
	if err = out.captureStanding(ctx, tx, subject, budget); err != nil {
		return nil, fmt.Errorf("membership resume standing sources: %w", err)
	}
	return out, nil
}

func (s *membershipResumeSources) captureStanding(ctx context.Context, tx pgx.Tx, subject domain.Subject, budget *relverdict.AdministrativeReadBudget) error {
	speaker := domain.FGASubjectRef(string(subject.Type), string(subject.ID))
	speakers := []string{speaker}
	s.structural = map[restoreStandingFact]bool{{"iam_user", string(subject.ID), "subject", speaker}: true}
	for _, group := range s.population.Groups {
		bare := "group:" + string(group.ID)
		speakers = append(speakers, bare, bare+"#member")
		s.structural[restoreStandingFact{"group", string(group.ID), "member", speaker}] = true
	}
	if err := readRestoreStandingFacts(ctx, tx, speakers, budget, func(fact restoreStandingFact) error {
		s.standing = append(s.standing, fact)
		return nil
	}); err != nil {
		return err
	}
	slices.SortFunc(s.standing, func(a, b restoreStandingFact) int {
		return cmp.Or(cmp.Compare(a.subject, b.subject), cmp.Compare(a.objectType, b.objectType),
			cmp.Compare(a.objectID, b.objectID), cmp.Compare(a.relation, b.relation))
	})
	// Verify independent structural paths that can share the same speakers.
	cluster := restoreStandingFact{"cluster", domain.ClusterSingletonID, "system_admin", speaker}
	for _, fact := range s.standing {
		if fact == cluster {
			if err := chargeNativePolicyBudget(budget, 1, 1); err != nil {
				return err
			}
			var err error
			s.cluster, err = readRestoreClusterGrant(ctx, tx, subject)
			if err != nil {
				return err
			}
		}
		if fact.subject == speaker && fact.objectType == "account" && fact.relation == "owner" {
			if err := chargeNativePolicyBudget(budget, 1, 1); err != nil {
				return err
			}
			var owns bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.accounts WHERE id=$1 AND owner_user_id=$2)`, fact.objectID, subject.ID).Scan(&owns); err != nil {
				return err
			}
			s.structural[fact] = owns
		}
	}
	return nil
}

type membershipResumeHeldSources struct {
	origin  *membershipResumeSources
	sources *membershipResumeSources
	tx      pgx.Tx
	budget  *relverdict.AdministrativeReadBudget
}

// The caller owns the signed writer and final decision clock. Check that the
// physical global barriers are present, then reread at the original cutoff.
func (s *membershipResumeSources) recheck(ctx context.Context, tx pgx.Tx, budget *relverdict.AdministrativeReadBudget) (*membershipResumeHeldSources, error) {
	if s == nil || tx == nil || s.population.Cutoff.IsZero() {
		return nil, kaname.ErrSourceUnconfirmed
	}
	pair := s.population.Pair
	target := membershipResumeTarget{membership: pair.MembershipID, account: pair.AccountID, user: pair.UserID,
		incarnation: pair.Incarnation, revision: pair.Revision}
	actual, err := readMembershipResumeSources(ctx, tx, target, s.population.Cutoff, budget)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(s, actual) {
		return nil, kaname.ErrAuthorityClassificationChanged
	}
	return &membershipResumeHeldSources{origin: s, sources: actual, tx: tx, budget: budget}, nil
}

// These are verified carriers for policy, including independent paths. The
// holder/target gates, role projections, and before/after union still need to
// be evaluated by the resume command. Folded facts are evidence, not effects.
type membershipResumeDecisionSources struct {
	at         time.Time
	population grantsource.MembershipResumePopulation
	folded     []serviceAccountMaterializedSource
}

func (h *membershipResumeHeldSources) sourcesAt(at time.Time) (*membershipResumeDecisionSources, error) {
	if h == nil || h.sources == nil || !at.After(h.sources.population.Cutoff) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	s := h.sources
	out := &membershipResumeDecisionSources{at: at, population: s.population}
	out.population.Bindings = nil
	type carrier struct {
		binding domain.AccessBindingID
		speaker string
	}
	active := make(map[carrier]bool)
	for _, source := range s.population.Bindings {
		b := source.Binding
		if b.ExpiresAt != nil && !b.ExpiresAt.After(at) {
			continue
		}
		out.population.Bindings = append(out.population.Bindings, source)
		if b.Status == domain.AccessBindingStatusActive {
			active[carrier{b.ID, domain.FGASubjectRef(string(source.Recipient.Type), string(source.Recipient.ID))}] = true
		}
	}
	covered := make(map[restoreStandingFact]bool)
	if s.cluster.restoresAdmin(at) {
		covered[restoreStandingFact{"cluster", domain.ClusterSingletonID, "system_admin", "user:" + string(s.population.Pair.UserID)}] = true
	}
	for _, row := range s.materialized.facts {
		if row.factState != "" && !row.conditioned && active[carrier{row.binding, row.subject}] {
			out.folded = append(out.folded, row)
			covered[restoreStandingFact{row.objectType, row.objectID, row.relation, row.subject}] = true
		}
	}
	for _, fact := range s.standing {
		if !covered[fact] && !s.structural[fact] {
			return nil, fmt.Errorf("%w: membership resume standing fact has no current producer", kaname.ErrSourceUnconfirmed)
		}
	}
	return out, nil
}
