// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantpolicy"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type userUnblockRowProof struct {
	Xmin, SHA256 string
}

type userUnblockPhysicalScope struct {
	Request      string
	Status       domain.InviteStatus
	Target       domain.UserID
	Home         domain.AccountID
	TargetImage  userUnblockRowProof `json:"target_image"`
	RequestImage userUnblockRowProof `json:"request_image"`
	Actor        domain.SubjectID
	ActorType    domain.SubjectType `json:"actor_type"`
	Memberships  []struct {
		userUnblockRowProof
		ID       string
		Account  domain.AccountID
		State    domain.MembershipState
		HomeSync bool `json:"home_sync"`
	} `json:"membership_rows"`
	ReverseMemberships []struct {
		userUnblockRowProof
		Speaker string
	} `json:"reverse_account_facts"`
	Accounts []struct {
		userUnblockRowProof
		ID   domain.AccountID
		Owns bool
	} `json:"account_rows"`
	ClusterParents []struct {
		userUnblockRowProof
		Account domain.AccountID
		Speaker string
	} `json:"cluster_facts"`
}

type userUnblockHeldSources struct {
	tx            pgx.Tx
	bundle        *granteffect.Bundle
	budget        *relverdict.AdministrativeReadBudget
	nonce         string
	target        domain.Subject
	cutoff        time.Time
	scope         userUnblockPhysicalScope
	applyPort     userUnblockApplyPort
	population    grantsource.RestorePopulation
	owned         restoreRegistrationOwners
	cluster       *serviceAccountStateClusterGrant
	projections   map[domain.RoleID]restoreRoleProjection
	stableFacts   map[restoreStandingFact]bool
	standing      []restoreStandingFact
	materialized  serviceAccountRestoreMaterialized
	ownerLedger   map[string]bool
	staticRoles   map[domain.AccessBindingID]grantpolicy.UserUnblockStaticBinding
	sharedClasses userUnblockClassSources

	// WhoAmI's binding branches do not apply binding expiry.
	disclosedAccounts []domain.AccountID
}

type userUnblockDecisionSources struct {
	at          time.Time
	scope       userUnblockPhysicalScope
	groups      []domain.Group
	bindings    []grantsource.BindingSource
	direct      []kaname.CanonicalDirectSource
	owned       restoreRegistrationOwners
	projections map[domain.RoleID]granteffect.ProjectionCheckpoint
	folded      []serviceAccountMaterializedSource
}

// This private reader runs only on the owner preparation transaction. It
// carries the named-human sources through finalization, without an effect
// callback or any authorization decision.
func captureUserUnblockHeldSources(ctx context.Context, tx pgx.Tx, bundle *granteffect.Bundle, target domain.UserID, nonce string,
	budget *relverdict.AdministrativeReadBudget,
) (*userUnblockHeldSources, error) {
	if tx == nil || bundle.Validate() != nil || !nativeQuestionToken(string(target)) || nonce == "" || budget == nil {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, 0, 1); err != nil {
		return nil, err
	}
	identity := bundle.Identity()
	s := &userUnblockHeldSources{tx: tx, bundle: bundle, budget: budget, nonce: nonce, applyPort: userUnblockOwnerApply, target: domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(target)}}
	var raw json.RawMessage
	if err := tx.QueryRow(ctx, `SELECT scope_evidence,cutoff FROM kaname._authority_user_unblock_hold_sources_v1($1::uuid,$2,$3,$4,$5)`,
		nonce, target, identity.ModelID, identity.CatalogID, identity.ProjectorVersion).Scan(&raw, &s.cutoff); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &s.scope); err != nil || s.scope.Target != target || s.cutoff.IsZero() {
		return nil, kaname.ErrSourceUnconfirmed
	}
	if err := chargeNativePolicyBudget(budget, s.scope.rowCount(), 0); err != nil {
		return nil, err
	}
	if err := s.captureBlocked(ctx); err != nil {
		return nil, err
	}
	if err := holdUserUnblockNativeScope(ctx, tx, budget); err != nil {
		return nil, err
	}
	return s, s.captureDisclosure(ctx)
}

func (s userUnblockPhysicalScope) rowCount() int {
	return len(s.Memberships) + len(s.ReverseMemberships) + len(s.Accounts) + len(s.ClusterParents)
}

// These reads expect the physical scope already held by the selected entry.
func (s *userUnblockHeldSources) captureBlocked(ctx context.Context) error {
	tx, bundle, budget := s.tx, s.bundle, s.budget
	w := &authorityWriteTx{
		writeTx: &writeTx{readTx: readTx{tx: tx}}, producerBudget: budget,
		fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: s.cutoff},
	}
	reader := &serviceAccountRestoreReader{readTx: readTx{tx: tx}, budget: budget}
	var err error
	s.population, err = grantsource.CaptureUserUnblockPopulation(ctx, reader, s.target, s.cutoff)
	if err != nil {
		return err
	}
	s.owned, err = readRestoreRegistrationOwners(ctx, tx, bundle, s.target, budget, w.canonicalCoverage)
	if err != nil {
		return err
	}
	if err = chargeNativePolicyBudget(budget, 1, 1); err != nil {
		return err
	}
	s.cluster, err = readRestoreClusterGrant(ctx, tx, s.target)
	if err != nil {
		return err
	}
	s.projections, err = captureRestoreProjections(ctx, newSemanticAuthorityWriter(w, bundle), s.population.Bindings, s.cutoff)
	if err != nil {
		return err
	}
	s.materialized, err = captureNamedRestoreMaterialized(ctx, tx, s.target, s.population.Groups, budget)
	if err != nil {
		return err
	}
	if err = s.captureStaticRoles().validate(ctx, w, bundle, budget); err != nil {
		return err
	}
	if err = s.captureStanding(ctx, budget); err != nil {
		return err
	}
	s.sharedClasses, err = captureUserUnblockClasses(ctx, newSemanticAuthorityWriter(w, bundle), reader, s.cutoff, budget)
	if err != nil {
		return err
	}
	return nil
}

// These two bootstrap roles have binding-level ledger evidence. Only the
// account's structural owner fact has a separate canonical direct Grant proof.
func (s *userUnblockHeldSources) captureStaticRoles() serviceAccountRestoreMaterialized {
	s.ownerLedger = nil
	s.staticRoles = nil
	owned := make(map[domain.AccountID]bool, len(s.scope.Accounts))
	for _, a := range s.scope.Accounts {
		if a.Owns {
			owned[a.ID] = true
		}
	}
	if len(owned) == 0 {
		return s.materialized
	}
	bindings := make(map[domain.AccessBindingID]grantpolicy.UserUnblockStaticBinding)
	for _, source := range s.population.Bindings {
		b := source.Binding
		if source.Role == nil || source.Role.ID != b.RoleID || source.CapabilityVersion != 0 || b.System || b.GrantedRelation != "" ||
			b.Status != domain.AccessBindingStatusActive || b.RevokedAt != nil || b.ExpiresAt != nil ||
			b.DelegationID != "" || !b.Target.AllInScope || len(b.Target.Resources) != 0 ||
			source.Recipient != s.target || b.SubjectType != s.target.Type || b.SubjectID != s.target.ID ||
			len(b.Subjects) != 1 || b.Subjects[0] != s.target {
			continue
		}
		rule, platform := granteffect.PlatformRoleWildcard(*source.Role)
		if !platform || len(rule.Verbs) != 1 || rule.Verbs[0] != "*" {
			continue
		}
		switch {
		case b.RoleID == domain.OwnerRoleID && b.Scope == domain.ScopeAccount && b.ResourceType == "account" && b.DeletionProtection:
		case b.RoleID == domain.ClusterAdminRoleID && b.Scope == domain.ScopeProject && b.ResourceType == "project" && !b.DeletionProtection:
		default:
			continue
		}
		bindings[b.ID] = grantpolicy.UserUnblockStaticBinding{
			Scope: domain.ScopeAnchor{Type: string(b.ResourceType), ID: b.ResourceID}, Role: b.RoleID,
		}
	}
	if len(bindings) == 0 {
		return s.materialized
	}
	ordinary := serviceAccountRestoreMaterialized{carriers: s.materialized.carriers}
	s.ownerLedger = make(map[string]bool)
	s.staticRoles = make(map[domain.AccessBindingID]grantpolicy.UserUnblockStaticBinding)
	speaker := domain.FGASubjectRef(string(s.target.Type), string(s.target.ID))
	for _, row := range s.materialized.facts {
		binding, ok := bindings[row.binding]
		if ok && row.bindingLevel && row.factState != "" && !row.conditioned && row.subject == speaker &&
			row.objectType == binding.Scope.Type && row.objectID == binding.Scope.ID && owned[row.account] {
			switch {
			case binding.Role == domain.OwnerRoleID && row.relation == "owner" && row.account == domain.AccountID(row.objectID):
				s.staticRoles[row.binding] = binding
				s.ownerLedger[row.ledgerState] = true
				continue
			case binding.Role == domain.ClusterAdminRoleID && row.relation == "admin":
				s.staticRoles[row.binding] = binding
			}
		}
		ordinary.facts = append(ordinary.facts, row)
	}
	return ordinary
}

func (s *userUnblockHeldSources) captureDisclosure(ctx context.Context) error {
	var err error
	s.disclosedAccounts, err = readUserUnblockDisclosedAccounts(ctx, s.tx, s.target, s.budget)
	return err
}

func (s *userUnblockHeldSources) captureStanding(ctx context.Context, budget *relverdict.AdministrativeReadBudget) error {
	target := domain.FGASubjectRef(string(s.target.Type), string(s.target.ID))
	speakers := []string{target}
	s.stableFacts = map[restoreStandingFact]bool{
		{"iam_user", string(s.target.ID), "subject", target}: true,
	}
	for _, account := range s.scope.Accounts {
		if account.Owns {
			s.stableFacts[restoreStandingFact{"account", string(account.ID), "owner", target}] = true
		}
	}
	for _, group := range s.population.Groups {
		bare := "group:" + string(group.ID)
		speakers = append(speakers, bare, bare+"#member")
		s.stableFacts[restoreStandingFact{"group", string(group.ID), "member", target}] = true
	}
	for _, producer := range s.owned {
		r := producer.Receipt
		s.stableFacts[restoreStandingFact{r.ObjectType, r.ObjectID, r.Relation, target}] = true
	}
	return readRestoreStandingFacts(ctx, s.tx, speakers, budget, func(fact restoreStandingFact) error {
		s.standing = append(s.standing, fact)
		return nil
	})
}

// Read only the final time of the same signed entry. No grant source is
// reread after it. Filtering and coverage checks below are pure.
func (s *userUnblockHeldSources) decisionSources(ctx context.Context) (*userUnblockDecisionSources, error) {
	at, err := s.finalDecisionAt(ctx)
	if err != nil {
		return nil, err
	}
	return s.sourcesAt(at)
}

func (s *userUnblockHeldSources) finalDecisionAt(ctx context.Context) (time.Time, error) {
	var at time.Time
	if err := s.tx.QueryRow(ctx, `SELECT (em.proof->>'decision_at')::timestamptz
	 FROM (SELECT kaname.authority_protocol_attestation() AS proof) em
	 WHERE em.proof->>'nonce'=$1 AND em.proof->>'kind'='identity' AND em.proof->>'mode'='global'
	   AND em.proof->>'consumer_profile'='full' AND em.proof->>'consumer_finalized'='true'`, s.nonce).Scan(&at); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return time.Time{}, kaname.ErrSourceUnconfirmed
		}
		return time.Time{}, err
	}
	if !at.After(s.cutoff) {
		return time.Time{}, kaname.ErrSourceUnconfirmed
	}
	return at.UTC(), nil
}

func (s *userUnblockHeldSources) sourcesAt(at time.Time) (*userUnblockDecisionSources, error) {
	if !at.After(s.cutoff) {
		return nil, kaname.ErrSourceUnconfirmed
	}
	out := &userUnblockDecisionSources{
		at: at, scope: s.scope, groups: s.population.Groups, owned: s.owned,
		projections: make(map[domain.RoleID]granteffect.ProjectionCheckpoint),
	}
	target := domain.FGASubjectRef(string(s.target.Type), string(s.target.ID))
	direct := func(kind kaname.CanonicalSourceKind, id, typ, objectID, relation string, account domain.AccountID) *kaname.CanonicalDirectSource {
		out.direct = append(out.direct, kaname.CanonicalDirectSource{
			SourceKind: kind, SourceID: id, ObjectType: typ, ObjectID: objectID, Relation: relation, Recipient: s.target, AccountID: account,
		})
		return &out.direct[len(out.direct)-1]
	}
	direct(kaname.CanonicalUserSelf, string(s.target.ID), "iam_user", string(s.target.ID), "subject", "")
	for _, account := range s.scope.Accounts {
		if account.Owns {
			direct(kaname.CanonicalAccountOwner, string(account.ID), "account", string(account.ID), "owner", account.ID)
		}
	}
	cluster := s.cluster.restoresAdmin(at)
	if cluster {
		row := direct(kaname.CanonicalClusterAdmin, s.cluster.id, "cluster", domain.ClusterSingletonID, "system_admin", "")
		if s.cluster.grantedUntil.Valid && s.cluster.grantedUntil.InfinityModifier == pgtype.Finite {
			row.ExpiresAt = &s.cluster.grantedUntil.Time
		}
	}
	active := make(map[domain.AccessBindingID]bool)
	for _, source := range s.population.Bindings {
		b := source.Binding
		if b.ExpiresAt != nil && !b.ExpiresAt.After(at) {
			continue
		}
		if source.Role != nil {
			projection, checked := s.projections[b.RoleID]
			if !checked {
				return nil, kaname.ErrSourceUnconfirmed
			}
			if projection.err != nil {
				return nil, projection.err
			}
			out.projections[b.RoleID] = projection.checkpoint
		}
		out.bindings = append(out.bindings, source)
		active[b.ID] = b.Status == domain.AccessBindingStatusActive
	}

	// The ordinary native arm may still consume a retained fact even after
	// authoritative expiry. Refuse it unless another held producer covers it.
	covered := make(map[restoreStandingFact]bool)
	if cluster {
		covered[restoreStandingFact{"cluster", domain.ClusterSingletonID, "system_admin", target}] = true
	}
	for _, row := range s.materialized.facts {
		if row.factState != "" && active[row.binding] && !s.ownerLedger[row.ledgerState] {
			out.folded = append(out.folded, row)
			covered[restoreStandingFact{row.objectType, row.objectID, row.relation, row.subject}] = true
		}
	}
	for _, fact := range s.standing {
		if !s.stableFacts[fact] && !covered[fact] {
			return nil, kaname.ErrSourceUnconfirmed
		}
	}
	return out, nil
}
