// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package grantpolicy

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/grantcapability"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/grantsource"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/access_binding"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/role"
)

var resumeTestPair = grantsource.MembershipResumePair{
	MembershipID: "mbr-resume", AccountID: "acc-paused", UserID: "usr_recipient", Incarnation: "incarnation-current", Revision: 5,
}
var resumeTestActor = domain.Subject{Type: domain.SubjectTypeUser, ID: "usr_issuer"}

const resumeTestEditor = "editor account:acc-paused"

type resumePolicyWriter struct {
	metadataPolicyWriter
	sources       MembershipResumeGrantSources
	sourceErr     error
	issuer        kaname.SemanticAuthorityWriter
	sourceRequest grantsource.MembershipResumePair
	issuerAt      time.Time
}

func (w *resumePolicyWriter) HeldMembershipResume(_ context.Context, _ domain.Subject, pair grantsource.MembershipResumePair, _ time.Time) (MembershipResumeGrantSources, error) {
	w.sourceRequest = pair
	return w.sources, w.sourceErr
}

func (w *resumePolicyWriter) MembershipResumeIssuer(_ context.Context, _ domain.Subject, at time.Time) (kaname.SemanticAuthorityWriter, error) {
	w.issuerAt = at
	return w.issuer, nil
}

func newResumePolicyFixture(bundle *granteffect.Bundle) (*resumePolicyWriter, *resumePolicyIssuer) {
	at := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	issuer := &resumePolicyIssuer{userUnblockGrantFixture: userUnblockGrantFixture{
		accessLabelPolicyWriter: &accessLabelPolicyWriter{metadataPolicyWriter: metadataPolicyWriter{
			bundle: bundle, at: at, allow: map[string]bool{},
		}},
	}}
	w := &resumePolicyWriter{
		metadataPolicyWriter: metadataPolicyWriter{bundle: bundle, at: at, allow: map[string]bool{resumeTestEditor: true}},
		sources:              MembershipResumeGrantSources{Pair: resumeTestPair, AccountOwner: "usr_owner", DecisionAt: at},
		issuer:               issuer,
	}
	return w, issuer
}

// Only the issuer view exposes these witnessed sources. A role left out of the
// view cannot contribute even if the native fixture still answers yes for it.
type resumePolicyIssuer struct {
	userUnblockGrantFixture
	role domain.Role
}

func (w *resumePolicyIssuer) AccessBindings() access_binding.ReaderIface {
	if w.role.ID == "" {
		return noUserUnblockCarrier{}
	}
	return resumeIssuerBinding{binding: domain.AccessBinding{
		ID: "acb_issuer", RoleID: w.role.ID, ResourceType: "account", ResourceID: "acc-linked", Scope: domain.ScopeAccount,
		SubjectType: resumeTestActor.Type, SubjectID: resumeTestActor.ID, Status: domain.AccessBindingStatusActive,
		Target: domain.AccessTarget{AllInScope: true},
	}}
}
func (w *resumePolicyIssuer) BindingCapabilityVersions(context.Context, []domain.AccessBindingID) (map[domain.AccessBindingID]int, error) {
	return map[domain.AccessBindingID]int{"acb_issuer": 1}, nil
}
func (w *resumePolicyIssuer) Roles() role.ReaderIface { return resumeIssuerRole{role: w.role} }
func (w *resumePolicyIssuer) RoleProjectionCheckpoint(_ context.Context, _ domain.RoleID) (granteffect.ProjectionCheckpoint, kaname.SourceReadCost, error) {
	p, err := w.bundle.Projection(w.role)
	return p.Checkpoint, kaname.SourceReadCost{Reads: 1, Rows: 1}, err
}

type resumeIssuerBinding struct {
	access_binding.ReaderIface
	binding domain.AccessBinding
}

func (r resumeIssuerBinding) ListBySubject(_ context.Context, kind domain.SubjectType, id domain.SubjectID, _ access_binding.PageFilter) ([]domain.AccessBinding, string, error) {
	if kind == r.binding.SubjectType && id == r.binding.SubjectID {
		return []domain.AccessBinding{r.binding}, "", nil
	}
	return nil, "", nil
}
func (r resumeIssuerBinding) ListSubjectsForBindings(context.Context, []domain.AccessBindingID) (map[domain.AccessBindingID][]domain.Subject, error) {
	return map[domain.AccessBindingID][]domain.Subject{r.binding.ID: {resumeTestActor}}, nil
}

type resumeIssuerRole struct {
	role.ReaderIface
	role domain.Role
}

func (r resumeIssuerRole) Get(context.Context, domain.RoleID) (domain.Role, error) {
	return r.role, nil
}

func resumeBindingGrant(t *testing.T, bundle *granteffect.Bundle, scope domain.ScopeAnchor, r domain.Role) MembershipResumeBindingGrant {
	t.Helper()
	r.ResourceVersion = "current-role-version"
	projection, err := bundle.Projection(r)
	require.NoError(t, err)
	holder := domain.Subject{Type: domain.SubjectTypeGroup, ID: "grp_in_paused_account"}
	b := domain.AccessBinding{
		ID: "acb_resume", RoleID: r.ID, ResourceType: domain.ResourceType(scope.Type), ResourceID: scope.ID,
		Status: domain.AccessBindingStatusActive, Scope: domain.DeriveFromResourceType(scope.Type),
		SubjectType: holder.Type, SubjectID: holder.ID, Subjects: []domain.Subject{holder}, Target: domain.AccessTarget{AllInScope: true},
	}
	out := MembershipResumeBindingGrant{
		Source: grantsource.MembershipResumeBinding{
			BindingSource: grantsource.BindingSource{Binding: b, Role: &r, Recipient: holder, CapabilityVersion: 1},
			Anchor:        scope, CarrierAccount: resumeTestPair.AccountID,
		},
		Projection: projection.Checkpoint,
	}
	if scope.Type == "account" {
		out.Source.AnchorAccount = domain.AccountID(scope.ID)
		out.EffectOwner = out.Source.AnchorAccount
	}
	return out
}

func TestMembershipResumeChecksPairClockAndEffectiveEditorEvenForEmptyDelta(t *testing.T) {
	w, issuer := newResumePolicyFixture(metadataPolicyBundle(t))
	check := func() error {
		return RequireMembershipResumeGrant(t.Context(), w, resumeTestActor, resumeTestPair, granteffect.NewProofBudget())
	}
	issuer.allow["editor account:acc-linked"] = true
	require.ErrorIs(t, check(), iamerr.ErrPermissionDenied, "the raw writer's editor cannot authorize the operation")
	require.Zero(t, w.sourceRequest, "an unauthorized caller must not observe the source census")
	require.Equal(t, []string{resumeTestEditor}, issuer.questions)
	issuer.allow[resumeTestEditor] = true
	require.NoError(t, check())
	require.Equal(t, resumeTestPair, w.sourceRequest)
	require.Equal(t, w.at, w.issuerAt)

	w.sourceErr = kaname.ErrSourceUnconfirmed
	require.ErrorIs(t, check(), kaname.ErrSourceUnconfirmed)
	w.sourceErr = nil
	w.sources.Pair.Incarnation = "previous-incarnation"
	require.ErrorIs(t, check(), kaname.ErrSourceUnconfirmed)
	w.sources.Pair = resumeTestPair
	w.sources.AccountOwner = resumeTestPair.UserID
	require.ErrorIs(t, check(), kaname.ErrSourceUnconfirmed)
	w.sources.AccountOwner = "usr_owner"
	issuer.at = w.at.Add(time.Second)
	require.ErrorIs(t, check(), kaname.ErrSourceUnconfirmed)
	issuer.at = w.at
	w.sources.DecisionAt = w.at.Add(-time.Nanosecond)
	require.ErrorIs(t, check(), kaname.ErrSourceUnconfirmed)
}

func TestMembershipResumeExtendsGroupPathAcrossAccountsAndChecksFoldedSeparately(t *testing.T) {
	bundle := metadataPolicyBundle(t)
	w, issuer := newResumePolicyFixture(bundle)
	issuer.allow[resumeTestEditor] = true
	scope := domain.ScopeAnchor{Type: "account", ID: "acc-linked"}
	currentRole := domain.Role{ID: "rol_resume_read", AccountID: domain.AccountID(scope.ID), Rules: domain.Rules{
		{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}},
	}}
	binding := resumeBindingGrant(t, bundle, scope, currentRole)
	w.sources.Bindings = []MembershipResumeBindingGrant{binding}
	check := func() error {
		return RequireMembershipResumeGrant(t.Context(), w, resumeTestActor, resumeTestPair, granteffect.NewProofBudget())
	}
	createRef, err := grantcapability.Encode(grantcapability.Coordinate{Kind: domain.GrantCapabilityCreateBinding, Anchor: scope})
	require.NoError(t, err)
	bindRef, err := grantcapability.Encode(grantcapability.Coordinate{Kind: domain.GrantCapabilityBindRole, Anchor: scope, RoleID: currentRole.ID})
	require.NoError(t, err)
	issuer.allow[createRef.Relation+" "+createRef.Object()] = true
	issuer.allow[bindRef.Relation+" "+bindRef.Object()] = true
	require.ErrorIs(t, check(), iamerr.ErrPermissionDenied, "native allow without a surviving issuer carrier is insufficient")
	issuer.role = domain.Role{ID: "rol_resume_grant", AccountID: domain.AccountID(scope.ID), Rules: domain.Rules{
		{Module: "iam", Resources: []string{"accessBinding"}, Verbs: []string{"create"}},
		{Module: "iam", Resources: []string{"role"}, Verbs: []string{"bind"}, ResourceNames: []string{string(currentRole.ID)}},
	}}
	require.NoError(t, check(), "the group hop returns its named role on the other account")

	folded := MembershipResumeFoldedGrant{
		Carrier: binding.Source,
		MembershipResumeDirectGrant: MembershipResumeDirectGrant{
			Scope: scope, EffectOwner: domain.AccountID(scope.ID),
			Source: granteffect.Direct{SourceID: string(binding.Source.Binding.ID), ObjectType: "account", ObjectID: scope.ID,
				Relation: "v_update", Recipient: binding.Source.Recipient},
		},
	}
	w.sources.Folded = []MembershipResumeFoldedGrant{folded}
	require.ErrorIs(t, check(), iamerr.ErrPermissionDenied, "BindRole does not authorize the additional materialized effect")
	issuer.role.Rules = append(issuer.role.Rules, domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"update"}})
	require.NoError(t, check())

	w.sources.Folded[0].Carrier.Binding.ExpiresAt = &w.at
	require.ErrorIs(t, check(), kaname.ErrSourceUnconfirmed, "a folded fact cannot outlive its binding")
	w.sources.Folded = nil
	w.sources.Bindings[0].Source.CarrierAccount = "acc-linked"
	require.ErrorIs(t, check(), kaname.ErrCanonicalSourceInvalid, "an independent carrier in B does not belong to the returning effect")
}

func TestMembershipResumeRejectsUnprovedProjectionPartialDeltaAndOpenWildcard(t *testing.T) {
	bundle := metadataPolicyBundle(t)
	w, issuer := newResumePolicyFixture(bundle)
	issuer.allow[resumeTestEditor] = true
	issuer.allow["system_admin cluster:"+domain.ClusterSingletonID] = true
	issuer.clusterAdmin = true
	scope := domain.ScopeAnchor{Type: "account", ID: string(resumeTestPair.AccountID)}
	readRole := domain.Role{ID: "rol_resume_read", AccountID: domain.AccountID(scope.ID), Rules: domain.Rules{
		{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}},
	}}
	binding := resumeBindingGrant(t, bundle, scope, readRole)
	check := func(source MembershipResumeBindingGrant) error {
		w.sources.Bindings = []MembershipResumeBindingGrant{source}
		return RequireMembershipResumeGrant(t.Context(), w, resumeTestActor, resumeTestPair, granteffect.NewProofBudget())
	}
	require.NoError(t, check(binding))
	mismatch := binding
	mismatch.Projection = granteffect.ProjectionCheckpoint{}
	require.ErrorIs(t, check(mismatch), kaname.ErrSourceUnconfirmed)

	outside := bundle.CompileDirect(granteffect.Direct{SourceID: "other", ObjectType: "account", ObjectID: scope.ID,
		Relation: "v_update", Recipient: domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(resumeTestPair.UserID)}})
	require.True(t, outside.Complete())
	require.NotEmpty(t, outside.Effects())
	mismatch = binding
	mismatch.Added = &outside
	require.ErrorIs(t, check(mismatch), kaname.ErrSourceUnconfirmed)

	wild := resumeBindingGrant(t, bundle, domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}, domain.Role{
		ID: domain.OwnerRoleID, ClusterID: domain.ClusterSingletonID, IsSystem: true,
		Rules: domain.Rules{{Module: "*", Resources: []string{"*"}, Verbs: []string{"*"}}},
	})
	require.ErrorIs(t, check(wild), kaname.ErrSourceUnconfirmed)
}

func TestMembershipResumeApplyNeedsExactIssuerReader(t *testing.T) {
	bundle, err := granteffect.NewBundle(t.Context(), authzmodel.DSL, catalog.Halves{Live: catalog.Rows{
		Modules:   []string{"iam"},
		Resources: []catalog.ResourceRow{{Module: "iam", Resource: "accessLabel", ObjectType: grantcapability.AccessLabelObjectType}},
		Verbs:     []catalog.VerbRow{{Module: "iam", Resource: "accessLabel", Verb: "apply"}},
	}}, granteffect.ProjectorVersion)
	require.NoError(t, err)
	w, issuer := newResumePolicyFixture(bundle)
	issuer.allow[resumeTestEditor] = true
	issuer.allow["system_admin cluster:"+domain.ClusterSingletonID] = true
	issuer.clusterAdmin = true
	scope := domain.ScopeAnchor{Type: "account", ID: string(resumeTestPair.AccountID)}
	w.sources.Bindings = []MembershipResumeBindingGrant{resumeBindingGrant(t, bundle, scope, domain.Role{
		ID: "rol_resume_apply", AccountID: domain.AccountID(scope.ID), Rules: domain.Rules{{Module: "iam", Resources: []string{"accessLabel"}, Verbs: []string{"apply"},
			ResourceNames: []string{"3d9cd5bf-906f-4bbe-8a8b-234ba2efa54a"}}},
	})}
	require.ErrorIs(t, RequireMembershipResumeGrant(t.Context(), w, resumeTestActor, resumeTestPair, granteffect.NewProofBudget()), kaname.ErrSourceUnconfirmed)
	require.Equal(t, []string{resumeTestEditor}, issuer.questions, "a cluster shortcut cannot replace the exact Apply witness")
}

func TestMembershipResumeClusterFoldedTenantEffect(t *testing.T) {
	bundle := metadataPolicyBundle(t)
	w, issuer := newResumePolicyFixture(bundle)
	issuer.allow[resumeTestEditor] = true
	issuer.clusterAdmin = true
	issuer.allow["system_admin cluster:"+domain.ClusterSingletonID] = true
	scope := domain.ScopeAnchor{Type: "cluster", ID: domain.ClusterSingletonID}
	role := domain.Role{ID: "rol_cluster_resume", ClusterID: domain.ClusterID(scope.ID), Rules: domain.Rules{
		{Module: "iam", Resources: []string{"account"}, Verbs: []string{"update"}},
	}}
	binding := resumeBindingGrant(t, bundle, scope, role)
	group := binding.Source
	target := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(resumeTestPair.UserID)}
	direct := group
	direct.CarrierAccount = ""
	direct.Recipient = target
	direct.Binding.SubjectType, direct.Binding.SubjectID = target.Type, target.ID
	direct.Binding.Subjects = []domain.Subject{target}
	fold := MembershipResumeFoldedGrant{
		Carrier: direct, Projection: binding.Projection,
		MembershipResumeDirectGrant: MembershipResumeDirectGrant{
			Scope: scope, EffectOwner: resumeTestPair.AccountID,
			Source: granteffect.Direct{SourceID: string(direct.Binding.ID), ObjectType: "account",
				ObjectID: string(resumeTestPair.AccountID), Relation: "v_update", Recipient: target},
		},
	}
	check := func(folded MembershipResumeFoldedGrant) error {
		w.sources.Folded = []MembershipResumeFoldedGrant{folded}
		return RequireMembershipResumeGrant(t.Context(), w, resumeTestActor, resumeTestPair, granteffect.NewProofBudget())
	}
	require.NoError(t, check(fold), "the exact tenant fact returns through the paused owning account")
	withGroup := fold
	withGroup.Carrier = group
	withGroup.Source.Recipient = group.Recipient
	withGroup.Source.ObjectID, withGroup.EffectOwner = "acc-linked", "acc-linked"
	require.NoError(t, check(withGroup), "the group hop can return a cluster tuple on another account")

	for _, test := range []struct {
		name   string
		mutate func(*MembershipResumeFoldedGrant)
		err    error
	}{
		{"unrelated tenant", func(row *MembershipResumeFoldedGrant) {
			row.EffectOwner, row.Source.ObjectID = "acc-linked", "acc-linked"
		}, kaname.ErrCanonicalSourceInvalid},
		{"mismatched canonical owner", func(row *MembershipResumeFoldedGrant) {
			row.Source.ObjectID = "acc-linked"
		}, kaname.ErrCanonicalSourceInvalid},
		{"global object", func(row *MembershipResumeFoldedGrant) {
			row.Source.ObjectType, row.Source.ObjectID = "cluster", domain.ClusterSingletonID
		}, kaname.ErrCanonicalSourceInvalid},
		{"different physical binding", func(row *MembershipResumeFoldedGrant) {
			row.Source.SourceID = "acb-other"
		}, kaname.ErrCanonicalSourceInvalid},
		{"different physical recipient", func(row *MembershipResumeFoldedGrant) {
			row.Source.Recipient = group.Recipient
		}, kaname.ErrCanonicalSourceInvalid},
		{"pending carrier", func(row *MembershipResumeFoldedGrant) {
			row.Carrier.Binding.Status = domain.AccessBindingStatusPending
		}, kaname.ErrCanonicalSourceInvalid},
		{"wildcard object", func(row *MembershipResumeFoldedGrant) {
			row.Source.ObjectType, row.Source.ObjectID = "project", "*"
		}, kaname.ErrCanonicalSourceInvalid},
		{"missing confirmed producer", func(row *MembershipResumeFoldedGrant) {
			row.Carrier.Role = nil
		}, kaname.ErrSourceUnconfirmed},
		{"stale role projection", func(row *MembershipResumeFoldedGrant) {
			row.Projection = granteffect.ProjectionCheckpoint{}
		}, kaname.ErrSourceUnconfirmed},
	} {
		t.Run(test.name, func(t *testing.T) {
			row := fold
			test.mutate(&row)
			require.ErrorIs(t, check(row), test.err)
		})
	}
	issuer.allow["system_admin cluster:"+domain.ClusterSingletonID] = false
	require.ErrorIs(t, check(fold), iamerr.ErrPermissionDenied, "account editor alone cannot grant the returning effect")
	w.sources.Folded = nil
	binding.Source, binding.EffectOwner = direct, resumeTestPair.AccountID
	w.sources.Bindings = []MembershipResumeBindingGrant{binding}
	require.ErrorIs(t, RequireMembershipResumeGrant(t.Context(), w, resumeTestActor, resumeTestPair, granteffect.NewProofBudget()),
		kaname.ErrCanonicalSourceInvalid, "the owner gate applies to the folded tenant tuple")
}
