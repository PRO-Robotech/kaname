// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package granteffect

import (
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/grantcoverage"
)

// ProveAccountOwnerScopeSelf checks one persisted scope-self admin tuple. The
// writer confirms the native owner and exact ACTIVE member in its held
// snapshot. The result covers this tuple and its derived effects.
func (b *Bundle) ProveAccountOwnerScopeSelf(binding Binding, materialized domain.Role, account domain.MirrorObject, owner domain.Subject, tuple domain.MembershipTuple, work *ProofBudget) grantcoverage.Result {
	if owner.Type != domain.SubjectTypeUser || !metadataUserID.MatchString(string(owner.ID)) ||
		binding.Recipient != owner || len(binding.Subjects) != 1 || binding.Subjects[0] != owner {
		return grantcoverage.Result{Status: grantcoverage.NotProved, Reason: grantcoverage.ReasonMalformed, Index: -1}
	}
	return b.proveAccountScopeSelf(binding, materialized, account, tuple, work, domain.OwnerRoleID)
}

// ProveBuiltinAdminAccountScopeSelf checks the account-scope tuple of the
// built-in admin role. The writer holds the exact active binding and member.
func (b *Bundle) ProveBuiltinAdminAccountScopeSelf(binding Binding, materialized domain.Role, account domain.MirrorObject, tuple domain.MembershipTuple, work *ProofBudget) grantcoverage.Result {
	return b.proveAccountScopeSelf(binding, materialized, account, tuple, work, domain.ClusterAdminRoleID)
}

func (b *Bundle) proveAccountScopeSelf(binding Binding, materialized domain.Role, account domain.MirrorObject, tuple domain.MembershipTuple, work *ProofBudget, roleID domain.RoleID) grantcoverage.Result {
	fail := func(reason grantcoverage.Reason) grantcoverage.Result {
		return grantcoverage.Result{Status: grantcoverage.NotProved, Reason: reason, Index: -1}
	}
	recipient := binding.Recipient
	if b.Validate() != nil || account.ObjectType != domain.ScopeTypeAccountDotted || account.ParentProjectID != "" ||
		len(account.ParentAccountIDs) != 1 || account.ParentAccountIDs[0] != account.ObjectID ||
		binding.Scope != (domain.ScopeAnchor{Type: "account", ID: account.ObjectID}) ||
		!binding.Target.AllInScope || len(binding.Target.Resources) != 0 ||
		len(binding.Subjects) == 0 ||
		tuple.Relation != "admin" || tuple.Object != "account:"+account.ObjectID ||
		tuple.User != domain.FGASubjectRef(string(recipient.Type), string(recipient.ID)) ||
		!isCanonicalAccountScopeSelfRole(binding.Role, roleID) || !isCanonicalAccountScopeSelfRole(materialized, roleID) {
		return fail(grantcoverage.ReasonMalformed)
	}
	physical := b.CompileScopedMaterializedTuple(domain.AccessBindingID(binding.SourceID), account, binding.Scope, recipient, tuple)
	if !physical.Complete() {
		return fail(grantcoverage.ReasonIncomplete)
	}
	if !work.Charge(1 + physical.steps) {
		return fail(grantcoverage.ReasonWorkLimit)
	}
	for _, role := range []domain.Role{binding.Role, materialized} {
		binding.Role = role
		effects := b.compiler.compileAccountScopeSelf(binding)
		if !effects.Complete() {
			return fail(grantcoverage.ReasonIncomplete)
		}
		if !work.Charge(1 + effects.steps + len(effects.effects)) {
			return fail(grantcoverage.ReasonWorkLimit)
		}
		if proof := work.Prove(effects, physical); proof.Status != grantcoverage.Proved {
			return proof
		}
	}
	return grantcoverage.Result{Status: grantcoverage.Proved, Index: -1}
}

func (c *Compiler) compileAccountScopeSelf(binding Binding) Set {
	s := Set{identity: c.identity, obligations: append([]Obligation(nil), c.modelObligations...)}
	p := Provenance{SourceID: binding.SourceID, RoleID: binding.Role.ID}
	raw := validateBindingInput(&s, binding, p)
	if raw == nil {
		return s
	}
	// The proof has checked the exact canonical wildcard, which carries no
	// explicit capabilities. Its scope-self effect can be derived at the
	// account without compiling its content selectors.
	rules := binding.Role.Rules
	policy := domain.PolicyOfRole(binding.Role.IsSystem, binding.Role.OwnerModule)
	if err := rules.Validate(policy, c.facts); err != nil {
		s.obligations = append(s.obligations, Obligation{"input", err.Error(), p})
		return s
	}
	projection := c.facts.MaterializedTypeProjection(rules[0], domain.ScopeAccount)
	if !contains(projection.ObjectTypes, domain.ScopeTypeAccountDotted) {
		s.obligations = append(s.obligations, Obligation{"wildcard_type_producer", "account missing from platform wildcard projection", p})
		return s
	}
	c.compileScopeSelf(&s, binding, rules, raw, p)
	return s
}

func isCanonicalAccountScopeSelfRole(role domain.Role, id domain.RoleID) bool {
	rule, platform := PlatformRoleWildcard(role)
	return role.ID == id && role.Lifecycle.State == domain.RoleLifecycleDeclared &&
		role.ClusterID == domain.ClusterSingletonID && role.AccountID == "" && role.ProjectID == "" &&
		platform && len(rule.Verbs) == 1 && rule.Verbs[0] == "*"
}
