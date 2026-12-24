// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"context"
	"strings"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

type TargetScopeKind uint8

const (
	TargetScopeUnresolved TargetScopeKind = iota
	TargetScopeGlobal
	TargetScopeAccount
)

// TargetScope is the state and canonical ownership read for a target on the decision snapshot.
type TargetScope struct {
	Kind      TargetScopeKind
	AccountID domain.AccountID
	Active    bool
}

// MembershipAccessPair identifies a human in the canonical account of a target.
type MembershipAccessPair struct {
	AccountID domain.AccountID
	UserID    domain.UserID
}

// DecisionReader binds both the ordinary verdict and its administrator
// fallback to one primary snapshot, including subject admission. Its relation
// checks exclude suspended tenant paths and retain independent platform and
// public paths. MembershipAccessAllowed reports which pairs have no explicit
// suspension, in input order. Absence of membership does not impose a denial.
type DecisionReader interface {
	Authorizer
	SubjectAdmission
	SessionRecords
	authzguard.OperationSessions
	authzguard.RelationChecker
	TargetScope(ResourceRef) TargetScope
	MembershipAccessAllowed(context.Context, []MembershipAccessPair) ([]bool, error)
}

// AccountDecisions resolves the owner of each target in input order. Unknown
// targets are closed. The callback never outlives the read-only transaction.
type AccountDecisions interface {
	WithAccountDecisions(context.Context, []ResourceRef, func(DecisionReader, time.Time, []bool) error) error
}

// CheckCallerAuthority checks whether the caller may ask a question. The last
// argument reports whether the target is inside the caller's login boundary.
// The relation checker belongs to the verdict snapshot.
type CheckCallerAuthority func(context.Context, authzguard.RelationChecker, CheckRequest, bool) error

type checkAuthorityKey struct{}

type checkAuthority struct {
	projectScope domain.ProjectID
	authorize    CheckCallerAuthority
}

// WithCheckCallerAuthority places the public request gate inside the Check or
// BatchCheck snapshot. projectScope is the optional BatchCheck project anchor.
func WithCheckCallerAuthority(ctx context.Context, projectScope domain.ProjectID, authorize CheckCallerAuthority) context.Context {
	return context.WithValue(ctx, checkAuthorityKey{}, checkAuthority{projectScope: projectScope, authorize: authorize})
}

func checkAuthorityFrom(ctx context.Context) checkAuthority {
	authority, _ := ctx.Value(checkAuthorityKey{}).(checkAuthority)
	return authority
}

func verifiedUserRead(ctx context.Context) bool {
	caller, verified := authzguard.VerifiedPublicPrincipal(ctx)
	return verified && caller.Type == "user"
}

type accountReadCheck struct {
	service    *AuthorizeService
	reader     DecisionReader
	authority  CheckCallerAuthority
	user       bool
	resolved   bool
	login      authzguard.ReadLogin
	validLogin bool
	caller     string
	stopped    map[MembershipAccessPair]bool
}

func membershipAccessPair(scope TargetScope, subject string) (MembershipAccessPair, bool) {
	user, ok := strings.CutPrefix(subject, "user:")
	if !ok || user == "" || strings.ContainsAny(user, ":#*") || !scope.Active || scope.Kind != TargetScopeAccount || scope.AccountID == "" {
		return MembershipAccessPair{}, false
	}
	return MembershipAccessPair{AccountID: scope.AccountID, UserID: domain.UserID(user)}, true
}

func (c *accountReadCheck) loadMembershipAccess(ctx context.Context, reqs []CheckRequest, active []bool, anchor ResourceRef) error {
	seen := make(map[MembershipAccessPair]bool)
	var pairs []MembershipAccessPair
	add := func(scope TargetScope, subject string) {
		if pair, ok := membershipAccessPair(scope, subject); ok && !seen[pair] {
			seen[pair] = true
			pairs = append(pairs, pair)
		}
	}
	for i, req := range reqs {
		if active[i] {
			scope := c.reader.TargetScope(req.Resource)
			add(scope, c.caller)
			add(scope, req.Subject)
		}
	}
	if anchor.ID != "" {
		add(c.reader.TargetScope(anchor), c.caller)
	}
	if len(pairs) == 0 {
		return nil
	}
	allowed, err := c.reader.MembershipAccessAllowed(ctx, pairs)
	if err != nil {
		return superGateUnavailable(err)
	}
	if len(allowed) != len(pairs) {
		return iamerr.ErrUnavailable
	}
	c.stopped = make(map[MembershipAccessPair]bool)
	for i, pair := range pairs {
		if !allowed[i] {
			c.stopped[pair] = true
		}
	}
	if len(c.stopped) != 0 {
		c.service.hideMembershipDenial = c.restrictedMembership
	}
	return nil
}

func (c *accountReadCheck) restrictedMembership(req CheckRequest) bool {
	scope := c.reader.TargetScope(req.Resource)
	caller, _ := membershipAccessPair(scope, c.caller)
	subject, _ := membershipAccessPair(scope, req.Subject)
	return c.stopped[caller] || c.stopped[subject]
}

func (c *accountReadCheck) resolveLogin(ctx context.Context) error {
	if c.resolved {
		return nil
	}
	login, valid, err := authzguard.ResolveReadLogin(ctx, c.reader)
	if err != nil {
		return iamerr.ErrUnavailable
	}
	c.login, c.validLogin, c.resolved = login, valid, true
	return nil
}

func (c *accountReadCheck) targetWithinLogin(ctx context.Context, req CheckRequest) (bool, error) {
	if !c.user {
		return true, nil
	}
	if err := c.resolveLogin(ctx); err != nil || !c.validLogin {
		return false, err
	}
	if c.login.Account == "" {
		return true, nil
	}
	target := c.reader.TargetScope(req.Resource)
	switch target.Kind {
	case TargetScopeAccount:
		return c.login.Allows(target.AccountID), nil
	case TargetScopeGlobal:
		return c.allowsGlobalRead(ctx, req), nil
	default:
		return false, nil
	}
}

func (c *accountReadCheck) allowsGlobalRead(ctx context.Context, req CheckRequest) bool {
	relation := strings.TrimSpace(req.RequiredRelation)
	if relation == "" {
		relation = c.service.moduleVerbRelation(c.service.catalogFacts(ctx), req.Action, req.Resource.Type)
	}
	switch req.Resource.Type {
	case "cluster":
		// Cluster reference reads explicitly name viewer in their RPC catalog.
		return relation == "viewer"
	case "iam_user", "user":
		return req.Subject == c.login.Subject && c.login.Subject == "user:"+req.Resource.ID && (relation == "v_get" || relation == "viewer")
	case "iam_role":
		// operation_live_target identifies a cluster role as global, the same
		// anchor from which RoleService derives its shared system catalog.
		return relation == "v_list" || relation == "viewer"
	default:
		return false
	}
}

func (c *accountReadCheck) authorizeQuestion(ctx context.Context, req CheckRequest, active bool) (bool, error) {
	within, err := c.targetWithinLogin(ctx, req)
	if err != nil {
		return within, err
	}
	if c.authority == nil {
		if active && within && c.caller != req.Subject && len(c.stopped) != 0 {
			pair, _ := membershipAccessPair(c.reader.TargetScope(req.Resource), c.caller)
			if c.stopped[pair] {
				// A direct service call has no transport gate to ask whether
				// the caller still has independent authority to ask about others.
				allowed, err := authzguard.AllowsVerb(ctx, c.reader, "admin", strings.ToLower(req.Resource.Type), req.Resource.ID)
				if err != nil {
					return false, superGateUnavailable(err)
				}
				if !allowed {
					return false, iamerr.ErrPermissionDenied
				}
			}
		}
		return within, nil
	}
	var checker authzguard.RelationChecker = c.reader
	if !active {
		checker = inactiveCallerTarget{RelationChecker: checker, object: strings.ToLower(req.Resource.Type) + ":" + req.Resource.ID}
	}
	return within, c.authority(ctx, checker, req, within)
}

func (c *accountReadCheck) authorizeAnchor(ctx context.Context, caller string, anchor ResourceRef) error {
	scope := c.reader.TargetScope(anchor)
	if !scope.Active || scope.Kind != TargetScopeAccount || scope.AccountID == "" {
		return iamerr.ErrPermissionDenied
	}
	if c.user {
		if err := c.resolveLogin(ctx); err != nil {
			return err
		}
		if !c.validLogin || !c.login.Allows(scope.AccountID) {
			return iamerr.ErrPermissionDenied
		}
	}
	// On a suspended pair the snapshot viewer check can only succeed on
	// independent authority. It uses the actual caller, including for public
	// reads, and can still use the cluster administrator gate.
	allowed, err := authzguard.ViewerOnSnapshot(ctx, c.reader, caller, "project:"+anchor.ID)
	if err != nil {
		return superGateUnavailable(err)
	}
	if !allowed {
		return iamerr.ErrPermissionDenied
	}
	return nil
}

// Keep the handler's resource-admin question subject to target activity even
// when it uses this transaction directly. The cluster singleton is always live.
type inactiveCallerTarget struct {
	authzguard.RelationChecker
	object string
}

func (c inactiveCallerTarget) Check(ctx context.Context, subject, relation, object string) (bool, error) {
	if object == c.object && object != "cluster:"+domain.ClusterSingletonID {
		return false, nil
	}
	return c.RelationChecker.Check(ctx, subject, relation, object)
}

func (s *AuthorizeService) withAccountDecisions(ctx context.Context, targets []ResourceRef, read func(*AuthorizeService, DecisionReader, []bool) error) error {
	called := false
	err := s.decisions.WithAccountDecisions(ctx, targets, func(reader DecisionReader, at time.Time, active []bool) error {
		if called || reader == nil || at.IsZero() || len(active) != len(targets) {
			return iamerr.ErrUnavailable
		}
		called = true
		pinned := *s
		pinned.decisions = nil
		pinned.serial = true
		pinned.relations = reader
		pinned.clusterAdmin = reader
		pinned.admission = reader
		if s.sessions != nil {
			pinned.sessions = reader
		}
		pinned.now = func() time.Time { return at }
		return read(&pinned, reader, active)
	})
	if err != nil {
		return err
	}
	if !called {
		return iamerr.ErrUnavailable
	}
	return nil
}

// A hidden target never consults or describes its relations. The two
// reset RPCs share the public listener's missing-user contract.
func (s *AuthorizeService) inactiveDecision(ctx context.Context, req CheckRequest) (*CheckResult, error) {
	result := &CheckResult{CheckedAt: s.now().UTC().Truncate(time.Second)}
	if req.Resource.Type != "iam_user" || req.RequiredRelation != "identity_suspender" ||
		(req.Action != "iam.users.resetAccessKeys" && req.Action != "iam.users.resetSecondFactor") {
		return result, nil
	}
	denied, err := s.admissionDenied(ctx, req.Subject)
	if err != nil || denied {
		return result, err
	}
	allowed, err := authzguard.AllowMissingUserReset(ctx, s.clusterAdmin, req.Subject, req.Resource.ID)
	if err != nil {
		return nil, superGateUnavailable(err)
	}
	result.Allowed = allowed
	return result, nil
}

func (s *AuthorizeService) checkAccount(ctx context.Context, req CheckRequest, public bool, check func(*AuthorizeService) (*CheckResult, error)) (*CheckResult, error) {
	var result *CheckResult
	err := s.withAccountDecisions(ctx, []ResourceRef{req.Resource}, func(p *AuthorizeService, reader DecisionReader, active []bool) error {
		read := accountReadCheck{service: p, reader: reader}
		if public {
			read.authority, read.user = checkAuthorityFrom(ctx).authorize, verifiedUserRead(ctx)
			read.caller, _ = authzguard.PrincipalSubject(ctx)
		}
		if err := read.loadMembershipAccess(ctx, []CheckRequest{req}, active, ResourceRef{}); err != nil {
			return err
		}
		if public {
			within, err := read.authorizeQuestion(ctx, req, active[0])
			if err != nil {
				return err
			}
			if !within {
				result = &CheckResult{CheckedAt: p.now().UTC().Truncate(time.Second)}
				return nil
			}
		}
		var e error
		if !active[0] {
			result, e = p.inactiveDecision(ctx, req)
			return e
		}
		result, e = check(p)
		return e
	})
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, iamerr.ErrUnavailable
	}
	return result, nil
}

func (s *AuthorizeService) batchAccounts(ctx context.Context, reqs []CheckRequest, authority checkAuthority, anchorCaller string) ([]*CheckResult, error) {
	targets := make([]ResourceRef, len(reqs))
	for i, r := range reqs {
		targets[i] = r.Resource
	}
	anchor := ResourceRef{Type: "project", ID: string(authority.projectScope)}
	if anchorCaller != "" {
		targets = append(targets, anchor)
	}
	results := make([]*CheckResult, len(reqs))
	err := s.withAccountDecisions(ctx, targets, func(p *AuthorizeService, reader DecisionReader, active []bool) error {
		read := accountReadCheck{service: p, reader: reader, authority: authority.authorize, user: verifiedUserRead(ctx)}
		read.caller, _ = authzguard.PrincipalSubject(ctx)
		var membershipAnchor ResourceRef
		if anchorCaller != "" {
			membershipAnchor = anchor
		}
		if err := read.loadMembershipAccess(ctx, reqs, active, membershipAnchor); err != nil {
			return err
		}
		if anchorCaller != "" {
			if err := read.authorizeAnchor(ctx, anchorCaller, anchor); err != nil {
				return err
			}
		}
		within := make([]bool, len(reqs))
		for i, req := range reqs {
			var err error
			within[i], err = read.authorizeQuestion(ctx, req, active[i])
			if err != nil {
				return err
			}
		}
		var selected []CheckRequest
		var positions []int
		for i, req := range reqs {
			if err := validateDecisionQuestion(req); err != nil {
				results[i] = &CheckResult{DenyReasons: []string{err.Error()}, CheckedAt: p.now().UTC().Truncate(time.Second)}
				continue
			}
			if !within[i] {
				results[i] = &CheckResult{CheckedAt: p.now().UTC().Truncate(time.Second)}
				continue
			}
			if !active[i] {
				var err error
				results[i], err = p.inactiveDecision(ctx, req)
				if err != nil {
					return err
				}
				continue
			}
			positions = append(positions, i)
			selected = append(selected, req)
		}
		allowed, e := p.batchCheck(ctx, selected)
		if e != nil {
			return e
		}
		if len(allowed) != len(positions) {
			return iamerr.ErrUnavailable
		}
		for i, pos := range positions {
			if allowed[i] == nil {
				return iamerr.ErrUnavailable
			}
			results[pos] = allowed[i]
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}
