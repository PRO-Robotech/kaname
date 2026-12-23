// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"context"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
)

// DecisionReader binds both the ordinary verdict and its administrator
// fallback to one primary snapshot, including subject admission.
type DecisionReader interface {
	Authorizer
	SubjectAdmission
	SessionRecords
	authzguard.RelationChecker
}

// AccountDecisions resolves the owner of each target in input order. Unknown
// targets are closed. The callback never outlives the read-only transaction.
type AccountDecisions interface {
	WithAccountDecisions(context.Context, []ResourceRef, func(DecisionReader, time.Time, []bool) error) error
}

func (s *AuthorizeService) withAccountDecisions(ctx context.Context, targets []ResourceRef, read func(*AuthorizeService, []bool) error) error {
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
		return read(&pinned, active)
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

func (s *AuthorizeService) checkAccount(ctx context.Context, req CheckRequest, check func(*AuthorizeService) (*CheckResult, error)) (*CheckResult, error) {
	var result *CheckResult
	err := s.withAccountDecisions(ctx, []ResourceRef{req.Resource}, func(p *AuthorizeService, active []bool) error {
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

func (s *AuthorizeService) batchAccounts(ctx context.Context, reqs []CheckRequest) ([]*CheckResult, error) {
	targets := make([]ResourceRef, len(reqs))
	for i, r := range reqs {
		targets[i] = r.Resource
	}
	results := make([]*CheckResult, len(reqs))
	err := s.withAccountDecisions(ctx, targets, func(p *AuthorizeService, active []bool) error {
		var selected []CheckRequest
		var positions []int
		for i, ok := range active {
			if err := validateDecisionQuestion(reqs[i]); err != nil {
				results[i] = &CheckResult{DenyReasons: []string{err.Error()}, CheckedAt: p.now().UTC().Truncate(time.Second)}
				continue
			}
			if !ok {
				var err error
				results[i], err = p.inactiveDecision(ctx, reqs[i])
				if err != nil {
					return err
				}
				continue
			}
			positions = append(positions, i)
			selected = append(selected, reqs[i])
		}
		allowed, e := p.BatchCheck(ctx, selected)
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
