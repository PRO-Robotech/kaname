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
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
)

type RoleGen1DiscoveryProbe struct {
	Physical, Scope          json.RawMessage
	Global, Actor, Ancestors bool
}

func ProbeRoleGen1Discovery(ctx context.Context, rr pgx.Tx, repository *Repository, bundle *granteffect.Bundle, runtime uint32, name string, req kaname.RoleMutationRequest, actor domain.Subject) (RoleGen1DiscoveryProbe, error) {
	e := enrolledRoleMutations{policy: &GrantPolicyWriters{repo: repository, bundle: bundle}, runtimeOID: runtime, runtimeName: name}
	stage, err := e.discover(ctx, rr, req, actor)
	if err != nil {
		return RoleGen1DiscoveryProbe{}, err
	}
	probe := RoleGen1DiscoveryProbe{Physical: stage.enrolled.physical, Scope: stage.enrolled.scope,
		Global: stage.plan.global && stage.scopeAccounts() == nil,
		Actor:  stage.plan.native != nil && stage.plan.population != nil && stage.plan.population.valid()}
	if stage.grant != nil {
		probe.Ancestors = stage.grant.ancestors != nil && stage.plan.producers != nil
		stage.grant.source.lifetime.close()
	}
	return probe, nil
}

// Runs the production read/authorization path and rolls back on both
// outcomes. The probe hands back neither a writer nor a live transaction.
func ProbeRoleGen1GrantDecision(ctx context.Context, repository *Repository, bundle *granteffect.Bundle, runtime uint32, name string, req kaname.RoleMutationRequest) (time.Time, error) {
	e := enrolledRoleMutations{policy: &GrantPolicyWriters{repo: repository, bundle: bundle}, runtimeOID: runtime, runtimeName: name}
	a, err := e.open(ctx, req, false)
	if err != nil {
		return time.Time{}, err
	}
	at, err := e.review(ctx, a.conn, a.tx, a.stage)
	return at, errors.Join(err, a.Rollback(ctx))
}

func ProbeRoleGen1Apply(ctx context.Context, repository *Repository, bundle *granteffect.Bundle, runtime uint32, name string, req kaname.RoleMutationRequest) (domain.Role, error) {
	e := enrolledRoleMutations{policy: &GrantPolicyWriters{repo: repository, bundle: bundle}, runtimeOID: runtime, runtimeName: name}
	return e.execute(ctx, req)
}
