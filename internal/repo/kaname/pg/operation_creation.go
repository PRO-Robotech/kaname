// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/jackc/pgx/v5"
)

type operationCreationKey struct{}
type operationCreation struct {
	Op            string `json:"operation_id"`
	Type          string `json:"target_type"`
	PrincipalType string `json:"principal_type"`
	PrincipalID   string `json:"principal_id"`
	Proof         string `json:"proof"`
}

func (r *OperationRepo) AdmitResourceCreation(ctx context.Context, op operations.Operation) (func(context.Context) context.Context, error) {
	principal, verified := authzguard.VerifiedPublicPrincipal(ctx)
	if !verified {
		return func(c context.Context) context.Context { return c }, r.Create(ctx, op)
	}
	command, ok := shared.OperationCommandAtAdmission(ctx, op.Metadata)
	if !ok || command.Parent == (domain.ResourceRef{}) {
		return nil, authzguard.PermissionDenied()
	}
	marker := operationCreation{Op: op.ID, Type: command.Object.Type, PrincipalType: principal.Type, PrincipalID: principal.ID, Proof: rand.Text()}
	attach := func(c context.Context) context.Context { return context.WithValue(c, operationCreationKey{}, marker) }
	if err := r.Create(attach(ctx), op); err != nil {
		return nil, err
	}
	return attach, nil
}

func operationCreationDigest(ctx context.Context, id string) []byte {
	m, ok := ctx.Value(operationCreationKey{}).(operationCreation)
	if !ok || m.Op != id {
		return nil
	}
	sum := sha256.Sum256([]byte(m.Proof))
	return sum[:]
}

// The marker stays local to the same SQL transaction, including a retry.
// It cannot authorize the write. The ordinary writer still authorizes the
// caller before applying the command. No writer has a new EXECUTE grant.
func prepareOperationCreation(ctx context.Context, tx pgx.Tx, budget *relverdict.AdministrativeReadBudget) error {
	m, ok := ctx.Value(operationCreationKey{}).(operationCreation)
	if !ok {
		return nil
	}
	p, valid := operations.PrincipalFromContextOK(ctx)
	if !valid || p.Type != m.PrincipalType || p.ID != m.PrincipalID || m.Op == "" || m.Proof == "" {
		return kaname.ErrSourceUnconfirmed
	}
	if budget != nil {
		// Charge the indexed admission and operation, target and both parent
		// rows and generations, the transaction-local setting and confirmation.
		if err := chargeNativePolicyBudget(budget, 10, 10); err != nil {
			return err
		}
	}
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "SELECT pg_catalog.set_config('kaname.operation_creation',$1,true)", string(data))
	return err
}
