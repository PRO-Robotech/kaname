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
	Session       string `json:"session,omitempty"`
	Issuance      string `json:"issuance,omitempty"`
	standing      string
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
	switch marker.Type {
	case "iam.project", "iam.group", "iam.serviceAccount":
		// Store the digest with the provisional receipt. Only the detached
		// worker gets the verified references. An ACR1 standing credential
		// has no human session and retains its separate authority.
		p := op.Principal
		if p == (operations.Principal{}) {
			p = operations.PrincipalFromContext(ctx)
		}
		login := operationExecutionLogin{resource: true}
		if err := r.create(attach(ctx), op, p, false, &login); err != nil {
			return nil, err
		}
		marker.Session, marker.Issuance = login.session, login.issuance
		marker.standing = login.standing
		return attach, nil
	}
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
		cost := 10
		if m.Session != "" || m.standing != "" {
			// Reserve the point locks and the two checks of the session,
			// issuance, owner and membership generations before entering SQL.
			cost += 96
		}
		if err := chargeNativePolicyBudget(budget, cost, cost); err != nil {
			return err
		}
	}
	if err := setOperationStanding(ctx, tx, m.standing); err != nil {
		return err
	}
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "SELECT pg_catalog.set_config('kaname.operation_creation',$1,true)", string(data))
	return err
}
