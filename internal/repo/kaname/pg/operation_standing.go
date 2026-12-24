// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Only account-child creation and change capture this evidence. The nonce
// is private to the accepted task. No material for making another request
// is carried over to a detached worker or stored in an operation.
func captureResourceStanding(ctx context.Context, p operations.Principal) (string, error) {
	ref, ok := presentedcred.VerifiedStanding(ctx, p)
	if !ok {
		return "", authzguard.PermissionDenied()
	}
	raw, err := json.Marshal(struct {
		Nonce    string `json:"nonce"`
		Client   string `json:"client"`
		Issuance string `json:"issuance"`
		Issued   int64  `json:"issued"`
		Expires  int64  `json:"expires"`
		Basic    bool   `json:"basic"`
	}{rand.Text(), ref.ClientID, ref.Issuance, ref.IssuedAt, ref.ExpiresAt, ref.Basic})
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func setOperationStanding(ctx context.Context, tx pgx.Tx, proof string) error {
	if proof == "" {
		return nil
	}
	_, err := tx.Exec(ctx, `SELECT pg_catalog.set_config('kaname.operation_standing',$1,true)`, proof)
	return err
}

func resourceStandingError(err error) error {
	var e *pgconn.PgError
	if errors.As(err, &e) && e.Code == "42501" && e.ConstraintName == "operation_standing_login" {
		return iamerr.ErrPermissionDenied
	}
	return err
}
