// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// BootstrapStore is the pg adapter implementing bootstrap_token.BootstrapStore.
type BootstrapStore struct {
	pool *pgxpool.Pool
}

func NewBootstrapStore(pool *pgxpool.Pool) *BootstrapStore { return &BootstrapStore{pool: pool} }

// EnsureMapping verifies the fixed bootstrap mapping before every protected
// mint. The table lock keeps owner enrollment from crossing either path.
func (s *BootstrapStore) EnsureMapping(ctx context.Context, txh service.Tx, c domain.ServiceAccountOAuthClient) error {
	tx := txAsPgx(txh)
	if _, err := tx.Exec(ctx, `LOCK TABLE ONLY kaname.service_account_oauth_clients IN ROW EXCLUSIVE MODE`); err != nil {
		return mapErr(err, "", "")
	}
	var protected bool
	if err := tx.QueryRow(ctx, `SELECT t.tgenabled<>'D' OR EXISTS(
		SELECT FROM pg_catalog.pg_proc f JOIN pg_catalog.pg_namespace n ON n.oid=f.pronamespace
		WHERE f.oid=pg_catalog.to_regprocedure('kaname.authority_sa_key_bootstrap_v1(text,text)')
		  AND n.nspowner<>session_user::regrole AND pg_catalog.has_function_privilege(session_user,f.oid,'EXECUTE'))
		FROM pg_catalog.pg_trigger t
		WHERE t.tgrelid='kaname.service_account_oauth_clients'::regclass AND t.tgname='authority_sa_key_insert'`).Scan(&protected); err != nil {
		return mapErr(err, "", "")
	}
	if protected {
		_, err := tx.Exec(ctx, `SELECT kaname.authority_sa_key_bootstrap_v1($1,$2)`, c.PublicKeyPEM, newAuditEventID())
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && (pgErr.Code == "42501" || pgErr.Code == "55000") {
			return errors.Join(iamerr.ErrUnavailable, err)
		}
		return mapErr(err, "", "")
	}

	// Pre-enrollment clients share the same provisioning lock and identify the
	// mapping by its fixed credential and service-account IDs.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('kaname_bootstrap_sa_provision'))`); err != nil {
		return mapErr(err, "", "")
	}
	var found bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM ONLY kaname.service_account_oauth_clients
		WHERE id=$1 AND sva_id=$2)`, c.ID, c.SvaID).Scan(&found); err != nil {
		return mapErr(err, "", "")
	}
	if found {
		return nil
	}
	r := &SAOAuthClientRepo{pool: s.pool}
	_, err := r.Insert(ctx, txh, c)
	return err
}
