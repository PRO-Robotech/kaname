// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	internaliamapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/internal_iam"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/service"
)

// ioriCheckAuthorizer reads the Iori scope and ordinary CheckRelation verdict
// on one primary snapshot. The wrapper leaves other Check callers on next.
type ioriCheckAuthorizer struct {
	gate          *authzguard.IORIReadGate
	next          internaliamapp.Authorizer
	primary       *pgxpool.Pool
	registrations *kanamepg.Repository
	plans         *authzmodel.Plans
	metrics       *metrics.Registry
}

func (a ioriCheckAuthorizer) CheckRelation(ctx context.Context, req service.CheckRelationRequest) (result *service.CheckResult, err error) {
	scope := ioriSnapshotScope{primary: a.primary, registrations: a.registrations}
	defer func() {
		if scope.tx != nil {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if closeErr := scope.tx.Rollback(cleanup); closeErr != nil && !errors.Is(closeErr, pgx.ErrTxClosed) {
				result, err = nil, iamerr.ErrUnavailable
			}
		}
	}()
	gate := a.gate.WithObjectScope(&scope)
	matched, allowed, err := gate.Check(ctx, req.Subject, req.Object, req.Relation)
	if err != nil {
		return nil, iamerr.ErrUnavailable
	}
	if !matched {
		return a.next.CheckRelation(ctx, req)
	}
	if scope.admission != nil {
		defer func() {
			if err == nil && scope.admission.Confirm(ctx) != nil {
				result, err = nil, iamerr.ErrUnavailable
			}
		}()
	}
	if !allowed {
		return &service.CheckResult{}, nil
	}
	return a.checkOnSnapshot(ctx, req, scope.tx)
}

func (a ioriCheckAuthorizer) checkOnSnapshot(ctx context.Context, req service.CheckRelationRequest, tx pgx.Tx) (*service.CheckResult, error) {
	plans := a.plans
	if snapshot, ok := authzsnapshot.FromContext(ctx); ok {
		plans = snapshot.Plans
	}
	if tx == nil || plans == nil {
		return nil, iamerr.ErrUnavailable
	}
	var decisionAt time.Time
	if err := tx.QueryRow(ctx, "SELECT transaction_timestamp()").Scan(&decisionAt); err != nil {
		return nil, iamerr.ErrUnavailable
	}
	verdict := authzcascade.WrapAdmitted(relverdict.NewTransactionAsker(tx, plans, decisionAt), personmarks.NewTransaction(tx))
	var checker internaliamapp.Authorizer = service.NewAuthorizeService(service.AuthorizeServiceConfig{
		Relations: verdict, ClusterAdminChecker: verdict, Now: func() time.Time { return decisionAt },
	})
	if a.metrics != nil {
		checker = metrics.NewInstrumentedAuthorizer(checker, a.metrics)
	}
	return checker.CheckRelation(ctx, req)
}

// The transaction opens only for a request that reaches the scope policy's
// lookup. Disallowed callers do not reserve a primary connection.
type ioriSnapshotScope struct {
	primary       *pgxpool.Pool
	tx            pgx.Tx
	registrations *kanamepg.Repository
	admission     *kanamepg.IORIHistoryRead
}

func (s *ioriSnapshotScope) ReadIORIObjectScope(ctx context.Context, objectType, objectID string) (string, string, bool, error) {
	if s.primary == nil || s.registrations == nil {
		return "", "", false, iamerr.ErrUnavailable
	}
	if s.tx == nil {
		tx, err := s.primary.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			return "", "", false, err
		}
		s.tx = tx
	}
	if s.admission == nil {
		admission, err := s.registrations.OpenIORIHistory(ctx, s.tx)
		if err != nil {
			return "", "", false, err
		}
		s.admission = admission
	}
	return s.admission.ReadObjectScope(ctx, objectType, objectID)
}
