// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This reservation keeps the same backend across a new RR snapshot and the RC
// entry of an existing retry. The signed entry still checks the complete plan.
type reservedPolicyDiscovery struct {
	conn *pgxpool.Conn
}

const reservedPolicyEnterSignature = "kaname.authority_policy_reserved_enter_v1(jsonb,text,text,text,text,jsonb)"
const fullPolicyEnterSignature = "kaname.authority_protocol_enter_full_v3(text,text[],jsonb,text,text,text,text,text,jsonb)"

func policyPopulationChanged(err error) bool {
	return policyFenceSerializationSource(err) == "full-policy-population-changed"
}

func withdrawalSnapshotChanged(err error) bool {
	if policyPopulationChanged(err) {
		return true
	}
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40001" && pgErr.Message == "binding stage changed"
}

// A returned reservation owns the connection cleanup even when acquisition
// reports an error, since PostgreSQL may have granted the lock before cancellation.
func (p *GrantPolicyWriters) reservePolicyDiscovery(ctx context.Context, conn *pgxpool.Conn, retrySnapshot bool) (*reservedPolicyDiscovery, error) {
	if !retrySnapshot || !p.repo.fullContractMatches(p.bundle) {
		return nil, nil
	}
	var available bool
	if err := conn.QueryRow(ctx, `SELECT coalesce(pg_catalog.has_function_privilege(pg_catalog.to_regprocedure($1)::oid,'EXECUTE'),false)`,
		reservedPolicyEnterSignature).Scan(&available); err != nil {
		return nil, err
	}
	if !available {
		return nil, nil
	}
	return acquireReservedPolicyDiscovery(ctx, conn)
}

func (p *GrantPolicyWriters) reserveResourcePolicyDiscovery(ctx context.Context, conn *pgxpool.Conn) (*reservedPolicyDiscovery, error) {
	if !p.repo.fullContractMatches(p.bundle) {
		return nil, nil
	}
	// Resource writers already hold the public FULL entry grant. Require its
	// resource-aware consumer before taking a session lock on that backend.
	var available bool
	const capability = `SELECT EXISTS (SELECT FROM pg_catalog.pg_proc p
		WHERE p.oid=pg_catalog.to_regprocedure($1)::oid
		AND pg_catalog.has_function_privilege(pg_catalog.to_regprocedure($2)::oid,'EXECUTE')
		AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=$3)`
	if err := conn.QueryRow(ctx, capability, resourcePolicyReservedConsumerSignature, fullPolicyEnterSignature, resourcePolicyReservedEnterDigest).Scan(&available); err != nil {
		return nil, err
	}
	if !available {
		return nil, nil
	}
	return acquireReservedPolicyDiscovery(ctx, conn)
}

func acquireReservedPolicyDiscovery(ctx context.Context, conn *pgxpool.Conn) (*reservedPolicyDiscovery, error) {
	// Wait outside a transaction so RR takes the snapshot after the previous
	// holder commits. Signed writers use this same root as their first lock.
	reserved := &reservedPolicyDiscovery{conn: conn}
	if _, err := conn.Exec(ctx, `SELECT pg_catalog.pg_advisory_lock(1262569283,0)`); err != nil {
		return reserved, fmt.Errorf("reserve policy discovery: %w", err)
	}
	return reserved, nil
}

func releasePolicyDiscoveryLease(ctx context.Context, conn *pgxpool.Conn, reserved *reservedPolicyDiscovery) {
	if reserved != nil {
		reserved.close(ctx)
		return
	}
	conn.Release()
}

func (r *reservedPolicyDiscovery) close(ctx context.Context) {
	// Even a canceled acquisition may have acquired the session lock. Closing
	// the backend releases it and keeps session state out of the pool.
	conn := r.conn.Hijack()
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = conn.Close(cleanup)
}
