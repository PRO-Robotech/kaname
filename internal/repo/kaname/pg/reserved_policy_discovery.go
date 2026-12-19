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

// Ordinary signed entry requires an unlocked backend. On a stale global
// snapshot, queue behind writers already holding the root before reading again.
// Autocommit releases the transaction lock before RR. Writers can still arrive
// later, so the fresh signed entry and all epoch comparisons remain mandatory.
func awaitSnapshotWriters(ctx context.Context, conn *pgxpool.Conn) error {
	if conn.Conn().PgConn().TxStatus() != 'I' {
		return errors.New("snapshot retry requires an idle connection")
	}
	_, err := conn.Exec(ctx, "SELECT pg_catalog.pg_advisory_xact_lock($1::int, $2::int)", authorityClusterNamespace, authorityClusterKey)
	return err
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
	return p.reserveFullPolicyDiscovery(ctx, conn, []string{resourcePolicyReservedEnterDigest, groupPolicyReservedEnterDigest})
}

func (p *GrantPolicyWriters) reserveGroupPolicyDiscovery(ctx context.Context, conn *pgxpool.Conn) (*reservedPolicyDiscovery, error) {
	return p.reserveFullPolicyDiscovery(ctx, conn, []string{groupPolicyReservedEnterDigest},
		"kaname.authority_group_add_prepare_v3(jsonb,integer,integer)",
		"kaname.authority_group_add_finalize_v3(jsonb,integer,integer)")
}

func (p *GrantPolicyWriters) reserveFullPolicyDiscovery(ctx context.Context, conn *pgxpool.Conn, digests []string, writers ...string) (*reservedPolicyDiscovery, error) {
	if !p.repo.fullContractMatches(p.bundle) {
		return nil, nil
	}
	// Require the installed consumer and the caller's existing grants before
	// taking a session lock on this backend.
	var available bool
	const capability = `SELECT EXISTS (SELECT FROM pg_catalog.pg_proc p
		WHERE p.oid=pg_catalog.to_regprocedure($1)::oid
		AND pg_catalog.has_function_privilege(pg_catalog.to_regprocedure($2)::oid,'EXECUTE')
		AND pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p.prosrc,'UTF8')),'hex')=ANY($3::text[])
		AND NOT EXISTS (SELECT FROM pg_catalog.unnest($4::text[]) need(signature) WHERE NOT EXISTS (
			SELECT FROM pg_catalog.pg_proc f CROSS JOIN LATERAL pg_catalog.aclexplode(f.proacl) acl
			WHERE f.oid=pg_catalog.to_regprocedure(need.signature)::oid
			AND f.proowner=p.proowner AND f.prokind='f' AND f.prosecdef
			AND acl.grantee=current_user::regrole AND acl.grantor=p.proowner
			AND acl.privilege_type='EXECUTE' AND NOT acl.is_grantable)))`
	if err := conn.QueryRow(ctx, capability, policyReservedConsumerSignature, fullPolicyEnterSignature, digests, writers).Scan(&available); err != nil {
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
