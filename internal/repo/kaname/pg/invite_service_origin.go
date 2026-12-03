// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package pg

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"

	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Eight bounded challenge probes and seven record probes. Reserve both
// before the challenge so a callback can complete the protected write.
const inviteServiceOriginWriteProbes = 8 + 7

// Three service-origin catalog identities plus the bounded account-create
// enrollment lookup. Budget also includes the catalog result and pair image.
const inviteServiceOriginProfileReads = 3 + accountCreationEnrollmentProbes
const inviteServiceOriginProfileRows = inviteServiceOriginProfileReads + 2

type inviteServiceOriginProfile struct {
	storageOID uint32
	ticketOID  uint32
	matcherOID uint32
	enrollment accountCreationEnrollment
}

func (p inviteServiceOriginProfile) enabled() bool {
	return p.storageOID != 0 && p.ticketOID != 0 && p.matcherOID != 0 && p.enrollment.runtimeOID != 0
}

func readInviteServiceOriginProfile(ctx context.Context, tx pgx.Tx) (inviteServiceOriginProfile, error) {
	var profile inviteServiceOriginProfile
	// Catalog lookup also works before the migration. A partial installation
	// cannot classify an enrolled request as an unprotected invite.
	err := tx.QueryRow(ctx, `SELECT
		coalesce(pg_catalog.to_regclass('kaname.authority_invite_service_origin')::oid,0::oid),
		coalesce(pg_catalog.to_regclass('kaname.authority_invite_service_origin_ticket')::oid,0::oid),
		coalesce(pg_catalog.to_regprocedure('kaname.authority_invite_service_origin_matches_v1(text,text)')::oid,0::oid)`).
		Scan(&profile.storageOID, &profile.ticketOID, &profile.matcherOID)
	if err != nil {
		return profile, err
	}
	if (profile.storageOID == 0) != (profile.ticketOID == 0) || (profile.storageOID == 0) != (profile.matcherOID == 0) {
		return profile, kaname.ErrSemanticIdentityUnavailable
	}
	profile.enrollment, err = readAccountCreationEnrollment(ctx, tx)
	return profile, err
}

// The issuer shares the enrolled account-creation seat. The SQL entry confirms
// live enrollment on every issue. Only the runtime LOGIN can use the ticket.
func (p *InviteDecisions) WithInviteServiceOriginIssuer(ctx context.Context, seat *Repository) (*InviteDecisions, error) {
	if p == nil || p.policy == nil || p.policy.repo == nil {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	primary := p.policy.repo
	if seat == nil || seat.master == nil || seat.master == primary.master || seat.slave != nil || !sameAuthorityEndpoint(primary, seat) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	runtimeLogin, seatLogin := primary.master.Config().ConnConfig.User, seat.master.Config().ConnConfig.User
	if runtimeLogin == "" || seatLogin == "" || runtimeLogin == seatLogin {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	if err := seat.ValidateAuthorityRuntime(ctx); err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	var profile inviteServiceOriginProfile
	err := pgx.BeginTxFunc(ctx, primary.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		var err error
		profile, err = readInviteServiceOriginProfile(ctx, tx)
		return err
	})
	if err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	if profile.enabled() {
		if profile.enrollment.runtimeName != runtimeLogin || profile.enrollment.executorName != seatLogin {
			return nil, kaname.ErrSemanticIdentityUnavailable
		}
		var ready bool
		if err := seat.master.QueryRow(ctx, inviteServiceOriginIssuerReadinessSQL, seatLogin, runtimeLogin).Scan(&ready); err != nil || !ready {
			return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
		}
	}
	// Keep the independently authenticated seat when enrollment will be
	// installed later. Each invite reads the live profile from its own RR and RC.
	runner := *p
	runner.serviceOriginIssuer = seat
	return &runner, nil
}

const inviteServiceOriginIssuerReadinessSQL = `
SELECT current_user=session_user AND session_user::text=$1 AND pg_catalog.current_setting('role')='none'
 AND NOT EXISTS (
   SELECT FROM (VALUES
     ('kaname.authority_invite_service_origin_issue_v1(text,text,text)',true),
     ('kaname.authority_invite_service_origin_challenge_v1(uuid)',false),
     ('kaname.authority_invite_service_origin_record_v1(uuid,bytea)',false),
     ('kaname.authority_invite_service_origin_matches_v1(text,text)',false)
   ) f(signature,issuer)
   WHERE pg_catalog.has_function_privilege(session_user,pg_catalog.to_regprocedure(f.signature)::oid,'EXECUTE') IS DISTINCT FROM f.issuer
      OR pg_catalog.has_function_privilege($2::name,pg_catalog.to_regprocedure(f.signature)::oid,'EXECUTE') IS DISTINCT FROM (NOT f.issuer)
 )`

type inviteServiceOriginAttempt struct {
	ticketID string
	key      []byte
	mac      []byte
	tx       pgx.Tx
	recorded bool
}

func (p *InviteDecisions) issueInviteServiceOrigin(ctx context.Context, in kaname.InviteDecisionIntent, enrollment accountCreationEnrollment) (*inviteServiceOriginAttempt, error) {
	if p.serviceOriginIssuer == nil || p.serviceOriginIssuer.master.Config().ConnConfig.User != enrollment.executorName {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	a := &inviteServiceOriginAttempt{}
	// Issue in autocommit after RR classification and before opening held RC.
	// The finite executor connection is released before the primary takes locks.
	err := p.serviceOriginIssuer.master.QueryRow(ctx,
		`SELECT ticket_id::text,secret FROM kaname.authority_invite_service_origin_issue_v1($1::text,$2::text,$3::text)`,
		string(in.CandidateUserID), string(in.AccountID), string(in.Actor.ID)).Scan(&a.ticketID, &a.key)
	if err != nil || a.ticketID == "" || len(a.key) != sha256.Size {
		a.close()
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return a, nil
}

func (a *inviteServiceOriginAttempt) close() {
	clear(a.key)
	clear(a.mac)
	a.key = nil
	a.mac = nil
}

func (a *inviteServiceOriginAttempt) challenge(ctx context.Context, tx pgx.Tx) error {
	defer func() {
		clear(a.key)
		a.key = nil
	}()
	var digest []byte
	if err := tx.QueryRow(ctx, `SELECT kaname.authority_invite_service_origin_challenge_v1($1::uuid)`, a.ticketID).Scan(&digest); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "55P03" {
			return errors.Join(kaname.ErrAuthorityClassificationChanged, err)
		}
		return fmt.Errorf("prepare service invite origin: %w", err)
	}
	if len(digest) != sha256.Size {
		return kaname.ErrSourceUnconfirmed
	}
	tag := hmac.New(sha256.New, a.key)
	_, _ = tag.Write(digest)
	a.mac = tag.Sum(nil)
	a.tx = tx
	return nil
}

func (a *inviteServiceOriginAttempt) record(ctx context.Context) error {
	defer a.close()
	if a.tx == nil || a.recorded || len(a.mac) != sha256.Size {
		return kaname.ErrSourceUnconfirmed
	}
	if _, err := a.tx.Exec(ctx, `SELECT kaname.authority_invite_service_origin_record_v1($1::uuid,$2::bytea)`, a.ticketID, a.mac); err != nil {
		return fmt.Errorf("record service invite origin: %w", err)
	}
	a.recorded = true
	return nil
}
