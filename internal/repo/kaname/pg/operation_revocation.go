// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/db/pgfault"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"
	sessionrev "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/session_revocations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/anypb"
)

type revocationAuthority struct {
	roster moduleidentity.Roster
	trust  grpcsrv.TrustDomain
}

const partialRevocationMessage = "operation interrupted after applying revocation cutoff"

// WithRevocationAuthority returns an immutable view shared by the RPC and
// recovery. A previous gateway decision does not authorize a changed roster.
func (r *OperationRepo) WithRevocationAuthority(roster moduleidentity.Roster, trust grpcsrv.TrustDomain) *OperationRepo {
	next := *r
	next.gateway = revocationAuthority{roster, trust}
	return &next
}

// No session credential, request headers or certificate is persisted.
// An opaque identifier, not the bearer token, identifies the second write.
type revocationIntent struct {
	ID        string
	Authority [32]byte
	Gateway   moduleidentity.Identity
	Actor     domain.UserID
	User      domain.UserID
	Reason    string
	Cutoff    time.Time
	JTI       string
	Revoked   time.Time
	Expires   time.Time
}

func (a revocationAuthority) intent(ctx context.Context, id string, marker *domain.UserTokenRevocation, rev *domain.SessionRevocation, actor domain.UserID) (revocationIntent, error) {
	who, ok := a.roster.FromContext(ctx)
	if !ok || who.Service != authzguard.GatewayServiceName() || who.Profile != moduleidentity.ProfileEdge ||
		grpcsrv.CertIdentityDomainFromContext(ctx).Name() != a.trust.Name() {
		return revocationIntent{}, authzguard.PermissionDenied()
	}
	fingerprint, ok := a.roster.ContinuationFingerprint(a.trust, who)
	if !ok {
		return revocationIntent{}, authzguard.PermissionDenied()
	}
	proof := revocationIntent{ID: id, Authority: fingerprint, Gateway: who, Actor: actor}
	if marker != nil {
		if marker.Validate() != nil {
			return revocationIntent{}, kaname.ErrSourceUnconfirmed
		}
		proof.User, proof.Reason, proof.Cutoff = marker.UserID, marker.Reason, marker.RevokeBefore.UTC()
	}
	if rev != nil {
		if rev.Validate() != nil || rev.RevokedAt.IsZero() || rev.TTLExpiresAt.Sub(rev.RevokedAt) > sessionrev.MaxRevocationTTL ||
			(marker != nil && (marker.UserID != rev.UserID || marker.Reason != rev.Reason)) {
			return revocationIntent{}, kaname.ErrSourceUnconfirmed
		}
		proof.User, proof.Reason = rev.UserID, rev.Reason
		proof.JTI, proof.Revoked, proof.Expires = rev.TokenJTI, rev.RevokedAt.UTC(), rev.TTLExpiresAt.UTC()
	}
	if id == "" || proof.User == "" || proof.Reason == "" {
		return revocationIntent{}, kaname.ErrSourceUnconfirmed
	}
	return proof, nil
}

func (r *OperationRepo) AdmitRevocation(ctx context.Context, op operations.Operation, marker *domain.UserTokenRevocation, rev *domain.SessionRevocation, actor domain.UserID) error {
	proof, err := r.gateway.intent(ctx, op.ID, marker, rev, actor)
	if err != nil {
		return err
	}
	var meta iamv1.RevokeMetadata
	if op.Done || op.Metadata == nil || op.Metadata.UnmarshalTo(&meta) != nil || meta.UserId != string(proof.User) ||
		meta.RevokedCount != 0 || len(meta.ProtoReflect().GetUnknown()) != 0 {
		return kaname.ErrSourceUnconfirmed
	}
	p := op.Principal
	if p == (operations.Principal{}) {
		p = operations.SystemPrincipal()
	}
	if p != operations.PrincipalFromContext(ctx) {
		return authzguard.PermissionDenied()
	}
	intent, err := json.Marshal(proof)
	if err != nil {
		return err
	}
	admission := map[string]any{"description": op.Description, "created": op.CreatedAt, "modified": op.ModifiedAt,
		"by": op.CreatedBy, "user": string(proof.User), "metadata": op.Metadata.Value, "principal_type": p.Type,
		"principal_id": p.ID, "display": p.DisplayName}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return unavailableOperationProof()
	}
	// The admission result depends on the receipt and commit. Rollback only
	// releases a transaction left open on return.
	defer func() { _ = rollbackRevocation(ctx, tx) }()
	var receipt []byte
	if err = tx.QueryRow(ctx, `SELECT kaname.operation_revocation_intent_v1($1,$2,$3)`, op.ID, intent, admission).Scan(&receipt); err != nil || !bytes.Equal(receipt, intent) {
		return unavailableOperationProof()
	}
	if err = tx.Commit(ctx); err != nil {
		return unavailableOperationProof()
	}
	return nil
}

func rollbackRevocation(ctx context.Context, tx pgx.Tx) error {
	cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer stop()
	return tx.Rollback(cleanup)
}

func (s *SessionRevocationsAdapter) ExecuteRevocation(ctx context.Context, id string, marker *domain.UserTokenRevocation, rev *domain.SessionRevocation, actor domain.UserID) (*anypb.Any, *anypb.Any, error) {
	current, _ := shared.OperationExecutionFromContext(ctx)
	e, ok := current.(*operationExecution)
	if !ok || e.id != id || s.pool != e.owner.pool {
		return nil, nil, kaname.ErrSourceUnconfirmed
	}
	proof, err := e.owner.gateway.intent(ctx, id, marker, rev, actor)
	if err != nil {
		return nil, nil, err
	}
	if marker != nil {
		meta, reply, err := s.commitCutoff(ctx, e, proof, *marker)
		if err != nil || rev == nil {
			return meta, reply, err
		}
	}
	meta, reply, err := s.commitJTI(ctx, e, proof, *rev)
	if marker != nil && err != nil && !errors.Is(err, sessionrev.ErrRevocationUnconfirmed) {
		// The caller has already committed the cutoff and its audit. Retain
		// the JTI's status code without suggesting a fresh bulk command.
		return nil, nil, status.Error(status.Code(shared.MapRepoErr(err)), partialRevocationMessage)
	}
	return meta, reply, err
}

// The business rows are written first. Do not wait for the operation while
// holding them. A cancellation or takeover wins the race by rolling us back.
func (e *operationExecution) checkRevocation(ctx context.Context, tx pgx.Tx, proof revocationIntent, second bool) error {
	authority := e.authority.Load()
	if authority == nil {
		return sessionrev.ErrRevocationUnconfirmed
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		return err
	}
	var valid bool
	err = tx.QueryRow(ctx, `
        WITH held AS MATERIALIZED (
            SELECT id,execution_effect,execution_due_at,execution_started_at,execution_instance,execution_epoch
            FROM ONLY kaname.operations
            WHERE id=$1 AND execution_token=$2 AND NOT done AND execution_review IS NULL
              AND (execution_instance,execution_epoch)=($5::uuid,$6::uuid)
            FOR NO KEY UPDATE NOWAIT
        )
        SELECT coalesce(kaname.operation_revocation_intent_v1(h.id,NULL,NULL)=$3::bytea,false)
        FROM held h CROSS JOIN ONLY kaname.delivery_protocol p
        WHERE p.singleton AND NOT p.response_review_pending
        AND (p.operation_instance,p.operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
        AND (p.operation_instance,p.operation_epoch)=(h.execution_instance,h.execution_epoch)
        AND h.execution_started_at<=clock_timestamp() AND h.execution_due_at>clock_timestamp()
        AND CASE WHEN $4 THEN h.execution_effect='cutoff' ELSE h.execution_effect IS NULL END
        FOR SHARE OF p SKIP LOCKED`, e.id, e.token, raw, second, authority.instance, authority.epoch).Scan(&valid)
	if errors.Is(err, pgx.ErrNoRows) {
		return sessionrev.ErrRevocationUnconfirmed
	}
	if err != nil {
		return err
	}
	if !valid {
		return kaname.ErrSourceUnconfirmed
	}
	return nil
}

func (s *SessionRevocationsAdapter) commitCutoff(ctx context.Context, e *operationExecution, proof revocationIntent, marker domain.UserTokenRevocation) (metadata, response *anypb.Any, resultErr error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	// The operation may not have been locked when the business write
	// failed. Do not publish a refusal without a confirmed abort.
	committing := false
	defer func() {
		if !committing && rollbackRevocation(ctx, tx) != nil {
			metadata, response, resultErr = nil, nil, sessionrev.ErrRevocationUnconfirmed
		}
	}()
	if err = s.writeCutoffTx(ctx, tx, marker.UserID, marker.RevokeBefore, marker.Reason, proof.Actor); err != nil {
		return nil, nil, err
	}
	if err = e.checkRevocation(ctx, tx, proof, false); err != nil {
		return nil, nil, err
	}
	var meta, reply *anypb.Any
	if proof.JTI == "" {
		meta, reply, err = sessionrev.RevokeOperationPayload(string(proof.User), 1, nil, &marker)
		if err == nil {
			err = shared.RecordOperationResult(ctx, tx, meta, reply)
		}
	} else {
		authority := e.authority.Load()
		var changed pgconn.CommandTag
		changed, err = tx.Exec(ctx, `UPDATE ONLY kaname.operations SET execution_effect='cutoff',modified_at=clock_timestamp()
            WHERE id=$1 AND execution_token=$2 AND NOT done AND execution_effect IS NULL AND execution_due_at>clock_timestamp()
              AND (execution_instance,execution_epoch)=($3::uuid,$4::uuid)`, e.id, e.token, authority.instance, authority.epoch)
		if err == nil && changed.RowsAffected() != 1 {
			err = kaname.ErrSourceUnconfirmed
		}
	}
	if err != nil {
		return nil, nil, err
	}
	committing = true
	if err = tx.Commit(ctx); err != nil {
		if proof.JTI == "" {
			return confirmRevocation(ctx, meta, reply, err)
		}
		if revocationCommitRolledBack(err) {
			return nil, nil, revocationCommitRefusal(err)
		}
		// The driver has returned the connection. A new primary transaction
		// must observe the exact first stage before we may start the second.
		check, readErr := s.pool.Begin(ctx)
		if readErr != nil {
			return nil, nil, sessionrev.ErrRevocationUnconfirmed
		}
		readErr = e.checkRevocation(ctx, check, proof, true)
		if rollbackRevocation(ctx, check) != nil || readErr != nil {
			return nil, nil, sessionrev.ErrRevocationUnconfirmed
		}
	}
	return meta, reply, nil
}

// resumeRevocation holds the expired operation and protocol locks for this
// whole, bounded transaction. No network call or second connection is needed.
// A caller that already owns the JTI must not wait for this row: the live
// path uses NOWAIT. For a busy JTI, defer this row so others can progress.
func (r *OperationRepo) resumeRevocation(ctx context.Context, tx pgx.Tx, id string, meta *anypb.Any) (OperationRecoveryOutcome, error) {
	partial := func(code codes.Code) (OperationRecoveryOutcome, error) {
		// Never publish a database error, the JTI, or a retry hint for the
		// whole command. The first effect remains committed in every case.
		tag, err := tx.Exec(ctx, finishOperationRecovery, id, int32(code), partialRevocationMessage)
		if err != nil {
			return 0, err
		}
		if tag.RowsAffected() != 1 {
			return 0, kaname.ErrSourceUnconfirmed
		}
		return OperationRecoveryPartial, nil
	}
	if !r.gateway.roster.IsDeclared() {
		return partial(codes.Unavailable)
	}
	var raw []byte
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT kaname.operation_revocation_intent_v1($1,NULL,NULL),clock_timestamp()`, id).Scan(&raw, &now); err != nil {
		return 0, err
	}
	var proof revocationIntent
	var command iamv1.RevokeMetadata
	if len(raw) == 0 || json.Unmarshal(raw, &proof) != nil || meta.UnmarshalTo(&command) != nil ||
		proof.ID != id || string(proof.User) != command.UserId || command.RevokedCount != 0 ||
		proof.Gateway.Service != authzguard.GatewayServiceName() || proof.Gateway.Profile != moduleidentity.ProfileEdge ||
		proof.Cutoff.IsZero() || proof.Reason == "" || proof.Revoked.IsZero() || !proof.Expires.After(now) ||
		proof.Expires.Sub(proof.Revoked) > sessionrev.MaxRevocationTTL {
		return partial(codes.Unavailable)
	}
	fingerprint, ok := r.gateway.roster.ContinuationFingerprint(r.gateway.trust, proof.Gateway)
	if !ok || fingerprint != proof.Authority {
		return partial(codes.Unavailable)
	}
	rev := domain.SessionRevocation{UserID: proof.User, TokenJTI: proof.JTI, Reason: proof.Reason, RevokedAt: proof.Revoked, TTLExpiresAt: proof.Expires}
	if rev.Validate() != nil {
		return partial(codes.Unavailable)
	}

	// Replacing the token under the row lock fences a delayed original RPC.
	// Release it only at the joint commit of the JTI, audit and typed receipt.
	var token string
	var authority operationExecutionAuthority
	err := tx.QueryRow(ctx, `UPDATE ONLY kaname.operations
        SET execution_token=gen_random_uuid(),
            execution_due_at=least(clock_timestamp()+interval '5 seconds',execution_started_at+interval '270 seconds')
        WHERE id=$1 AND NOT done AND execution_effect='cutoff' AND execution_review IS NULL AND execution_due_at<=clock_timestamp()
          AND execution_started_at+interval '270 seconds'>clock_timestamp()
        RETURNING execution_token::text,execution_instance,execution_epoch`, id).Scan(&token, &authority.instance, &authority.epoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return partial(codes.Unavailable)
	}
	if err != nil {
		return 0, err
	}
	attempt, err := tx.Begin(ctx)
	if err != nil {
		return 0, err
	}
	if _, err = attempt.Exec(ctx, `SET LOCAL lock_timeout='25ms'`); err != nil {
		return 0, err
	}
	writer := NewSessionRevocationsAdapter(r.pool)
	recorded, err := writer.writeJTITx(ctx, attempt, rev, proof.Actor)
	if err == nil {
		// A RELEASE SAVEPOINT does not run deferred checks. Force them
		// while both the JTI and its audit can still be rolled back without
		// losing the takeover or the separate partial outcome.
		_, err = attempt.Exec(ctx, "SET CONSTRAINTS ALL IMMEDIATE")
	}
	if err != nil {
		if rb := attempt.Rollback(ctx); rb != nil {
			return 0, rb
		}
		// The shared DB error mapper sanitizes lock_timeout to Unavailable.
		// Retry the JTI only, without resetting the original hard deadline.
		var db *pgconn.PgError
		if errors.Is(err, iamerr.ErrUnavailable) || (errors.As(err, &db) &&
			(db.Code == "55P03" || db.Code == "40001" || db.Code == "40P01")) {
			return OperationRecoveryDeferred, nil
		}
		return partial(status.Code(shared.MapRepoErr(err)))
	}
	m, reply, err := sessionrev.RevokeOperationPayload(string(proof.User), 2, &recorded, nil)
	if err != nil {
		return 0, err
	}
	tag, err := attempt.Exec(ctx, `UPDATE ONLY kaname.operations SET done=true,modified_at=clock_timestamp(),
        execution_effect='applied',metadata_data=$3,response_type=$4,response_data=$5
        WHERE id=$1 AND execution_token=$2::uuid AND execution_effect='cutoff' AND NOT done
          AND (execution_instance,execution_epoch)=($8::uuid,$9::uuid)
          AND execution_started_at<=clock_timestamp() AND execution_due_at>clock_timestamp()
          AND metadata_type=$6 AND clock_timestamp()<$7`,
		id, token, m.Value, reply.TypeUrl, reply.Value, m.TypeUrl, proof.Expires, authority.instance, authority.epoch)
	if err != nil {
		return 0, err
	}
	if tag.RowsAffected() != 1 {
		if rb := attempt.Rollback(ctx); rb != nil {
			return 0, rb
		}
		return partial(codes.Unavailable)
	}
	if err = attempt.Commit(ctx); err != nil {
		return 0, err
	}
	return OperationRecoveryApplied, nil
}

func (s *SessionRevocationsAdapter) commitJTI(ctx context.Context, e *operationExecution, proof revocationIntent, rev domain.SessionRevocation) (metadata, response *anypb.Any, resultErr error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	committing := false
	defer func() {
		if !committing && rollbackRevocation(ctx, tx) != nil {
			metadata, response, resultErr = nil, nil, sessionrev.ErrRevocationUnconfirmed
		}
	}()
	recorded, err := s.writeJTITx(ctx, tx, rev, proof.Actor)
	if err != nil {
		return nil, nil, err
	}
	second := !proof.Cutoff.IsZero()
	if err = e.checkRevocation(ctx, tx, proof, second); err != nil {
		return nil, nil, err
	}
	n := int32(1)
	if second {
		n++
		// The original cutoff remains durable on any failure of this
		// transaction. Only the second write can advance its witness.
		authority := e.authority.Load()
		tag, err := tx.Exec(ctx, `UPDATE ONLY kaname.operations SET execution_effect=NULL
            WHERE id=$1 AND execution_token=$2 AND execution_effect='cutoff' AND NOT done
              AND (execution_instance,execution_epoch)=($3::uuid,$4::uuid)`, e.id, e.token, authority.instance, authority.epoch)
		if err != nil {
			return nil, nil, err
		}
		if tag.RowsAffected() != 1 {
			return nil, nil, kaname.ErrSourceUnconfirmed
		}
	}
	meta, reply, err := sessionrev.RevokeOperationPayload(string(proof.User), n, &recorded, nil)
	if err != nil {
		return nil, nil, err
	}
	if err = shared.RecordOperationResult(ctx, tx, meta, reply); err != nil {
		return nil, nil, err
	}
	committing = true
	if err = tx.Commit(ctx); err != nil {
		return confirmRevocation(ctx, meta, reply, err)
	}
	return meta, reply, nil
}

func revocationCommitRolledBack(err error) bool {
	_, rejected := operationStatementError(err)
	return rejected || errors.Is(err, pgx.ErrTxCommitRollback)
}

// Preserve the same conflict status whether PostgreSQL rejects a statement
// or rejects COMMIT. Other commit failures retain their opaque status.
func revocationCommitRefusal(err error) error {
	if pgfault.Classify(err).Class == pgfault.SerializationConflict {
		return mapErr(err, "", "")
	}
	return err
}

func confirmRevocation(ctx context.Context, meta, reply *anypb.Any, cause error) (*anypb.Any, *anypb.Any, error) {
	if revocationCommitRolledBack(cause) {
		return nil, nil, revocationCommitRefusal(cause)
	}
	if shared.ConfirmOperationResult(ctx, meta, reply) != nil {
		return nil, nil, sessionrev.ErrRevocationUnconfirmed
	}
	return meta, reply, nil
}
