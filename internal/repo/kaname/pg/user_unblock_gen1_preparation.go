// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
)

type userUnblockGen1Preparation struct {
	policy      *GrantPolicyWriters
	runtimeOID  uint32
	runtimeName string
}

func newUserUnblockGen1Preparation(ctx context.Context, primary, seat *Repository, bundle *granteffect.Bundle) (*userUnblockGen1Preparation, error) {
	if primary == nil || primary.master == nil || seat == nil || seat.master == nil || seat.master == primary.master ||
		seat.slave != nil || primary.fullContract != nil || seat.fullContract != nil || !sameAuthorityEndpoint(primary, seat) {
		return nil, kaname.ErrSemanticIdentityUnavailable
	}
	if err := primary.ValidateStagedWriterContract(ctx); err != nil {
		return nil, err
	}
	policy, err := NewGrantPolicyWriters(ctx, seat, bundle)
	if err != nil {
		return nil, err
	}
	p := &userUnblockGen1Preparation{policy: policy}
	if err := primary.master.QueryRow(ctx, `SELECT r.oid,r.rolname::text FROM pg_catalog.pg_roles r
		WHERE r.rolname=session_user AND current_user=session_user`).Scan(&p.runtimeOID, &p.runtimeName); err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	err = pgx.BeginTxFunc(ctx, seat.master, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := lockMetadataAuthority(ctx, tx); err != nil {
			return err
		}
		var trusted bool
		if err := tx.QueryRow(ctx, userUnblockGen1CatalogSQL, p.runtimeOID, nil, true).Scan(&trusted); err != nil {
			return err
		}
		if !trusted {
			return kaname.ErrSemanticIdentityUnavailable
		}
		id := bundle.Identity()
		if err := tx.QueryRow(ctx, `SELECT kaname.authority_user_unblock_closed_ready_v1($1::oid,$2,$3,$4,$5,0,'')`,
			p.runtimeOID, p.runtimeName, id.ModelID, id.CatalogID, id.ProjectorVersion).Scan(&trusted); err != nil {
			return err
		}
		if !trusted {
			return kaname.ErrSemanticIdentityUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, errors.Join(kaname.ErrSemanticIdentityUnavailable, err)
	}
	return p, nil
}

// checkMethod confirms the gateway method against the prepared request on the
// same fenced decision clock. It has no committing write path.
func (p *userUnblockGen1Preparation) checkMethod(ctx context.Context, target domain.UserID, request string) (domain.InviteStatus, error) {
	return p.checkMethodWithScope(ctx, target, request, nil)
}

func (p *userUnblockGen1Preparation) checkMethodWithScope(ctx context.Context, target domain.UserID, request string, held *userUnblockGen1HeldScope) (domain.InviteStatus, error) {
	if p == nil || p.policy == nil || !nativeQuestionToken(string(target)) || request == "" {
		return "", kaname.ErrSourceUnconfirmed
	}
	caller, err := authzguard.RequirePublicPrincipalACR(ctx, "2")
	if err != nil {
		return "", err
	}
	actor := domain.Subject{Type: domain.SubjectType(caller.Type), ID: domain.SubjectID(caller.ID)}
	targetSubject := domain.Subject{Type: domain.SubjectTypeUser, ID: domain.SubjectID(target)}
	questions := newNativePolicyQuestions()
	if err = questions.add(actor, "identity_suspender", "iam_user", string(target)); err != nil {
		return "", err
	}
	conn, err := p.policy.repo.master.Acquire(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Release()

	var plan *policyPlan
	err = pgx.BeginTxFunc(ctx, conn, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var discoverErr error
		plan, discoverErr = p.policy.discoverPolicyPlan(ctx, tx, policyWriteRequest{
			actor: actor, kind: kaname.AuthorityIdentity, global: true, nativeQuestions: questions,
			mutationSubjects: []domain.Subject{targetSubject},
		})
		return discoverErr
	})
	if err != nil {
		return "", err
	}
	population, err := plan.population.json()
	if err != nil {
		return "", err
	}

	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return "", err
	}
	defer func() { _ = policyRollback(ctx, tx) }()
	bundle := p.policy.bundle
	at, err := p.prepare(ctx, tx, population, actor, target, request)
	if err != nil {
		return "", err
	}
	if held != nil {
		if err = p.holdScope(ctx, tx, plan, held); err != nil {
			return "", err
		}
		if held.Scope.Request != request || held.Scope.Target != target || held.Scope.Actor != actor.ID || held.Scope.ActorType != actor.Type {
			return "", kaname.ErrSourceUnconfirmed
		}
	}
	w := &authorityWriteTx{population: plan.population, writeTx: &writeTx{readTx: readTx{tx: tx}},
		fence: authorityFence{mode: kaname.AuthorityFenceGlobal, decisionAt: at.UTC()}}
	if err = p.policy.protectPolicyPlan(ctx, w, plan); err != nil {
		return "", err
	}
	if held != nil && !w.fence.decisionAt.After(held.Cutoff) {
		return "", kaname.ErrSourceUnconfirmed
	}
	planned := &plannedSemanticWriteTx{semanticAuthorityWriteTx: newSemanticAuthorityWriter(w, bundle), actor: actor, nativeDeclared: true}
	allowed, err := planned.SemanticRelationChecker().Check(ctx, subjectPolicyKey(actor), "identity_suspender", "iam_user:"+string(target))
	if err != nil {
		return "", err
	}
	if !allowed {
		return "", iamerr.ErrPermissionDenied
	}

	prepared, err := readUserUnblockGen1Request(ctx, tx, actor, target, request)
	if err != nil {
		return "", err
	}
	if held != nil && (held.Scope.Status != prepared.Status || held.Scope.Home != prepared.Home) {
		return "", kaname.ErrSourceUnconfirmed
	}
	return prepared.Status, ctx.Err()
}

func (p *userUnblockGen1Preparation) prepare(ctx context.Context, tx pgx.Tx, population []byte, actor domain.Subject, target domain.UserID, request string) (time.Time, error) {
	id := p.policy.bundle.Identity()
	var at time.Time
	err := tx.QueryRow(ctx, `SELECT kaname.authority_user_unblock_gen1_prepare_v1($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::oid,$10)`,
		request, actor.Type, actor.ID, target, id.ModelID, id.CatalogID, id.ProjectorVersion,
		population, p.runtimeOID, p.runtimeName).Scan(&at)
	return at.UTC(), err
}

type userUnblockSignedRequest struct {
	Status   domain.InviteStatus
	Home     domain.AccountID
	Metadata []byte
}

const userUnblockGen1ReadbackSQL = `SELECT kaname.authority_user_unblock_gen1_readback_v1($1,$2,$3,$4)`

func readUserUnblockGen1Request(ctx context.Context, tx pgx.Tx, actor domain.Subject, target domain.UserID, request string) (userUnblockSignedRequest, error) {
	return readUserUnblockSignedRequest(ctx, tx, userUnblockGen1ReadbackSQL, actor, target, request)
}

func readUserUnblockSignedRequest(ctx context.Context, tx pgx.Tx, query string, actor domain.Subject, target domain.UserID, request string) (userUnblockSignedRequest, error) {
	var raw json.RawMessage
	if err := tx.QueryRow(ctx, query, request, actor.Type, actor.ID, target).Scan(&raw); err != nil {
		return userUnblockSignedRequest{}, err
	}
	var prepared userUnblockSignedRequest
	if json.Unmarshal(raw, &prepared) != nil || !validUserUnblockMetadata(prepared.Metadata, target, prepared.Home) ||
		(prepared.Status != domain.InviteStatusBlocked && prepared.Status != domain.InviteStatusActive) {
		return userUnblockSignedRequest{}, kaname.ErrSourceUnconfirmed
	}
	return prepared, ctx.Err()
}

func validUserUnblockMetadata(raw []byte, target domain.UserID, home domain.AccountID) bool {
	var metadata iamv1.UnblockUserMetadata
	return proto.Unmarshal(raw, &metadata) == nil && len(metadata.ProtoReflect().GetUnknown()) == 0 &&
		metadata.GetUserId() == string(target) && metadata.GetAccountId() == string(home)
}

const userUnblockGen1CatalogSQL = `
WITH expected(signature,digest,result,args,definer,volatility,exported,language) AS (VALUES
 ('kaname._authority_user_unblock_enrollment_profile_v1(text,text,text,bigint,text)',
  '23c8020929595f34a44eff5d93a9935f78a7b036b531f50f8e839cb272e0610e','boolean',
  ARRAY['p_model','p_catalog','p_projector','p_revision','p_digest'],false,'s',false,'sql'),
 ('kaname.authority_user_unblock_closed_enroll_v1(regrole,regrole,text,text,text,bigint,text)',
  'e334ab7c7e236ff8a7591a734472afba1a92e5aa8d74d0274400876a70eba14b','void',
  ARRAY['p_runtime','p_seat','p_model','p_catalog','p_projector','p_revision','p_digest'],false,'v',false,'plpgsql'),
 ('kaname.authority_user_unblock_closed_ready_v1(oid,text,text,text,text,bigint,text)',
  '4b4ccc006238edca397743099e7fabd925a50e3b24e5b89ff31474e3216ddb70','boolean',
  ARRAY['p_runtime','p_runtime_name','p_model','p_catalog','p_projector','p_revision','p_digest'],true,'s',true,'plpgsql'),
 ('kaname.authority_user_unblock_gen1_prepare_v1(text,text,text,text,text,text,text,jsonb,oid,text)',
  '8be03fe8cf9d2220bd8c330a1c567c9af2e0cf7e8ed43c39012bf88f9845701a','timestamptz',
  ARRAY['p_request','p_actor_type','p_actor','p_target','p_model','p_catalog','p_projector','p_population','p_runtime','p_runtime_name'],
  true,'v',true,'plpgsql'),
 ('kaname.authority_user_unblock_gen1_readback_v1(text,text,text,text)',
  '726c6be8ea2e116b8db5407a3b6a58a0a564dec00f22364f7cff54a944ca028a','jsonb',
  ARRAY['p_request','p_actor_type','p_actor','p_target'],true,'v',true,'plpgsql'),
 ('kaname.authority_user_unblock_gen1_install_v1(regrole,regrole,text,text,text)',
  '139280fc2f8bdf8af2c68aa60012f78cc808a96cd1c1fd54d7dcb30b7441938e','void',
  ARRAY['p_runtime','p_seat','p_model','p_catalog','p_projector'],false,'v',false,'plpgsql')
` + userUnblockGen1CatalogChecks

const userUnblockGen1CatalogChecks = `
), verified AS (
 SELECT p.oid FROM expected e JOIN pg_catalog.pg_proc p ON p.oid=pg_catalog.to_regprocedure(e.signature)
 JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace AND n.nspowner=p.proowner
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang AND l.lanname=e.language
 WHERE n.nspname='kaname' AND p.prokind='f' AND p.prosecdef=e.definer AND p.provolatile::text=e.volatility AND p.proparallel='u'
   AND p.prorettype=pg_catalog.to_regtype(e.result) AND NOT (p.proretset OR p.proisstrict OR p.proleakproof)
   AND p.proargnames IS NOT DISTINCT FROM e.args AND p.proargmodes IS NULL AND p.proallargtypes IS NULL
   AND p.pronargdefaults=0 AND p.provariadic=0 AND p.prosupport=0 AND p.protrftypes IS NULL AND p.probin IS NULL AND p.prosqlbody IS NULL
   AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND encode(sha256(convert_to(p.prosrc,'UTF8')),'hex')=e.digest
   AND NOT EXISTS(SELECT FROM pg_catalog.pg_proc other WHERE other.pronamespace=p.pronamespace AND other.proname=p.proname AND other.oid<>p.oid)
   AND NOT EXISTS(SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
       WHERE a.grantee<>p.proowner AND (NOT e.exported OR a.grantee<>coalesce($2::oid,session_user::regrole::oid)
           OR a.grantor<>p.proowner OR a.privilege_type<>'EXECUTE' OR a.is_grantable))
   AND (NOT $3::boolean OR has_function_privilege(coalesce($2::oid,session_user::regrole::oid),p.oid,'EXECUTE')=e.exported)
   AND NOT has_function_privilege($1::oid,p.oid,'EXECUTE')
)
SELECT current_user=session_user AND (SELECT count(*) FROM verified)=(SELECT count(*) FROM expected)`
