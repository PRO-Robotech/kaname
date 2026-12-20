// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"encoding/json"

	"github.com/jackc/pgx/v5"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamerr "github.com/PRO-Robotech/kaname/internal/errors"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

type deletionObservationKey struct{}

// This is never a public message. The holder's complete generation tuple is
// captured by the same SQL statement as the original count. Missing proof
// and an observed zero are different states.
type deletionEvidence struct {
	Kind             iamerr.HoldKind
	Target           string
	TargetGeneration string
	Holder           *heldBy
	Instance         json.RawMessage
}

func (e deletionEvidence) subject() domain.ResourceRef {
	switch holdShapes[e.Kind].subject {
	case "Account":
		return domain.ResourceRef{Type: "iam.account", ID: e.Target}
	case "User":
		return domain.ResourceRef{Type: "iam.user", ID: e.Target}
	}
	return domain.ResourceRef{}
}

func (e deletionEvidence) holderType() string {
	switch e.Kind {
	case iamerr.HoldAccountsOwned:
		return "iam.account"
	case iamerr.HoldActiveBindings:
		return "iam.accessBinding"
	case iamerr.HoldGroupMembership, iamerr.HoldGroups:
		return "iam.group"
	case iamerr.HoldProjects:
		return "iam.project"
	case iamerr.HoldServiceAccounts:
		return "iam.serviceAccount"
	case iamerr.HoldCustomRoles:
		return "iam.role"
	}
	return ""
}

func (e deletionEvidence) valid() bool {
	if e.Target == "" || e.TargetGeneration == "" || e.subject().Type == "" || e.holderType() == "" {
		return false
	}
	if e.Holder == nil {
		return len(e.Instance) == 0 || string(e.Instance) == "null"
	}
	h := e.Holder
	return h.ID != "" && h.Count > 0 && len(e.Instance) > 0 && string(e.Instance) != "null" &&
		((e.Kind == iamerr.HoldActiveBindings && h.ScopeID != "" && h.ScopeType != "") ||
			(e.Kind != iamerr.HoldActiveBindings && h.ScopeID == "" && h.ScopeType == ""))
}

func (e deletionEvidence) canonical() *rpcstatus.Status {
	return status.Convert(shared.MapRepoErr(holdRefusal(e.Kind, e.Target, e.Holder))).Proto()
}

// The Any contains a protobuf map. Equality of raw byte strings would
// incorrectly depend on the order in which the map was serialized.
func sameDeletionStatus(st, want *rpcstatus.Status) bool {
	if st.GetCode() != int32(codes.FailedPrecondition) || st.GetCode() != want.GetCode() || st.GetMessage() != want.GetMessage() ||
		len(st.GetDetails()) != 1 || len(want.GetDetails()) != 1 {
		return false
	}
	a, b := st.Details[0], want.Details[0]
	var x, y errdetails.ErrorInfo
	return a.GetTypeUrl() == b.GetTypeUrl() && a.UnmarshalTo(&x) == nil && b.UnmarshalTo(&y) == nil && proto.Equal(&x, &y)
}

// Read exactly the hold class already selected by the deletion guard. This
// is the existing first-holder query with two point lookups, no second count.
func (e *deletionEvidence) observe(ctx context.Context, tx pgx.Tx, kind iamerr.HoldKind, subjectID string) (*heldBy, error) {
	*e = deletionEvidence{Kind: kind, Target: subjectID}
	query := `WITH first_holder(id,scope_kind,scope_id,n) AS (` + holdShapes[kind].read + `)
 SELECT coalesce(h.id,''),coalesce(h.scope_kind,''),coalesce(h.scope_id,''),coalesce(h.n,0),
        coalesce(t.generation::text,''),to_jsonb(i)
 FROM (VALUES (1)) one(x)
 LEFT JOIN first_holder h ON true
 LEFT JOIN LATERAL kaname.operation_live_target($2,$1) t ON true
 LEFT JOIN LATERAL kaname.operation_live_target($3,h.id) i ON true`
	var h heldBy
	var gen string
	var instance json.RawMessage
	if err := tx.QueryRow(ctx, query, subjectID, e.subject().Type, e.holderType()).Scan(&h.ID, &h.ScopeType, &h.ScopeID, &h.Count, &gen, &instance); err != nil {
		return nil, err
	}
	e.TargetGeneration = gen
	if h.Count > 0 {
		e.Holder = &h
		e.Instance = instance
	}
	return e.Holder, nil
}

// Save evidence only for the exact refusal that escaped the write attempt.
// Failure to save it suppresses details. It cannot change the worker outcome.
// The independent terminal CAS must subsequently confirm the same status.
func (r *OperationRepo) ObserveDeletion(ctx context.Context, id string, work func(context.Context) (*anypb.Any, error)) (*anypb.Any, error) {
	var observed deletionEvidence
	result, err := work(context.WithValue(ctx, deletionObservationKey{}, &observed))
	if err == nil || result != nil || !observed.valid() || !sameDeletionStatus(status.Convert(err).Proto(), observed.canonical()) {
		return result, err
	}
	target := observed.subject()
	const remember = `UPDATE ONLY kaname.operation_admissions a SET deletion_hold=$1
 FROM ONLY kaname.operations o WHERE o.id=$2 AND a.operation_id=o.id AND NOT o.done
 AND a.target_type=$3 AND a.target_id=$4 AND a.target_generation=$5::uuid
 AND a.deletion_hold IS NULL AND a.principal_type='user' AND NOT a.proposed AND NOT a.mirror`
	_, _ = r.pool.Exec(ctx, remember, observed, id, target.Type, target.ID, observed.TargetGeneration)
	return result, err
}

// The one recorded holder must still be a blocker of this same subject.
// These predicates are point reads, including for direct and multi-subject
// grants. Never search for an alternative holder on a repeated Get.
func (e deletionEvidence) relation() string {
	switch e.Kind {
	case iamerr.HoldAccountsOwned:
		return "EXISTS (SELECT 1 FROM ONLY kaname.accounts WHERE id=@holder AND owner_user_id=@target)"
	case iamerr.HoldActiveBindings:
		return `EXISTS (SELECT 1 FROM ONLY kaname.access_bindings b
   WHERE b.id=@holder AND b.revoked_at IS NULL AND b.resource_type=@scope AND b.resource_id=@scope_id
     AND ((b.subject_type='user' AND b.subject_id=@target) OR EXISTS (
       SELECT 1 FROM ONLY kaname.access_binding_subjects s WHERE s.binding_id=b.id
       AND s.subject_type='user' AND s.subject_id=@target)))`
	case iamerr.HoldGroupMembership:
		return "EXISTS (SELECT 1 FROM ONLY kaname.group_members WHERE group_id=@holder AND member_type='user' AND member_id=@target)"
	case iamerr.HoldProjects, iamerr.HoldServiceAccounts, iamerr.HoldGroups, iamerr.HoldCustomRoles:
		// The account comes from live_target on the recorded generation.
		return "child.account_id=@target"
	}
	return "false"
}

// A person's direct memberships, direct grants and owned accounts convey
// only the fact of their own relation. They grant no read of other subjects
// or of the group itself. The account route additionally requires the real
// resource Get on both the account and its child. A single visible child
// cannot establish authority to see a count of unrelated children.
func (r *operationOwnerReads) mayNameHold(ctx context.Context, e deletionEvidence, person string) bool {
	ref := e.subject()
	if ref.Type == "iam.user" {
		return ref.ID == person
	}
	if r.read == nil {
		return false
	}
	c := context.WithValue(ctx, operationPrimaryRead{}, true)
	obj, err := r.read(c, ref)
	account, ok := obj.(*iamv1.Account)
	if err != nil || !ok || account.GetId() != ref.ID {
		return false
	}
	if e.Holder == nil {
		return account.GetOwnerUserId() == person
	}
	if e.Holder.Count != 1 {
		return false
	}
	child := domain.ResourceRef{Type: e.holderType(), ID: e.Holder.ID}
	visible, err := r.read(c, child)
	if err != nil {
		return false
	}
	var id string
	switch row := visible.(type) {
	case *iamv1.Project:
		if child.Type == "iam.project" {
			id = row.GetId()
		}
	case *iamv1.ServiceAccount:
		if child.Type == "iam.serviceAccount" {
			id = row.GetId()
		}
	case *iamv1.Group:
		if child.Type == "iam.group" {
			id = row.GetId()
		}
	case *iamv1.Role:
		if child.Type == "iam.role" {
			id = row.GetId()
		}
	}
	return id == child.ID
}

// ConfirmedDeletionRefusal is the only detailed error available to the
// public read adapter. Old or inconsistent details are never forwarded.
func (r *operationOwnerReads) ConfirmedDeletionRefusal(ctx context.Context, id string, owner operations.Owner) *rpcstatus.Status {
	principal, err := authzguard.RequirePublicPrincipalACR(ctx, "1")
	if err != nil || principal.Type != "user" || principal.ID != owner.PrincipalID {
		return nil
	}
	args, err := r.owner(ctx, id, owner)
	if err != nil {
		return nil
	}
	const failedDelete = liveResultSQL + `
 AND o.done AND o.error_code=9 AND o.response_type IS NULL AND o.response_data IS NULL
 AND NOT a.proposed AND a.deletion_hold IS NOT NULL AND o.error_details IS NOT NULL
 AND ((a.target_type='iam.user' AND a.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.DeleteUserMetadata')
   OR (a.target_type='iam.account' AND a.metadata_type='type.googleapis.com/kaname.cloud.iam.v1.DeleteAccountMetadata'))`
	var e deletionEvidence
	var ref domain.ResourceRef
	var generation string
	var m anypb.Any
	const locate = `SELECT a.deletion_hold,a.target_type,a.target_id,a.target_generation::text,o.metadata_type,o.metadata_data` + failedDelete
	err = r.pool.QueryRow(ctx, locate, args).Scan(&e, &ref.Type, &ref.ID, &generation, &m.TypeUrl, &m.Value)
	if err != nil || !e.valid() || e.subject() != ref || generation != e.TargetGeneration {
		return nil
	}
	cmd, ok := shared.OperationCommandAtAdmission(ctx, &m)
	if !ok || cmd.Object != ref || !r.mayNameHold(ctx, e, principal.ID) {
		return nil
	}
	want := e.canonical()
	args["target"] = ref.ID
	args["target_type"] = ref.Type
	args["generation"] = generation
	args["observation"] = e
	args["data"] = m.Value
	args["message"] = want.Message
	verify := `SELECT o.error_details` + failedDelete + `
 AND a.target_type=@target_type AND a.target_id=@target AND a.target_generation=@generation::uuid
 AND a.deletion_hold=@observation::jsonb AND o.metadata_data=@data AND o.error_message=@message`
	if h := e.Holder; h != nil {
		args["holder"] = h.ID
		args["holder_type"] = e.holderType()
		args["instance"] = e.Instance
		if e.Kind == iamerr.HoldActiveBindings {
			args["scope"] = h.ScopeType
			args["scope_id"] = h.ScopeID
		}
		verify += ` AND EXISTS (SELECT 1 FROM kaname.operation_live_target(@holder_type,@holder) child
    WHERE to_jsonb(child)=@instance::jsonb AND ` + e.relation() + `)`
	} else {
		// For a recorded zero, look only for a counterexample. A later
		// disappearance of a named holder is never reclassified as a zero.
		verify += " AND NOT EXISTS (" + holdPresence[e.Kind] + ")"
		if ref.Type == "iam.account" {
			verify += " AND EXISTS (SELECT FROM ONLY kaname.accounts WHERE id=@target AND owner_user_id=@person)"
		}
	}
	var stored []byte
	var st rpcstatus.Status
	err = r.pool.QueryRow(ctx, verify, args).Scan(&stored)
	if err != nil || proto.Unmarshal(stored, &st) != nil || !sameDeletionStatus(&st, want) {
		return nil
	}
	return want
}

// Existence only. The first-holder count is not recomputed on a poll.
var holdPresence = map[iamerr.HoldKind]string{
	iamerr.HoldAccountsOwned: "SELECT 1 FROM ONLY kaname.accounts WHERE owner_user_id=@target",
	iamerr.HoldActiveBindings: `SELECT 1 FROM ONLY kaname.access_bindings b WHERE b.revoked_at IS NULL AND b.subject_type='user' AND b.subject_id=@target
 UNION ALL SELECT 1 FROM ONLY kaname.access_binding_subjects s JOIN ONLY kaname.access_bindings b ON b.id=s.binding_id
 WHERE b.revoked_at IS NULL AND s.subject_type='user' AND s.subject_id=@target`,
	iamerr.HoldGroupMembership: "SELECT 1 FROM ONLY kaname.group_members WHERE member_type='user' AND member_id=@target",
	iamerr.HoldProjects:        "SELECT 1 FROM ONLY kaname.projects WHERE account_id=@target",
	iamerr.HoldServiceAccounts: "SELECT 1 FROM ONLY kaname.service_accounts WHERE account_id=@target",
	iamerr.HoldGroups:          "SELECT 1 FROM ONLY kaname.groups WHERE account_id=@target",
	iamerr.HoldCustomRoles:     "SELECT 1 FROM ONLY kaname.roles WHERE account_id=@target",
}
