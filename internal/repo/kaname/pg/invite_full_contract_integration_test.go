// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package pg_test

import (
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	userapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/user"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/outboxtypes"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
)

// Настоящий public UC получает те же full repository и context, что startup.
// Успех конструктора не заменяет исполнения InviteUser и CreateMembership.
func inviteFullContractFixture(t *testing.T, membership, optional bool, beforeActivation ...func(inviteDecisionFixture)) (inviteDecisionFixture, string, domain.Email, string) {
	t.Helper()
	f := newInviteDecisionFixture(t)
	editorOnly, _ := seedInviteEditor(t, f.r, "full-invite-editor-only", "full_invite_editor_only")
	grantInviteAccountAdmin(t, f)
	for _, prepare := range beforeActivation {
		prepare(f)
	}
	email := domain.Email("full-invite-" + ids.NewID("tst") + "@example.invalid")
	var foreign string
	if membership {
		foreign = seedMemberUser(t, f.r.ctx, f.r.admin, f.r.b, "full-invite-foreign")
		require.NoError(t, f.r.admin.QueryRow(f.r.ctx, `SELECT email FROM kaname.users WHERE id=$1`, foreign).Scan(&email))
	}
	var capability domain.RoleID
	if optional {
		capability = inviteCoverageHolder(t, f)
		// Coverage — часть Given до полного cutover. Прежнему promoter нужен
		// активный контракт первого поколения; Invite здесь ещё не исполняется.
		require.NoError(t, lifecycleOwner(f.r).ActivateAuthorityBundle(f.r.ctx, f.r.bundle))
		invitePromoteCoverage(t, f, capability)
		var carriers int
		require.NoError(t, f.r.runtime.QueryRow(f.r.ctx, `SELECT count(*) FROM kaname.access_bindings
 WHERE role_id=$1 AND subject_type='user' AND subject_id=$2
 AND resource_type='project' AND resource_id=$3 AND status='ACTIVE'
 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp())
 AND grant_capability_version=1`, string(capability), f.actor, string(f.project)).Scan(&carriers))
		require.Equal(t, 1, carriers, "Дано: живой coverage carrier подготовлен до FULL activation")
		// Подготовка coverage завершена: закрываем активный контракт перед FULL staging.
		require.NoError(t, lifecycleOwner(f.r).CloseAuthorityBundle(f.r.ctx))
	}
	full, contract := fullContractActivate(t, f.r)
	f.r.repo = full
	f.r.ctx = contract.Context(f.r.ctx)
	var version, writerVersion, requiredContract, stagedContract int
	var phase, enforcement string
	require.NoError(t, f.r.admin.QueryRow(f.r.ctx, `SELECT a.protocol_version,p.protocol_version,a.phase,p.enforcement,c.required_contract,c.staged_contract FROM kaname.authority_semantic_identity a JOIN kaname.authority_writer_protocol p USING(singleton) JOIN kaname.authority_writer_contract c USING(singleton) WHERE a.singleton`).Scan(&version, &writerVersion, &phase, &enforcement, &requiredContract, &stagedContract))
	// Полный контракт меняет поколение writer, сохраняя версию протокола.
	require.Equal(t, 1, version)
	require.Equal(t, 1, writerVersion)
	require.Equal(t, 2, requiredContract)
	require.Equal(t, 2, stagedContract)
	require.Equal(t, "active", phase)
	require.Equal(t, "strict", enforcement)
	var err error
	f.runner, err = kanamepg.NewInviteDecisionRunner(f.r.ctx, full, f.r.bundle)
	require.NoError(t, err)
	resources, err := kanamepg.NewResourceObjectParticipant(f.r.ctx, full, f.r.bundle)
	require.NoError(t, err)
	objects, err := resources.NewObjectReconciler(slog.Default())
	require.NoError(t, err)
	require.NoError(t, objects.WithStagedBindingReconciler(withdrawalParticipant(t, f.r, nil)))
	native := delegationNativeDoor{r: f.r}
	f.uc = userapp.NewInviteUserUseCase(full, f.ops, native).WithInviteDecisions(f.runner).WithInviteTTL(time.Hour).WithInviteMailRateLimit(outboxtypes.InviteMailRateLimit{MaxPerWindow: 5, Window: time.Hour}, nil).WithObjectReconciler(objects)
	return f, editorOnly, email, foreign
}

func TestInviteDecisionFullContractPublicDoors(t *testing.T) {
	for _, membership := range []bool{false, true} {
		for _, optional := range []bool{false, true} {
			t.Run(fmt.Sprintf("membership_%v_optional_%v", membership, optional), func(t *testing.T) {
				f, editor, email, foreign := inviteFullContractFixture(t, membership, optional)
				editorOnly := f
				editorOnly.actor = editor
				requireInviteGrantDenied(t, editorOnly, email, membership, optional)
				setSuspensionFixture(t, f.r, f.r.a, true, 0)
				requireInviteGrantDenied(t, f, email, membership, optional)
				setSuspensionFixture(t, f.r, f.r.a, false, 1)
				requireInviteGranted(t, f, email, foreign, membership, optional)
				authorityWaitReleased(t, f.r.runtime)
			})
		}
	}
}

func TestInviteDecisionFullDuplicateProjectGrantCannotRenewPendingInvite(t *testing.T) {
	var otherRole domain.RoleID
	f, editor, email, _ := inviteFullContractFixture(t, false, true, func(f inviteDecisionFixture) {
		holder := groupLifecycleBinding(t, f.r, f.r.a, bindingPublicOwner(t, f.r), "invite_other_target",
			domain.Rule{Module: "iam", Resources: []string{"project"}, Verbs: []string{"get"}})
		otherRole = bindingRow(t, f.r, holder).RoleID
	})
	require.NotEqual(t, f.role, otherRole)
	otherEmail := domain.Email("full-invite-other-" + ids.NewID("tst") + "@example.invalid")
	otherGrant := f
	otherGrant.role = otherRole
	requireInviteGranted(t, f, email, "", false, true)
	requireInviteGranted(t, otherGrant, otherEmail, "", false, true)

	var recipient string
	require.NoError(t, f.r.admin.QueryRow(f.r.ctx, `SELECT id FROM kaname.users
 WHERE lower(email)=lower($1) AND invite_status='PENDING' AND invite_expires_at IS NOT NULL`, string(email)).Scan(&recipient))
	before := inviteAllArtifacts(t, f.r)
	f.uc.WithInviteTTL(2 * time.Hour)

	op := f.execute(t, email, false, true)
	done := awaitDelegatedOperation(t, f.r.ctx, f.ops, op.ID)
	require.NotNil(t, done.Error)
	require.EqualValues(t, codes.AlreadyExists, done.Error.Code, done.Error.Message)
	require.Equal(t, fmt.Sprintf("these permissions are already granted to %s on project:%s", recipient, f.project), done.Error.Message)
	require.Equal(t, before, inviteAllArtifacts(t, f.r), "reporting a duplicate must not renew or write anything")

	requireInviteGrantDenied(t, f, otherEmail, false, true)
	unauthorized := f
	unauthorized.actor = editor
	deniedOp := unauthorized.execute(t, email, false, true)
	denied := awaitDelegatedOperation(t, f.r.ctx, f.ops, deniedOp.ID)
	deniedOp = unauthorized.execute(t, otherEmail, false, true)
	deniedWithoutDuplicate := awaitDelegatedOperation(t, f.r.ctx, f.ops, deniedOp.ID)
	require.NotNil(t, denied.Error)
	require.EqualValues(t, codes.PermissionDenied, denied.Error.Code)
	require.Equal(t, "permission denied", denied.Error.Message)
	require.True(t, proto.Equal(denied.Error, deniedWithoutDuplicate.Error), "same refusal with or without a duplicate")
	require.Equal(t, before, inviteAllArtifacts(t, f.r))
}
