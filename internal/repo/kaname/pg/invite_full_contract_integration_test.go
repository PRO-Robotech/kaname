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
)

// Настоящий public UC получает те же full repository и context, что startup.
// Успех конструктора не заменяет исполнения InviteUser и CreateMembership.
func inviteFullContractFixture(t *testing.T, membership, optional bool) (inviteDecisionFixture, string, domain.Email, string) {
	t.Helper()
	f := newInviteDecisionFixture(t)
	editorOnly, _ := seedInviteEditor(t, f.r, "full-invite-editor-only", "full_invite_editor_only")
	grantInviteAccountAdmin(t, f)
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
				requireInviteGranted(t, f, email, foreign, membership, optional)
				authorityWaitReleased(t, f.r.runtime)
			})
		}
	}
}
