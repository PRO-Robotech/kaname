// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

type bindingAccountCertificateTrace struct {
	probe   func(*pgx.Conn, pgx.TraceQueryStartData)
	probing bool
}

func (tr *bindingAccountCertificateTrace) TraceQueryStart(ctx context.Context, conn *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.Contains(q.SQL, "FROM kaname.authority_binding_stage_sequence_capture_v3(") && !tr.probing {
		tr.probing = true
		defer func() { tr.probing = false }()
		tr.probe(conn, q)
	}
	return ctx
}

func (*bindingAccountCertificateTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func TestBindingAccountCertificateMigration(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL 16")
	}
	stage, previous := historicalMigrationStage(t, "_binding_account_certificate.sql")
	require.EqualValues(t, 20261227065930, stage.version)
	require.EqualValues(t, 20261227065900, previous)
	predecessor := migrationStage{source: stage.source, version: previous}
	r := writerProtocolRig(t, predecessor)
	base := context.WithoutCancel(r.ctx)
	provider := historicalMigrationProvider(t, r, predecessor)
	var pgVersion int
	require.NoError(t, r.admin.QueryRow(r.ctx, "SELECT current_setting('server_version_num')::int").Scan(&pgVersion))
	require.Equal(t, 16, pgVersion/10000)

	const capture = "kaname.authority_binding_stage_sequence_capture_v3(jsonb,text[],jsonb,integer,integer)"
	type captureIdentity struct {
		oid, owner int64
		acl        string
		definer    bool
		executable bool
	}
	readCapture := func(r protocolRig) (captureIdentity, string) {
		t.Helper()
		var identity captureIdentity
		var definition string
		require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT p.oid::bigint,p.proowner::bigint,coalesce(p.proacl::text,''),
			p.prosecdef,has_function_privilege($2::name,p.oid,'EXECUTE'),pg_get_functiondef(p.oid)
			FROM pg_proc p WHERE p.oid=to_regprocedure($1)`, capture, r.role).
			Scan(&identity.oid, &identity.owner, &identity.acl, &identity.definer, &identity.executable, &definition))
		return identity, definition
	}
	oldIdentity, oldDefinition := readCapture(r)
	require.True(t, oldIdentity.definer)
	require.True(t, oldIdentity.executable)
	var newDefinition string

	// Each phase starts with a fresh carrier and recipient, so every verifier
	// sees the same one-coordinate census and emits the same cold insert program.
	for _, phase := range []string{"previous", "up", "down", "re-up"} {
		r := bindingFunctionalRequestRig(t, r, base)
		wantVersion := previous
		switch phase {
		case "up", "re-up":
			up, err := provider.UpByOne(r.ctx)
			require.NoError(t, err)
			require.Equal(t, stage.version, up.Source.Version)
			wantVersion = stage.version
		case "down":
			down, err := provider.Down(r.ctx)
			require.NoError(t, err)
			require.Equal(t, stage.version, down.Source.Version)
		}
		version, err := provider.GetDBVersion(r.ctx)
		require.NoError(t, err)
		require.Equal(t, wantVersion, version, phase)
		identity, definition := readCapture(r)
		require.Equal(t, oldIdentity, identity, phase)
		switch phase {
		case "up":
			require.NotEqual(t, oldDefinition, definition)
			newDefinition = definition
		case "re-up":
			require.Equal(t, newDefinition, definition)
		default:
			require.Equal(t, oldDefinition, definition, phase)
		}

		if !t.Run(phase, func(t *testing.T) {
			r := bindingFunctionalRequestRig(t, r, base)
			user := seedMemberUser(t, r.ctx, r.admin, r.a, "account-cert-"+phase)
			_, err := r.admin.Exec(r.ctx, `UPDATE kaname.users SET email_verified_at=clock_timestamp() WHERE id=$1`, user)
			require.NoError(t, err)
			rule := domain.Rule{Module: "iam", Resources: []string{"account"}, Verbs: []string{"get"}}
			binding := groupLifecycleBinding(t, r, r.a, user, "account_cert_"+strings.ReplaceAll(phase, "-", "_"), rule)
			own := "account:" + r.a
			require.False(t, ledgerHasTuple(t, r.ctx, r.runtime, binding, "user:"+user, "v_get", own))

			captures := 0
			trace := &bindingAccountCertificateTrace{
				probe: func(conn *pgx.Conn, q pgx.TraceQueryStartData) {
					t.Helper()
					captures++
					var input struct {
						Binding     string
						Coordinates []struct {
							Type, ID string
							Desired  []reconcile.DesiredMember
							Commands []reconcile.BindingCommand
						}
					}
					require.NoError(t, json.Unmarshal(q.Args[0].([]byte), &input))
					require.Equal(t, string(binding), input.Binding)
					require.Len(t, input.Coordinates, 1)
					anchor := input.Coordinates[0]
					require.Equal(t, "iam.account", anchor.Type)
					require.Equal(t, r.a, anchor.ID)
					var branches []string
					for _, member := range anchor.Desired {
						require.Equal(t, domain.VerificationActive, member.Status)
						branches = append(branches, member.Derivation)
					}
					require.ElementsMatch(t, []string{"scope_self", "ordinary"}, branches)
					require.Len(t, anchor.Commands, 3)
					// Seven source reads return five rows. The census and bundle
					// add one read and row each. Four certificate obligations and
					// three materialization commands add seven rows.
					limits := verificationCost{rows: q.Args[3].(int), reads: q.Args[4].(int)}
					require.Equal(t, verificationCost{rows: 14, reads: 9}, probeVerificationCost(t, r, conn, q, limits))
				},
			}
			require.NoError(t, bindingStageEngine(t, r, trace).SweepBinding(r.ctx, binding))
			require.Equal(t, 1, captures)

			var members, ledgerRows int
			var active, relations []string
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*),array_agg(rule_fp) FILTER
				(WHERE object_type='iam.account' AND object_id=$2 AND verification_status='ACTIVE')
				FROM kaname.access_binding_target_members WHERE binding_id=$1`, binding, r.a).Scan(&members, &active))
			require.Equal(t, 2, members)
			require.ElementsMatch(t, []string{"scope_self", rule.Fingerprint()}, active)
			require.NoError(t, r.runtime.QueryRow(r.ctx, `SELECT count(*),array_agg(relation) FILTER
				(WHERE member_object_type='iam.account' AND member_object_id=$2 AND fga_user=$3 AND object=$4)
				FROM kaname.access_binding_emitted_tuples WHERE binding_id=$1`, binding, r.a, "user:"+user, own).Scan(&ledgerRows, &relations))
			require.Equal(t, 2, ledgerRows)
			require.ElementsMatch(t, []string{"v_get", "viewer"}, relations)
		}) {
			return
		}
	}
}
