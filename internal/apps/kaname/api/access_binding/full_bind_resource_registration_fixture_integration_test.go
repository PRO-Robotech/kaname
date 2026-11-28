// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package access_binding_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/service"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// Только установка изолированного Given до Prepare/Activate. Полномочие получает
// SA владельца probemod, никогда исследуемые usrD/usrE, их роли либо выдачи.
// Используется штатный installation plan, не SQL tuple/grant и не allowing checker.
func fbInstallResourceRegistrationWriter(t *testing.T, ctx context.Context, owner *kanamepg.Repository, pool *pgxpool.Pool, account domain.AccountID, existingVPCMirrors bool, disabled ...domain.DisabledRegistrationModule) moduleidentity.Roster {
	t.Helper()
	declared := []string{"modules/kacho-probemod=module-writer"}
	if existingVPCMirrors {
		declared = append(declared, "modules/kacho-vpc=module-writer")
	}
	roster, err := moduleidentity.Parse(declared)
	require.NoError(t, err)
	writer, err := owner.Writer(ctx)
	require.NoError(t, err)
	defer writer.Rollback(ctx)
	_, err = writer.ServiceAccountsW().Insert(ctx, domain.ServiceAccount{
		ID:        domain.ServiceAccountID(authzguard.ServiceAccountIDForService("probemod")),
		AccountID: account, Name: "kacho-probemod", Description: "full-bind fixture resource producer",
	})
	require.NoError(t, err)
	require.NoError(t, writer.Commit(ctx))
	plan := seed.RegistrationWriterPlan{
		Assignments: []domain.RegistrationAccountWriter{{AssignmentID: "fb-probemod-resource-producer", AccountID: string(account), Module: "probemod"}},
	}
	if existingVPCMirrors {
		// newSCWorld создал два vpc.network mirror в accA. Сценарий их не
		// регистрирует: объявляем штатное first-switch исключение без права SA.
		plan.Disabled = []domain.DisabledRegistrationModule{{AccountID: string(account), Module: "vpc", Reason: "existing newSCWorld vpc.network fixtures are not registration producers in this full-bind scenario"}}
	}
	// Дополнительные исключения задаёт конкретный Given по известным парам,
	// а не обход всех найденных модулей. Неописанная регистрация по-прежнему
	// останавливает штатный preflight; human actors никаких прав не получают.
	plan.Disabled = append(plan.Disabled, disabled...)
	require.NoError(t, seed.ApplyRegistrationAccountWriters(ctx, kanamepg.NewRegistrationAccountWriterStore(pool), roster, plan))
	return roster
}

// Первая регистрация проверяет Grant для наследуемых эффектов по проекту,
// аккаунту и кластеру. Проект FB09 создан напрямую, поэтому проводим его
// структурные связи штатным outbox. Выдачу system_admin получает только
// сервисная учётка, удостоверенная сертификатом probemod.
func fbSeedFirstRegistrationAuthority(t *testing.T, ctx context.Context, owner *pgxpool.Pool, project domain.Project, grantedBy domain.UserID) {
	t.Helper()
	facts := project.StructuralFacts()
	require.Len(t, facts, 2, "FB09: проект связан с аккаунтом и кластером")
	tuples := make([]service.RelationTuple, 0, len(facts)+1)
	for _, fact := range facts {
		tuples = append(tuples, service.RelationTuple{User: fact.User, Relation: fact.Relation, Object: fact.Object})
	}
	fbSeedRegistrationProducerGrant(t, ctx, owner, grantedBy, tuples)

	for _, fact := range facts {
		var canonical bool
		require.NoError(t, owner.QueryRow(ctx, `
			SELECT count(*) = 1 AND bool_and(subject = $3 AND condition_name = '' AND condition_params = '{}'::jsonb)
			FROM ONLY kaname.relation_fact WHERE object_type = 'project' AND object_id = $1 AND relation = $2`,
			string(project.ID), fact.Relation, fact.User).Scan(&canonical))
		require.Truef(t, canonical, "FB09: канонический факт %s#%s@%s", fact.Object, fact.Relation, fact.User)
	}
}

// Для доказательства Grant нужны запись о выдаче и соответствующий системный факт.
func fbSeedRegistrationProducerGrant(t *testing.T, ctx context.Context, owner *pgxpool.Pool, grantedBy domain.UserID, tuples []service.RelationTuple) {
	t.Helper()
	subject := domain.SubjectID(authzguard.ServiceAccountIDForService("probemod"))
	tx, err := owner.Begin(ctx)
	require.NoError(t, err)
	defer tx.Rollback(ctx)
	_, created, err := kanamepg.NewClusterAdminGrantWriter(owner).Grant(ctx, tx, domain.GrantSubjectTypeServiceAccount, subject, string(grantedBy))
	require.NoError(t, err)
	require.True(t, created)
	tuples = append(tuples, service.RelationTuple{
		User:     domain.FGASubjectRef(string(domain.SubjectTypeServiceAccount), string(subject)),
		Relation: "system_admin",
		Object:   "cluster:" + domain.ClusterSingletonID,
	})
	require.NoError(t, kanamepg.NewFGAOutboxEmitter().EmitWriteTx(ctx, tx, tuples))
	require.NoError(t, tx.Commit(ctx))
}

func fbOpenAuthorityLogin(t *testing.T, ctx context.Context, owner *pgxpool.Pool, pairedRuntime string) *pgxpool.Pool {
	t.Helper()
	prefix := "full_bind_runtime_"
	if pairedRuntime != "" {
		prefix = "full_bind_registration_"
	}
	login := prefix + strings.ReplaceAll(ids.NewID("rol"), "-", "_")
	quoted := pgx.Identifier{login}.Sanitize()
	password := ids.NewID("pwd")
	_, err := owner.Exec(ctx, "CREATE ROLE "+quoted+" LOGIN PASSWORD '"+strings.ReplaceAll(password, "'", "''")+"' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT")
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = owner.Exec(ctx, "DROP OWNED BY "+quoted)
		_, _ = owner.Exec(ctx, "DROP ROLE "+quoted)
	})
	if pairedRuntime == "" {
		_, err = owner.Exec(ctx, `SELECT kaname.authority_protocol_grant_runtime($1::regrole)`, login)
	} else {
		_, err = owner.Exec(ctx, `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`, pairedRuntime, login)
	}
	require.NoError(t, err)

	cfg := owner.Config()
	cfg.ConnConfig.User, cfg.ConnConfig.Password = login, password
	cfg.AfterConnect = nil
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	var current, session string
	require.NoError(t, pool.QueryRow(ctx, `SELECT current_user,session_user`).Scan(&current, &session))
	require.Equal(t, login, current)
	require.Equal(t, login, session)
	return pool
}

// Обособленный SQL LOGIN получает конечный набор прав и собственный
// контракт на тот же bundle.
func fbRegistrationRoleWriters(t *testing.T, ctx context.Context, owner, runtime *pgxpool.Pool, shared *kanamepg.Repository, bundle *granteffect.Bundle) *kanamepg.RolePolicyWriters {
	t.Helper()
	enrolledPool := fbOpenAuthorityLogin(t, ctx, owner, runtime.Config().ConnConfig.User)
	var writable bool
	require.NoError(t, enrolledPool.QueryRow(ctx, `SELECT
		has_column_privilege(session_user,'kaname.resource_mirror','access_labels','INSERT')
		OR has_table_privilege(session_user,'kaname.object_project_binding','INSERT')`).Scan(&writable))
	require.False(t, writable)
	enrolled := kanamepg.New(enrolledPool, nil)
	contract, err := kanamepg.NewFullWriterContract(ctx, enrolled, bundle)
	require.NoError(t, err)
	enrolled, err = enrolled.WithFullWriterContract(contract)
	require.NoError(t, err)
	role, err := kanamepg.NewRolePolicyWriters(ctx, shared, enrolled, bundle)
	require.NoError(t, err)
	return role
}

func fbInstallFirstRegistration(t *testing.T, ctx context.Context, owner, runtime *pgxpool.Pool, shared *kanamepg.Repository, bundle *granteffect.Bundle, runner *kanamepg.ResourceDecisionRunner) *kanamepg.ResourceDecisionRunner {
	t.Helper()
	role := fbRegistrationRoleWriters(t, ctx, owner, runtime, shared, bundle)
	installed, err := runner.WithInstalledFirstRegistration(ctx, role)
	require.NoError(t, err)
	require.True(t, installed.CanRegisterInitialAccessLabels())
	return installed
}

// UC и prepared runner получают один gate с настоящим native checker/runtime
// repo/bundle. Только контекст вызова producer несёт declared module identity;
// контексты human actor/recipient и все их regression oracles остаются прежними.
func fbFullResourceRegistration(t *testing.T, ctx context.Context, repo *kanamepg.Repository, bundle *granteffect.Bundle, checker authzguard.RelationChecker, roster moduleidentity.Roster) (*kanamepg.ResourceDecisionRunner, *authzguard.RelationWriteGate, context.Context) {
	t.Helper()
	gate := authzguard.NewRelationWriteGate(checker).WithModuleRoster(roster)
	runner, err := kanamepg.NewResourceDecisionRunner(ctx, repo, bundle, gate)
	require.NoError(t, err)
	registrationContext := grpcsrv.WithCertIdentityIn(ctx, grpcsrv.NewTrustDomain("kaname.test"), "spiffe://kaname.test/ns/modules/sa/kacho-probemod", true)
	return runner, gate, registrationContext
}

// Lifecycle выполняет настоящий переход на FULL2 до создания writer factories.
// Обычный runtime LOGIN не становится owner: owner только Stage/Activate;
// tagged copy, связанная с тем же runtime pool/bundle, передаётся всем consumers.
func fbActivateFullResourceWriter(t *testing.T, ctx context.Context, owner, runtime *kanamepg.Repository, bundle *granteffect.Bundle) *kanamepg.Repository {
	t.Helper()
	require.NoError(t, owner.StageFullAuthorityBundle(ctx, bundle))
	require.NoError(t, owner.ActivateFullAuthorityBundle(ctx, bundle))
	contract, err := kanamepg.NewFullWriterContract(ctx, runtime, bundle)
	require.NoError(t, err)
	full, err := runtime.WithFullWriterContract(contract)
	require.NoError(t, err)
	return full
}
