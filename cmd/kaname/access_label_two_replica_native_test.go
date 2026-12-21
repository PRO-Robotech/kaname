// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

// Два процесса Kaname используют одну опубликованную модель полномочий FULL.
// Владелец миграций задаёт тестовые определения меток и исходный допуск apply.
// Записи меток и все решения проверяются через штатный TLS API.
func TestAccessLabelsTwoNativeReplicas(t *testing.T) {
	testAccessLabelsTwoNativeReplicas(t, 1)
}

func TestAccessLabelsTwoNativeReplicasLarge(t *testing.T) {
	testAccessLabelsTwoNativeReplicas(t, domain.MaxSubjectsPerBinding)
}

func testAccessLabelsTwoNativeReplicas(t *testing.T, subjectCount int) {
	t.Helper()
	if os.Getenv("KANAME_ACCESS_LABEL_REPLICA_ACCEPTANCE") != "1" {
		t.Skip("NOT_EXECUTED: requires an explicitly leased native access-label acceptance job and KANAME_RID_* frozen artifacts")
	}
	given := &nativeAccessLabelGiven{subjectCount: subjectCount}
	f := newInstallationNativeWorldConfigured(t, 7200, "", false, false, nativeWorldOptions{boundedPostgres: true, accessLabelGiven: given})
	ctx, pool := f.given.ctx, f.given.pool
	readerBearer := given.readerBearer(t, f)
	subjects := make([]map[string]string, 0, subjectCount)
	for _, id := range given.subjects {
		subjects = append(subjects, map[string]string{"type": "SUBJECT_TYPE_USER", "id": id})
	}
	stop, cancel := context.WithTimeout(ctx, 20*time.Second)
	require.NoError(t, f.session.Stop(stop))
	cancel()
	// Исходный процесс уже выпустил удостоверение читателя. Готовим FULL
	// и публикуем модель до старта обеих реплик.
	before, headBefore := nativeAccessLabelMigrationRows(t, f)
	nativeAccessLabelBootstrap(t, f, given.authority, "account")
	enableNativeAccessLabelPreflightTracking(t, ctx, pool)
	authority := given.authority
	replicas := []*nativeAccessLabelReplica{
		startNativeAccessLabelReplica(t, f, "writer-a", installruntime.DefaultNativePorts(), authority.runtime, authority.executor),
		startNativeAccessLabelReplica(t, f, "reader-b", installruntime.SecondNativePorts(), authority.runtime, authority.executor),
	}
	require.NotEqual(t, replicas[0].pid, replicas[1].pid)
	for _, replica := range replicas {
		authority.requireProcessLogins(t, f, replica.name)
	}
	// Начальная запись меток начинается после штатного пересчёта проекций.
	ridAwaitRoleProjectionsAt(t, ctx, replicas[0].process, "account-labels-replica-a")
	ridAwaitRoleProjectionsAt(t, ctx, replicas[1].process, "account-labels-replica-b")
	awaitNativeAccessLabelBackfill(t, ctx, replicas)
	f.renewOperator(t, ctx)
	continuing := func() {
		for _, r := range replicas {
			r.assertContinuing(t)
		}
	}
	continuing()
	a, b := replicas[0].wire, replicas[1].wire
	root := f.tenantID
	mutation := func(writer, observer *installruntime.Wire, stage, method, path string, body any) installruntime.Operation {
		t.Helper()
		bearer := f.operator.Bearer()
		var raw json.RawMessage
		code, e := writer.JSON(ctx, method, path, bearer, body, &raw)
		if code != 0 && code != http.StatusOK {
			var failure struct {
				Code *int `json:"code"`
			}
			if json.Unmarshal(raw, &failure) == nil && failure.Code != nil {
				t.Fatalf("этап %s: HTTP %d, код gRPC %d", stage, code, *failure.Code)
			}
			t.Fatalf("этап %s: HTTP %d", stage, code)
		}
		require.NoError(t, e, "этап %s", stage)
		require.Equal(t, http.StatusOK, code, "этап %s", stage)
		var op installruntime.Operation
		require.NoError(t, json.Unmarshal(raw, &op), "этап %s", stage)
		require.NotEmpty(t, op.ID, "этап %s", stage)
		op, e = observer.AwaitOperation(ctx, bearer, installruntime.Operation{ID: op.ID})
		if e != nil && op.Error != nil {
			recordNativeAccessLabelMutationFailure(t, f, stage, op.ID)
		}
		require.NoError(t, e, "этап %s", stage)
		require.True(t, op.Done)
		require.Nil(t, op.Error)
		continuing()
		return op
	}
	mutation(a, b, "initial-labels", http.MethodPatch, "/iam/v1/accounts/"+url.PathEscape(root), map[string]any{
		"accountId": root, "accessLabels": map[string]string{"team": "before", "keep": "yes"}, "updateMask": "accessLabels",
	})
	makeBinding := func(writer, observer *installruntime.Wire, name, key, value string) string {
		t.Helper()
		op := mutation(writer, observer, "create-selector-role", http.MethodPost, "/iam/v1/roles", map[string]any{
			"name": name, "definitionTier": map[string]string{"tierType": "iam.account", "tierId": root},
			"rules": []any{map[string]any{"module": "iam", "resources": []string{"account"}, "verbs": []string{"get"}, "matchAccessLabels": map[string]string{key: value}}},
		})
		var role struct {
			ID string `json:"roleId"`
		}
		require.NoError(t, json.Unmarshal(f.ridOperatorPrimary(t, op).Metadata, &role))
		require.NotEmpty(t, role.ID)
		op = mutation(writer, observer, "create-selector-binding", http.MethodPost, "/iam/v1/accessBindings", map[string]any{
			"subjects": subjects,
			"roleId":   role.ID, "scopeType": "iam.account", "scopeId": root,
			"target": map[string]any{"resources": map[string]any{"resources": []any{map[string]string{"type": "iam.account", "id": root}}}},
		})
		var binding struct {
			ID string `json:"accessBindingId"`
		}
		require.NoError(t, json.Unmarshal(f.ridOperatorPrimary(t, op).Metadata, &binding))
		require.NotEmpty(t, binding.ID)
		return binding.ID
	}
	users := make([]string, 0, len(subjects))
	for _, subject := range subjects {
		users = append(users, "user:"+subject["id"])
	}
	losing := makeBinding(a, b, "replica_old_reader", "team", "before")
	awaitNativeAccessLabelBaseline(t, ctx, pool, "first", []string{losing}, root, users)
	keeping := makeBinding(b, a, "replica_keep_reader", "keep", "yes")
	require.NotEqual(t, losing, keeping)
	// До первого чтения на втором экземпляре проверяем обе материализованные
	// привязки и обоих держателей выдачи.
	members, holders := awaitNativeAccessLabelBaseline(t, ctx, pool, "both", []string{losing, keeping}, root, users)
	sequence := runAccessLabelTwoReplicaSequence(t, ctx, a, b, f.given.pool, f.operator.Bearer(), readerBearer, root, string(given.reader.user), losing, keeping, subjectCount,
		continuing, func(stage, operationID string) { recordNativeAccessLabelMutationFailure(t, f, stage, operationID) })
	sequence.Baseline.ActiveMembers, sequence.Baseline.LedgerHolders = members, holders
	after, headAfter := nativeAccessLabelMigrationRows(t, f)
	require.Equal(t, headBefore, headAfter)
	require.Equal(t, before, after, "no migration ledger write during setup/bootstrap/observations")
	observations := nativeAccessLabelObservations{
		SchemaVersion: 4, Scenario: "access-label-two-replicas", BinarySHA256: f.session.BinarySHA256,
		MigratorSHA256:      nativeAccessLabelDigest(t, os.Getenv("KANAME_RID_MIGRATOR")),
		MigrationHeadBefore: headBefore, MigrationHeadAfter: headAfter, MigrationRowsUnchanged: true,
		nativeAccessLabelSequenceObservation: sequence,
	}
	for _, r := range replicas {
		observations.Replicas = append(observations.Replicas, r.observation(t))
	}
	raw, err := json.MarshalIndent(observations, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(f.session.Root, "access-label-two-replica-observations.json"), append(raw, '\n'), 0600))
	// Process.Stop записывает состояние завершения через t.Cleanup. Проверяющий
	// скрипт принимает наблюдение только после успешной уборки.
}

// Стартовый RunOnce выполняется после обеих проекций ролей. Второй процесс
// может пропустить его под замком первого. В обоих журналах берём именно
// первый исход, пока периодический следующий проход ещё не нужен.
func awaitNativeAccessLabelBackfill(t *testing.T, ctx context.Context, replicas []*nativeAccessLabelReplica) {
	t.Helper()
	ready, cancel := context.WithTimeout(ctx, defaultBindingConvergeInterval)
	defer cancel()
	executed := 0
	for _, replica := range replicas {
		stream, err := os.Open(replica.process.StdoutPath)
		require.NoError(t, err)
		var offset int64
		type backfillRecord struct {
			Component  string `json:"component"`
			Message    string `json:"msg"`
			Examined   int    `json:"bindings_examined"`
			Reconciled int    `json:"bindings_reconciled"`
			Failed     int    `json:"bindings_failed"`
		}
		var terminal backfillRecord
		state := "pending"
		err = replica.process.AwaitReady(ready, func(context.Context) error {
			if _, err := stream.Seek(offset, io.SeekStart); err != nil {
				return err
			}
			reader := bufio.NewReader(stream)
			for {
				line, err := reader.ReadBytes('\n')
				if err != nil {
					return err // Неполная последняя строка будет прочитана целиком.
				}
				offset += int64(len(line))
				var record backfillRecord
				if json.Unmarshal(line, &record) != nil || record.Component != "p8_backfill" {
					continue
				}
				switch record.Message {
				case "сводящий проход по выдачам пропущен: замок-одиночку держит другой процесс":
					state = "skipped"
				case "перепись сводящего прохода по выдачам",
					"перепись сводящего прохода по выдачам: свёл не все — отказавшие повторит следующий такт":
					state = "executed"
				default:
					continue
				}
				terminal = record
				return nil
			}
		})
		_ = stream.Close()
		t.Logf("DIRECT_BINDING_BACKFILL replica=%s state=%s examined=%d reconciled=%d failed=%d", replica.name, state, terminal.Examined, terminal.Reconciled, terminal.Failed)
		require.NoError(t, err, "стартовый сводящий проход реплики %s", replica.name)
		if state == "executed" {
			executed++
		}
	}
	require.Positive(t, executed, "хотя бы одна из двух реплик должна завершить свой проход")
}

func awaitNativeAccessLabelBaseline(t *testing.T, ctx context.Context, pool *pgxpool.Pool, stage string, bindings []string, root string, users []string) (int, int) {
	t.Helper()
	ready, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	var members, holders, pairs int
	var firstEpoch, lastEpoch string
	lastScan := "unseen"
	for {
		var epoch string
		err := pool.QueryRow(ready, `WITH holders AS (
  SELECT DISTINCT binding_id,fga_user FROM kaname.access_binding_emitted_tuples
  WHERE binding_id=ANY($1::text[]) AND member_object_type='iam.account' AND member_object_id=$2
    AND fga_user=ANY($3::text[]) AND relation='v_get' AND object='account:'||$2)
 SELECT (SELECT count(DISTINCT binding_id) FROM kaname.access_binding_target_members
   WHERE binding_id=ANY($1::text[]) AND object_type='iam.account' AND object_id=$2 AND verification_status='ACTIVE'),
  (SELECT count(*) FROM holders WHERE fga_user=$4), (SELECT count(*) FROM holders),
  kaname.authority_binding_epoch_read(NULL::text[])->>'$sum'`, bindings, root, users, users[0]).Scan(&members, &holders, &pairs, &epoch)
		if err == nil {
			lastScan = "ok"
			if firstEpoch == "" {
				firstEpoch = epoch
			}
			lastEpoch = epoch
			if members == len(bindings) && holders == len(bindings) && pairs == len(bindings)*len(users) {
				t.Logf("DIRECT_BINDING_BASELINE stage=%s members=%d reader_holders=%d subject_holders=%d first_epoch_sum=%s last_epoch_sum=%s", stage, members, holders, pairs, firstEpoch, lastEpoch)
				return members, holders
			}
		} else if ready.Err() == nil {
			var sqlErr interface{ SQLState() string }
			lastScan = "query-error"
			if errors.As(err, &sqlErr) {
				lastScan = sqlErr.SQLState()
			}
		}
		select {
		case <-ready.Done():
			t.Fatalf("DIRECT_BINDING_BASELINE stage=%s members=%d reader_holders=%d subject_holders=%d wanted_bindings=%d wanted_subjects=%d first_epoch_sum=%s last_epoch_sum=%s last_scan=%s: %v", stage, members, holders, pairs, len(bindings), len(users), firstEpoch, lastEpoch, lastScan, ready.Err())
		case <-tick.C:
		}
	}
}

// Сохраняем подробности отказа отдельно от закрытой сводки приёмки. Источник
// журнала привязан к PostgreSQL, который создал этот тест.
func recordNativeAccessLabelMutationFailure(t *testing.T, f *installationNativeWorld, stage, operationID string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(f.given.ctx), 5*time.Second)
	defer cancel()
	failure := struct {
		Stage   string `json:"stage"`
		Code    int    `json:"code"`
		Message string `json:"message"`
	}{Stage: stage}
	err := f.given.pool.QueryRow(ctx, `SELECT error_code,left(error_message,4096)
 FROM kaname.operations WHERE id=$1 AND done AND error_code IS NOT NULL`, operationID).Scan(&failure.Code, &failure.Message)
	if err == nil {
		raw, _ := json.Marshal(failure)
		if err := os.WriteFile(filepath.Join(f.session.Root, "access-label-operation-failure.json"), raw, 0600); err != nil {
			t.Log("не удалось сохранить подробности отказа операции")
		}
	}
	recordNativePostgresFailure(t, ctx, f, "access-label-postgres-failure.log")
}

func recordNativePostgresFailure(t *testing.T, ctx context.Context, f *installationNativeWorld, filename string) {
	t.Helper()
	var pg struct {
		ContainerID string `json:"containerId"`
	}
	ownership, err := os.ReadFile(filepath.Join(f.session.Root, "pg-ownership.json"))
	if err != nil || json.Unmarshal(ownership, &pg) != nil || len(pg.ContainerID) != 64 {
		return
	}
	if _, err := hex.DecodeString(pg.ContainerID); err != nil {
		return
	}
	log, err := os.OpenFile(filepath.Join(f.session.Root, filename), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer log.Close()
	// #nosec G204 -- идентификатор созданного тестом контейнера проверен выше.
	command := exec.CommandContext(ctx, "docker", "logs", "--tail", "120", pg.ContainerID)
	command.Stdout, command.Stderr = log, log
	if err := command.Run(); err != nil {
		t.Log("не удалось прочитать журнал PostgreSQL тестового стенда")
	}
}

type nativeAccessLabelReplicaObservation struct {
	Name              string `json:"name"`
	PID               int    `json:"pid"`
	BinarySHA256      string `json:"binary_sha256"`
	ConfigSHA256      string `json:"config_sha256"`
	Ports             []int  `json:"ports"`
	SameCgroup        bool   `json:"same_cgroup"`
	IdentityUnchanged bool   `json:"identity_unchanged"`
	ListenersOwned    bool   `json:"listeners_owned"`
}
type nativeAccessLabelObservations struct {
	SchemaVersion       int                                   `json:"schema_version"`
	Scenario            string                                `json:"scenario"`
	BinarySHA256        string                                `json:"binary_sha256"`
	MigratorSHA256      string                                `json:"migrator_sha256"`
	MigrationHeadBefore int64                                 `json:"migration_head_before"`
	MigrationHeadAfter  int64                                 `json:"migration_head_after"`
	Replicas            []nativeAccessLabelReplicaObservation `json:"replicas"`
	nativeAccessLabelSequenceObservation
	MigrationRowsUnchanged bool `json:"migration_rows_unchanged"`
}
type nativeAccessLabelReplica struct {
	name         string
	wire         *installruntime.Wire
	process      *installruntime.Process
	ports        installruntime.NativePorts
	identity     []byte
	identityPath string
	pid          int
}

func (r *nativeAccessLabelReplica) assertContinuing(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile(r.identityPath)
	require.NoError(t, err)
	require.Equal(t, r.identity, raw, "same PID/executable/config receipt")
	require.NoError(t, r.process.OwnsListeners(r.ports.All()...))
	parentGroup, err := os.ReadFile("/proc/self/cgroup")
	require.NoError(t, err)
	childGroup, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", r.pid))
	require.NoError(t, err)
	require.Equal(t, parentGroup, childGroup)
}
func (r *nativeAccessLabelReplica) observation(t *testing.T) nativeAccessLabelReplicaObservation {
	t.Helper()
	r.assertContinuing(t)
	return nativeAccessLabelReplicaObservation{Name: r.name, PID: r.pid, BinarySHA256: r.process.BinarySHA256, ConfigSHA256: r.process.ConfigSHA256, Ports: r.ports.All(), SameCgroup: true, IdentityUnchanged: true, ListenersOwned: true}
}
func startNativeAccessLabelReplica(t *testing.T, f *installationNativeWorld, name string, ports installruntime.NativePorts, connection, executor *pgx.ConnConfig) *nativeAccessLabelReplica {
	t.Helper()
	return startNativeAccessLabelReplicaWithLogging(t, f, name, ports, connection, executor, false)
}

func startNativeAccessLabelReplicaWithLogging(t *testing.T, f *installationNativeWorld, name string, ports installruntime.NativePorts, connection, executor *pgx.ConnConfig, debug bool) *nativeAccessLabelReplica {
	t.Helper()
	values, err := ports.EnvironmentOverrides()
	require.NoError(t, err)
	values["KANAME_REPOSITORY__POSTGRES__URL"] = (&url.URL{Scheme: "postgres", User: url.User(connection.User), Host: "127.0.0.1:" + f.stand.PGPort, Path: "/kaname", RawQuery: "sslmode=require&application_name=" + name}).String()
	values["KANAME_DB_PASSWORD"] = connection.Password
	values["KANAME_REPOSITORY__POSTGRES__REPLICA_BUDGET"] = "2"
	doc := map[string]any{
		"authority-protocol": map[string]any{"participation": "participant", "full-semantics": executor != nil},
		"manifests":          map[string]any{"dir": "", "required": false},
	}
	if debug {
		doc["logger"] = map[string]any{"level": "debug"}
	}
	if executor != nil {
		const passwordEnv = "USER_METADATA_TEST_DB_PASSWORD"
		values[passwordEnv] = executor.Password
		values["KANAME_REPOSITORY__POSTGRES__MAX_CONNS"] = "8"
		doc["repository"] = map[string]any{"postgres": map[string]any{"role-writer": map[string]any{
			"user": executor.User, "password-from-env": passwordEnv, "max-conns": 4,
		}}}
	}
	environment := nativeAccessLabelEnvironment(f.session.Environment, values, "KANAME_DB_HOST", "KANAME_DB_PORT", "KANAME_DB_USER", "KANAME_DB_NAME", "KANAME_BOOTSTRAP_ROOT_EMAIL")
	config, err := installruntime.FullStartupConfig(doc, f.writerPlan)
	require.NoError(t, err)
	root := filepath.Join(f.session.Root, name)
	require.NoError(t, os.Mkdir(root, 0700))
	configPath := filepath.Join(root, "config.yaml")
	require.NoError(t, os.WriteFile(configPath, config, 0600))
	ridRegistrationStartupProof(t, root, config, f.writerPlan)
	wire, err := installruntime.NewWireAtPorts(filepath.Join(f.session.Root, "pki"), ports)
	require.NoError(t, err)
	t.Cleanup(wire.Close)
	process, err := installruntime.Start(f.given.ctx, installruntime.Input{Binary: f.session.Binary, ExpectedBinarySHA256: f.session.BinarySHA256, ConfigFile: configPath, Environment: environment, EvidenceDir: filepath.Join(root, "process")})
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := process.Stop(ctx); err != nil {
			t.Errorf("native %s cleanup: %v", name, err)
		}
		if err := process.CheckSecretAbsence(f.secrets...); err != nil {
			t.Errorf("native %s secret check: %v", name, err)
		}
	})
	ready, cancel := context.WithTimeout(f.given.ctx, 90*time.Second)
	err = process.AwaitReady(ready, wire.ProductionReady)
	cancel()
	require.NoError(t, err, "participant must become ready on its own listener")
	path := filepath.Join(root, "process", "process.json")
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var identity struct {
		PID int `json:"pid"`
	}
	require.NoError(t, json.Unmarshal(raw, &identity))
	require.Positive(t, identity.PID)
	r := &nativeAccessLabelReplica{name: name, wire: wire, process: process, ports: ports, identity: raw, identityPath: path, pid: identity.PID}
	r.assertContinuing(t)
	return r
}
func nativeAccessLabelEnvironment(base []string, values map[string]string, remove ...string) []string {
	merged := map[string]string{}
	for _, entry := range base {
		key, value, _ := strings.Cut(entry, "=")
		merged[key] = value
	}
	for _, key := range remove {
		delete(merged, key)
	}
	for key, value := range values {
		merged[key] = value
	}
	out := make([]string, 0, len(merged))
	for key, value := range merged {
		out = append(out, key+"="+value)
	}
	sort.Strings(out)
	return out
}
func nativeAccessLabelDigest(t *testing.T, path string) string {
	t.Helper()
	require.True(t, filepath.IsAbs(path))
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func nativeAccessLabelMigrationRows(t *testing.T, f *installationNativeWorld) ([]byte, int64) {
	t.Helper()
	var rows []byte
	var head int64
	require.NoError(t, f.given.pool.QueryRow(f.given.ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(v) ORDER BY id),'[]'::jsonb),COALESCE(max(version_id) FILTER (WHERE is_applied),0) FROM goose_db_version v`).Scan(&rows, &head))
	return rows, head
}
func nativeAccessLabelBootstrap(t *testing.T, f *installationNativeWorld, authority nativeAccessLabelAuthority, resources ...string) {
	t.Helper()
	ctx, pool := f.given.ctx, f.given.pool
	owner := kanamepg.New(pool, nil)
	var definitions []kanamepg.AccessLabelDeclarationResult
	for _, resource := range resources {
		for _, d := range []struct {
			key    string
			values []string
		}{{"team", []string{"before", "after"}}, {"keep", []string{"yes", "no"}}} {
			definition, err := owner.AddAccessLabelValues(ctx, kanamepg.AccessLabelDeclaration{
				Account: f.tenantID, Module: "iam", Resource: resource, Key: d.key, Values: d.values,
			})
			require.NoError(t, err)
			definitions = append(definitions, definition)
		}
	}
	_, bundle := fullStartupTestBundle(t, ctx, pool)
	require.NoError(t, owner.CloseAuthorityBundle(ctx))
	require.NoError(t, owner.StageFullAuthorityBundle(ctx, bundle))
	require.NoError(t, owner.ActivateFullAuthorityBundle(ctx, bundle))
	for _, definition := range definitions {
		_, err := owner.IssueInitialAccessLabelApply(ctx, kanamepg.InitialAccessLabelApply{
			Account: f.tenantID, DefinitionID: domain.AccessLabelDefinitionID(definition.ID), ExpectedRevision: definition.Revision,
		}, bundle)
		require.NoError(t, err)
	}

	ownerFile := filepath.Join(f.session.Root, "account-publication-owner.yaml")
	require.NoError(t, os.WriteFile(ownerFile, []byte("{}\n"), 0600))
	migrator := os.Getenv("KANAME_RID_MIGRATOR")
	_ = publicationNativeDigest(t, migrator)
	bootstrap := startPublicationOwnerCommand(t, ctx, f.session.Root, "account-publication", publicationNativeEnvironment(f.session.Environment,
		map[string]string{"KANAME_CONFIG_PATH": ownerFile}), migrator, "authority-bundle", "bootstrap-publication", "--image-only")
	bootstrap.await(t, 90*time.Second)
	authority.stagePublishedModuleSeed(t, f, "--image-only")
}
