// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/kaname/internal/testsupport/installruntime"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

type rid01OperationColumnProof struct {
	SHA256 string `json:"sha256"`
	Kind   string `json:"kind"`
	Null   bool   `json:"null"`
}

type rid01NewmanSnapshot struct {
	OperationRawRows      map[string]rid09PrimaryRow                      `json:"-"`
	Projection            rid09NewmanProjection                           `json:"projection"`
	Whole                 ridWholeDeliverySnapshot                        `json:"-"`
	Operations            map[string]string                               `json:"-"`
	OperationColumnHashes map[string]map[string]rid01OperationColumnProof `json:"-"`
}
type rid01PublicContext struct {
	RestoreRedactionProfile *rid01KeyRedactionProfile
	RestoreExtraConfig      map[string]any
	RestoreWriterPlan       *installruntime.RegistrationWriterPlan
	RestoreWriterPlanSHA256 string
	RestoreConfigSHA256     string
	f                       *installationNativeWorld
	Kind                    string
	Phases                  []string
	Calls                   int
	Initial                 rid01NewmanSnapshot
	Previous                *rid01NewmanSnapshot
	RefusalBeforeRestore    *rid01NewmanSnapshot
}
type rid01PublicExpectation struct {
	CaseID             string                 `json:"caseId"`
	Phase              string                 `json:"phase"`
	Operator           string                 `json:"operatorId"`
	Creator            string                 `json:"creatorId"`
	System             string                 `json:"systemId"`
	Tenant             string                 `json:"tenantId"`
	Modules            []string               `json:"modules"`
	Issuers            map[string]string      `json:"issuers"`
	Snapshot           rid01NewmanSnapshot    `json:"snapshot"`
	Previous           *rid09NewmanProjection `json:"previousProjection"`
	AssertionExpiresAt string                 `json:"assertionExpiresAt"`
}

func rid01CaptureSnapshot(t *testing.T, ctx context.Context, f *installationNativeWorld) (rid01NewmanSnapshot, bool) {
	t.Helper()
	require.NoError(t, ctx.Err())
	p := rid09ReadNewmanProjectionContext(t, ctx, f)
	tx, err := f.given.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	require.NoError(t, err)
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = tx.Rollback(closeCtx)
	}()
	var recovery bool
	require.NoError(t, tx.QueryRow(ctx, "SELECT pg_is_in_recovery()").Scan(&recovery))
	require.False(t, recovery)
	whole := ridReadWholeDeliveryTx(t, ctx, tx)
	ops := map[string]string{}
	operationRawRows := map[string]rid09PrimaryRow{}
	columns := map[string]map[string]rid01OperationColumnProof{}
	for _, row := range rid09PrimaryRawRows(t, ctx, tx, "operations") {
		id := rid09PrimaryValue[string](t, row, "id")
		require.NotContains(t, ops, id)
		_, valid := ridOperationSweepState(row)
		require.True(t, valid, "operation response check must match its retained response")
		ops[id] = ridWholeDigest(t, ridOperationComparisonRow(row))
		operationRawRows[id] = row
		columns[id] = map[string]rid01OperationColumnProof{}
		for name, value := range row {
			// Первичная ячейка — json.RawMessage: SQL NULL представлен литеральными
			// байтами "null", а не обёрткой Go nil. Декодируем только вид JSON;
			// дайджест всегда покрывает нетронутый исходный RawMessage.
			var cell any
			decoder := json.NewDecoder(bytes.NewReader(value))
			decoder.UseNumber()
			require.NoError(t, decoder.Decode(&cell))
			kind := "null"
			switch cell.(type) {
			case nil:
			case string:
				kind = "string"
			case json.Number:
				kind = "number"
			case bool:
				kind = "boolean"
			case map[string]any:
				kind = "object"
			case []any:
				kind = "array"
			default:
				t.Fatal("unrecognized primary JSON cell kind")
			}
			columns[id][name] = rid01OperationColumnProof{SHA256: ridWholeDigest(t, value), Kind: kind, Null: cell == nil}
		}
	}
	require.NoError(t, tx.Commit(ctx))
	after := rid09ReadNewmanProjectionContext(t, ctx, f)
	require.NoError(t, ctx.Err(), "aggregate RID01 snapshot budget expired before return")
	return rid01NewmanSnapshot{Projection: p, Whole: whole, Operations: ops, OperationColumnHashes: columns, OperationRawRows: operationRawRows}, reflect.DeepEqual(p, after)
}
func rid01StableSnapshots(a, b rid01NewmanSnapshot) bool {
	return reflect.DeepEqual(a.Projection, b.Projection) && reflect.DeepEqual(a.Whole.Delivery, b.Whole.Delivery) && reflect.DeepEqual(a.Whole.OwnCeilings, b.Whole.OwnCeilings) && reflect.DeepEqual(a.Operations, b.Operations) && reflect.DeepEqual(a.Whole.Bookkeeping["operations"], b.Whole.Bookkeeping["operations"]) && rid01OperationSweepAdvances(a, b)
}

func rid01LogSnapshotDelta(t *testing.T, before, after rid01NewmanSnapshot, composed bool) {
	t.Helper()
	rid09LogProjectionDelta(t, before.Projection, after.Projection)
	t.Logf("RID01_PRIMARY_DELTA composed=%t delivery=%t own_ceilings=%t operations=%t operation_ledger=%t",
		composed,
		!reflect.DeepEqual(before.Whole.Delivery, after.Whole.Delivery),
		!reflect.DeepEqual(before.Whole.OwnCeilings, after.Whole.OwnCeilings),
		!reflect.DeepEqual(before.Operations, after.Operations),
		!reflect.DeepEqual(before.Whole.Bookkeeping["operations"], after.Whole.Bookkeeping["operations"]))
	tables := make(map[string]ridWholeTable, len(before.Whole.Delivery))
	maps.Copy(tables, before.Whole.Delivery)
	maps.Copy(tables, after.Whole.Delivery)
	for _, name := range slices.Sorted(maps.Keys(tables)) {
		old, had := before.Whole.Delivery[name]
		current, has := after.Whole.Delivery[name]
		if had != has || !reflect.DeepEqual(old, current) {
			t.Logf("RID01_PRIMARY_TABLE table=%q before_present=%t after_present=%t before_rows=%d after_rows=%d columns_changed=%t",
				name, had, has, len(old.Rows), len(current.Rows), !reflect.DeepEqual(old.Columns, current.Columns))
		}
	}
}

func rid01BindingConvergenceReady(ctx context.Context, path string) error {
	_, err := rid01ReadBindingConvergence(ctx, path)
	return err
}

type ridBindingConvergenceCensus struct {
	Examined, Reconciled, Failed int
}

func rid01ReadBindingConvergence(ctx context.Context, path string) (*ridBindingConvergenceCensus, error) {
	stream, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	lines := bufio.NewScanner(stream)
	lines.Buffer(make([]byte, 4096), 1024*1024)
	var latest *ridBindingConvergenceCensus
	for lines.Scan() {
		if err := ctx.Err(); err != nil {
			return latest, err
		}
		var record struct {
			Component  string `json:"component"`
			Message    string `json:"msg"`
			Examined   *int   `json:"bindings_examined"`
			Reconciled *int   `json:"bindings_reconciled"`
			Failed     *int   `json:"bindings_failed"`
		}
		if json.Unmarshal(lines.Bytes(), &record) != nil || record.Component != "p8_backfill" ||
			record.Examined == nil || record.Reconciled == nil || record.Failed == nil {
			continue
		}
		switch record.Message {
		case "перепись сводящего прохода по выдачам", "перепись сводящего прохода по выдачам: свёл не все — отказавшие повторит следующий такт":
			latest = &ridBindingConvergenceCensus{Examined: *record.Examined, Reconciled: *record.Reconciled, Failed: *record.Failed}
		default:
			continue
		}
		if record.Message == "перепись сводящего прохода по выдачам" &&
			latest.Examined > 0 && latest.Reconciled == latest.Examined && latest.Failed == 0 {
			return latest, ctx.Err()
		}
	}
	if err := lines.Err(); err != nil {
		return latest, err
	}
	return latest, errors.New("сводящий проход по выдачам текущего serve ещё не подтверждён")
}

func requireRIDBindingConvergence(t *testing.T, ctx context.Context, process *installruntime.Process, phase string) {
	var last *ridBindingConvergenceCensus
	err := process.AwaitReady(ctx, func(ctx context.Context) error {
		census, err := rid01ReadBindingConvergence(ctx, process.StdoutPath)
		if census != nil {
			last = census
		}
		return err
	})
	if err == nil {
		return
	}
	reason := "process-exited"
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		reason = "deadline"
	case errors.Is(err, context.Canceled):
		reason = "canceled"
	}
	if last == nil {
		t.Logf("RID_BINDING_CONVERGENCE phase=%s reason=%s census=unseen", phase, reason)
	} else {
		t.Logf("RID_BINDING_CONVERGENCE phase=%s reason=%s census=observed examined=%d reconciled=%d failed=%d",
			phase, reason, last.Examined, last.Reconciled, last.Failed)
	}
	require.FailNow(t, "native binding convergence was not confirmed")
}

// До стабилизации наблюдается только база готовности. Единственный контекст вызывающего
// ограничивает все чтения SQL/необработанных данных/проекций, ожидания и успешный возврат.
func rid01Baseline(t *testing.T, f *installationNativeWorld) rid01NewmanSnapshot {
	t.Helper()
	ctx, cancel := context.WithTimeout(f.given.ctx, 30*time.Second)
	defer cancel()
	// ProductionReady допускает фоновые стартовые проходы. Дожидаемся полной
	// переписи сведения из собственного stdout последнего процесса этой сессии.
	history := f.session.History
	require.NotEmpty(t, history, "RID01 baseline requires an owned serve process")
	process := history[len(history)-1]
	require.NotNil(t, process)
	require.NoError(t, process.AwaitReady(ctx, func(probeCtx context.Context) error {
		return rid01BindingConvergenceReady(probeCtx, process.StdoutPath)
	}), "fixture NOT_ACCEPTED: RID01 baseline requires successful binding convergence from the current serve")
	var previous *rid01NewmanSnapshot
	for {
		snapshot, composed := rid01CaptureSnapshot(t, ctx, f)
		if composed && previous != nil && rid01StableSnapshots(*previous, snapshot) {
			require.NoError(t, ctx.Err())
			return snapshot
		}
		previous = nil
		if composed {
			previous = &snapshot
		}
		select {
		case <-ctx.Done():
			t.Fatal("fixture NOT_ACCEPTED: aggregate30s RID01 baseline did not stabilize")
		case <-time.After(100 * time.Millisecond):
		}
	}
}
func rid01NewmanContext(t *testing.T, f *installationNativeWorld, kind string) *rid01PublicContext {
	t.Helper()
	phases := map[string][]string{"clean": {"CLEAN-BEFORE", "CLEAN-INSTALLED"}, "identities": {"S1-EXACT-IDENTITIES"}, "renewal": {"RENEWAL-BEFORE", "EXPIRED-ACCESS-TOKEN", "RENEWAL-AFTER"}, "key": {"VALID-KEY-TWIN", "EXPIRED-KEY-REFUSAL"}}
	require.Contains(t, phases, kind)
	if os.Getenv("KANAME_RID_NEWMAN") != "1" {
		for _, phase := range phases[kind] {
			id := "registry-installation-rid01-" + phase
			rid08Write(t, f.session.Root, "newman-"+strings.ToLower(id), map[string]any{"state": "NOT_EXECUTED", "caseId": id, "actualNewmanExecuted": false, "wholeDoDAccepted": false})
		}
		return nil
	}
	h := &rid01PublicContext{f: f, Kind: kind, Phases: phases[kind], Initial: rid01Baseline(t, f)}
	t.Cleanup(func() {
		require.Equal(t, len(h.Phases), h.Calls, "all canonical RID01 phases must execute exactly once")
	})
	return h
}
func rid01NewmanPhase(t *testing.T, h *rid01PublicContext, phase string, variables map[string]any) {
	t.Helper()
	if h == nil {
		return
	}
	require.Less(t, h.Calls, len(h.Phases))
	require.Equal(t, h.Phases[h.Calls], phase)
	h.Calls++
	f := h.f
	id := "registry-installation-rid01-" + phase
	snapshot := rid01Baseline(t, f)
	modules := []string{"ridfirst"}
	if h.Kind == "clean" {
		modules = []string{"ridfirst", "ridsecond"}
	}
	if phase == "CLEAN-BEFORE" {
		modules = []string{}
	}
	e := rid01PublicExpectation{CaseID: id, Phase: phase, Operator: string(f.given.user), Creator: f.creator.ID, System: f.baseline.SystemID, Tenant: f.tenantID, Modules: modules, Issuers: map[string]string{}, Snapshot: snapshot}
	rid01RequirePremise(t, h, &e)
	previous := h.Initial
	if h.Previous != nil {
		previous = *h.Previous
		e.Previous = &previous.Projection
	}
	installedNow := phase == "CLEAN-INSTALLED" || phase == "S1-EXACT-IDENTITIES" || phase == "RENEWAL-BEFORE" || phase == "VALID-KEY-TWIN"
	// Замкнутая перепись всех восьми типов границ. Полная необработанная нулевая разница относится
	// к границам только чтения/без запуска и отказу ДО восстановления.
	// Штатный запуск может повторно изложить хранилище посева/каталога, сохраняя полное
	// публичное состояние и точные исторические строки GD/G; это не называется отсутствием записей.
	switch phase {
	case "CLEAN-BEFORE", "EXPIRED-ACCESS-TOKEN":
		stable := rid01StableSnapshots(previous, snapshot)
		if !stable {
			rid01LogSnapshotDelta(t, previous, snapshot, true)
		}
		require.True(t, stable, "read-only boundary preserves all primary/raw/Operation state")
	case "CLEAN-INSTALLED", "S1-EXACT-IDENTITIES", "RENEWAL-BEFORE", "VALID-KEY-TWIN":
		// Новые поставленные ресурсы независимо проверяются литеральными количествами
		// модулей и всеми заявленными идентичностями/посевами в rid01RequirePremise.
		ridRequireOwnCeilingsPreserved(t, previous.Whole, snapshot.Whole)
	case "RENEWAL-AFTER":
		rid01RequireReentryPreserved(t, previous, snapshot)
		ridRequireOwnCeilingsPreserved(t, previous.Whole, snapshot.Whole)
	case "EXPIRED-KEY-REFUSAL":
		require.NotNil(t, h.RefusalBeforeRestore, "successful strict refusal capture BEFORE any restore is mandatory; no post-restore fallback")
		rid01RequireReentryPreserved(t, previous, snapshot)
		// Ограничиваем настоящий штатный восстанавливающий запуск независимо
		// захваченными первичными часами после отказа, а не новой исправленной базой.
		ridRequireOwnCeilingsPreserved(t, h.RefusalBeforeRestore.Whole, snapshot.Whole)
	default:
		t.Fatal("unclassified RID01 phase boundary")
	}
	delta := 0
	if installedNow {
		delta = len(modules)
	}
	if phase == "RENEWAL-AFTER" {
		delta = 1
	}
	rid01DiagnoseOperationHistory(t, f, previous, snapshot, delta)
	var redaction *rid01KeyRedactionProof
	if phase == "EXPIRED-KEY-REFUSAL" {
		redaction = rid01AcceptedKeyRedaction(t, h, previous, snapshot)
	}
	rid01RequireOperations(t, f, previous, snapshot, delta, redaction)
	if redaction != nil {
		rid08Write(t, f.session.Root, "rid01-accepted-typed-key-redaction", redaction)
	}
	if variables == nil {
		variables = map[string]any{}
	}
	if phase == "EXPIRED-KEY-REFUSAL" {
		require.False(t, time.Now().Before(f.creator.ExpiresAt.Add(tokenpolicy.ClockSkew+time.Second)), "only actual expired key is admitted")
		proof, end := rid01FreshAssertion(t, f)
		variables["rid01ClientAssertion"] = proof
		variables["rid01IssuanceOrigin"] = f.wire.IssuanceURL
		e.AssertionExpiresAt = end.Format(time.RFC3339)
	}
	variables["rid01Expected"] = e
	func() {
		defer func() {
			ctx, cancel := context.WithTimeout(f.given.ctx, 30*time.Second)
			defer cancel()
			after, composed := rid01CaptureSnapshot(t, ctx, f)
			stable := composed && rid01StableSnapshots(snapshot, after)
			rid08Write(t, f.session.Root, "newman-"+strings.ToLower(id)+"-primary-bracket", map[string]any{"caseId": id, "fullPrimarySnapshotUnchangedDuringPhase": stable, "wholeDoDAccepted": false})
			if !stable {
				rid01LogSnapshotDelta(t, snapshot, after, composed)
			}
			require.True(t, stable, "fixture NOT_ACCEPTED: full primary/raw/materialization/Operation ledger moved during single actual Newman attempt; no retry")
		}()
		receipt := ridRunNewmanPhase(t, f, "registry-installation-rid01", id, strings.ToLower(id), variables)
		require.True(t, receipt.OK)
	}()
	current := snapshot
	h.Previous = &current
}

// Успешный повторный вход сохраняет все публичные поля и полные необработанные исторические
// идентичности GD/G/целей/материализации. Полный необработанный снимок по-прежнему
// захватывается и строго проверяется внутри каждой настоящей публичной фазы; ноль хешей постороннего повторного изложения
// каталога/посева между разрешёнными запусками не проверяется.
func rid01RequireReentryPreserved(t *testing.T, before, after rid01NewmanSnapshot) {
	t.Helper()
	require.Equal(t, before.Projection, after.Projection, "full public identities/createdAt/axes/materializedAt/catalog/seed unchanged across normal re-entry")
	require.Equal(t, before.Whole.Separation, after.Whole.Separation)
	for table, rows := range before.Whole.Delivery {
		if table == "grant_delegations" || strings.HasPrefix(table, "access_binding") {
			require.Contains(t, after.Whole.Delivery, table)
			require.Equal(t, rows, after.Whole.Delivery[table], "full raw GD/G history, targets and materialization preserved")
		}
	}
}

func rid01DiagnoseOperationHistory(t *testing.T, f *installationNativeWorld, before, after rid01NewmanSnapshot, delta int) {
	t.Helper()
	// Диагностируем каждую изменённую историческую строку ДО того, как существующее утверждение сможет
	// остановить фазу. Значения и тела ответов с удостоверениями не покидают память;
	// сохраняются только SHA256 каждого столбца и идентичности настоящей фикстуры.
	changed := map[string]any{}
	for id, digest := range before.Operations {
		if after.Operations[id] == digest {
			continue
		}
		kind := "other"
		switch id {
		case f.creator.CreateOperation.ID:
			kind = "standing-creator-create"
		case f.creator.GrantOperation.ID:
			kind = "standing-creator-admin-grant"
		case f.creator.KeyOperation.ID:
			kind = "standing-creator-key-issue"
		}
		fields := map[string]any{}
		for name, old := range before.OperationColumnHashes[id] {
			current, exists := after.OperationColumnHashes[id][name]
			if !exists || current != old {
				fields[name] = map[string]any{"beforePresent": true, "afterPresent": exists, "before": old, "after": current}
			}
		}
		for name, current := range after.OperationColumnHashes[id] {
			if _, exists := before.OperationColumnHashes[id][name]; !exists {
				fields[name] = map[string]any{"beforePresent": false, "afterPresent": true, "after": current}
			}
		}
		changed[id] = map[string]any{"kind": kind, "beforeRowSHA256": digest, "afterRowSHA256": after.Operations[id], "changedColumns": fields}
	}
	if len(changed) != 0 {
		rid08Write(t, f.session.Root, "rid01-operation-history-diagnostic", map[string]any{"state": "CHANGED_HISTORICAL_OPERATIONS_NOT_ACCEPTED", "changed": changed, "beforeCount": len(before.Operations), "afterCount": len(after.Operations), "expectedNewCount": delta, "wholeDoDAccepted": false})
	}
}

func rid01RequireOperations(t *testing.T, f *installationNativeWorld, before, after rid01NewmanSnapshot, delta int, redaction *rid01KeyRedactionProof) {
	t.Helper()
	require.Len(t, after.Operations, len(before.Operations)+delta)
	for id, row := range before.Operations {
		if row == after.Operations[id] {
			require.True(t, rid01OperationSweepAdvance(before.OperationRawRows[id], after.OperationRawRows[id]),
				"historical response checks must advance for the same operation")
			continue
		}
		accepted := redaction != nil && delta == 0 && redaction.CaseID == rid01KeyRedactionCase && redaction.OperationID == f.creator.KeyOperation.ID && id == redaction.OperationID && row == redaction.BeforeRowSHA256 && after.Operations[id] == redaction.AfterRowSHA256
		require.True(t, accepted, "all historical Operation rows exact except independently proven phase-scoped known-key typed redaction")
	}
	ctx, cancel := context.WithTimeout(f.given.ctx, 30*time.Second)
	defer cancel()
	for id := range after.Operations {
		if _, old := before.Operations[id]; old {
			continue
		}
		var account, resource string
		require.NoError(t, f.given.pool.QueryRow(ctx, "SELECT account_id,resource_id FROM kaname.operations WHERE id=$1", id).Scan(&account, &resource))
		require.Equal(t, f.tenantID, account)
		found := false
		for _, g := range after.Projection.Delegations {
			if g["id"] == resource {
				found = true
				require.Equal(t, f.tenantID, g["accountId"])
			}
		}
		require.True(t, found)
		requireNativeInstallationOperation(t, ctx, f.given.pool, id, account, f.creator.ID, resource)
	}
	require.NoError(t, ctx.Err())
}
func rid01RequirePremise(t *testing.T, h *rid01PublicContext, e *rid01PublicExpectation) {
	t.Helper()
	p := e.Snapshot.Projection
	f := h.f
	require.Len(t, p.Accounts, 2)
	require.Len(t, p.ServiceAccounts, 3+len(e.Modules))
	require.Len(t, p.Delegations, len(e.Modules))
	require.Len(t, f.baseline.ServiceAccounts, 2)
	tenants := 0
	for _, a := range p.Accounts {
		if a["id"] != e.System {
			tenants++
			require.Equal(t, e.Tenant, a["id"])
			require.Equal(t, e.Operator, a["ownerUserId"])
		}
	}
	require.Equal(t, 1, tenants)
	sas := map[string]bool{}
	for _, sa := range p.ServiceAccounts {
		id := sa["id"].(string)
		sas[id] = true
		require.Equal(t, e.System, sa["accountId"])
		for _, module := range e.Modules {
			if sa["name"] == "svc-"+module {
				require.NotContains(t, e.Issuers, module)
				e.Issuers[module] = id
				require.NotEqual(t, e.Creator, id)
				require.NotContains(t, f.baseline.ServiceAccounts, id)
				require.Equal(t, true, sa["enabled"])
			}
		}
	}
	require.True(t, sas[e.Creator])
	for id := range f.baseline.ServiceAccounts {
		require.True(t, sas[id])
	}
	require.NotEqual(t, e.Creator, e.Tenant)
	require.NotEqual(t, e.System, e.Tenant)
	require.Len(t, e.Issuers, len(e.Modules))
	require.Len(t, p.Roles, len(h.Initial.Projection.Roles)+len(e.Modules))
	require.Len(t, p.Groups, len(h.Initial.Projection.Groups)+len(e.Modules))
	require.Len(t, p.Bindings, len(h.Initial.Projection.Bindings)+len(e.Modules))
	beforeMembers, afterMembers := 0, 0
	for _, members := range h.Initial.Projection.Members {
		beforeMembers += len(members)
	}
	for _, members := range p.Members {
		afterMembers += len(members)
	}
	require.Equal(t, beforeMembers+len(e.Modules), afterMembers)
	stockGroups := 0
	for _, g := range p.Groups {
		if g["accountId"] == e.System && g["name"] == "module-relation-writers" {
			stockGroups++
		}
	}
	require.Equal(t, 1, stockGroups)
	for _, module := range e.Modules {
		role := ""
		for _, r := range p.Roles {
			if r["name"] == module+".reader" {
				require.Empty(t, role)
				role = r["id"].(string)
				require.Equal(t, "cluster_root", r["clusterId"])
			}
		}
		require.NotEmpty(t, role)
		catalogCount := 0
		for _, raw := range p.Catalog["modules"].([]any) {
			entry := raw.(map[string]any)
			if entry["module"] == module {
				catalogCount++
				resources := entry["resources"].([]any)
				require.Len(t, resources, 1)
				resource := resources[0].(map[string]any)
				require.Equal(t, "objects", resource["resource"])
				require.ElementsMatch(t, []any{"get", "list"}, resource["verbs"])
			}
		}
		require.Equal(t, 1, catalogCount)
		groupID := ""
		writerGroup := ""
		for _, group := range p.Groups {
			if group["name"] == module+"-readers" {
				require.Empty(t, groupID)
				require.Equal(t, e.System, group["accountId"])
				groupID = group["id"].(string)
			}
			if group["name"] == "module-relation-writers" && group["accountId"] == e.System {
				writerGroup = group["id"].(string)
			}
		}
		require.NotEmpty(t, groupID)
		require.NotEmpty(t, writerGroup)
		joins := 0
		for _, member := range p.Members[writerGroup] {
			if member["memberType"] == "service_account" && member["memberId"] == e.Issuers[module] {
				joins++
			}
		}
		require.Equal(t, 1, joins)
		bindings := 0
		for _, binding := range p.Bindings {
			if binding["roleId"] == role && binding["subjectId"] == groupID {
				bindings++
				require.Equal(t, "ACTIVE", binding["status"])
				require.Equal(t, "group", binding["subjectType"])
				require.Equal(t, "iam.cluster", binding["scopeType"])
				require.Equal(t, "cluster_root", binding["scopeId"])
				require.Equal(t, true, binding["system"])
				require.Equal(t, true, binding["deletionProtection"])
				require.Equal(t, []any{map[string]any{"type": "SUBJECT_TYPE_GROUP", "id": groupID}}, binding["subjects"])
				require.Equal(t, map[string]any{"allInScope": map[string]any{}}, binding["target"])
			}
		}
		require.Equal(t, 1, bindings)
		matches := 0
		for _, g := range p.Delegations {
			if g["module"] != module {
				continue
			}
			matches++
			require.Equal(t, e.Tenant, g["accountId"])
			require.Equal(t, map[string]any{"type": "SUBJECT_TYPE_SERVICE_ACCOUNT", "id": e.Issuers[module]}, g["delegate"])
			require.Equal(t, map[string]any{"type": "service_account", "id": e.Creator}, g["delegatedBy"])
			require.Equal(t, []any{role}, g["roleIds"])
			require.Equal(t, []any{module + ".objects"}, g["targetTypes"])
			require.Equal(t, []any{"SUBJECT_TYPE_SERVICE_ACCOUNT"}, g["subjectTypes"])
			require.Equal(t, "ACTIVE", g["status"])
			require.Nil(t, g["revokedAt"])
			require.Nil(t, g["revokedBy"])
		}
		require.Equal(t, 1, matches)
	}
}

// Штатный контракт клиентского утверждения ES256, тот же материал/способ подписи, что в
// rid11PublicRefusal/StandingKeyRefusal. Только подпись; настоящий POST токена выполняет Newman.
// Срок утверждения остаётся действующим, хотя сохранённый постоянный ключ истёк.
func rid01FreshAssertion(t *testing.T, f *installationNativeWorld) (string, time.Time) {
	t.Helper()
	raw, err := os.ReadFile(f.creator.CredentialFile)
	require.NoError(t, err)
	var input installationCredential
	require.NoError(t, json.Unmarshal(raw, &input))
	key, err := jwt.ParseECPrivateKeyFromPEM([]byte(input.PrivateKeyPEM))
	require.NoError(t, err)
	nonce := make([]byte, 24)
	_, err = rand.Read(nonce)
	require.NoError(t, err)
	now := time.Now().UTC().Truncate(time.Second)
	end := now.Add(60 * time.Second)
	assertion := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.RegisteredClaims{Issuer: input.ClientID, Subject: input.ClientID, Audience: jwt.ClaimStrings{"https://kaname.local"}, ID: hex.EncodeToString(nonce), IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(end)})
	assertion.Header["typ"] = tokenpolicy.TokenTypeClientAssertion
	assertion.Header["kid"] = input.KeyID
	proof, err := assertion.SignedString(key)
	require.NoError(t, err)
	f.secrets = append(f.secrets, proof)
	return proof, end
}

// Наблюдаем полный первичный результат отказавшего процесса ПОСЛЕ завершения/ожидания и
// ДО того, как штатный serve сможет обновить каталог или посев. Сохранённый
// оракул VALID-KEY-TWIN не заменяется этим наблюдением или базой после восстановления.
func rid01RequireRefusalBeforeRestore(t *testing.T, h *rid01PublicContext) {
	t.Helper()
	require.NotNil(t, h)
	require.Equal(t, "key", h.Kind)
	require.Equal(t, 1, h.Calls)
	require.NotNil(t, h.Previous)
	ctx, cancel := context.WithTimeout(h.f.given.ctx, 30*time.Second)
	defer cancel()
	refused, composed := rid01CaptureSnapshot(t, ctx, h.f)
	rid08Write(t, h.f.session.Root, "rid01-expired-key-pre-restore-primary", map[string]any{
		"state":                          "PRIMARY_CAPTURED_BEFORE_RESTORE",
		"retainedValidKeyTwinProjection": h.Previous.Projection,
		"retainedValidKeyTwinWhole":      h.Previous.Whole,
		"retainedValidKeyTwinOperations": h.Previous.Operations,
		"refusedProjection":              refused.Projection,
		"refusedWhole":                   refused.Whole,
		"refusedOperations":              refused.Operations,
		"wholeDoDAccepted":               false,
	})
	require.True(t, composed, "fixture NOT_ACCEPTED: primary moved during pre-restore refusal capture; no repair/retry")
	require.Equal(t, h.Previous.Projection, refused.Projection, "refusal must preserve full projection before any normal catalog/seed upsert")
	ridRequireWholeDeliveryUnchanged(t, h.Previous.Whole, refused.Whole)
	require.Equal(t, h.Previous.Operations, refused.Operations, "refused startup creates no Operation and preserves all full historical rows")
	require.Equal(t, h.Previous.Whole.Bookkeeping["operations"], refused.Whole.Bookkeeping["operations"], "full physical Operation ledger zero delta before restore")
	require.True(t, rid01OperationSweepAdvances(*h.Previous, refused), "operation check transitions must match their retained responses")
	require.NoError(t, ctx.Err(), "aggregate RID01 pre-restore refusal budget expired before success return")
	proof := refused
	h.RefusalBeforeRestore = &proof
}

// Все нативные утверждения исхода/очистки просроченного ключа завершены. Восстанавливаем
// тот же поставленный каталог/посев в той же БД штатным serve БЕЗ стадии GD.
// Первичный снимок VALID-KEY-TWIN остаётся оракулом фазы отказа.
func rid01RestorePublicListeners(t *testing.T, f *installationNativeWorld, in installruntime.DeliveryInput, public *rid01PublicContext) {
	t.Helper()
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(in.Manifests.First, &doc))
	seed, ok := doc["seed"].(map[string]any)
	require.True(t, ok)
	delete(seed, "grantDelegations")
	raw, err := yaml.Marshal(doc)
	require.NoError(t, err)
	in.Manifests.First = raw
	rid01SealRestoreProfile(t, f, in, public)
	process, err := f.startInitialDelivery(t, in)
	require.NoError(t, err)
	public.RestoreConfigSHA256 = process.ConfigSHA256
	require.NotEmpty(t, public.RestoreConfigSHA256)
	rid08Write(t, f.session.Root, "rid01-restoration-writer-profile", map[string]any{"writerPlan": public.RestoreWriterPlan, "writerPlanSHA256": public.RestoreWriterPlanSHA256, "fullStartupConfigSHA256": public.RestoreConfigSHA256, "extraConfigSHA256": public.RestoreRedactionProfile.ExtraConfigSHA256})
	ctx, cancel := context.WithTimeout(f.given.ctx, 60*time.Second)
	defer cancel()
	require.NoError(t, process.AwaitReady(ctx, f.wire.ProductionReady))
	require.NoError(t, process.OwnsListeners(installruntime.DefaultNativePorts().All()...))
}
