// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/testsupport/platformtree"
)

type metadataSourceReplacement struct {
	fs.FS
	path string
	body []byte
}

func (s metadataSourceReplacement) ReadFile(name string) ([]byte, error) {
	if name == s.path {
		return s.body, nil
	}
	return fs.ReadFile(s.FS, name)
}

func TestResourceMetadataQuestionsRequireWiredAuthorization(t *testing.T) {
	source := os.DirFS(platformtree.Require(t))
	read, update, err := metadataAuthorizationProof(source)
	if err != nil || read == "" || update == "" {
		t.Fatalf("Get = %q, Update = %q, ошибка = %v", read, update, err)
	}
	for _, tc := range []struct {
		name, path, old, replacement string
		read, update                 bool
	}{
		{"другой reader", "cmd/kaname/wiring.go",
			"resourcemetadataapp.NewHandler(kanamepg.NewResourceMetadataRepo(pool, rolePlans))",
			"resourcemetadataapp.NewHandler(otherReader)", false, false},
		{"дополнительный результат сборки", "cmd/kaname/wiring.go",
			"return &services{", "if rolePlans == nil { return &services{} }; return &services{", false, false},
		{"альтернативная регистрация", "cmd/kaname/grpc_register.go",
			"iamv1.RegisterResourceMetadataServiceServer(srv, svcs.resourceMetadata)",
			"iamv1.RegisterResourceMetadataServiceServer(srv, svcs.resourceMetadata); iamv1.RegisterResourceMetadataServiceServer(other, otherHandler)", false, false},
		{"иная строка журнала", "cmd/kaname/serve.go",
			"обновление меток внешних ресурсов недоступно", "провязка Update отсутствует", true, true},
		{"иной снимок чтения", metadataPG + "resource_metadata.go",
			"pgx.RepeatableRead", "pgx.ReadCommitted", false, true},
		{"редакция проверяется вне снимка", metadataPG + "resource_metadata.go",
			"tx.QueryRow(ctx, externalMetadataPublication,", "r.primary.QueryRow(ctx, externalMetadataPublication,", false, true},
		{"используется план со старта процесса", metadataPG + "resource_metadata.go",
			"plans = snapshot.Plans", "plans = r.plans", false, true},
		{"потерян контроль активной редакции", metadataPG + "resource_metadata.go",
			"identity.phase = 'active'", "identity.phase <> 'uninitialized'", false, true},
		{"отказ Get снят", metadataPG + "resource_metadata.go",
			"if !result.Allowed {", "if result.Allowed {", false, true},
		{"другой writer", "cmd/kaname/resource_metadata_update.go",
			"writers.InstalledResourceMetadataUpdate(ctx)", "writers.OtherWriter(ctx)", true, false},
		{"потерян допуск Update", metadataApp + "update_usecase.go",
			"authzguard.RequirePublicPrincipalACR(ctx, metadataUpdateRequiredACR)", "otherPrincipal(ctx)", true, false},
		{"ранний результат команды Update", metadataApp + "update_usecase.go",
			"pending.ResourceID = key", "if p.ID != \"\" { return &pending, nil }; pending.ResourceID = key", true, false},
		{"комментарий в штатном захвате операции", metadataApp + "update_usecase.go",
			"ctx, stop, err := shared.StartOperation(ctx, u.ops, pending.ID)",
			"// Захватываем созданную операцию.\n\tctx, stop, err := shared.StartOperation(ctx, u.ops, pending.ID)", true, true},
		{"захват с ключом ресурса", metadataApp + "update_usecase.go",
			"shared.StartOperation(ctx, u.ops, pending.ID)", "shared.StartOperation(ctx, u.ops, key)", true, false},
		{"потерян отказ при захвате операции", metadataApp + "update_usecase.go",
			"ctx, stop, err := shared.StartOperation(ctx, u.ops, pending.ID)\n\tif err != nil {",
			"ctx, stop, err := shared.StartOperation(ctx, u.ops, pending.ID)\n\tif err == nil {", true, false},
		{"попытка остановлена до вызова writer", metadataApp + "update_usecase.go",
			"defer stop()", "stop()", true, false},
		{"writer теряет контекст попытки", metadataApp + "update_usecase.go",
			"u.writer.UpdateResourceMetadata(ctx, root,", "u.writer.UpdateResourceMetadata(context.Background(), root,", true, false},
		{"сверка операции без владельца", metadataApp + "update_usecase.go",
			"operations.OwnerFromPrincipal(p)", "operations.Owner{}", true, false},
		{"выдача незавершённой операции", metadataApp + "update_usecase.go",
			"|| !op.Done ||", "|| false ||", true, false},
		{"пропущена проверка захваченного Grant", metadataPG + "metadata_mutation_writer.go",
			"s.checkMirrorGrantIdentity()", "otherGrantCheck()", true, false},
		{"потеряна координата Grant", metadataPG + "resource_metadata_bindings.go",
			"g.root != s.request.catalogRef()", "false", true, false},
		{"пропущена проверка Grant при измерении", metadataPG + "metadata_mutation_mirror_measurement.go",
			"err := grant.authorizeWithStats(ctx, writer, actor, &a.counts)", "var err error", true, false},
		{"потеряна проверка координаты перед apply", metadataPG + "metadata_mutation_external.go",
			"command.root != root", "false", true, false},
		{"подменён вызов владельца перед apply", metadataPG + "metadata_mutation_external.go",
			"kaname.authority_metadata_mirror_apply_v1($1,$2)", "kaname.other_apply($1,$2)", true, false},
		{"пропущено завершение операции в writer", metadataPG + "metadata_mutation_external.go",
			"request.operation.finish(ctx, tx.tx, tx.mirrorAccount, actual)", "otherFinish(ctx)", true, false},
		{"нет попыток подготовленной записи", metadataPG + "writer_protocol.go",
			"const authorityEntryAttempts = 3", "const authorityEntryAttempts = 0", true, false},
		{"запись переведена в режим отката", metadataPG + "prepared_write.go",
			"return runPreparedAttempts(ctx, open, action, true)", "return runPreparedAttempts(ctx, open, action, false)", true, false},
		{"режим записи переприсвоен", metadataPG + "prepared_write.go",
			"commit bool) error {", "commit bool) error { commit = false", true, false},
		{"режим записи изменён через адрес", metadataPG + "prepared_write.go",
			"commit bool) error {", "commit bool) error { mode := &commit; *mode = false", true, false},
		{"подменён родитель контекста попытки", metadataPG + "prepared_write.go",
			"context.WithValue(ctx, preparedSingleEntryKey{}, true)", "context.WithValue(context.Background(), preparedSingleEntryKey{}, true)", true, false},
		{"маркер повтора теряет контекст попытки", metadataPG + "prepared_write.go",
			"context.WithValue(attemptCtx, preparedWithdrawalSnapshotRetryKey{}, true)", "context.WithValue(preparedCtx, preparedWithdrawalSnapshotRetryKey{}, true)", true, false},
		{"ветка отката срабатывает на запись", metadataPG + "prepared_write.go",
			"if !commit {", "if commit {", true, false},
		{"не вызван подготовленный action", metadataPG + "prepared_write.go",
			"action(attemptCtx, tx)", "otherAction(attemptCtx, tx)", true, false},
		{"откат теряет причину отказа", metadataPG + "prepared_write.go",
			"err = preparedEntryFailure(err, tx.Rollback(cleanup))", "err = preparedEntryFailure(nil, tx.Rollback(cleanup))", true, false},
		{"наблюдение отката теряет контекст попытки", metadataPG + "prepared_write.go",
			"shared.ObserveOperationCleanup(attemptCtx, err)", "shared.ObserveOperationCleanup(context.Background(), err)", true, false},
		{"наблюдение отката теряет ошибку", metadataPG + "prepared_write.go",
			"shared.ObserveOperationCleanup(attemptCtx, err)", "shared.ObserveOperationCleanup(attemptCtx, nil)", true, false},
		{"наблюдение попытки теряет контекст команды", metadataPG + "prepared_write.go",
			"preparedAttemptTraceFromContext(ctx)", "preparedAttemptTraceFromContext(context.Background())", true, false},
		{"пропущено начало измерения попытки", metadataPG + "prepared_write.go",
			"trace.begin()", "otherBegin()", true, false},
		{"подменена фаза фиксации", metadataPG + "prepared_write.go",
			"trace.notePhase(preparedAttemptCommitPhase)", "trace.notePhase(otherPhase)", true, false},
		{"метка фиксации из другого наблюдателя", metadataPG + "prepared_write.go",
			"trace.notePhase(preparedAttemptCommitPhase)", "otherTrace.notePhase(preparedAttemptCommitPhase)", true, false},
		{"измерение начинается после фиксации", metadataPG + "prepared_write.go",
			"trace.notePhase(preparedAttemptCommitPhase)", "trace.begin()", true, false},
		{"наблюдение попытки теряет причину отказа", metadataPG + "prepared_write.go",
			"trace.finish(last)", "trace.finish(nil)", true, false},
		{"не зафиксирована подготовленная транзакция", metadataPG + "prepared_write.go",
			"tx.Commit(attemptCtx)", "otherCommit(attemptCtx)", true, false},
		{"отказ Update снят", metadataPG + "metadata_mutation_writer.go",
			"if !allowed {", "if allowed {", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := fs.ReadFile(source, tc.path)
			if err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(string(body), tc.old); n != 1 {
				t.Fatalf("совпадений для %q в %s: %d", tc.old, tc.path, n)
			}
			changed := metadataSourceReplacement{source, tc.path, []byte(strings.Replace(string(body), tc.old, tc.replacement, 1))}
			read, update, err := metadataAuthorizationProof(changed)
			if err != nil || (read != "") != tc.read || (update != "") != tc.update {
				t.Fatalf("Get = %q, Update = %q, ошибка = %v. Ожидали Get = %t, Update = %t", read, update, err, tc.read, tc.update)
			}
		})
	}
}
