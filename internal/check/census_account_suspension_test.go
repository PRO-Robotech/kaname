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

func TestAccountStatusRequiresWiredAuthorization(t *testing.T) {
	source := os.DirFS(platformtree.Require(t))
	if evidence, err := accountStatusProof(source); err != nil || evidence == "" {
		t.Fatalf("нет свидетельства на исходном дереве: %q, %v", evidence, err)
	}
	const (
		handler = accountStatusApp + "suspension.go"
		control = metadataPG + "account_suspension_control.go"
		install = "s.accountHandler.WithSuspensionControl(control)"
	)
	for _, tc := range []struct{ name, path, original, change string }{
		{"другой обработчик", "cmd/kaname/grpc_register.go", "RegisterAccountServiceServer(srv, svcs.accountHandler)", "RegisterAccountServiceServer(srv, other)"},
		{"контроллер не установлен", "cmd/kaname/serve.go", "svcs.wireAccountSuspension(", "other.wireAccountSuspension("},
		{"недостижимый вызов", "cmd/kaname/account_suspension_startup.go", install, "if false { " + install + " }"},
		{"подмена после сборки", "cmd/kaname/serve.go", "registerPublicServices(publicAdmission", "svcs.accountHandler.WithSuspensionControl(other)\nregisterPublicServices(publicAdmission"},
		{"другой аккаунт", handler, "AccountAccessStatus(ctx, domain.AccountID(req.GetAccountId()))", `AccountAccessStatus(ctx, domain.AccountID("other"))`},
		{"игнорирование отказа", handler, "if err != nil {\n\t\treturn nil, err\n\t}\n\tif string(s.Account)", "if false && err != nil {return nil,err}\n if string(s.Account)"},
		{"обход транзакции", control, "w, err := c.open(ctx, &g)", "return g.state,nil\nw, err := c.open(ctx, &g)"},
		{"потерян уровень прямого входа", control, "_, err = authzguard.RequirePublicPrincipalACR(ctx, acr)", "err = authzguard.RequireTrustedACR(ctx, acr)"},
		{"не проверяется сеанс", control, "active, err := accountAccessSessionCurrent(", "active, err := otherSession("},
		{"подмена результата после запроса", control, "g.state.ChangedAt = time.Time{}", "g.owner = true; g.state.ChangedAt = time.Time{}"},
		{"подмена владельца", control, "Scan(&g.owner,", "Scan(&other, "},
		{"не загружен владелец", metadataPG + "policy_partition_writer.go", "e = in.suspension.lock(ctx, w.tx)", "e = nil"},
		{"обойдена защита плана", metadataPG + "policy_partition_writer.go", "p.openPolicyWriterWithProtection(ctx, in, p.protectPolicyPlan)", "p.openPolicyWriterWithProtection(ctx, in, nil)"},
		{"пропущена проверка после блокировки", metadataPG + "policy_partition_writer.go", "e = protect(ctx, w, plan)", "e = nil"},
		{"право оператора не проверяется", control, "g.changing || !g.owner", "g.changing && !g.owner"},
		{"обычное чтение", control, `const relation = "identity_suspender"`, `const relation = "v_get"`},
		{"разрешён отказ", control, "if err != nil || !active {", "if err != nil {"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := fs.ReadFile(source, tc.path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Count(string(body), tc.original) != 1 {
				t.Fatalf("нет единственного места замены %q", tc.original)
			}
			changed := strings.Replace(string(body), tc.original, tc.change, 1)
			evidence, err := accountStatusProof(metadataSourceReplacement{source, tc.path, []byte(changed)})
			if err != nil || evidence != "" {
				t.Fatalf("повреждённый путь получил %q, ошибка %v", evidence, err)
			}
		})
	}
}
