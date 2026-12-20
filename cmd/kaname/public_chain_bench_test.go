// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// public_chain_bench_test.go — цена цепочки публичного слушателя на ПРАВИЛЬНОЙ
// форме идентификатора (приёмка `non-empty-project-is-not-deleted.md` §11.6,
// §11.7 «число»; условие KE-14 разбора kaname#168).
//
// Цепочку собирает сборщик корня `publicListenerChain` — тот же, что уезжает в
// слушатель, поэтому замер до звена формы и после него отличается ровно этим
// звеном. Вызывающий — служебная учётка, переданная краем по проверенному
// сертификату: так в замер не входит проверка подписи предъявленного
// удостоверения, чей разброс (десятки микросекунд) заслонил бы искомую разницу
// в единицы наносекунд. Решатель разрешает, и дверь кеширует положительный
// ответ — замеряется установившийся путь допущенного вызова.
//
// Сравнение — `benchstat` двух прогонов `-count=10` одним слотом внешнего
// кластера на коммите до звена формы и после. Порог для цепочки — прирост
// медианы до 1000 нс на вызов. Для звена проверяется отсутствие выделений памяти.

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/operations"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/domain"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// benchAllowAll — решатель, разрешающий всё: замеряется путь допущенного.
type benchAllowAll struct{}

func (benchAllowAll) Check(context.Context, string, string, string) (bool, error) { return true, nil }

func BenchmarkPublicListenerChain_WellFormedID(b *testing.B) {
	catalog, err := seed.LoadPermissionRegistry(context.Background(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		b.Fatalf("каталог прав не загружен: %v", err)
	}
	chain := testPublicChain(b, testPublicChainInputs{catalog: catalog, decider: benchAllowAll{}, prodMode: true})
	ctx := metadata.NewIncomingContext(verifiedCertPeer(b, fwdGatewaySAN), metadata.Pairs(
		grpcsrv.MDKeyPrincipalType, "service_account", grpcsrv.MDKeyPrincipalID, "sva-benchchain000001"))
	benchmarkIDInputs(b, ctx, chain, false)
}

// BenchmarkFormLink_WellFormedID — звено формы В ОДИНОЧКУ с боевым судьёй на
// правильной форме: цена самой ступени без цены места в цепочке (каждое звено
// цепочки gRPC обходится ещё одним замыканием на вызов, и это свойство
// цепочки, а не ступени). Ожидание §11.6 — ноль выделений памяти.
func BenchmarkFormLink_WellFormedID(b *testing.B) {
	door, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{SelfCheck: benchAllowAll{}})
	if err != nil {
		b.Fatalf("дверь не собрана: %v", err)
	}
	link, err := door.FormUnary(publicIDForm{})
	if err != nil {
		b.Fatalf("звено формы не собрано: %v", err)
	}
	ctx := operations.WithPrincipal(context.Background(),
		operations.Principal{Type: "service_account", ID: "sva-benchchain000001"})
	benchmarkIDInputs(b, ctx, link, true)
}

func benchmarkIDInputs(b *testing.B, ctx context.Context, call grpc.UnaryServerInterceptor, checkAllocs bool) {
	b.Helper()
	for _, tc := range []struct {
		name, method string
		request      any
	}{
		{"project", "ProjectService/Get", &iamv1.GetProjectRequest{ProjectId: domain.PrefixProject + "00000000000notfnd"}},
		{"account/godjee", "AccountService/Get", &iamv1.GetAccountRequest{AccountId: "godjee"}},
		{"account/dlputi1u", "AccountService/Get", &iamv1.GetAccountRequest{AccountId: "dlputi1u"}},
		{"account/generated", "AccountService/Get", &iamv1.GetAccountRequest{AccountId: "acc1a18042d81fb438d6"}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			info := &grpc.UnaryServerInfo{FullMethod: "/kaname.cloud.iam.v1." + tc.method}
			var reached int
			handler := func(context.Context, any) (any, error) { reached++; return nil, nil }
			run := func() {
				if _, err := call(ctx, tc.request, info, handler); err != nil {
					b.Fatal(err)
				}
			}
			run()
			if reached != 1 {
				b.Fatal("вызов не дошёл до обработчика")
			}
			if checkAllocs {
				if n := testing.AllocsPerRun(100, run); n != 0 {
					b.Fatalf("проверка формы выделяет %g объектов на вызов", n)
				}
			}
			reached = 0
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				run()
			}
			b.StopTimer()
			if reached != b.N {
				b.Fatalf("обработчик принял %d вызовов из %d", reached, b.N)
			}
		})
	}
}
