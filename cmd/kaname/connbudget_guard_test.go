// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// connbudget_guard_test.go — страж пропускной способности пула в ОБЕ стороны.
//
// Предмет здесь — состав отказа этой службы: сходятся ли предел пула, бюджет
// реплик и предел базы в одно утверждение и называет ли отказ ручки, которые
// оператор пойдёт править. Способность прочитать предел у настоящей базы
// проверена там, где она живёт (`pkg/db`, на живом Postgres).

import (
	"math"
	"strings"
	"testing"

	coredb "github.com/PRO-Robotech/corelib/db"
)

// На двух репликах пул 8 и 64 потока подписки со слушателями требуют 148 слотов.
func TestConnBudgetComplaint_RefusesTheMeasuredPosture(t *testing.T) {
	err := connBudgetComplaint(8, 2, 64, coredb.ConnCeiling{MaxConnections: 100, SuperuserReserved: 3})
	if err == nil {
		t.Fatal("148 обещанных соединений против 97 принимаемых — старт разрешён")
	}
	// Отказ читает ОПЕРАТОР: он обязан называть ручки и числа.
	for _, want := range []string{
		"KANAME_REPOSITORY__POSTGRES__MAX_CONNS",
		"KANAME_REPOSITORY__POSTGRES__REPLICA_BUDGET",
		"KANAME_API_SERVER__SUBSCRIPTION__MAX_STREAMS=64",
		"пул 8 + непуловые 66 = 74 на реплику × 2 реплик = 148",
		"база принимает 97",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("в отказе нет %q — отказ, не сказавший что чинить, стенд не поднимет:\n%v",
				want, err)
		}
	}
}

// ЗАКОННЫЙ БЛИЗНЕЦ: посадка, которая помещается, стартовать не мешает. Без него
// «отвергнуто» было бы неотличимо от «отвергается всё».
func TestConnBudgetComplaint_LetsAFittingPostureStart(t *testing.T) {
	if err := connBudgetComplaint(8, 1, 64, coredb.ConnCeiling{MaxConnections: 100, SuperuserReserved: 3}); err != nil {
		t.Fatalf("74 обещанных против 97 доступных отвергнуты: %v", err)
	}
}

// Необъявленный бюджет — отказ, а не пропуск: ноль обращает произведение в ноль.
func TestConnBudgetComplaint_UndeclaredBudgetIsRefused(t *testing.T) {
	if err := connBudgetComplaint(8, 0, 64, coredb.ConnCeiling{MaxConnections: 100, SuperuserReserved: 3}); err == nil {
		t.Error("бюджет реплик не объявлен — старт разрешён: «не объявлено» стало бы " +
			"означать «не ограничиваем»")
	}
}

func TestConnBudgetComplaint_RefusesCombinedPoolWhenPrimaryPoolFits(t *testing.T) {
	ceiling := coredb.ConnCeiling{MaxConnections: 78, SuperuserReserved: 3}
	if err := connBudgetComplaint(8, 1, 64, ceiling); err != nil {
		t.Fatalf("основной пул и 66 непуловых соединений должны помещаться в 75 слотов: %v", err)
	}
	err := connBudgetComplaint(8+4, 1, 64, ceiling)
	if err == nil || !strings.Contains(err.Error(), "пул 12 + непуловые 66 = 78") {
		t.Fatalf("оба пула и 66 непуловых соединений должны дать отказ на 78 слотах: %v", err)
	}
}

func TestConnBudgetComplaint_RefusesInvalidOrOverflowingBudget(t *testing.T) {
	for _, tc := range []struct {
		name     string
		replicas int
		streams  int
	}{
		{name: "zero streams", replicas: 1},
		{name: "negative streams", replicas: 1, streams: -1},
		{name: "listener addition", replicas: 1, streams: math.MaxInt},
		{name: "pool addition", replicas: 1, streams: math.MaxInt - backgroundDBConnections},
		{name: "replica multiplication", replicas: math.MaxInt, streams: 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := connBudgetComplaint(8, tc.replicas, tc.streams, coredb.ConnCeiling{MaxConnections: 100})
			if err == nil || !strings.HasPrefix(err.Error(), connBudgetPrefix) {
				t.Fatalf("ожидался диагностируемый отказ, получили %v", err)
			}
		})
	}
}
