// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard

import (
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
)

const (
	fixtureAccount   = "spiffe://" + moduleroster.DomainName + "/ns/kacho/sa/" + moduleidentity.AccountPrefix
	fixtureStorage   = "spiffe://" + moduleroster.DomainName + "/ns/storage/sa/" + moduleidentity.AccountPrefix
	fixtureOperator  = "spiffe://" + moduleroster.DomainName + "/ns/vpc-operator/sa/" + moduleidentity.AccountPrefix
	fixtureDataPlane = "spiffe://" + moduleroster.DomainName + "/ns/registry/sa/" + moduleidentity.AccountPrefix
	fixtureForeign   = "spiffe://" + moduleroster.DomainName + "/ns/intruder/sa/" + moduleidentity.AccountPrefix
)

// testModuleRoster — перечень личностей модулей, которым пробы пакета
// собирают стражей (kaname#984): признание модуля — объявленная пара, и проба,
// собравшая стража без перечня, судила бы мир, где модулем не признаётся никто.
//
// Пары — те, что пробы предъявляют как ЗАКОННЫХ модулей; формы, которые пробы
// предъявляют как чужие (необъявленное пространство, чужой домен, снятый
// оператор), сюда не входят намеренно.
func testModuleRoster() moduleidentity.Roster {
	entries := append(moduleroster.Entries(), "storage/"+moduleidentity.AccountPrefix+"storage=module-writer")
	r, err := moduleidentity.Parse(entries)
	if err != nil {
		panic("перечень личностей проб не разобрался: " + err.Error())
	}
	return r
}
