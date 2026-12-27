// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// address_admission_test.go — EV-69 (а)/(б) приёмки
// `access-beyond-login-needs-a-verified-address.md` (kaname#456, Р5а): наш
// токен человека с неподтверждённым адресом на публичном слушателе
// недействителен — единственный отказ читателя, побайтно тот же, что у
// истёкшего токена; близнец — отметка на месте, принципал назван.
package presentedcred_test

import (
	"testing"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
)

func TestEV69_OurTokenOfTheUnverifiedIsNotAcceptedOnThePublicListener(t *testing.T) {
	s := newStand(t)
	raw := s.good(t)
	p, present, err := s.present(t, raw)
	if err != nil || !present || p.ID != testPrincipalID {
		t.Fatalf("EV-69 (б): отметка на месте — принципал назван (present=%v, id=%q, err=%v)", present, p.ID, err)
	}

	s.revs.unmark(testSubject)
	_, _, err = s.present(t, raw)
	if err == nil {
		t.Fatal("EV-69 (а): отметка снята — токен принят; контроль стоит только на выдаче")
	}
	assertSingleRefusal(t, err)

	delete(s.revs.unverified, testSubject)
	if p, present, err := s.present(t, raw); err != nil || !present || p.ID != testPrincipalID {
		t.Fatalf("EV-69: после подтверждения адреса принципал назван (present=%v, id=%q, err=%v)", present, p.ID, err)
	}

	expired := goodMint(s.key, s.now)
	expired.expiry = s.now.Add(-2 * tokenpolicy.ClockSkew)
	_, _, expErr := s.present(t, expired.sign(t))
	if expErr == nil || expErr.Error() != err.Error() {
		t.Fatalf("EV-69 (а): отказ побайтно тот же, что у истёкшего токена: %v против %v", err, expErr)
	}
}
