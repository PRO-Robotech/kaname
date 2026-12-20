// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard

import (
	"context"

	"github.com/PRO-Robotech/corelib/grpcsrv"

	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
)

type actorRosterKey struct{}

// ModuleActor names the authenticated peer using the same roster that checked
// its RPC. A foreign namespace or issuer never falls back to the seed form.
func ModuleActor(ctx context.Context) (subject, module string, ok bool) {
	if roster, configured := ctx.Value(actorRosterKey{}).(moduleidentity.Roster); configured {
		id, recognized := roster.FromContext(ctx)
		if !recognized {
			return "", "", false
		}
		return "service_account:" + ServiceAccountIDForService(id.Service), id.Service, true
	}
	// Direct repository callers only have the original verified certificate.
	san, verified := grpcsrv.CertIdentityFromContext(ctx)
	if !verified || san == "" {
		return "", "", false
	}
	_, account, ok := moduleidentity.ParseSAN(grpcsrv.CertIdentityDomainFromContext(ctx), san)
	if !ok {
		return "", "", false
	}
	svc, ok := moduleidentity.ServiceFromAccount(account)
	if !ok {
		return "", "", false
	}
	return "service_account:" + ServiceAccountIDForService(svc), svc, true
}
