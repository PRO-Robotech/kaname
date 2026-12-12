// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"testing"

	"github.com/PRO-Robotech/corelib/ids"
	"gopkg.in/yaml.v3"

	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
)

const (
	ioriCheckPair        = "iori-check/kacho-iori"
	ioriRegistrationPair = "iori-registration/kacho-iori"
	ioriCheckSAN         = "spiffe://" + moduleroster.DomainName + "/ns/iori-check/sa/kacho-iori"
	ioriRegistrationSAN  = "spiffe://" + moduleroster.DomainName + "/ns/iori-registration/sa/kacho-iori"
	ioriWriterSAN        = "spiffe://" + moduleroster.DomainName + "/ns/iori-writer/sa/kacho-iori"
	ioriDataPlaneSAN     = "spiffe://" + moduleroster.DomainName + "/ns/iori-data/sa/kacho-iori"
)

type ioriReaders struct {
	ca, other     *moduleroster.CA
	roster        moduleidentity.Roster
	grants        moduleidentity.IORIProjectGrants
	project, acct string
	entries       []string
}

func newIORIReaders(t *testing.T) ioriReaders {
	t.Helper()
	w := ioriReaders{
		ca: moduleroster.NewCA(t, "iori-ca"), other: moduleroster.NewCA(t, "other-ca"),
		project: ids.NewID("prj"), acct: ids.NewID("acc"),
	}
	entries := append(moduleroster.Entries(),
		ioriCheckPair+"=iori-check@iori",
		ioriRegistrationPair+"=iori-registration-read@iori",
		"iori-writer/kacho-iori=module-writer@iori",
		"iori-data/kacho-iori=data-plane@iori",
	)
	var err error
	w.roster, err = moduleidentity.ParseWithIssuers(entries, moduleidentity.IssuerSet{
		"iori": {w.ca.Cert()}, "other": {w.other.Cert()},
	})
	if err != nil {
		t.Fatal(err)
	}
	w.entries = []string{
		ioriCheckPair + "=" + w.project + "/" + w.acct,
		ioriRegistrationPair + "=" + w.project + "/" + w.acct,
	}
	w.grants, err = moduleidentity.ParseIORIProjectGrants(w.roster, w.entries)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestIORIReadersAreDirectAndNonInterchangeable(t *testing.T) {
	w := newIORIReaders(t)
	check := w.ca.PeerContext(t, ioriCheckSAN)
	registration := w.ca.PeerContext(t, ioriRegistrationSAN)
	wrongIssuer := w.other.PeerContext(t, ioriRegistrationSAN)
	wrongCheckIssuer := w.other.PeerContext(t, ioriCheckSAN)
	wrongNamespace := w.ca.PeerContext(t, "spiffe://"+moduleroster.DomainName+"/ns/other/sa/kacho-iori")
	front := moduleroster.IdentityContext(ownFrontHopSAN)
	dataPlane := moduleroster.IdentityContext(rosterDataPlaneSAN)
	writer := w.ca.PeerContext(t, ioriWriterSAN)
	ioriDataPlane := w.ca.PeerContext(t, ioriDataPlaneSAN)

	for _, prod := range []bool{true, false} {
		p := NewCallerPolicy(prod, GatewayFrontedInternalRPCs()).WithModuleRoster(w.roster).WithOwnFrontHop(ownFrontHopSAN)
		if err := p.allow(check, internalCheckMethod); err != nil {
			t.Fatal(err)
		}
		if err := p.allow(registration, internalCheckRegistrationMethod); err != nil {
			t.Fatal(err)
		}
		requireDenied(t, p.allow(check, internalCheckRegistrationMethod), "Check peer → CheckRegistration")
		requireDenied(t, p.allow(registration, internalCheckMethod), "Registration peer → Check")
		requireDenied(t, p.allow(check, internalRegisterResourceMethod), "Check peer → RegisterResource")
		requireDenied(t, p.allow(registration, internalUnregisterResourceMethod), "Registration peer → UnregisterResource")
		requireDenied(t, p.allow(wrongIssuer, internalCheckRegistrationMethod), "wrong issuer under the exact Registration SAN")
		requireDenied(t, p.allow(wrongCheckIssuer, internalCheckMethod), "wrong issuer under the exact Check SAN")
		requireDenied(t, p.allow(wrongNamespace, internalCheckRegistrationMethod), "wrong certificate namespace")
		requireDenied(t, p.allow(front, internalCheckRegistrationMethod), "own REST hop → CheckRegistration")
		requireDenied(t, p.allow(dataPlane, internalCheckRegistrationMethod), "ordinary data plane → CheckRegistration")
		if err := p.allow(dataPlane, internalCheckMethod); err != nil {
			t.Fatalf("another module lost its data-plane Check: %v", err)
		}
		for _, method := range []string{internalRegisterResourceMethod, internalUnregisterResourceMethod, internalCloseChildParentMethod} {
			if err := p.allow(writer, method); err != nil {
				t.Fatalf("Iori registration writer lost %s: %v", method, err)
			}
		}
		for _, method := range []string{internalCheckMethod, internalCheckRegistrationMethod, authorizeCheckFullMethod, authorizeBatchCheckFullMethod} {
			requireDenied(t, p.allow(writer, method), "legacy Iori writer → "+method)
			requireDenied(t, p.allow(ioriDataPlane, method), "legacy Iori data plane → "+method)
		}

		p.sanRestricted[internalCheckMethod] = struct{}{}
		p.sanRestricted[internalCheckRegistrationMethod] = struct{}{}
		p.sanAllow = map[string]map[string]struct{}{
			internalCheckMethod:             {ioriRegistrationSAN: {}},
			internalCheckRegistrationMethod: {ioriRegistrationSAN: {}, rosterDataPlaneSAN: {}},
		}
		requireDenied(t, p.allow(check, internalCheckMethod), "dedicated Check cannot bypass a separate per-RPC refusal")
		requireDenied(t, p.allow(registration, internalCheckMethod), "per-RPC allow cannot exchange the Iori roles")
		requireDenied(t, p.allow(dataPlane, internalCheckRegistrationMethod), "per-RPC allow cannot grant Registration to another role")
		if err := p.allow(registration, internalCheckRegistrationMethod); err != nil {
			t.Fatalf("Registration peer meets both ceilings: %v", err)
		}

		public := NewPublicCallerPolicy(prod, PublicPeerCallableRPCs(), nil, nil).WithModuleRoster(w.roster)
		requireDenied(t, public.allow(check, publicProjectGetMethod), "Check peer on the public listener")
		requireDenied(t, public.allow(registration, internalCheckRegistrationMethod), "Registration peer on the public listener")
		admit := InternalFrontAdmission(prod, w.roster, moduleroster.Domain())
		if admit(w.ca.ConnectionState(t, ioriCheckSAN)) || admit(w.ca.ConnectionState(t, ioriRegistrationSAN)) ||
			admit(w.other.ConnectionState(t, ioriCheckSAN)) || admit(w.ca.ConnectionState(t, ioriWriterSAN)) ||
			admit(w.ca.ConnectionState(t, ioriDataPlaneSAN)) {
			t.Fatalf("REST front admitted a dedicated Iori peer (production=%v)", prod)
		}
	}
}

type ioriScopeStub struct {
	project, account string
	kind, object     string
	active           bool
	err              error
	calls            int
}

func (s *ioriScopeStub) ReadIORIObjectScope(_ context.Context, kind, object string) (string, string, bool, error) {
	s.calls++
	s.kind, s.object = kind, object
	return s.project, s.account, s.active, s.err
}

func TestIORIScopeChecksExactClassProjectAndAccount(t *testing.T) {
	w := newIORIReaders(t)
	check := w.ca.PeerContext(t, ioriCheckSAN)
	reg := w.ca.PeerContext(t, ioriRegistrationSAN)
	otherProject, otherAcct := ids.NewID("prj"), ids.NewID("acc")
	unavailable := errors.New("scope read failed")
	for _, tc := range []struct {
		name, subject, kind, object, relation string
		project, account                      string
		inactive, allowed, query              bool
		err                                   error
	}{
		{name: "native Project editor", subject: "user:usr_example", kind: "project", object: w.project, relation: "editor", allowed: true, query: true},
		{name: "scoped Config use", subject: "service_account:sva_example", kind: "iori_config", object: "icf-00000000000000001", relation: "v_useconfig", allowed: true, query: true},
		{name: "registered Application confirmation", subject: "user:usr_example", kind: "iori_application", object: "iap-00000000000000001", relation: "v_confirmapplicationregistration", allowed: true, query: true},
		{name: "foreign Project refused before SQL", subject: "user:usr_example", kind: "project", object: otherProject, relation: "viewer"},
		{name: "wrong Project returned by scope", subject: "user:usr_example", kind: "project", object: w.project, relation: "v_get", project: otherProject, query: true},
		{name: "wrong Account returned by scope", subject: "user:usr_example", kind: "project", object: w.project, relation: "admin", account: otherAcct, query: true},
		{name: "foreign Config", subject: "user:usr_example", kind: "iori_config", object: "icf-00000000000000001", relation: "v_useconfig", project: otherProject, query: true},
		{name: "active Config but wrong Account", subject: "user:usr_example", kind: "iori_config", object: "icf-00000000000000001", relation: "v_useconfig", account: otherAcct, query: true},
		{name: "pending Vault item has an ordinary negative outcome", subject: "user:usr_example", kind: "iori_config", object: "icf-00000000000000001", relation: "v_readconfig", inactive: true, query: true},
		{name: "active Environment permits independent pending-item create check", subject: "user:usr_example", kind: "iori_environment", object: "ien-00000000000000001", relation: "v_createconfig", allowed: true, query: true},
		{name: "database order by user in the enrolled Environment", subject: "user:usr_example", kind: "iori_environment", object: "ien-00000000000000001", relation: "v_requestdatabase", allowed: true, query: true},
		{name: "database order by service account in the enrolled Environment", subject: "service_account:sva_example", kind: "iori_environment", object: "ien-00000000000000001", relation: "v_requestdatabase", allowed: true, query: true},
		{name: "database order on a foreign Environment", subject: "user:usr_example", kind: "iori_environment", object: "ien-00000000000000001", relation: "v_requestdatabase", project: otherProject, query: true},
		{name: "database order on an inactive Environment", subject: "user:usr_example", kind: "iori_environment", object: "ien-00000000000000001", relation: "v_requestdatabase", inactive: true, query: true},
		{name: "database order on an Application", subject: "user:usr_example", kind: "iori_application", object: "iap-00000000000000001", relation: "v_requestdatabase"},
		{name: "scope outage is not absence", subject: "user:usr_example", kind: "iori_config", object: "icf-00000000000000001", relation: "v_useconfig", err: unavailable, query: true},
		{name: "malformed resource ID", subject: "user:usr_example", kind: "iori_config", object: "icf-example", relation: "v_useconfig"},
		{name: "Secret permission on Config", subject: "user:usr_example", kind: "iori_config", object: "icf-00000000000000001", relation: "v_usesecret"},
		{name: "Iori permission on Project", subject: "user:usr_example", kind: "project", object: w.project, relation: "v_useconfig"},
		{name: "generic Check cannot cross to Account", subject: "user:usr_example", kind: "account", object: w.acct, relation: "admin"},
		{name: "group subject", subject: "group:grp_example#member", kind: "project", object: w.project, relation: "viewer"},
		{name: "controller permission requires service account", subject: "user:usr_example", kind: "iori_environment", object: "ien-00000000000000001", relation: "v_readcontrollertarget"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := &ioriScopeStub{project: w.project, account: w.acct, active: !tc.inactive, err: tc.err}
			if tc.project != "" {
				scope.project = tc.project
			}
			if tc.account != "" {
				scope.account = tc.account
			}
			gate := NewIORIReadGate(w.roster, w.grants, scope)
			matched, allowed, err := gate.Check(check, tc.subject, tc.kind+":"+tc.object, tc.relation)
			if !matched || allowed != tc.allowed || !errors.Is(err, tc.err) {
				t.Fatalf("matched=%v allowed=%v err=%v; want matched=true allowed=%v err=%v", matched, allowed, err, tc.allowed, tc.err)
			}
			if tc.query && (scope.calls != 1 || scope.kind != tc.kind || scope.object != tc.object) || !tc.query && scope.calls != 0 {
				t.Fatalf("unexpected scope lookup (%d, %q, %q)", scope.calls, scope.kind, scope.object)
			}
		})
	}
	gate := NewIORIReadGate(w.roster, w.grants, nil)
	if acct, allowed := gate.AuthorizeRegistrationRead(reg, w.project); !allowed || acct != w.acct {
		t.Fatalf("registration grant returned %q, %v", acct, allowed)
	}
	if _, allowed := gate.AuthorizeRegistrationRead(reg, otherProject); allowed {
		t.Fatal("registration admitted for a Project outside the roster")
	}
	if _, allowed := gate.AuthorizeRegistrationRead(check, w.project); allowed {
		t.Fatal("decision reader admitted to the registration profile")
	}
}

func TestIORIRequestScopeDoesNotReplaceSharedScope(t *testing.T) {
	w := newIORIReaders(t)
	ctx := w.ca.PeerContext(t, ioriCheckSAN)
	shared := &ioriScopeStub{project: w.project, account: w.acct, active: true}
	closed := &ioriScopeStub{project: w.project, account: w.acct}
	gate := NewIORIReadGate(w.roster, w.grants, shared)
	request := gate.WithObjectScope(closed)
	const subject, resource, relation = "user:usr_example", "iori_environment:ien-00000000000000001", "v_requestdatabase"
	if matched, allowed, err := request.Check(ctx, subject, resource, relation); !matched || allowed || err != nil {
		t.Fatalf("request scope returned %t, %t, %v", matched, allowed, err)
	}
	if matched, allowed, err := gate.Check(ctx, subject, resource, relation); !matched || !allowed || err != nil {
		t.Fatalf("shared scope returned %t, %t, %v", matched, allowed, err)
	}
	if shared.calls != 1 || closed.calls != 1 {
		t.Fatal("a scope lookup crossed the request boundary")
	}
}

func TestIORIProjectGrantsAreExplicitPerReader(t *testing.T) {
	w := newIORIReaders(t)
	for name, entries := range map[string][]string{
		"missing registration reader": w.entries[:1],
		"different account owners":    {w.entries[0], ioriRegistrationPair + "=" + w.project + "/" + ids.NewID("acc")},
		"duplicate grant":             {w.entries[0], w.entries[1], w.entries[0]},
		"glob":                        {w.entries[0], ioriRegistrationPair + "=*/" + w.acct},
		"generic data plane":          {w.entries[0], w.entries[1], "registry/kacho-registry-dp=" + w.project + "/" + w.acct},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := moduleidentity.ParseIORIProjectGrants(w.roster, entries); err == nil {
				t.Fatal("unsafe Iori grant was accepted")
			}
		})
	}
}

func TestIORIRelationCeilingMatchesCatalogRevision2(t *testing.T) {
	// Exact deploy/kaname/iori.iam.yaml from Iori f9965f48f6827acffcbe2551320c072d7cb5965d.
	model, err := os.ReadFile("testdata/iori-revision-2.iam.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if digest := fmt.Sprintf("%x", sha256.Sum256(model)); digest != "8706ecc59baf26fbecb055e14f1ad9b841d5b47a39c68919d129f77560bc687e" {
		t.Fatalf("unexpected Iori revision 2 catalog SHA-256 %s", digest)
	}
	var manifest struct {
		Resources []struct {
			ObjectType string `yaml:"objectType"`
			Verbs      []struct {
				Class    string   `yaml:"class"`
				Subjects []string `yaml:"subjects"`
			} `yaml:"verbs"`
		} `yaml:"resources"`
	}
	if err := yaml.Unmarshal(model, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(ioriRelations) != len(manifest.Resources)+1 || !maps.Equal(ioriRelations["project"], map[string]bool{
		"viewer": true, "editor": true, "admin": true, "v_get": true,
	}) {
		t.Fatal("decision reader scopes differ from the Iori classes and four Project relations")
	}
	for _, resource := range manifest.Resources {
		expected := make(map[string]bool, len(resource.Verbs))
		for _, verb := range resource.Verbs {
			relation := "v_" + verb.Class
			expected[relation] = true
			if len(verb.Subjects) > 0 && ioriSubject("user:usr_example", relation) != slices.Contains(verb.Subjects, "user") {
				t.Errorf("user restriction differs for %s on %s", relation, resource.ObjectType)
			}
			if !ioriSubject("service_account:sva_example", relation) {
				t.Errorf("service account refused for %s on %s", relation, resource.ObjectType)
			}
		}
		if !maps.Equal(ioriRelations[resource.ObjectType], expected) {
			t.Errorf("relations for %s differ: got %v, want %v", resource.ObjectType, ioriRelations[resource.ObjectType], expected)
		}
	}
}
