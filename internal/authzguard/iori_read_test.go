// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package authzguard

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/modelrender"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
	"github.com/PRO-Robotech/kaname/internal/testsupport/moduleroster"
)

const (
	ioriAccount          = moduleidentity.AccountPrefix + "iori"
	ioriCheckPair        = "iori-check/" + ioriAccount
	ioriRegistrationPair = "iori-registration/" + ioriAccount
	ioriCheckSAN         = "spiffe://" + moduleroster.DomainName + "/ns/iori-check/sa/" + ioriAccount
	ioriRegistrationSAN  = "spiffe://" + moduleroster.DomainName + "/ns/iori-registration/sa/" + ioriAccount
	ioriWriterSAN        = "spiffe://" + moduleroster.DomainName + "/ns/iori-writer/sa/" + ioriAccount
	ioriDataPlaneSAN     = "spiffe://" + moduleroster.DomainName + "/ns/iori-data/sa/" + ioriAccount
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
		listingPair+"=module-writer@iori",
		registryCheckPair+"=registry-check:reg_a@iori",
		ioriCheckPair+"=iori-check@iori",
		ioriRegistrationPair+"=iori-registration-read@iori",
		"iori-writer/"+ioriAccount+"=module-writer@iori",
		"iori-data/"+ioriAccount+"=data-plane@iori",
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
	wrongNamespace := w.ca.PeerContext(t, "spiffe://"+moduleroster.DomainName+"/ns/other/sa/"+ioriAccount)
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
	check := pinIORIPublication(t, w.ca.PeerContext(t, ioriCheckSAN), ioriPublication(t, 2))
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
		{name: "other native Project verb is outside reader scope", subject: "user:usr_example", kind: "project", object: w.project, relation: "v_update"},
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
	ctx := pinIORIPublication(t, w.ca.PeerContext(t, ioriCheckSAN), ioriPublication(t, 2))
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
		"generic data plane":          {w.entries[0], w.entries[1], "registry/" + moduleidentity.AccountPrefix + "registry-dp=" + w.project + "/" + w.acct},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := moduleidentity.ParseIORIProjectGrants(w.roster, entries); err == nil {
				t.Fatal("unsafe Iori grant was accepted")
			}
		})
	}
}

func TestIORIAccountScopeAcceptsClientIDsOnlyInTheAccountSlot(t *testing.T) {
	w := newIORIReaders(t)
	for _, id := range []string{"godjee", "dlputi1u", w.acct, "Godjee", "bad--id", "personal-cloud-dlputi1u", w.project} {
		grants, err := moduleidentity.ParseIORIProjectGrants(w.roster, []string{ioriCheckPair + "=" + w.project + "/" + id, ioriRegistrationPair + "=" + w.project + "/" + id})
		accepted := id == "godjee" || id == "dlputi1u" || id == w.acct
		if (err == nil) != accepted {
			t.Fatalf("account %q: %v", id, err)
		}
		if !accepted {
			continue
		}
		var checked int
		for _, reader := range w.roster.Identities() {
			if !reader.Profile.IORIRead() {
				continue
			}
			got, ok := grants.AccountFor(reader, w.project)
			if !ok || got != id {
				t.Fatalf("account scope %q: %q, %t", id, got, ok)
			}
			checked++
		}
		if checked != 2 {
			t.Fatalf("checked %d Iori readers", checked)
		}
	}
	if _, err := moduleidentity.ParseIORIProjectGrants(w.roster, []string{ioriCheckPair + "=godjee/" + w.acct, w.entries[1]}); err == nil {
		t.Fatal("client account accepted as project")
	}
}

func TestIORICheckUsesOnlyPinnedPublishedVerbsAndSubjectTypes(t *testing.T) {
	w := newIORIReaders(t)
	peer := w.ca.PeerContext(t, ioriCheckSAN)
	previous := ioriPublication(t, 2)
	current := ioriPublication(t, 3)
	const subject, environment, relation = "user:usr_example", "iori_environment:ien-00000000000000001", "v_readingresslogs"
	for _, tc := range []struct {
		name        string
		publication *authzsnapshot.Snapshot
		subject     string
		object      string
		relation    string
		allowed     bool
		wantErr     error
	}{
		{name: "missing pin", subject: subject, object: environment, relation: relation, wantErr: authzsnapshot.ErrUnconfirmed},
		{name: "verb absent from older publication", publication: &previous, subject: subject, object: environment, relation: relation},
		{name: "published verb accepts a user", publication: &current, subject: subject, object: environment, relation: relation, allowed: true},
		{name: "published verb excludes service accounts", publication: &current, subject: "service_account:sva_example", object: environment, relation: relation},
		{name: "same verb on another resource", publication: &current, subject: subject, object: "iori_application:iap-00000000000000001", relation: relation},
		{name: "a model relation alone cannot expose a tier", publication: &current, subject: subject, object: environment, relation: "parent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := peer
			if tc.publication != nil {
				ctx = pinIORIPublication(t, ctx, *tc.publication)
			}
			scope := &ioriScopeStub{project: w.project, account: w.acct, active: true}
			gate := NewIORIReadGate(w.roster, w.grants, scope)
			matched, allowed, err := gate.Check(ctx, tc.subject, tc.object, tc.relation)
			if !matched || allowed != tc.allowed || !errors.Is(err, tc.wantErr) {
				t.Fatalf("matched=%v allowed=%v err=%v; want matched=true allowed=%v err=%v", matched, allowed, err, tc.allowed, tc.wantErr)
			}
			if (scope.calls == 1) != tc.allowed {
				t.Fatalf("unexpected scope lookup count %d", scope.calls)
			}
		})
	}
	if ioriCheckRelation(&current, "another-module", "iori_environment", relation, "user") {
		t.Fatal("another module may ask about Iori's published verb")
	}
}

func ioriPublication(t *testing.T, revision int64) authzsnapshot.Snapshot {
	t.Helper()
	// Exact Iori manifests from f9965f48 (revision 2) and 5e041158 (revision 3).
	digests := map[int64]string{
		2: "8706ecc59baf26fbecb055e14f1ad9b841d5b47a39c68919d129f77560bc687e",
		3: "9bd362eb15d8adaf0042b5b2f83aa095b5ac82255a41b176cc57a2aa2d4f915b",
	}
	model, err := os.ReadFile(fmt.Sprintf("testdata/iori-revision-%d.iam.yaml", revision))
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(model))
	if digest != digests[revision] {
		t.Fatalf("unexpected Iori revision %d catalog SHA-256 %s", revision, digest)
	}
	document, err := manifest.Load(model)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := modulecatalog.RowsOf(document)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := catalog.NewFacts(catalog.Halves{Live: catalog.Rows{
		Modules: []string{rows.Module}, Resources: rows.Resources, Verbs: rows.Verbs,
	}})
	if err != nil {
		t.Fatal(err)
	}
	dsl := authzmodel.DSL
	for _, resource := range document.Resources {
		block, err := modelrender.Render(resource)
		if err != nil {
			t.Fatal(err)
		}
		dsl += "\n\n" + string(block)
	}
	plans, err := authzmodel.New(dsl)
	if err != nil {
		t.Fatal(err)
	}
	return authzsnapshot.Snapshot{Revision: revision, Digest: digest, ConfirmedAt: time.Now(), Facts: facts, Plans: plans}
}

func pinIORIPublication(t *testing.T, ctx context.Context, snapshot authzsnapshot.Snapshot) context.Context {
	t.Helper()
	pinned, err := authzsnapshot.WithContext(ctx, &snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return pinned
}
