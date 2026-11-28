// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"fmt"
	"testing"
	"time"

	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
)

func TestListSubjects_BindsNamedActionsToLiveCoordinates(t *testing.T) {
	facts, err := catalog.NewFacts(catalog.Halves{Live: catalog.Rows{
		Modules: []string{"loadbalancer", "vendor", "vpc"},
		Resources: []catalog.ResourceRow{
			{Module: "loadbalancer", Resource: "networkLoadBalancers", ObjectType: "nlb_network_load_balancer"},
			{Module: "vpc", Resource: "network", ObjectType: "vpc_network"},
			{Module: "vpc", Resource: "subnet", ObjectType: "vpc_subnet"},
			{Module: "vendor", Resource: "delivery.object", ObjectType: "vendor_delivery_object"},
		},
		Verbs: []catalog.VerbRow{
			{Module: "loadbalancer", Resource: "networkLoadBalancers", Verb: "get", PerObject: true},
			{Module: "vpc", Resource: "network", Verb: "get", PerObject: true},
			{Module: "vpc", Resource: "network", Verb: "list", PerObject: true},
			{Module: "vpc", Resource: "subnet", Verb: "get", PerObject: true},
			{Module: "vendor", Resource: "delivery.object", Verb: "inspect", PerObject: true},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	aliases := map[string]ListSubjectsActionTarget{
		"vpc.networks.get":    {CatalogKey: "vpc.network", ObjectType: "vpc_network"},
		"vpc.networks.delete": {CatalogKey: "vpc.network", ObjectType: "vpc_network"},
	}

	for _, c := range []struct {
		name, action, objectType, relation string
	}{
		{"canonical load balancer key", "loadbalancer.networkLoadBalancers.get", "nlb_network_load_balancer", "v_get"},
		{"delivered exact key", "vendor.delivery.object.Inspect", "vendor_delivery_object", "v_inspect"},
		{"undeclared delivery key", "vendor.delivery.other.inspect", "vendor_delivery_object", ""},
		{"declared permission", "vpc.networks.Get", "vpc_network", "v_get"},
		{"undeclared permission", "vpc.networks.list", "vpc_network", ""},
		{"declared permission without live verb", "vpc.networks.delete", "vpc_network", ""},
		{"sibling object type", "vpc.networks.get", "vpc_subnet", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := &relationRecorder{}
			svc := NewAuthorizeService(AuthorizeServiceConfig{
				Relations: rec, Catalog: catalog.Fixed{F: facts}, ListSubjectsAliases: aliases,
			})
			result, err := svc.ListSubjects(t.Context(), ListSubjectsRequest{
				ResourceType: c.objectType, ResourceID: "object", Action: c.action,
			})
			if c.relation == "" {
				if result != nil || err == nil || err.Error() != fmt.Sprintf("Illegal argument action %q", c.action) || rec.listedBy != "" {
					t.Fatalf("expected rejection before listing, got result=%v error=%v relation=%q", result, err, rec.listedBy)
				}
				return
			}
			if err != nil || result == nil || rec.listedBy != c.relation {
				t.Fatalf("expected relation %q, got result=%v error=%v relation=%q", c.relation, result, err, rec.listedBy)
			}
		})
	}
}

func TestListSubjects_ChecksAliasesAgainstPinnedFacts(t *testing.T) {
	const (
		action    = "vpc.networks.get"
		modelType = "vpc_network"
		canonical = "network"
	)
	facts := func(t *testing.T, resources []catalog.ResourceRow, verbs []catalog.VerbRow, retired ...catalog.ResourceRow) *catalog.Facts {
		t.Helper()
		f, err := catalog.NewFacts(catalog.Halves{
			Live:    catalog.Rows{Modules: []string{"vpc"}, Resources: resources, Verbs: verbs},
			Retired: catalog.Rows{Resources: retired},
		})
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	canonicalResource := catalog.ResourceRow{Module: "vpc", Resource: canonical, ObjectType: modelType}
	canonicalGet := catalog.VerbRow{Module: "vpc", Resource: canonical, Verb: "get", PerObject: true}
	live := facts(t, []catalog.ResourceRow{canonicalResource}, []catalog.VerbRow{canonicalGet})
	retired := facts(t, []catalog.ResourceRow{canonicalResource}, []catalog.VerbRow{canonicalGet},
		catalog.ResourceRow{Module: "vpc", Resource: "networks", ObjectType: "vpc_previous_network"})
	verbRemoved := facts(t, []catalog.ResourceRow{canonicalResource},
		[]catalog.VerbRow{{Module: "vpc", Resource: canonical, Verb: "list", PerObject: true}})
	canonicalRebound := facts(t, []catalog.ResourceRow{
		{Module: "vpc", Resource: canonical, ObjectType: "vpc_new_network"},
		{Module: "vpc", Resource: "newNetworkKey", ObjectType: modelType},
	}, []catalog.VerbRow{
		canonicalGet,
		{Module: "vpc", Resource: "newNetworkKey", Verb: "get", PerObject: true},
	})
	aliasAsLiveKey := facts(t, []catalog.ResourceRow{
		canonicalResource,
		{Module: "vpc", Resource: "networks", ObjectType: "vpc_new_network"},
	}, []catalog.VerbRow{
		canonicalGet,
		{Module: "vpc", Resource: "networks", Verb: "get", PerObject: true},
	})

	for _, c := range []struct {
		name             string
		fallback, pinned *catalog.Facts
		want             string
	}{
		{"pinned declaration survives a fallback change", verbRemoved, live, "v_get"},
		{"retired alias spelling", live, retired, ""},
		{"removed verb", live, verbRemoved, ""},
		{"changed canonical type", live, canonicalRebound, ""},
		{"live spelling uses its own type", live, aliasAsLiveKey, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, err := authzsnapshot.WithContext(t.Context(), &authzsnapshot.Snapshot{
				Revision: 1, Digest: "digest", ConfirmedAt: time.Now(), Plans: &authzmodel.Plans{}, Facts: c.pinned,
			})
			if err != nil {
				t.Fatal(err)
			}
			aliases := map[string]ListSubjectsActionTarget{
				action: {CatalogKey: "vpc." + canonical, ObjectType: modelType},
			}
			rec := &relationRecorder{}
			svc := NewAuthorizeService(AuthorizeServiceConfig{
				Relations: rec, Catalog: catalog.Fixed{F: c.fallback}, ListSubjectsAliases: aliases,
			})
			delete(aliases, action)
			result, err := svc.ListSubjects(ctx, ListSubjectsRequest{
				ResourceType: modelType, ResourceID: "object", Action: action,
			})
			if c.want == "" {
				if result != nil || err == nil || err.Error() != fmt.Sprintf("Illegal argument action %q", action) || rec.listedBy != "" {
					t.Fatalf("expected rejection before listing, got result=%v error=%v relation=%q", result, err, rec.listedBy)
				}
				return
			}
			if err != nil || result == nil || rec.listedBy != c.want {
				t.Fatalf("expected relation %q, got result=%v error=%v relation=%q", c.want, result, err, rec.listedBy)
			}
		})
	}
}
