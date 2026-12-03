// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"testing"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/service"
)

func TestListSubjectsAliasesFollowPermissionDeclarations(t *testing.T) {
	reg, err := seed.LoadPermissionRegistry(t.Context(), quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	aliases := buildListSubjectsAliases(reg.All())
	for action, want := range map[string]service.ListSubjectsActionTarget{
		"compute.instanceses.list": {CatalogKey: "compute.instance", ObjectType: "compute_instance"},
		"compute.instances.get":    {CatalogKey: "compute.instance", ObjectType: "compute_instance"},
		"iam.accounts.delete":      {CatalogKey: "iam.account", ObjectType: "account"},
		"iam.projects.delete":      {CatalogKey: "iam.project", ObjectType: "project"},
		"iam.service_accounts.get": {CatalogKey: "iam.serviceAccount", ObjectType: "iam_service_account"},
		"vpc.address_pools.get":    {CatalogKey: "vpc.addressPool", ObjectType: "vpc_address_pool"},
		"vpc.networks.get":         {CatalogKey: "vpc.network", ObjectType: "vpc_network"},
	} {
		if got := aliases[action]; got != want {
			t.Errorf("alias %s = %+v; want %+v", action, got, want)
		}
	}
	for _, action := range []string{
		"registry.repositories.get",
		"loadbalancer.networkLoadBalancers.get",
		"compute.instances.list",
	} {
		if alias, ok := aliases[action]; ok {
			t.Errorf("unexpected alias %s = %+v", action, alias)
		}
	}
}

func TestListSubjectsAliasesRejectConflictingAttributions(t *testing.T) {
	aliases := buildListSubjectsAliases([]seed.PermissionEntry{
		{FQN: "kacho.cloud.vpc.v1.NetworkService/Get", Permission: "vpc.shared.Get"},
		{FQN: "kacho.cloud.vpc.v1.SubnetService/Get", Permission: "vpc.shared.get"},
		{FQN: "kacho.cloud.vpc.v1.InternalNetworkService/Get", Permission: "vpc.shared.get"},
		{FQN: "kacho.cloud.compute.v1.InstanceService/Get", Permission: "vpc.other.get"},
		{FQN: "kacho.cloud.vpc.v1.NetworkService/List", Permission: "vpc.networks.list"},
	})
	for _, action := range []string{"vpc.shared.get", "vpc.other.get"} {
		if alias, ok := aliases[action]; ok {
			t.Errorf("unexpected alias %s = %+v", action, alias)
		}
	}
	if want := (service.ListSubjectsActionTarget{CatalogKey: "vpc.network", ObjectType: "vpc_network"}); aliases["vpc.networks.list"] != want {
		t.Errorf("unambiguous alias = %+v; want %+v", aliases["vpc.networks.list"], want)
	}
}
