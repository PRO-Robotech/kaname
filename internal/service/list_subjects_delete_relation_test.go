// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package service

// Держатели действия перечисляются по глагольному или явно названному отношению типа.

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/catalog"
)

// relationRecorder — хранилище, запоминающее отношение вопроса ListSubjects.
type relationRecorder struct {
	mockRelations
	mu       sync.Mutex
	listedBy string
}

func (r *relationRecorder) ListSubjects(_ context.Context, _, _, relation string, _ int, _ string) ([]string, string, error) {
	r.mu.Lock()
	r.listedBy = relation
	r.mu.Unlock()
	return []string{"user:usr-1"}, "", nil
}

func TestListSubjects_AsksTheNamedRelationOfTheType(t *testing.T) {
	src := catalog.Fixed{F: moduleVerbFacts(t)}
	cases := []struct {
		name, action, objectType, want string
		catalog                        catalog.Source
	}{
		{"удаление репозитория", "registry.repositories.delete", "registry_repository", "v_delete", src},
		{"чтение репозитория", "registry.repositories.get", "registry_repository", "v_get", src},
		{"перечисление репозиториев", "registry.repositories.list", "registry_repository", "v_list", src},
		{"явный ярус просмотра", "registry.repositories.viewer", "registry_repository", "viewer", src},
		{"явный ярус правки", "registry.repositories.editor", "registry_repository", "editor", src},
		{"явный ярус распорядителя", "iam.account.admin", "account", "admin", nil},
		{"объявленный глагол совпадает с именем яруса", "billing.invoice.admin", "billing_invoice", "v_admin", src},
		{"именованное отношение SSH", "compute.instances.ssh", "compute_instance", "ssh", src},
		{"именованное отношение консоли", "compute.instance.console", "compute_instance", "console", src},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := &relationRecorder{}
			svc := NewAuthorizeService(AuthorizeServiceConfig{Relations: rec, Catalog: c.catalog})
			res, err := svc.ListSubjects(context.Background(), ListSubjectsRequest{
				ResourceType: c.objectType, ResourceID: "obj1", Action: c.action, PageSize: 10,
			})
			if err != nil {
				t.Fatalf("ListSubjects(%s): %v", c.action, err)
			}
			if len(res.Subjects) != 1 {
				t.Fatalf("ListSubjects(%s): ответ хранилища не дошёл: %v", c.action, res.Subjects)
			}
			if rec.listedBy != c.want {
				t.Errorf("ListSubjects(%s на %s) спросил отношение %q, ждали %q", c.action, c.objectType, rec.listedBy, c.want)
			}
		})
	}
}

func TestListSubjects_RefusesUnknownActionsAndMismatchedResources(t *testing.T) {
	src := catalog.Fixed{F: moduleVerbFacts(t)}
	for _, c := range []struct{ action, objectType string }{
		{"vpc.network.delete", "vpc_network"},
		{"registry.repositories.create", "registry_repository"},
		{"registry.registries.get", "registry_repository"},
		{"registry.registries.viewer", "registry_repository"},
		{"billing.repositories.get", "registry_repository"},
		{"iam.project.admin", "account"},
		{"compute.instances.ssh", "vpc_network"},
		{"registry.repositories.super_admin", "registry_repository"},
	} {
		t.Run(c.action, func(t *testing.T) {
			rec := &relationRecorder{}
			svc := NewAuthorizeService(AuthorizeServiceConfig{Relations: rec, Catalog: src})
			_, err := svc.ListSubjects(context.Background(), ListSubjectsRequest{
				ResourceType: c.objectType, ResourceID: "obj1", Action: c.action, PageSize: 10,
			})
			if err == nil || err.Error() != fmt.Sprintf("Illegal argument action %q", c.action) || rec.listedBy != "" {
				t.Fatalf("ListSubjects(%s на %s): отказ до обращения к хранилищу, получены %v и отношение %q",
					c.action, c.objectType, err, rec.listedBy)
			}
		})
	}
}
