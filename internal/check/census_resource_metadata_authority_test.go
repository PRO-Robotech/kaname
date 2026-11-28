// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/testsupport/platformtree"
)

type metadataSourceReplacement struct {
	fs.FS
	path string
	body []byte
}

func (s metadataSourceReplacement) ReadFile(name string) ([]byte, error) {
	if name == s.path {
		return s.body, nil
	}
	return fs.ReadFile(s.FS, name)
}

func TestResourceMetadataQuestionsRequireWiredAuthorization(t *testing.T) {
	source := os.DirFS(platformtree.Require(t))
	read, update, err := metadataAuthorizationProof(source)
	if err != nil || read == "" || update == "" {
		t.Fatalf("Get = %q, Update = %q, ошибка = %v", read, update, err)
	}
	for _, tc := range []struct {
		name, path, old, replacement string
		read, update                 bool
	}{
		{"другой reader", "cmd/kaname/wiring.go",
			"resourcemetadataapp.NewHandler(kanamepg.NewResourceMetadataRepo(pool, rolePlans))",
			"resourcemetadataapp.NewHandler(otherReader)", false, false},
		{"иной снимок чтения", metadataPG + "resource_metadata.go",
			"pgx.RepeatableRead", "pgx.ReadCommitted", false, true},
		{"отказ Get снят", metadataPG + "resource_metadata.go",
			"if !result.Allowed {", "if result.Allowed {", false, true},
		{"другой writer", "cmd/kaname/resource_metadata_update.go",
			"writers.InstalledResourceMetadataUpdate(ctx)", "writers.OtherWriter(ctx)", false, false},
		{"потерян допуск Update", metadataApp + "update_usecase.go",
			"authzguard.RequirePublicPrincipalACR(ctx, metadataUpdateRequiredACR)", "otherPrincipal(ctx)", true, false},
		{"отказ Update снят", metadataPG + "metadata_mutation_writer.go",
			"if !allowed {", "if allowed {", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, err := fs.ReadFile(source, tc.path)
			if err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(string(body), tc.old); n != 1 {
				t.Fatalf("совпадений для %q в %s: %d", tc.old, tc.path, n)
			}
			changed := metadataSourceReplacement{source, tc.path, []byte(strings.Replace(string(body), tc.old, tc.replacement, 1))}
			read, update, err := metadataAuthorizationProof(changed)
			if err != nil || (read != "") != tc.read || (update != "") != tc.update {
				t.Fatalf("Get = %q, Update = %q, ошибка = %v. Ожидали Get = %t, Update = %t", read, update, err, tc.read, tc.update)
			}
		})
	}
}
