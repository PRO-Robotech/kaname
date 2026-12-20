// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package deploy_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
)

func TestProdProfile_RenderedIORIProjectGrants(t *testing.T) {
	values := []string{chartDefaultsFile, overlayWithout(t, nil)}
	t.Run("no implicit grant", func(t *testing.T) {
		rendered := renderStandaloneChart(t, values)
		tree := renderedConfigTree(t, rendered)
		authn, ok := tree["authn"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, []any{}, authn["iori-project-grants"])
		require.NotContains(t, authn, "iori-history")
		require.NotContains(t, rendered, "mountPath: /run/kaname/iori-history")
	})
	t.Run("history owner receives a dedicated credential mount", func(t *testing.T) {
		for _, migrationSettings := range [][]string{
			nil,
			{"db.migrationDSNSecretName=external-migrator", "db.migrationDSNSecretKey=dsn"},
		} {
			settings := append([]string{"authn.ioriHistory.installationId=prod-west",
				"authn.ioriHistory.origin=https://history.example", "authn.ioriHistory.secretName=history-client"}, migrationSettings...)
			rendered := renderStandaloneChart(t, values, settings...)
			tree := renderedConfigTree(t, rendered)
			owner := tree["authn"].(map[string]any)["iori-history"].(map[string]any)
			require.Equal(t, "prod-west", owner["installation-id"])
			require.Equal(t, "https://history.example", owner["origin"])
			require.Equal(t, "/run/kaname/iori-history/signing.pub", owner["signing-key-file"])
			require.Contains(t, rendered, `secretName: "history-client"`)
			require.Contains(t, readRenderedInput(t, rendered).Mounts, "/run/kaname/iori-history")
			require.Equal(t, 1, strings.Count(rendered, "mountPath: /run/kaname/iori-history"))
		}
	})
	for _, prefix := range []string{moduleidentity.AccountPrefix, "local-svc-"} {
		t.Run("distinct peers receive only the declared project/"+prefix, func(t *testing.T) {
			const project = "prj0123456789abcdefg"
			const account = "acc0123456789abcdefg"
			checkPeer := "iori-check/" + prefix + "iori"
			registrationPeer := "iori-registration/" + prefix + "iori"
			checkGrant := checkPeer + "=" + project + "/" + account
			registrationGrant := registrationPeer + "=" + project + "/" + account
			var settings []string
			if prefix != moduleidentity.AccountPrefix {
				settings = append(settings, "authn.serviceNameForm="+prefix+"{service}",
					"authn.moduleIdentities[0]=gateway/"+prefix+"api-gateway=edge@internal")
			}
			rendered := renderStandaloneChart(t, values, append(settings,
				"authn.moduleIdentities[1]="+checkPeer+"=iori-check@internal",
				"authn.moduleIdentities[2]="+registrationPeer+"=iori-registration-read@internal",
				"authn.ioriProjectGrants[0]="+checkGrant,
				"authn.ioriProjectGrants[1]="+registrationGrant)...)
			input := readRenderedInput(t, rendered)
			requireCleanEnv(t)
			for name, value := range input.Envs {
				t.Setenv(name, value)
			}
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte(input.ConfigBody), 0o600))
			cfg, err := config.Load(path)
			require.NoError(t, err)
			require.Equal(t, []string{checkGrant, registrationGrant}, cfg.AuthN.IORIProjectGrants)
			require.Equal(t, prefix+"{service}", cfg.AuthN.ServiceNameForm)
			roster, err := moduleidentity.ServiceForm(cfg.AuthN.ServiceNameForm).ParseDeclared(cfg.AuthN.ModuleIdentities, []string{"internal"})
			require.NoError(t, err)
			grants, err := moduleidentity.ParseIORIProjectGrants(roster, cfg.AuthN.IORIProjectGrants)
			require.NoError(t, err)
			count := 0
			for _, identity := range roster.Identities() {
				if !identity.Profile.IORIRead() {
					continue
				}
				count++
				owner, ok := grants.AccountFor(identity, project)
				require.True(t, ok)
				require.Equal(t, account, owner)
				_, ok = grants.AccountFor(identity, "prj1123456789abcdefg")
				require.False(t, ok)
			}
			require.Equal(t, 2, count)
		})
	}
}
