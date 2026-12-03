// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/corelib/operations"
	accesskeys "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_keys"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/domain"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/webauthnverify"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAccessKeyRegistrationStartupReloadsSignedProfile(t *testing.T) {
	if testing.Short() {
		t.Skip("requires PostgreSQL")
	}
	for _, mode := range []string{"static", "published"} {
		t.Run(mode, func(t *testing.T) {
			ctx, owner, _, logger := bootRolesOnLiveBase(t)
			_, bundle := fullStartupTestBundle(t, ctx, owner)
			privileged := kanamepg.New(owner, nil)
			var revision int64
			var digest string
			if mode == "published" {
				first, err := privileged.BootstrapCatalogPublication(ctx, bundle, nil)
				require.NoError(t, err)
				revision, digest = first.Revision, first.Digest
			} else {
				require.NoError(t, privileged.StageFullAuthorityBundle(ctx, bundle))
				require.NoError(t, privileged.ActivateFullAuthorityBundle(ctx, bundle))
			}
			runtime := fullStartupRuntimePool(t, ctx, owner)
			runtimeName := runtime.Config().ConnConfig.User
			primary := kanamepg.New(runtime, nil)
			login, password := fullStartupRestrictedLogin(t, ctx, owner)
			const configure = `SELECT kaname.authority_role_actor_login_configure_v1($1::regrole,$2::regrole)`
			_, err := owner.Exec(ctx, configure, runtimeName, login)
			require.NoError(t, err)

			cfg := fullStartupCompositionConfig(t)
			cfg.Repository.Postgres.ReplicaBudget = 1
			cfg.AuthorityProtocol = config.AuthorityProtocolConfig{Participation: "participant", FullSemantics: true}
			const passwordEnv = "KANAME_TEST_ACCESS_KEY_STARTUP_ROLE_PASSWORD"
			t.Setenv(passwordEnv, password)
			cfg.Repository.Postgres.RoleWriter = config.RoleWriterConfig{User: login, PasswordFromEnv: passwordEnv, MaxConns: 2}
			makeServices := func() *services {
				h, err := accesskeys.NewHandler(accesskeys.Deps{
					Store: kanamepg.NewAccessKeyRepo(runtime), Freshness: kanamepg.NewHumanSessionFreshness(runtime),
					Methods: kanamepg.NewLoginMethodRepo(runtime), FreshnessWindow: 15 * time.Minute,
					Binding: webauthnverify.Binding{
						RPID: "webauthn.example.test", Origins: []string{"https://webauthn.example.test"},
						Algorithms: []webauthnverify.Algorithm{webauthnverify.AlgES256},
					},
				}, operations.NewRepo(runtime, "kaname"))
				require.NoError(t, err)
				return &services{accessKeyHandler: h}
			}
			load := func() (context.Context, *services, error) {
				pinned, profile, err := prepareFullStartup(ctx, cfg, runtime, logger)
				require.NoError(t, err)
				require.NotNil(t, profile)
				require.Equal(t, mode == "published", profile.publication != nil)
				seat, role, err := prepareRolePolicyPool(pinned, cfg, runtime, profile)
				require.NoError(t, err)
				t.Cleanup(seat.Close)
				svcs := makeServices()
				return pinned, svcs, svcs.wireAccessKeyRegistration(pinned, primary, profile, role, seat, nil)
			}
			user := ids.NewID(domain.PrefixUser)
			check := func(ctx context.Context, svcs *services, code codes.Code) {
				t.Helper()
				call := operations.WithPrincipal(ctx, operations.Principal{Type: "user", ID: user})
				// The enrollment and the session freshness gates both run before
				// parsing a registration payload or starting an operation.
				op, err := svcs.accessKeyHandler.FinishRegistration(call, &iamv1.FinishAccessKeyRegistrationRequest{
					UserId: user, Credential: &iamv1.RegistrationCredential{
						Id: []byte{1}, ClientDataJson: []byte{1}, AttestationObject: []byte{1},
					},
				})
				require.Nil(t, op)
				st := status.Convert(err)
				require.Equal(t, code, st.Code(), "%v", err)
				if code == codes.PermissionDenied {
					details := st.Details()
					require.Len(t, details, 1)
					info, ok := details[0].(*errdetails.ErrorInfo)
					require.True(t, ok)
					require.Equal(t, accesskeys.ReasonSessionNotFresh, info.GetReason())
				}
			}

			unsigned := makeServices()
			require.NoError(t, unsigned.wireAccessKeyRegistration(ctx, primary, nil, nil, nil, nil))
			check(ctx, unsigned, codes.Unavailable)

			pinned, svcs, err := load()
			require.NoError(t, err)
			check(pinned, svcs, codes.Unavailable)

			identity := bundle.Identity()
			const install = `SELECT kaname.authority_access_key_registration_install_v1($1::regrole,$2::regrole,$3,$4,$5,$6,$7)`
			args := []any{runtimeName, login, identity.ModelID, identity.CatalogID, identity.ProjectorVersion, revision, digest}
			_, err = owner.Exec(ctx, install, args...)
			require.NoError(t, err)
			pinned, svcs, err = load()
			require.NoError(t, err)
			check(pinned, svcs, codes.PermissionDenied)

			// Refreshing the same runtime and executor pair preserves its signed enrollment.
			_, err = owner.Exec(ctx, configure, runtimeName, login)
			require.NoError(t, err)
			pinned, svcs, err = load()
			require.NoError(t, err)
			check(pinned, svcs, codes.PermissionDenied)

			_, err = owner.Exec(ctx, install, args...)
			require.NoError(t, err)
			pinned, svcs, err = load()
			require.NoError(t, err)
			check(pinned, svcs, codes.PermissionDenied)
		})
	}
}
