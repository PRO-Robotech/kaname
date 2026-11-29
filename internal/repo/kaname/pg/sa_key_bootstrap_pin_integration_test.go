// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"testing"

	bootstraptoken "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/bootstrap_token"
	kaname "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestSAKeyBootstrapConfirmsExistingMapping(t *testing.T) {
	r := writerProtocolRig(t)
	seat, seatName, _ := roleActorFiniteLogin(t, r)
	privatePEM, fingerprint := saKeyBootstrapTestVerifier(t)
	otherPrivatePEM, otherFingerprint := saKeyBootstrapTestVerifier(t)

	install := func(pin any) error {
		_, err := r.admin.Exec(r.ctx, `SELECT kaname.authority_sa_key_issue_install_v1($1::regrole,$2::regrole,$3)`,
			r.role, seatName, pin)
		return err
	}
	ready := func() error {
		_, err := kanamepg.NewStagedSAKeyIssueWriter(r.ctx, r.repo, kanamepg.New(seat, nil), r.bundle)
		return err
	}
	require.NoError(t, install(nil))

	assertMintBoundary := func(private string, permitsSigner bool) {
		t.Helper()
		signer := &bootstrapSignerProbe{}
		useCase := bootstraptoken.NewMintUseCase(kanamepg.NewBootstrapStore(r.runtime), kanamepg.NewPoolTxBeginner(r.runtime),
			signer, bootstraptoken.Config{SigningKeyPEM: private, GatewayAudience: "https://api.example.com"})
		response, err := bootstraptoken.NewHandler(useCase).MintBootstrapToken(r.ctx, &iamv1.MintBootstrapTokenRequest{})
		require.Nil(t, response)
		require.Equal(t, codes.Unavailable, status.Code(err))
		if permitsSigner {
			require.Equal(t, 1, signer.calls)
		} else {
			require.Zero(t, signer.calls)
		}
	}
	assertMintBoundary(privatePEM, false)

	require.NoError(t, install(fingerprint))
	// The pin is bound before the bootstrap mapping exists.
	requireAccessDefinitionSQLState(t, install(otherFingerprint), "42501")
	requireAccessDefinitionSQLState(t, install(nil), "42501")
	require.NoError(t, install(""))
	require.NoError(t, ready())
	assertMintBoundary(privatePEM, true)
	assertMintBoundary(privatePEM, true)
	assertMintBoundary(otherPrivatePEM, false)
	requireAccessDefinitionSQLState(t, install(otherFingerprint), "42501")
	requireAccessDefinitionSQLState(t, install(nil), "42501")
	require.NoError(t, install(fingerprint))

	const pinTable = `kaname.authority_sa_key_bootstrap_pin`
	for _, acl := range []struct {
		name, privilege, grantee string
	}{
		{"table", "UPDATE", "PUBLIC"},
		{"column", "UPDATE(pem_sha256)", pgx.Identifier{seatName}.Sanitize()},
	} {
		t.Run(acl.name, func(t *testing.T) {
			_, err := r.admin.Exec(r.ctx, "GRANT "+acl.privilege+" ON "+pinTable+" TO "+acl.grantee)
			require.NoError(t, err)
			t.Cleanup(func() {
				_, err := r.admin.Exec(r.ctx, "REVOKE "+acl.privilege+" ON "+pinTable+" FROM "+acl.grantee)
				require.NoError(t, err)
			})
			requireAccessDefinitionSQLState(t, install(fingerprint), "42501")
			require.ErrorIs(t, ready(), kaname.ErrSemanticIdentityUnavailable)
			assertMintBoundary(privatePEM, false)
		})
	}
	require.NoError(t, ready())
	assertMintBoundary(privatePEM, true)

	id := bootstraptoken.DeriveIdentity()
	var actualPin string
	var mappings, audits int
	require.NoError(t, r.admin.QueryRow(r.ctx, `SELECT pem_sha256,
        (SELECT count(*) FROM ONLY kaname.service_account_oauth_clients WHERE id=$1 AND sva_id=$2),
        (SELECT count(*) FROM ONLY kaname.audit_outbox
           WHERE event_type='iam.sa_key.bootstrap_provisioned' AND event_payload->>'key_id'=$1)
        FROM ONLY kaname.authority_sa_key_bootstrap_pin WHERE singleton`, id.SocID, id.SvaID).
		Scan(&actualPin, &mappings, &audits))
	require.Equal(t, fingerprint, actualPin)
	require.Equal(t, 1, mappings)
	require.Equal(t, 1, audits)
}

type bootstrapSignerProbe struct{ calls int }

func (p *bootstrapSignerProbe) MintToken(context.Context, bootstraptoken.MintInput) (bootstraptoken.MintOutput, error) {
	p.calls++
	return bootstraptoken.MintOutput{}, bootstraptoken.ErrMintingUnavailable
}

func saKeyBootstrapTestVerifier(t *testing.T) (privatePEM, fingerprint string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})
	digest := sha256.Sum256(publicPEM)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})), hex.EncodeToString(digest[:])
}
