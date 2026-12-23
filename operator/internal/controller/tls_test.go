// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func newTLSInstallation(withPostgres bool) *KanameInstallation {
	i := &KanameInstallation{
		ObjectMeta: metav1.ObjectMeta{Name: "claim", Namespace: "team", UID: "claim-uid"},
		Spec: InstallationSpec{
			Access: AccessSpec{
				Domain: "kaname.example", TrustDomain: "example",
				RegistryToken: RegistryTokenSpec{Issuer: "https://registry.example:8443/iam/v1/token"},
			},
			TLS: TLSSpec{Certificates: map[string]CertificateSpec{}},
		},
	}
	roles := []string{"public-rest", "public-grpc", "internal-grpc", "internal-rest", "login-lane", "registry-token", "jwks", "metrics", "rest-upstream-client"}
	if withPostgres {
		i.Spec.Postgres.Provider = "CloudNativePG"
		i.Spec.Postgres.CloudNativePG = &CloudNativePGSpec{Cluster: &CNPGClusterSpec{}}
		roles = append(roles, "postgres-server", "postgres-replication")
	}
	for _, role := range roles {
		i.Spec.TLS.Certificates[role] = CertificateSpec{Source: CertificateSource{InternalCA: &IssuerReference{Name: "install"}}}
	}
	return i
}

func tlsTestClient(t *testing.T) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(scheme).Build()
}

func tlsTestSecret(t *testing.T, plan tlsPlan, name string) *corev1.Secret {
	t.Helper()
	for _, object := range append(plan.Retained, plan.Objects...) {
		if secret, ok := object.(*corev1.Secret); ok && secret.Name == name {
			return secret
		}
	}
	t.Fatalf("Secret %s missing from TLS plan", name)
	return nil
}

func tlsTestCertificate(t *testing.T, secret *corev1.Secret) *x509.Certificate {
	t.Helper()
	chain, err := parseCertificatePEM(secret.Data[corev1.TLSCertKey])
	if err != nil {
		t.Fatal(err)
	}
	return chain[0]
}

func TestTLSInternalCAProducesCanonicalIdentityAndStableRevision(t *testing.T) {
	ctx := context.Background()
	c := tlsTestClient(t)
	i := newTLSInstallation(true)
	plan, err := planTLS(ctx, c, i)
	if err != nil || !plan.Ready || len(plan.Retained) != 1 || len(plan.Certificates) != 11 {
		t.Fatalf("unexpected TLS plan: ready=%v retained=%d certificates=%d, %s, %v",
			plan.Ready, len(plan.Retained), len(plan.Certificates), plan.Message, err)
	}
	bundle := tlsTestSecret(t, plan, "claim-trust-bundle")
	ca := tlsTestSecret(t, plan, "claim-install-ca")
	if len(bundle.Data) != 1 || !bytes.Equal(bundle.Data[caKey], ca.Data[corev1.TLSCertKey]) || ca.Immutable == nil || !*ca.Immutable {
		t.Fatal("bundle must project only the retained CA certificate")
	}
	for role, dns := range map[string]string{
		"public-rest": "kaname.example", "registry-token": "registry.example",
		"public-grpc": "claim-api.team.svc.cluster.local", "internal-grpc": "claim-api.team.svc.cluster.local",
		"postgres-server": "claim-pg-rw.team.svc",
	} {
		leaf := tlsTestCertificate(t, tlsTestSecret(t, plan, plan.Certificates[role].SecretName))
		if err := leaf.VerifyHostname(dns); err != nil {
			t.Errorf("%s: %v", role, err)
		}
	}
	leaf := tlsTestCertificate(t, tlsTestSecret(t, plan, plan.Certificates["rest-upstream-client"].SecretName))
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != "spiffe://example/ns/team/sa/claim-api" {
		t.Fatalf("unexpected REST caller URI: %v", leaf.URIs)
	}
	leaf = tlsTestCertificate(t, tlsTestSecret(t, plan, plan.Certificates["postgres-replication"].SecretName))
	if leaf.Subject.CommonName != "streaming_replica" || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatal("unexpected PostgreSQL replication certificate identity")
	}
	ca.Annotations = map[string]string{retainedByAnnotation: string(i.UID)}
	if err := c.Create(ctx, ca); err != nil {
		t.Fatal(err)
	}
	for _, object := range plan.Objects {
		if keepDatabaseTLS(i, plan, object) {
			annotations := object.GetAnnotations()
			if annotations == nil {
				annotations = make(map[string]string)
			}
			annotations[retainedByAnnotation] = string(i.UID)
			object.SetAnnotations(annotations)
		} else {
			object.SetOwnerReferences([]metav1.OwnerReference{*metav1.NewControllerRef(i, groupVersion.WithKind("KanameInstallation"))})
		}
		if err := c.Create(ctx, object); err != nil {
			t.Fatal(err)
		}
	}
	again, err := planTLS(ctx, c, i)
	if err != nil || !again.Ready || again.Revision != plan.Revision || len(again.Retained) != 0 || len(again.Objects) != 1 {
		t.Fatalf("TLS plan did not reuse current material: ready=%v objects=%d retained=%d revision changed=%v, %s, %v",
			again.Ready, len(again.Objects), len(again.Retained), again.Revision != plan.Revision, again.Message, err)
	}
}

func TestTLSReconcilesRetainedCNPGCertManagerCertificate(t *testing.T) {
	ctx := context.Background()
	c := tlsTestClient(t)
	i := newTLSInstallation(true)
	i.Spec.TLS.Certificates["postgres-server"] = CertificateSpec{Source: CertificateSource{
		CertManager: &CertManagerDelivery{IssuerRef: IssuerReference{Name: "platform", Kind: "ClusterIssuer"}},
	}}
	plan, err := planTLS(ctx, c, i)
	if err != nil {
		t.Fatal(err)
	}
	for _, object := range plan.Objects {
		if object.GetName() != "claim-postgres-server" {
			continue
		}
		if !keepDatabaseTLS(i, plan, object) {
			t.Fatal("PostgreSQL Certificate must survive installation deletion")
		}
		object.SetAnnotations(map[string]string{retainedByAnnotation: string(i.UID)})
		if err := c.Create(ctx, object); err != nil {
			t.Fatal(err)
		}
		if _, err := planTLS(ctx, c, i); err != nil {
			t.Fatalf("already retained PostgreSQL Certificate blocks reconciliation: %v", err)
		}
		return
	}
	t.Fatal("PostgreSQL Certificate was not planned")
}

func TestTLSBundlePreservesCurrentPublicationForInvalidSource(t *testing.T) {
	ctx := context.Background()
	c := tlsTestClient(t)
	i := newTLSInstallation(false)
	initial, err := planTLS(ctx, c, i)
	if err != nil || !initial.Ready {
		t.Fatalf("could not build initial bundle: %s, %v", initial.Message, err)
	}
	ca := tlsTestSecret(t, initial, "claim-install-ca")
	ca.Annotations = map[string]string{retainedByAnnotation: string(i.UID)}
	if err := c.Create(ctx, ca); err != nil {
		t.Fatal(err)
	}
	target := tlsTestSecret(t, initial, "claim-trust-bundle")
	if err := c.Create(ctx, target); err != nil {
		t.Fatal(err)
	}
	i.Spec.TLS.TrustBundles.SecretRefs = []SecretKeyRef{{Name: ca.Name}, {NameSuffix: "-install-ca", Key: corev1.TLSCertKey}}
	deduped, err := planTLS(ctx, c, i)
	if err != nil || !deduped.Ready {
		t.Fatalf("could not deduplicate CA references: %s, %v", deduped.Message, err)
	}
	if actual := tlsTestSecret(t, deduped, target.Name).Data[caKey]; !bytes.Equal(actual, target.Data[caKey]) {
		t.Fatal("duplicated CA source changed the bundle")
	}
	i.Spec.TLS.TrustBundles.SecretRefs = append(i.Spec.TLS.TrustBundles.SecretRefs, SecretKeyRef{Name: "foreign-ca"})
	foreign := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: i.Namespace, Name: "foreign-ca"},
		Data:       map[string][]byte{caKey: tlsTestSecret(t, initial, "claim-public-rest-tls").Data[corev1.TLSCertKey]},
	}
	for _, invalid := range []bool{false, true} {
		if invalid {
			if err := c.Create(ctx, foreign); err != nil {
				t.Fatal(err)
			}
		}
		pending, err := planTLS(ctx, c, i)
		if err != nil || pending.Ready || !strings.Contains(pending.Message, foreign.Name) {
			t.Fatalf("invalid CA source did not gate readiness: %s, %v", pending.Message, err)
		}
		for _, object := range pending.Objects {
			if object.GetName() == target.Name {
				t.Fatal("an incomplete bundle would overwrite the previously published bundle")
			}
		}
	}
}

func TestTLSCertManagerSourcesAndGeneratedSecretConflict(t *testing.T) {
	ctx := context.Background()
	c := tlsTestClient(t)
	i := newTLSInstallation(false)
	i.Spec.TLS.Issuers = map[string]ManagedIssuer{"workload": {Mode: "CertManagerCA"}}
	i.Spec.TLS.Certificates["rest-upstream-client"] = CertificateSpec{Source: CertificateSource{
		CertManager: &CertManagerDelivery{IssuerRef: IssuerReference{Name: "workload"}, Delivery: "CSI"},
	}}
	i.Spec.TLS.Certificates["registry-token"] = CertificateSpec{Source: CertificateSource{
		CertManager: &CertManagerDelivery{IssuerRef: IssuerReference{Name: "external", Kind: "ClusterIssuer"}},
	}}
	plan, err := planTLS(ctx, c, i)
	if err != nil || plan.Ready || len(plan.Retained) != 2 {
		t.Fatalf("unexpected cert-manager plan: ready=%v retained=%d, %s, %v", plan.Ready, len(plan.Retained), plan.Message, err)
	}
	csi := plan.Certificates["rest-upstream-client"].CSI
	if csi == nil || csi.Driver != certManagerDriver || csi.VolumeAttributes[certManagerDriver+"/issuer-name"] != "claim-workload" ||
		csi.VolumeAttributes[certManagerDriver+"/uri-sans"] != "spiffe://example/ns/team/sa/claim-api" {
		t.Fatalf("incorrect CSI mapping: %+v", csi)
	}
	if err := c.Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: i.Namespace, Name: "claim-registry-token-tls"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := planTLS(ctx, c, i); !errors.Is(err, errResourceConflict) {
		t.Fatalf("preexisting Secret collision was not detected: %v", err)
	}
}

func TestTLSPlansOnlyProvenCertManagerSecretOwnership(t *testing.T) {
	const certificateName = "claim-registry-token"
	const secretName = certificateName + "-tls"
	owner := metav1.OwnerReference{
		APIVersion: certManagerGroup + "/v1", Kind: "Certificate", Name: certificateName, UID: "certificate-uid",
	}
	issuer := IssuerReference{Group: certManagerGroup, Kind: "ClusterIssuer", Name: "platform"}
	for _, scenario := range []struct {
		name     string
		retained bool
		owners   []metav1.OwnerReference
		target   string
		external bool
		wantLink bool
	}{
		{name: "generated", wantLink: true},
		{name: "already linked", owners: []metav1.OwnerReference{owner}},
		{name: "foreign owner", owners: []metav1.OwnerReference{{APIVersion: "v1", Kind: "Secret", Name: "foreign", UID: "foreign-uid"}}},
		{name: "changed Certificate target", target: "another-tls"},
		{name: "referenced as existing", external: true},
		{name: "retained Certificate", retained: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			ctx := t.Context()
			i := newTLSInstallation(false)
			if scenario.external {
				i.Spec.TLS.Certificates["public-rest"] = CertificateSpec{Source: CertificateSource{
					ExistingSecret: &ObjectReference{Name: secretName},
				}}
			}
			c := tlsTestClient(t)
			p := tlsPlanner{ctx: ctx, reader: c, installation: i}
			target := secretName
			if scenario.target != "" {
				target = scenario.target
			}
			certificate := p.certManagerObject("Certificate", certificateName, map[string]any{
				"secretName": target, "secretTemplate": p.certManagerSecretTemplate(false),
			})
			certificate.SetUID(owner.UID)
			if scenario.retained {
				certificate.SetAnnotations(map[string]string{retainedByAnnotation: string(i.UID)})
			} else {
				certificate.SetOwnerReferences([]metav1.OwnerReference{*metav1.NewControllerRef(i, groupVersion.WithKind("KanameInstallation"))})
			}
			if err := c.Create(ctx, certificate); err != nil {
				t.Fatal(err)
			}
			secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
				Namespace: i.Namespace, Name: secretName, UID: "secret-uid", OwnerReferences: scenario.owners,
				Annotations: map[string]string{
					certificateForAnnotation:           string(i.UID),
					"cert-manager.io/certificate-name": certificateName,
					"cert-manager.io/issuer-name":      issuer.Name,
					"cert-manager.io/issuer-kind":      issuer.Kind,
					"cert-manager.io/issuer-group":     issuer.Group,
				},
			}}
			secret.Data = map[string][]byte{corev1.TLSPrivateKeyKey: []byte("fixture key")}
			if err := c.Create(ctx, secret); err != nil {
				t.Fatal(err)
			}
			if _, err := p.certManagerSecret(certificate, secretName, issuer, scenario.retained); err != nil {
				t.Fatal(err)
			}
			if !scenario.wantLink {
				if len(p.plan.SecretOwners) != 0 {
					t.Fatal("unexpected Secret owner link")
				}
				return
			}
			if len(p.plan.SecretOwners) != 1 {
				t.Fatalf("expected one Secret owner link, got %d", len(p.plan.SecretOwners))
			}
			link := p.plan.SecretOwners[0]
			if link.Owner != owner || link.Secret.UID != secret.UID || link.Secret.ResourceVersion != secret.ResourceVersion ||
				len(link.Secret.OwnerReferences) != 0 || len(link.Secret.Data) != 0 {
				t.Fatal("link does not carry the exact Certificate owner and a metadata-only Secret snapshot")
			}
			stored := &corev1.Secret{}
			if err := c.Get(ctx, client.ObjectKeyFromObject(secret), stored); err != nil || len(stored.OwnerReferences) != 0 {
				t.Fatalf("planning mutated stored Secret metadata: %v", err)
			}
		})
	}
}

func TestTLSExistingSecretCanOnlyDependOnKeptCertificate(t *testing.T) {
	ctx := t.Context()
	i := newTLSInstallation(false)
	c := tlsTestClient(t)
	p := tlsPlanner{ctx: ctx, reader: c, installation: i}
	certificate := p.certManagerObject("Certificate", "claim-registry-token", nil)
	certificate.SetUID("certificate-uid")
	certificate.SetOwnerReferences([]metav1.OwnerReference{*metav1.NewControllerRef(i, groupVersion.WithKind("KanameInstallation"))})
	if err := c.Create(ctx, certificate); err != nil {
		t.Fatal(err)
	}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name: "claim-registry-token-tls", Namespace: i.Namespace,
		OwnerReferences: []metav1.OwnerReference{{
			APIVersion: certificate.GetAPIVersion(), Kind: certificate.GetKind(), Name: certificate.GetName(), UID: certificate.GetUID(),
		}},
		Annotations: map[string]string{certificateForAnnotation: string(i.UID), "cert-manager.io/certificate-name": certificate.GetName()},
	}}
	if err := p.checkExistingSecretOwner(secret); !errors.Is(err, errResourceConflict) {
		t.Fatalf("Secret linked to a Certificate due for pruning was accepted: %v", err)
	}
	i.Spec.TLS.Certificates["registry-token"] = CertificateSpec{Source: CertificateSource{CertManager: &CertManagerDelivery{Delivery: "Secret"}}}
	if err := p.checkExistingSecretOwner(secret); err != nil {
		t.Fatalf("Secret linked to a desired Certificate was rejected: %v", err)
	}
}

func TestTLSExistingSecretsAndExternalBundleAreOnlyRead(t *testing.T) {
	ctx := context.Background()
	c := tlsTestClient(t)
	i := newTLSInstallation(false)
	i.Spec.Postgres = PostgresSpec{Provider: "CloudNativePG", CloudNativePG: &CloudNativePGSpec{
		ClusterRef: &ObjectReference{Name: "existing-database"},
	}}
	bootstrap, err := planTLS(ctx, c, i)
	if err != nil || !bootstrap.Ready || len(bootstrap.Certificates) != 9 {
		t.Fatalf("existing PostgreSQL cluster should require only API leaves: %s, %v", bootstrap.Message, err)
	}
	for role, material := range bootstrap.Certificates {
		i.Spec.TLS.Certificates[role] = CertificateSpec{Source: CertificateSource{
			ExistingSecret: &ObjectReference{Kind: "Secret", Name: material.SecretName},
		}}
	}
	for _, object := range bootstrap.Objects {
		if err := c.Create(ctx, object); err != nil {
			t.Fatal(err)
		}
	}
	enabled := false
	i.Spec.TLS.TrustBundles.Enabled = &enabled
	plan, err := planTLS(ctx, c, i)
	if err != nil || !plan.Ready || len(plan.Objects) != 0 || len(plan.Retained) != 0 {
		t.Fatalf("external TLS should be read-only: ready=%v objects=%d retained=%d, %s, %v",
			plan.Ready, len(plan.Objects), len(plan.Retained), plan.Message, err)
	}
}
