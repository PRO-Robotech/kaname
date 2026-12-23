// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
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
	AddToScheme(scheme)
	return fake.NewClientBuilder().WithScheme(scheme).WithStatusSubresource(&KanameInstallation{}).Build()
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

type withoutCertManager struct {
	client.Reader
}

func (reader withoutCertManager) Get(ctx context.Context, key client.ObjectKey, object client.Object, opts ...client.GetOption) error {
	gvk := object.GetObjectKind().GroupVersionKind()
	if gvk.Group == certManagerGroup {
		return &meta.NoKindMatchError{GroupKind: schema.GroupKind{Group: gvk.Group, Kind: gvk.Kind}}
	}
	return reader.Reader.Get(ctx, key, object, opts...)
}

func newTLSRun(t *testing.T, i *KanameInstallation, c client.Client, reader client.Reader) *installationRun {
	t.Helper()
	if err := c.Create(t.Context(), i); err != nil {
		t.Fatal(err)
	}
	return &installationRun{Reconciler: &Reconciler{Client: c, Reader: reader}, i: i}
}

func syncTestTLS(t *testing.T, s *installationRun) tlsPlan {
	t.Helper()
	s.desired = make(map[string]bool)
	plan, err := s.syncTLS(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestTLSInternalCAKeepsLiveLeavesWithoutCertManager(t *testing.T) {
	i := newTLSInstallation(true)
	c := tlsTestClient(t)
	s := newTLSRun(t, i, c, withoutCertManager{c})
	initial := syncTestTLS(t, s)
	if !initial.Ready {
		t.Fatal(initial.Message)
	}
	name := initial.Certificates["metrics"].SecretName
	before := tlsTestSecret(t, initial, name)
	steady := syncTestTLS(t, s)
	if !steady.Ready || steady.Revision != initial.Revision {
		t.Fatalf("reconcile changed current TLS material: %s", steady.Message)
	}
	s.status.Inventory = append(s.status.Inventory, InventoryItem{
		APIVersion: certManagerGroup + "/v1", Kind: "Certificate", Name: i.Name + "-old-role", UID: "old-cert",
	})
	if pending, err := s.prune(t.Context(), func(item InventoryItem) bool { return !s.desired[inventoryKey(item)] }); pending || err != nil {
		t.Fatalf("cleanup touched desired leaves or waited on absent cert-manager CRDs: pending=%t err=%v", pending, err)
	}
	after := &corev1.Secret{}
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(before), after); err != nil {
		t.Fatal(err)
	}
	if before.ResourceVersion != after.ResourceVersion {
		t.Fatal("stable leaf should neither be replaced nor rewritten")
	}
}

func TestTLSInternalCARenewsAtDeadlineAndRevisesDeployment(t *testing.T) {
	ctx := t.Context()
	i := newTLSInstallation(false)
	c := tlsTestClient(t)
	metrics := i.Spec.TLS.Certificates["metrics"]
	metrics.Duration, metrics.RenewBefore = "6m", "5m"
	i.Spec.TLS.Certificates["metrics"] = metrics
	now := time.Now().UTC().Truncate(time.Second)
	initial, err := planTLSAt(ctx, c, i, now)
	if err != nil || !initial.Ready {
		t.Fatalf("initial TLS plan: %s, %v", initial.Message, err)
	}
	r := Reconciler{Client: c, Reader: c}
	for _, object := range initial.Retained {
		if err := r.ensure(ctx, i, object, true); err != nil {
			t.Fatal(err)
		}
	}
	for _, object := range initial.Objects {
		if err := r.ensure(ctx, i, object, false); err != nil {
			t.Fatal(err)
		}
	}
	beforeRenewal, err := planTLSAt(ctx, c, i, now.Add(59*time.Second))
	if err != nil || !beforeRenewal.Ready || beforeRenewal.Revision != initial.Revision {
		t.Fatalf("certificate was not stable before renewal: %s, %v", beforeRenewal.Message, err)
	}
	atRenewal, err := planTLSAt(ctx, c, i, now.Add(time.Minute))
	if err != nil || !atRenewal.Ready || len(atRenewal.Objects) != 2 || len(atRenewal.Retained) != 0 {
		t.Fatalf("renewal should update only the leaf and reconcile the bundle: %s, %v", atRenewal.Message, err)
	}
	name := initial.Certificates["metrics"].SecretName
	previous := tlsTestCertificate(t, tlsTestSecret(t, initial, name))
	renewed := tlsTestCertificate(t, tlsTestSecret(t, atRenewal, name))
	if previous.SerialNumber.Cmp(renewed.SerialNumber) == 0 || !renewed.NotAfter.After(previous.NotAfter) ||
		renewed.CheckSignatureFrom(tlsTestCertificate(t, tlsTestSecret(t, initial, i.Name+"-install-ca"))) != nil {
		t.Fatal("renewal did not issue a new certificate under the same CA")
	}
	workloads := workloadPlan{i: i, tls: initial, database: databasePlan{
		Runtime: databaseSecret("runtime"), Migrator: databaseSecret("migrator"), RoleWriter: databaseSecret("role-writer"),
	}}
	config := &corev1.ConfigMap{}
	before := workloads.deployment(config).Spec.Template.Annotations[revisionAnnotation]
	workloads.tls = atRenewal
	after := workloads.deployment(config).Spec.Template.Annotations[revisionAnnotation]
	if before == after || before == "" || after == "" {
		t.Fatal("renewal must change the Deployment Pod template without a spec update")
	}
	metrics.Source.InternalCA = &IssuerReference{Name: "new-root"}
	i.Spec.TLS.Certificates["metrics"] = metrics
	changedCA, err := planTLSAt(ctx, c, i, now)
	if err != nil || !changedCA.Ready {
		t.Fatalf("could not change the local issuer: %s, %v", changedCA.Message, err)
	}
	nextRoot := tlsTestCertificate(t, tlsTestSecret(t, changedCA, i.Name+"-new-root-ca"))
	changed := tlsTestCertificate(t, tlsTestSecret(t, changedCA, name))
	if changed.CheckSignatureFrom(nextRoot) != nil || changed.SerialNumber.Cmp(previous.SerialNumber) == 0 {
		t.Fatal("changing InternalCA must reissue the leaf before its renewal deadline")
	}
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

func TestTLSCertManagerBootstrapsDistinctRootsForCNPGAndCSI(t *testing.T) {
	ctx := t.Context()
	i := newTLSInstallation(true)
	i.Spec.TLS.Issuers = map[string]ManagedIssuer{
		"app": {Mode: "CertManagerCA"}, "db": {Mode: "CertManagerCA"},
	}
	for role, source := range map[string]CertManagerDelivery{
		"public-rest":          {IssuerRef: IssuerReference{Name: "app"}, Delivery: "CSI"},
		"jwks":                 {IssuerRef: IssuerReference{Name: "app"}},
		"postgres-server":      {IssuerRef: IssuerReference{Name: "db"}},
		"postgres-replication": {IssuerRef: IssuerReference{Name: "db"}},
	} {
		i.Spec.TLS.Certificates[role] = CertificateSpec{Source: CertificateSource{CertManager: &source}}
	}
	c := tlsTestClient(t)
	s := newTLSRun(t, i, c, c)
	initial := syncTestTLS(t, s)
	if initial.Ready || !strings.Contains(initial.Message, "Waiting for cert-manager CA Secret") {
		t.Fatalf("the planner must wait for cert-manager CA issuance: %s", initial.Message)
	}
	roots := make(map[string]*corev1.Secret)
	for _, logical := range []string{"app", "db"} {
		name := i.Name + "-" + logical
		selfSigned := getTestCertManagerObject(t, c, i, "Issuer", name+"-selfsigned")
		issuer := getTestCertManagerObject(t, c, i, "Issuer", name)
		rootCertificate := getTestCertManagerObject(t, c, i, "Certificate", name+"-ca")
		target, _, _ := unstructured.NestedString(issuer.Object, "spec", "ca", "secretName")
		issuerName, _, _ := unstructured.NestedString(rootCertificate.Object, "spec", "issuerRef", "name")
		isCA, _, _ := unstructured.NestedBool(rootCertificate.Object, "spec", "isCA")
		_, selfSignedConfigured, _ := unstructured.NestedMap(selfSigned.Object, "spec", "selfSigned")
		if target != rootCertificate.GetName() || issuerName != selfSigned.GetName() || !isCA || !selfSignedConfigured {
			t.Fatal("incomplete managed CA bootstrap")
		}
		now := time.Now()
		root, err := newTLSSecret(i.Namespace, target, &x509.Certificate{
			Subject: pkix.Name{CommonName: target}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage:  x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		root.Annotations = tlsIssuedAnnotations(i, target, selfSigned.GetName())
		if err := c.Create(ctx, root); err != nil {
			t.Fatal(err)
		}
		roots[logical] = root
	}
	for role, logical := range map[string]string{"jwks": "app", "postgres-server": "db", "postgres-replication": "db"} {
		certificate := getTestCertManagerObject(t, c, i, "Certificate", i.Name+"-"+role)
		secret := makeTestLeaf(t, i, role, initial.Certificates[role].SecretName, roots[logical])
		secret.Annotations = tlsIssuedAnnotations(i, certificate.GetName(), i.Name+"-"+logical)
		issuer, _, _ := unstructured.NestedString(certificate.Object, "spec", "issuerRef", "name")
		if issuer != i.Name+"-"+logical {
			t.Fatalf("certificate %s recorded the wrong CA Issuer: %s", role, issuer)
		}
		if err := c.Create(ctx, secret); err != nil {
			t.Fatal(err)
		}
	}
	ready := syncTestTLS(t, s)
	if !ready.Ready {
		t.Fatal(ready.Message)
	}
	bundle := tlsTestSecret(t, ready, ready.BundleSecretName)
	chain, err := parseCertificatePEM(bundle.Data[caKey])
	if err != nil || len(chain) != 3 || len(bundle.Data) != 1 {
		t.Fatalf("expected a public bundle containing every distinct root: count=%d err=%v", len(chain), err)
	}
	for _, root := range roots {
		if !bytes.Contains(bundle.Data[caKey], root.Data[corev1.TLSCertKey]) {
			t.Fatalf("bundle does not contain %s", root.Name)
		}
	}
	csi := ready.Certificates["public-rest"].CSI
	if csi == nil || csi.VolumeAttributes[certManagerDriver+"/issuer-name"] != i.Name+"-app" {
		t.Fatal("CSI volume must use the namespaced CA Issuer")
	}
	postgres, err := planDatabase(i, ready.BundleSecretName, ready.Certificates["postgres-server"].SecretName,
		ready.Certificates["postgres-replication"].SecretName)
	if err != nil {
		t.Fatal(err)
	}
	cluster := postgres.Cluster.(*unstructured.Unstructured)
	for _, field := range []string{"serverCASecret", "clientCASecret"} {
		name, _, _ := unstructured.NestedString(cluster.Object, "spec", "certificates", field)
		if name != bundle.Name {
			t.Errorf("CNPG %s should use %s, got %s", field, bundle.Name, name)
		}
	}
	jwks := i.Spec.TLS.Certificates["jwks"]
	jwks.Source.CertManager.IssuerRef.Name = "db"
	i.Spec.TLS.Certificates["jwks"] = jwks
	if err := c.Update(ctx, i); err != nil {
		t.Fatal(err)
	}
	pending := syncTestTLS(t, s)
	if pending.Ready || !strings.Contains(pending.Message, "Waiting for certificate jwks") {
		t.Fatalf("a leaf from the previous Issuer was accepted during CA changes: %s", pending.Message)
	}
	name := ready.Certificates["jwks"].SecretName
	stored := &corev1.Secret{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: i.Namespace, Name: name}, stored); err != nil {
		t.Fatal(err)
	}
	stored.Data = makeTestLeaf(t, i, "jwks", name, roots["db"]).Data
	stored.Annotations = tlsIssuedAnnotations(i, i.Name+"-jwks", i.Name+"-db")
	if err := c.Update(ctx, stored); err != nil {
		t.Fatal(err)
	}
	reissued := syncTestTLS(t, s)
	if !reissued.Ready || reissued.Revision == ready.Revision {
		t.Fatalf("reissued leaf did not restore readiness under the new CA: %s", reissued.Message)
	}
}

func TestTLSGeneratedSourceSwitchLeavesPreviousSecretAvailable(t *testing.T) {
	const role = "login-lane"
	certManager := CertificateSource{CertManager: &CertManagerDelivery{IssuerRef: IssuerReference{Name: "platform"}}}
	internal := CertificateSource{InternalCA: &IssuerReference{Name: "install"}}
	for _, tc := range []struct {
		name       string
		before     CertificateSource
		after      CertificateSource
		wantSuffix string
	}{
		{"to cert-manager", internal, certManager, "-cert-manager-tls"},
		{"to InternalCA", certManager, internal, "-internal-tls"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			i := newTLSInstallation(false)
			i.Spec.TLS.Certificates[role] = CertificateSpec{Source: tc.before}
			c := tlsTestClient(t)
			s := newTLSRun(t, i, c, c)
			initial := syncTestTLS(t, s)
			certificateName := i.Name + "-" + role
			oldName := certificateName + "-tls"
			root := &corev1.Secret{}
			if err := c.Get(ctx, client.ObjectKey{Namespace: i.Namespace, Name: i.Name + "-install-ca"}, root); err != nil {
				t.Fatal(err)
			}
			issue := func(name string) {
				t.Helper()
				leaf := makeTestLeaf(t, i, role, name, root)
				leaf.Annotations = tlsIssuedAnnotations(i, certificateName, "platform")
				if err := c.Create(ctx, leaf); err != nil {
					t.Fatal(err)
				}
			}
			if tc.before.CertManager != nil {
				if initial.Ready {
					t.Fatal("initial cert-manager Secret has yet to be issued")
				}
				earlySwitch := i.DeepCopyObject().(*KanameInstallation)
				earlySwitch.Spec.TLS.Certificates[role] = CertificateSpec{Source: tc.after}
				early, err := planTLS(ctx, c, earlySwitch)
				if err != nil || !early.Ready || early.Certificates[role].SecretName != certificateName+tc.wantSuffix {
					t.Fatalf("switch before first issuance would let two controllers write the same Secret: %s, %v", early.Message, err)
				}
				issue(oldName)
				initial = syncTestTLS(t, s)
			}
			if !initial.Ready || initial.Certificates[role].SecretName != oldName {
				t.Fatalf("unexpected initial Secret: %s", initial.Message)
			}
			key := client.ObjectKey{Namespace: i.Namespace, Name: oldName}
			old := &corev1.Secret{}
			if err := c.Get(ctx, key, old); err != nil {
				t.Fatal(err)
			}
			i.Spec.TLS.Certificates[role] = CertificateSpec{Source: tc.after}
			if err := c.Update(ctx, i); err != nil {
				t.Fatal(err)
			}
			replacement := syncTestTLS(t, s)
			newName := certificateName + tc.wantSuffix
			if replacement.Certificates[role].SecretName != newName {
				t.Fatalf("replacement should use %s, got %s", newName, replacement.Certificates[role].SecretName)
			}
			if tc.after.CertManager != nil {
				if replacement.Ready {
					t.Fatal("replacement cert-manager Secret has yet to be issued")
				}
				issue(newName)
				replacement = syncTestTLS(t, s)
			}
			if !replacement.Ready || replacement.Revision == initial.Revision {
				t.Fatalf("replacement did not produce a new ready TLS plan: %s", replacement.Message)
			}
			previous := &corev1.Secret{}
			if err := c.Get(ctx, key, previous); err != nil || previous.ResourceVersion != old.ResourceVersion {
				t.Fatalf("old Secret was modified before rollout: %v", err)
			}
			if _, err := s.prune(ctx, func(item InventoryItem) bool { return !s.desired[inventoryKey(item)] }); err != nil {
				t.Fatal(err)
			}
			if tc.before.InternalCA != nil {
				if err := c.Get(ctx, key, &corev1.Secret{}); !apierrors.IsNotFound(err) {
					t.Fatalf("obsolete InternalCA Secret was not pruned: %v", err)
				}
			} else {
				certificate := (&tlsPlanner{installation: i}).certManagerObject("Certificate", certificateName, nil)
				if err := c.Get(ctx, client.ObjectKeyFromObject(certificate), certificate); !apierrors.IsNotFound(err) {
					t.Fatalf("obsolete cert-manager Certificate was not pruned: %v", err)
				}
				// The fake client does not perform Kubernetes garbage collection.
				if err := c.Delete(ctx, previous); err != nil {
					t.Fatal(err)
				}
			}
			stable := syncTestTLS(t, s)
			if !stable.Ready || stable.Certificates[role].SecretName != newName || stable.Revision != replacement.Revision {
				t.Fatalf("removing the old Secret changed the active material: %s", stable.Message)
			}

			external := makeTestLeaf(t, i, role, "supplied-login-tls", root)
			if err := c.Create(ctx, external); err != nil {
				t.Fatal(err)
			}
			i.Spec.TLS.Certificates[role] = CertificateSpec{Source: CertificateSource{ExistingSecret: &ObjectReference{Name: external.Name}}}
			if err := c.Update(ctx, i); err != nil {
				t.Fatal(err)
			}
			supplied := syncTestTLS(t, s)
			if !supplied.Ready || supplied.Certificates[role].SecretName != external.Name {
				t.Fatalf("supplied Secret was not used: %s", supplied.Message)
			}
			if _, err := s.prune(ctx, func(item InventoryItem) bool { return !s.desired[inventoryKey(item)] }); err != nil {
				t.Fatal(err)
			}
			actual := &corev1.Secret{}
			if err := c.Get(ctx, client.ObjectKeyFromObject(external), actual); err != nil || actual.ResourceVersion != external.ResourceVersion {
				t.Fatalf("supplied Secret was modified during cleanup: %v", err)
			}
		})
	}
}

func getTestCertManagerObject(t *testing.T, reader client.Reader, i *KanameInstallation, kind, name string) *unstructured.Unstructured {
	t.Helper()
	p := tlsPlanner{installation: i}
	object := p.certManagerObject(kind, name, nil)
	if err := reader.Get(t.Context(), client.ObjectKeyFromObject(object), object); err != nil {
		t.Fatal(err)
	}
	return object
}

func tlsIssuedAnnotations(i *KanameInstallation, certificate, issuer string) map[string]string {
	return map[string]string{
		certificateForAnnotation:           string(i.UID),
		"cert-manager.io/certificate-name": certificate,
		"cert-manager.io/issuer-name":      issuer,
		"cert-manager.io/issuer-kind":      "Issuer",
		"cert-manager.io/issuer-group":     certManagerGroup,
	}
}

func makeTestLeaf(t *testing.T, i *KanameInstallation, role, name string, root *corev1.Secret) *corev1.Secret {
	t.Helper()
	requests, err := tlsLeafRequests(i)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca, signer, err := localSigningCA(root, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range requests {
		if request.role != role {
			continue
		}
		template := &x509.Certificate{
			Subject: pkix.Name{CommonName: request.commonName}, DNSNames: request.dnsNames,
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{request.usage},
			NotBefore:   now.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute),
		}
		leaf, err := newTLSSecret(i.Namespace, name, template, ca, signer)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	t.Fatalf("no request for %s", role)
	return nil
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
			if _, _, err := p.certManagerSecret(certificate, secretName, "", issuer, scenario.retained); err != nil {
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
