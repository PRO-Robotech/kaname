// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	caKey                         = "ca.crt"
	certManagerGroup              = "cert-manager.io"
	certManagerDriver             = "csi.cert-manager.io"
	certificateForAnnotation      = "install.kaname.cloud/certificate-for"
	certificateDurationAnnotation = "install.kaname.cloud/certificate-duration"
	cnpgReloadLabel               = "cnpg.io/reload"
	defaultLeafDuration           = 90 * 24 * time.Hour
	defaultRootDuration           = 10 * 365 * 24 * time.Hour
)

type tlsPlan struct {
	Objects          []client.Object
	Retained         []client.Object
	SecretOwners     []certificateSecretOwner
	BundleSecretName string
	BundleKey        string
	Revision         string
	Certificates     map[string]certificateMaterial
	Ready            bool
	Message          string
}

type certificateSecretOwner struct {
	Secret *corev1.Secret
	Owner  metav1.OwnerReference
}

type certificateMaterial struct {
	SecretName string
	CSI        *corev1.CSIVolumeSource
}

type leafRequest struct {
	role        string
	dnsNames    []string
	commonName  string
	uri         *url.URL
	usage       x509.ExtKeyUsage
	publicTrust bool
	duration    time.Duration
	renewBefore time.Duration
}

type plannedLeaf struct {
	request leafRequest
	chain   []*x509.Certificate
}

type tlsPlanner struct {
	ctx           context.Context
	reader        client.Reader
	installation  *KanameInstallation
	now           time.Time
	plan          tlsPlan
	pending       string
	leaves        []plannedLeaf
	localRoots    map[string]*corev1.Secret
	managedRoots  map[string]*corev1.Secret
	automaticRefs []SecretKeyRef
}

func planTLS(ctx context.Context, reader client.Reader, i *KanameInstallation) (tlsPlan, error) {
	return planTLSAt(ctx, reader, i, time.Now())
}

func planTLSAt(ctx context.Context, reader client.Reader, i *KanameInstallation, now time.Time) (tlsPlan, error) {
	requests, err := tlsLeafRequests(i)
	if err != nil {
		return tlsPlan{}, err
	}
	p := tlsPlanner{
		ctx: ctx, reader: reader, installation: i, now: now,
		plan:       tlsPlan{Certificates: make(map[string]certificateMaterial, len(requests))},
		localRoots: make(map[string]*corev1.Secret), managedRoots: make(map[string]*corev1.Secret),
	}
	for _, request := range requests {
		if err := p.planLeaf(request, i.Spec.TLS.Certificates[request.role].Source); err != nil {
			return tlsPlan{}, fmt.Errorf("certificate %s: %w", request.role, err)
		}
	}
	bundle, target, err := p.planTrustBundle(i.Spec.TLS.TrustBundles)
	if err != nil {
		return tlsPlan{}, err
	}
	if len(bundle) != 0 {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(bundle)
		for _, leaf := range p.leaves {
			if !leaf.trustedBy(roots, p.now) {
				p.waitFor("Certificate %s does not chain to a trusted CA", leaf.request.role)
			}
		}
	}
	if p.pending != "" {
		p.plan.Message = p.pending
		return p.plan, nil
	}
	if target != nil {
		p.plan.Objects = append(p.plan.Objects, target)
	}
	// The revision fingerprints public material only. Secret contents outside the
	// certificate chain, including private keys, are never included.
	revision := sha256.New()
	for _, leaf := range p.leaves {
		for _, cert := range leaf.chain {
			revision.Write(cert.Raw)
		}
	}
	revision.Write(bundle)
	materials, err := json.Marshal(p.plan.Certificates)
	if err != nil {
		return tlsPlan{}, err
	}
	revision.Write(materials)
	p.plan.Revision = hex.EncodeToString(revision.Sum(nil))
	p.plan.Ready = true
	p.plan.Message = "TLS certificates and trust bundle are ready"
	return p.plan, nil
}

func tlsLeafRequests(i *KanameInstallation) ([]leafRequest, error) {
	registryIssuer, err := url.Parse(i.Spec.Access.RegistryToken.Issuer)
	if err != nil || registryIssuer.Scheme != "https" || registryIssuer.Hostname() == "" {
		return nil, errors.New("access.registryToken.issuer must be an HTTPS URL with a host")
	}
	if i.Spec.Access.Domain == "" || i.Spec.Access.TrustDomain == "" {
		return nil, errors.New("access.domain and access.trustDomain are required")
	}
	api := i.Name + "-api." + i.Namespace + ".svc.cluster.local"
	internal := i.Name + "-internal." + i.Namespace + ".svc.cluster.local"
	requests := []leafRequest{
		{role: "public-rest", dnsNames: []string{i.Spec.Access.Domain}, publicTrust: true},
		{role: "public-grpc", dnsNames: []string{api, i.Spec.Access.Domain}},
		{role: "internal-grpc", dnsNames: []string{api, internal}},
		{role: "internal-rest", dnsNames: []string{internal}},
		{role: "login-lane", dnsNames: []string{internal}},
		{role: "registry-token", dnsNames: []string{registryIssuer.Hostname()}, publicTrust: true},
		{role: "jwks", dnsNames: []string{internal}},
		{role: "metrics", dnsNames: []string{internal}},
		{
			role: "rest-upstream-client", usage: x509.ExtKeyUsageClientAuth,
			uri: &url.URL{Scheme: "spiffe", Host: i.Spec.Access.TrustDomain, Path: "/ns/" + i.Namespace + "/sa/" + i.Name + "-api"},
		},
	}
	if managedPostgresTLS(i) {
		requests = append(requests,
			leafRequest{
				role: "postgres-server",
				dnsNames: slices.Concat(serviceDNSNames(i.Name+"-pg-rw", i.Namespace),
					serviceDNSNames(i.Name+"-pg-r", i.Namespace), serviceDNSNames(i.Name+"-pg-ro", i.Namespace)),
			},
			leafRequest{role: "postgres-replication", commonName: "streaming_replica", usage: x509.ExtKeyUsageClientAuth},
		)
	}
	for index := range requests {
		request := &requests[index]
		spec, ok := i.Spec.TLS.Certificates[request.role]
		if !ok {
			return nil, fmt.Errorf("spec.tls.certificates.%s is required", request.role)
		}
		if request.usage == 0 {
			request.usage = x509.ExtKeyUsageServerAuth
		}
		request.dnsNames = append(slices.Clone(request.dnsNames), spec.DNSNames...)
		slices.Sort(request.dnsNames)
		request.dnsNames = slices.Compact(request.dnsNames)
		request.duration, err = tlsDuration(spec.Duration, defaultLeafDuration)
		if err != nil {
			return nil, fmt.Errorf("certificate %s duration: %w", request.role, err)
		}
		request.renewBefore, err = tlsDuration(spec.RenewBefore, request.duration/3)
		if err != nil || request.renewBefore >= request.duration {
			return nil, fmt.Errorf("certificate %s renewBefore must be less than duration and at least five minutes", request.role)
		}
	}
	return requests, nil
}

func managedPostgresTLS(i *KanameInstallation) bool {
	pg := i.Spec.Postgres
	return pg.Provider == "CloudNativePG" && pg.CloudNativePG != nil && pg.CloudNativePG.Cluster != nil
}

func serviceDNSNames(service, namespace string) []string {
	qualified := service + "." + namespace + ".svc"
	return []string{qualified, qualified + ".cluster.local"}
}

func tlsDuration(value string, fallback time.Duration) (time.Duration, error) {
	if value == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil || parsed < 5*time.Minute {
		return 0, errors.New("must be a Go duration of at least five minutes")
	}
	return parsed, nil
}

func (p *tlsPlanner) waitFor(format string, values ...any) {
	if p.pending == "" {
		p.pending = fmt.Sprintf(format, values...)
	}
}

func (p *tlsPlanner) secret(name string) (*corev1.Secret, error) {
	secret := &corev1.Secret{}
	err := p.reader.Get(p.ctx, client.ObjectKey{Namespace: p.installation.Namespace, Name: name}, secret)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return secret, nil
}

func (p *tlsPlanner) planLeaf(request leafRequest, source CertificateSource) error {
	sources := 0
	for _, enabled := range []bool{source.InternalCA != nil, source.ExistingSecret != nil, source.CertManager != nil} {
		if enabled {
			sources++
		}
	}
	if sources != 1 {
		return errors.New("exactly one certificate source is required")
	}
	name := p.installation.Name + "-" + request.role
	secretName := name + "-tls"
	var secret *corev1.Secret
	var err error
	switch {
	case source.ExistingSecret != nil:
		ref := source.ExistingSecret
		if ref.Name == "" || (ref.Namespace != "" && ref.Namespace != p.installation.Namespace) ||
			(ref.Kind != "" && ref.Kind != "Secret") || ref.APIGroup != "" {
			return errors.New("existingSecret must name a core Secret in the installation namespace")
		}
		secretName = ref.Name
		secret, err = p.secret(secretName)
		if err == nil && secret != nil {
			err = p.checkExistingSecretOwner(secret)
		}
	case source.InternalCA != nil:
		secret, err = p.planInternalLeaf(request, name, *source.InternalCA)
		if secret != nil {
			secretName = secret.Name
		}
	case source.CertManager != nil:
		var material certificateMaterial
		secret, material, err = p.planCertManagerLeaf(request, name, *source.CertManager)
		if material.CSI != nil {
			p.plan.Certificates[request.role] = material
			return err
		}
		secretName = material.SecretName
	}
	if err != nil {
		return err
	}
	p.plan.Certificates[request.role] = certificateMaterial{SecretName: secretName}
	if secret == nil || !secret.DeletionTimestamp.IsZero() {
		p.waitFor("Waiting for certificate %s Secret %s", request.role, secretName)
		return nil
	}
	chain, err := request.check(secret, p.now)
	if err != nil {
		p.waitFor("Certificate %s Secret %s %s", request.role, secretName, err)
		return nil
	}
	p.leaves = append(p.leaves, plannedLeaf{request: request, chain: chain})
	return nil
}

func (request leafRequest) check(secret *corev1.Secret, now time.Time) ([]*x509.Certificate, error) {
	if strings.HasPrefix(request.role, "postgres-") && secret.Type != corev1.SecretTypeTLS {
		return nil, errors.New("must have type kubernetes.io/tls for CloudNativePG")
	}
	chain, err := parseCertificatePEM(secret.Data[corev1.TLSCertKey])
	if err != nil {
		return nil, errors.New("has an invalid certificate chain")
	}
	if _, err := tls.X509KeyPair(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey]); err != nil {
		return nil, errors.New("has no matching certificate and private key")
	}
	leaf := chain[0]
	if leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, errors.New("has no currently valid leaf certificate")
	}
	if !slices.Contains(leaf.ExtKeyUsage, request.usage) || (leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0) {
		return nil, errors.New("lacks the required TLS key usage")
	}
	for _, dnsName := range request.dnsNames {
		if leaf.VerifyHostname(dnsName) != nil && !(strings.HasPrefix(dnsName, "*.") && slices.Contains(leaf.DNSNames, dnsName)) {
			return nil, fmt.Errorf("does not cover DNS name %s", dnsName)
		}
	}
	if request.commonName != "" && leaf.Subject.CommonName != request.commonName {
		return nil, fmt.Errorf("lacks the required common name %s", request.commonName)
	}
	if request.uri != nil {
		// Kaname extracts the first URI from its trust domain for caller identity.
		var identity string
		for _, uri := range leaf.URIs {
			if uri.Scheme == request.uri.Scheme && uri.Host == request.uri.Host {
				identity = uri.String()
				break
			}
		}
		if identity != request.uri.String() {
			return nil, errors.New("lacks the expected SPIFFE caller identity")
		}
	}
	return chain, nil
}

func (leaf plannedLeaf) trustedBy(roots *x509.CertPool, now time.Time) bool {
	intermediates := x509.NewCertPool()
	for _, cert := range leaf.chain[1:] {
		intermediates.AddCert(cert)
	}
	options := x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{leaf.request.usage},
	}
	if _, err := leaf.chain[0].Verify(options); err == nil {
		return true
	}
	if !leaf.request.publicTrust {
		return false
	}
	options.Roots = nil
	_, err := leaf.chain[0].Verify(options)
	return err == nil
}

func parseCertificatePEM(raw []byte) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate
	for raw = bytes.TrimSpace(raw); len(raw) != 0; raw = bytes.TrimSpace(raw) {
		if !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("expected PEM certificate")
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("invalid PEM certificate")
		}
		if bytes.Count(raw[:len(raw)-len(rest)], []byte("-----BEGIN ")) != 1 {
			return nil, errors.New("malformed PEM certificate")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certificates = append(certificates, certificate)
		raw = rest
	}
	if len(certificates) == 0 {
		return nil, errors.New("no PEM certificate")
	}
	return certificates, nil
}

func (p *tlsPlanner) planInternalLeaf(request leafRequest, name string, ref IssuerReference) (*corev1.Secret, error) {
	if ref.Name == "" || (ref.Kind != "" && ref.Kind != "InternalCA") || ref.Group != "" {
		return nil, errors.New("internalCA must name a local signing CA")
	}
	if issuer, ok := p.installation.Spec.TLS.Issuers[ref.Name]; ok && issuer.Mode == "CertManagerCA" {
		return nil, errors.New("the internalCA name is already declared as a CertManagerCA")
	}
	rootSecret, err := p.internalRoot(ref.Name)
	if err != nil || rootSecret == nil {
		return nil, err
	}
	root, signer, err := localSigningCA(rootSecret, p.now)
	if err != nil {
		return nil, fmt.Errorf("retained signing CA Secret %s: %w", rootSecret.Name, err)
	}
	retained := managedPostgresTLS(p.installation) && strings.HasPrefix(request.role, "postgres-")
	current, secretName, err := p.internalLeafSecret(name, retained)
	if err != nil {
		return nil, err
	}
	if current != nil {
		if !current.DeletionTimestamp.IsZero() {
			p.waitFor("Waiting for certificate %s Secret %s to terminate", request.role, secretName)
			return nil, nil
		}
		chain, err := request.check(current, p.now)
		if err == nil && chain[0].CheckSignatureFrom(root) == nil &&
			p.now.Add(request.renewBefore).Before(chain[0].NotAfter) &&
			current.Annotations[certificateDurationAnnotation] == request.duration.String() {
			return current, nil
		}
	}
	if !p.now.Add(request.duration).Before(root.NotAfter) {
		p.waitFor("Retained signing CA Secret %s expires before a new %s certificate", rootSecret.Name, request.role)
		return nil, nil
	}
	leaf := &x509.Certificate{
		Subject: pkix.Name{CommonName: request.commonName}, DNSNames: request.dnsNames,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{request.usage},
		BasicConstraintsValid: true, NotBefore: p.now.Add(-time.Minute), NotAfter: p.now.Add(request.duration),
	}
	if request.uri != nil {
		leaf.URIs = []*url.URL{request.uri}
	}
	secret, err := newTLSSecret(p.installation.Namespace, secretName, leaf, root, signer)
	if err != nil {
		return nil, err
	}
	secret.Annotations = map[string]string{certificateDurationAnnotation: request.duration.String()}
	if strings.HasPrefix(request.role, "postgres-") {
		secret.Labels = map[string]string{cnpgReloadLabel: ""}
	}
	secret.Data[caKey] = rootSecret.Data[corev1.TLSCertKey]
	p.plan.Objects = append(p.plan.Objects, secret)
	return secret, nil
}

func (p *tlsPlanner) internalLeafSecret(certificateName string, retained bool) (*corev1.Secret, string, error) {
	name := certificateName + "-tls"
	current, err := p.secret(name)
	if err != nil || (current != nil && owns(p.installation, current, retained)) {
		return current, name, err
	}
	// Keep the previous issuer's Secret mounted through the rollout. A
	// replacement already issued to the alternate name stays there after pruning.
	alternateName := certificateName + "-internal-tls"
	alternate, err := p.secret(alternateName)
	if err != nil {
		return nil, "", err
	}
	if alternate != nil {
		if !owns(p.installation, alternate, retained) || alternate.Annotations[certificateDurationAnnotation] == "" {
			return nil, "", fmt.Errorf("Secret %s: %w", alternateName, errResourceConflict)
		}
		return alternate, alternateName, nil
	}
	if current != nil {
		if !issuedFor(p.installation, current, certificateName) {
			return nil, "", fmt.Errorf("Secret %s: %w", name, errResourceConflict)
		}
		return nil, alternateName, nil
	}
	// A previous Certificate can still publish the default Secret even when
	// issuance has not completed or its previous Secret was removed.
	certificate := p.certManagerObject("Certificate", certificateName, nil)
	if err := p.reader.Get(p.ctx, client.ObjectKeyFromObject(certificate), certificate); err != nil {
		if !apierrors.IsNotFound(err) && !meta.IsNoMatchError(err) {
			return nil, "", err
		}
	} else if target, _, _ := unstructured.NestedString(certificate.Object, "spec", "secretName"); target == name {
		if !owns(p.installation, certificate, retained) {
			return nil, "", fmt.Errorf("Certificate %s: %w", certificateName, errResourceConflict)
		}
		return nil, alternateName, nil
	}
	return nil, name, nil
}

func (p *tlsPlanner) internalRoot(issuerName string) (*corev1.Secret, error) {
	if root, ok := p.localRoots[issuerName]; ok {
		return root, nil
	}
	name := p.installation.Name + "-" + issuerName + "-ca"
	root, err := p.secret(name)
	if err != nil {
		return nil, err
	}
	if root == nil {
		duration := defaultRootDuration
		if issuer, ok := p.installation.Spec.TLS.Issuers[issuerName]; ok {
			if issuer.Mode != "" && issuer.Mode != "InternalCA" {
				return nil, fmt.Errorf("issuer %s does not declare InternalCA mode", issuerName)
			}
			duration, err = tlsDuration(issuer.Duration, duration)
			if err != nil {
				return nil, fmt.Errorf("issuer %s duration: %w", issuerName, err)
			}
		}
		ca := &x509.Certificate{
			Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
			MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			NotBefore: p.now.Add(-time.Minute), NotAfter: p.now.Add(duration),
		}
		root, err = newTLSSecret(p.installation.Namespace, name, ca, nil, nil)
		if err != nil {
			return nil, err
		}
		root.Data[caKey] = root.Data[corev1.TLSCertKey]
		immutable := true
		root.Immutable = &immutable
		p.plan.Retained = append(p.plan.Retained, root)
	} else if root.Annotations[retainedByAnnotation] != string(p.installation.UID) || len(root.OwnerReferences) != 0 {
		return nil, fmt.Errorf("retained CA Secret %s: %w", name, errResourceConflict)
	} else if !root.DeletionTimestamp.IsZero() {
		p.waitFor("Retained CA Secret %s is being deleted", name)
		p.localRoots[issuerName] = nil
		return nil, nil
	}
	p.localRoots[issuerName] = root
	p.automaticRefs = append(p.automaticRefs, SecretKeyRef{Name: name, Key: corev1.TLSCertKey})
	return root, nil
}

func localSigningCA(secret *corev1.Secret, now time.Time) (*x509.Certificate, crypto.Signer, error) {
	pair, err := tls.X509KeyPair(secret.Data[corev1.TLSCertKey], secret.Data[corev1.TLSPrivateKeyKey])
	if err != nil || len(pair.Certificate) != 1 {
		return nil, nil, errors.New("has no matching CA certificate and private key")
	}
	root, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || !validCA(root, now) || root.CheckSignatureFrom(root) != nil {
		return nil, nil, errors.New("has no currently valid self-signed CA certificate")
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, nil, errors.New("has an unsupported CA signing key")
	}
	return root, signer, nil
}

func newTLSSecret(namespace, name string, template, parent *x509.Certificate, signer crypto.Signer) (*corev1.Secret, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	// Generate a nonzero serial with 128 random bits.
	serialBytes := make([]byte, 17)
	serialBytes[0] = 1
	if _, err := rand.Read(serialBytes[1:]); err != nil {
		return nil, err
	}
	template.SerialNumber = new(big.Int).SetBytes(serialBytes)
	if parent == nil {
		parent, signer = template, key
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		return nil, err
	}
	privateKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Type:       corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate}),
			corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKey}),
		},
	}, nil
}

func (p *tlsPlanner) planCertManagerLeaf(request leafRequest, name string, source CertManagerDelivery) (*corev1.Secret, certificateMaterial, error) {
	ref := source.IssuerRef
	if ref.Name == "" {
		return nil, certificateMaterial{}, errors.New("certManager.issuerRef.name is required")
	}
	if ref.Group == "" {
		ref.Group = certManagerGroup
	}
	if ref.Kind == "" {
		ref.Kind = "Issuer"
	}
	if ref.Group != certManagerGroup || (ref.Kind != "Issuer" && ref.Kind != "ClusterIssuer") {
		return nil, certificateMaterial{}, errors.New("certManager.issuerRef must reference a cert-manager Issuer or ClusterIssuer")
	}
	if issuer, ok := p.installation.Spec.TLS.Issuers[ref.Name]; ok && ref.Kind == "Issuer" {
		if err := p.planManagedIssuer(ref.Name, issuer); err != nil {
			return nil, certificateMaterial{}, err
		}
		ref.Name = p.installation.Name + "-" + ref.Name
	}
	usage := "server auth"
	if request.usage == x509.ExtKeyUsageClientAuth {
		usage = "client auth"
	}
	usages := []string{"digital signature", usage}
	if request.duration < time.Hour || request.renewBefore < 5*time.Minute {
		return nil, certificateMaterial{}, errors.New("cert-manager requires duration of at least one hour and renewBefore of at least five minutes")
	}
	if source.Delivery == "CSI" {
		if strings.HasPrefix(request.role, "postgres-") {
			return nil, certificateMaterial{}, errors.New("CloudNativePG requires Secret certificate delivery")
		}
		return nil, certificateMaterial{CSI: certManagerCSIVolume(request, ref, usages)}, nil
	}
	if source.Delivery != "" && source.Delivery != "Secret" {
		return nil, certificateMaterial{}, errors.New("certManager.delivery must be Secret or CSI")
	}
	certificate := p.certManagerObject("Certificate", name, nil)
	secret, secretName, err := p.certManagerSecret(certificate, name+"-tls", name+"-cert-manager-tls", ref,
		keepDatabaseTLS(p.installation, p.plan, certificate))
	if err != nil {
		return nil, certificateMaterial{}, err
	}
	spec := map[string]any{
		"secretName": secretName, "issuerRef": certManagerReference(ref),
		"duration": request.duration.String(), "renewBefore": request.renewBefore.String(),
		"usages":         jsonStringSlice(usages),
		"privateKey":     map[string]any{"algorithm": "ECDSA", "size": int64(256), "rotationPolicy": "Always"},
		"secretTemplate": p.certManagerSecretTemplate(strings.HasPrefix(request.role, "postgres-")),
	}
	if len(request.dnsNames) != 0 {
		spec["dnsNames"] = jsonStringSlice(request.dnsNames)
	}
	if request.commonName != "" {
		spec["commonName"] = request.commonName
	}
	if request.uri != nil {
		spec["uris"] = []any{request.uri.String()}
	}
	certificate.Object["spec"] = spec
	p.plan.Objects = append(p.plan.Objects, certificate)
	return secret, certificateMaterial{SecretName: secretName}, nil
}

func certManagerCSIVolume(request leafRequest, ref IssuerReference, usages []string) *corev1.CSIVolumeSource {
	readOnly := true
	attributes := map[string]string{
		"issuer-name": ref.Name, "issuer-kind": ref.Kind, "issuer-group": ref.Group,
		"duration": request.duration.String(), "renew-before": request.renewBefore.String(),
		"key-usages": strings.Join(usages, ","), "key-algorithm": "ECDSA", "key-size": "256", "key-encoding": "PKCS8",
		"certificate-file": corev1.TLSCertKey, "privatekey-file": corev1.TLSPrivateKeyKey, "fs-group": "65532",
	}
	if len(request.dnsNames) != 0 {
		attributes["dns-names"] = strings.Join(request.dnsNames, ",")
	}
	if request.commonName != "" {
		attributes["common-name"] = request.commonName
	}
	if request.uri != nil {
		attributes["uri-sans"] = request.uri.String()
	}
	namespaced := make(map[string]string, len(attributes))
	for key, value := range attributes {
		namespaced[certManagerDriver+"/"+key] = value
	}
	return &corev1.CSIVolumeSource{Driver: certManagerDriver, ReadOnly: &readOnly, VolumeAttributes: namespaced}
}

func (p *tlsPlanner) planManagedIssuer(logical string, issuer ManagedIssuer) error {
	if _, ok := p.managedRoots[logical]; ok {
		return nil
	}
	if issuer.Mode != "CertManagerCA" {
		return fmt.Errorf("issuer %s does not declare CertManagerCA mode", logical)
	}
	duration, err := tlsDuration(issuer.Duration, defaultRootDuration)
	if err != nil || duration < time.Hour {
		return fmt.Errorf("issuer %s duration must be a Go duration of at least one hour", logical)
	}
	name := p.installation.Name + "-" + logical
	rootName := name + "-ca"
	selfSignedName := name + "-selfsigned"
	ref := IssuerReference{Group: certManagerGroup, Kind: "Issuer", Name: selfSignedName}
	bootstrap := p.certManagerObject("Issuer", selfSignedName, map[string]any{"selfSigned": map[string]any{}})
	caIssuer := p.certManagerObject("Issuer", name, map[string]any{"ca": map[string]any{"secretName": rootName}})
	for _, desired := range []*unstructured.Unstructured{bootstrap, caIssuer} {
		current := desired.DeepCopy()
		err := p.reader.Get(p.ctx, client.ObjectKeyFromObject(desired), current)
		if client.IgnoreNotFound(err) != nil {
			return err
		}
		if err == nil && !owns(p.installation, current, keepDatabaseTLS(p.installation, p.plan, desired)) {
			return fmt.Errorf("Issuer %s: %w", desired.GetName(), errResourceConflict)
		}
	}
	root := p.certManagerObject("Certificate", rootName, map[string]any{
		"secretName": rootName, "isCA": true, "commonName": rootName,
		"duration": duration.String(), "issuerRef": certManagerReference(ref),
		"usages":         []any{"cert sign", "crl sign"},
		"privateKey":     map[string]any{"algorithm": "ECDSA", "size": int64(256), "rotationPolicy": "Never"},
		"secretTemplate": p.certManagerSecretTemplate(false),
	})
	secret, _, err := p.certManagerSecret(root, rootName, "", ref, true)
	if err != nil {
		return err
	}
	p.managedRoots[logical] = secret
	p.automaticRefs = append(p.automaticRefs, SecretKeyRef{Name: rootName, Key: corev1.TLSCertKey})
	p.plan.Objects = append(p.plan.Objects, bootstrap, caIssuer)
	p.plan.Retained = append(p.plan.Retained, root)
	if secret == nil {
		p.waitFor("Waiting for cert-manager CA Secret %s", rootName)
	} else if _, _, err := localSigningCA(secret, p.now); err != nil {
		p.waitFor("cert-manager CA Secret %s %s", rootName, err)
	}
	return nil
}

func (p *tlsPlanner) certManagerSecret(certificate *unstructured.Unstructured, secretName, alternateName string, ref IssuerReference, retained bool) (*corev1.Secret, string, error) {
	current := &unstructured.Unstructured{}
	current.SetGroupVersionKind(certificate.GroupVersionKind())
	err := p.reader.Get(p.ctx, client.ObjectKeyFromObject(certificate), current)
	if client.IgnoreNotFound(err) != nil {
		return nil, "", err
	}
	if err == nil && !owns(p.installation, current, retained) {
		return nil, "", fmt.Errorf("Certificate %s: %w", certificate.GetName(), errResourceConflict)
	}
	target, _, _ := unstructured.NestedString(current.Object, "spec", "secretName")
	if alternateName != "" && target == alternateName {
		secretName = alternateName
	}
	secret, readErr := p.secret(secretName)
	if readErr == nil && secret != nil && alternateName != "" && secretName != alternateName &&
		owns(p.installation, secret, retained) && secret.Annotations[certificateDurationAnnotation] != "" {
		// Never let cert-manager write into a Secret still used by the local issuer.
		secretName = alternateName
		secret, readErr = p.secret(secretName)
	}
	if readErr != nil || secret == nil {
		return secret, secretName, readErr
	}
	// cert-manager may omit an owner reference on Secrets. Its annotations
	// identify generated material only when the corresponding Certificate is ours.
	annotations := secret.GetAnnotations()
	if err != nil || !issuedFor(p.installation, secret, certificate.GetName()) {
		return nil, "", fmt.Errorf("cert-manager target Secret %s: %w", secretName, errResourceConflict)
	}
	if owner := metav1.GetControllerOf(secret); owner != nil && owner.UID != current.GetUID() {
		return nil, "", fmt.Errorf("cert-manager target Secret %s: %w", secretName, errResourceConflict)
	}
	if !current.GetDeletionTimestamp().IsZero() || !secret.DeletionTimestamp.IsZero() ||
		annotations["cert-manager.io/issuer-name"] != ref.Name || annotations["cert-manager.io/issuer-kind"] != ref.Kind ||
		annotations["cert-manager.io/issuer-group"] != ref.Group {
		return nil, secretName, nil
	}
	if !retained && current.GetUID() != "" && secret.UID != "" && len(secret.OwnerReferences) == 0 {
		targetOwner, _, _ := unstructured.NestedString(current.Object, "spec", "secretTemplate", "annotations", certificateForAnnotation)
		if target == secret.Name && targetOwner == string(p.installation.UID) && !p.referencesExistingSecret(secret.Name) {
			p.plan.SecretOwners = append(p.plan.SecretOwners, certificateSecretOwner{
				Secret: &corev1.Secret{ObjectMeta: *secret.ObjectMeta.DeepCopy()},
				Owner: metav1.OwnerReference{
					APIVersion: current.GetAPIVersion(), Kind: current.GetKind(), Name: current.GetName(), UID: current.GetUID(),
				},
			})
		}
	}
	return secret, secretName, nil
}

func issuedFor(i *KanameInstallation, secret *corev1.Secret, certificateName string) bool {
	return secret.Annotations["cert-manager.io/certificate-name"] == certificateName &&
		secret.Annotations[certificateForAnnotation] == string(i.UID)
}

func (p *tlsPlanner) referencesExistingSecret(name string) bool {
	for _, certificate := range p.installation.Spec.TLS.Certificates {
		if ref := certificate.Source.ExistingSecret; ref != nil && ref.Name == name {
			return true
		}
	}
	return false
}

func (p *tlsPlanner) checkExistingSecretOwner(secret *corev1.Secret) error {
	annotations := secret.GetAnnotations()
	if annotations[certificateForAnnotation] != string(p.installation.UID) {
		return nil
	}
	for _, owner := range secret.OwnerReferences {
		if owner.APIVersion != certManagerGroup+"/v1" || owner.Kind != "Certificate" || owner.Name != annotations["cert-manager.io/certificate-name"] {
			continue
		}
		role, _ := strings.CutPrefix(owner.Name, p.installation.Name+"-")
		if source := p.installation.Spec.TLS.Certificates[role].Source.CertManager; source != nil && source.Delivery != "CSI" {
			continue
		}
		certificate := p.certManagerObject("Certificate", owner.Name, nil)
		if err := p.reader.Get(p.ctx, client.ObjectKeyFromObject(certificate), certificate); err != nil {
			return client.IgnoreNotFound(err)
		}
		if certificate.GetUID() == owner.UID && owns(p.installation, certificate, false) {
			return fmt.Errorf("existingSecret %s depends on an obsolete managed Certificate: %w", secret.Name, errResourceConflict)
		}
	}
	return nil
}

func (p *tlsPlanner) certManagerSecretTemplate(cnpgReload bool) map[string]any {
	template := map[string]any{"annotations": map[string]any{certificateForAnnotation: string(p.installation.UID)}}
	if cnpgReload {
		template["labels"] = map[string]any{cnpgReloadLabel: ""}
	}
	return template
}

func (p *tlsPlanner) certManagerObject(kind, name string, spec map[string]any) *unstructured.Unstructured {
	object := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
	object.SetGroupVersionKind(schema.GroupVersionKind{Group: certManagerGroup, Version: "v1", Kind: kind})
	object.SetName(name)
	object.SetNamespace(p.installation.Namespace)
	return object
}

func certManagerReference(ref IssuerReference) map[string]any {
	return map[string]any{"name": ref.Name, "kind": ref.Kind, "group": ref.Group}
}

func jsonStringSlice(items []string) []any {
	values := make([]any, len(items))
	for index, item := range items {
		values[index] = item
	}
	return values
}

func (p *tlsPlanner) planTrustBundle(spec TrustBundleSpec) ([]byte, *corev1.Secret, error) {
	if spec.Target.Kind != "" && spec.Target.Kind != "Secret" {
		return nil, nil, errors.New("TLS trust bundle target must be a Secret")
	}
	suffix := spec.Target.NameSuffix
	if suffix == "" {
		suffix = "trust-bundle"
	}
	name := p.claimRelativeName(suffix)
	key := spec.Target.Key
	if key == "" {
		key = caKey
	}
	if managedPostgresTLS(p.installation) && key != caKey {
		return nil, nil, errors.New("CloudNativePG requires the ca.crt key in the TLS trust bundle target")
	}
	p.plan.BundleSecretName, p.plan.BundleKey = name, key
	if spec.Enabled != nil && !*spec.Enabled {
		bundle, err := p.readTrustBundle([]SecretKeyRef{{Name: name, Key: key}})
		return bundle, nil, err
	}
	for _, material := range p.plan.Certificates {
		if material.SecretName == name {
			return nil, nil, fmt.Errorf("trust bundle target Secret %s is also a leaf certificate source", name)
		}
	}
	refs := spec.SecretRefs
	if len(refs) == 0 {
		refs = p.automaticRefs
	}
	if len(refs) == 0 {
		p.waitFor("Configure TLS trust bundle CA Secret references")
		return nil, nil, nil
	}
	for _, ref := range refs {
		if ref.Name == name || (ref.NameSuffix != "" && p.claimRelativeName(ref.NameSuffix) == name) {
			return nil, nil, fmt.Errorf("trust bundle target Secret %s is also a CA source", name)
		}
	}
	bundle, err := p.readTrustBundle(refs)
	if err != nil || len(bundle) == 0 {
		return nil, nil, err
	}
	target := &corev1.Secret{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Secret"},
		ObjectMeta: metav1.ObjectMeta{Namespace: p.installation.Namespace, Name: name},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{key: bundle},
	}
	if managedPostgresTLS(p.installation) {
		target.Labels = map[string]string{cnpgReloadLabel: ""}
	}
	return bundle, target, nil
}

func (p *tlsPlanner) claimRelativeName(suffix string) string {
	return p.installation.Name + "-" + strings.TrimPrefix(suffix, "-")
}

func (p *tlsPlanner) readTrustBundle(refs []SecretKeyRef) ([]byte, error) {
	var bundle bytes.Buffer
	included := make(map[[sha256.Size]byte]bool)
	for _, ref := range refs {
		if (ref.Name == "") == (ref.NameSuffix == "") {
			return nil, errors.New("TLS trust bundle CA source requires exactly one of name and nameSuffix")
		}
		name, key := ref.Name, ref.Key
		if name == "" {
			name = p.claimRelativeName(ref.NameSuffix)
		}
		if key == "" {
			key = caKey
		}
		secret, err := p.secret(name)
		if err != nil {
			return nil, err
		}
		if secret == nil {
			for _, root := range p.localRoots {
				if root != nil && root.Name == name {
					secret = root
					break
				}
			}
		}
		if secret == nil || !secret.DeletionTimestamp.IsZero() {
			p.waitFor("Waiting for TLS trust bundle CA Secret %s", name)
			return nil, nil
		}
		certificates, err := parseCertificatePEM(secret.Data[key])
		if err != nil {
			p.waitFor("TLS trust bundle CA Secret %s key %s is missing or has invalid PEM", name, key)
			return nil, nil
		}
		for _, certificate := range certificates {
			if !validCA(certificate, p.now) {
				p.waitFor("TLS trust bundle CA Secret %s key %s contains an invalid CA certificate", name, key)
				return nil, nil
			}
			digest := sha256.Sum256(certificate.Raw)
			if !included[digest] {
				_ = pem.Encode(&bundle, &pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
				included[digest] = true
			}
		}
	}
	return bundle.Bytes(), nil
}

func validCA(certificate *x509.Certificate, now time.Time) bool {
	return certificate.BasicConstraintsValid && certificate.IsCA &&
		(certificate.KeyUsage == 0 || certificate.KeyUsage&x509.KeyUsageCertSign != 0) &&
		!now.Before(certificate.NotBefore) && now.Before(certificate.NotAfter)
}
