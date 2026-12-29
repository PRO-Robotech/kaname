// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"maps"
	"slices"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/PRO-Robotech/kaname/operator/internal/deliveryhandoff"
)

var groupVersion = schema.GroupVersion{Group: "install.kaname.cloud", Version: "v1alpha1"}

type KanameInstallation struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              InstallationSpec   `json:"spec"`
	Status            InstallationStatus `json:"status,omitempty"`
}

type InstallationSpec struct {
	Image             string                        `json:"image,omitempty"`
	ImagePullSecrets  []corev1.LocalObjectReference `json:"imagePullSecrets,omitempty"`
	Replicas          int32                         `json:"replicas,omitempty"`
	MaxReplicas       int32                         `json:"maxReplicas,omitempty"`
	AuthorityProtocol AuthorityProtocolSpec         `json:"authorityProtocol,omitzero"`
	Diagnostics       DiagnosticsSpec               `json:"diagnostics,omitzero"`
	Exposure          ExposureSpec                  `json:"exposure,omitempty"`
	Access            AccessSpec                    `json:"access"`
	Mail              MailSpec                      `json:"mail"`
	Postgres          PostgresSpec                  `json:"postgres"`
	TLS               TLSSpec                       `json:"tls"`
	RestartToken      string                        `json:"restartToken,omitempty"`
}

type DiagnosticsSpec struct {
	BindingTiming bool `json:"bindingTiming,omitempty"`
}

type AuthorityProtocolSpec struct {
	Mode AuthorityProtocolMode `json:"mode,omitempty"`
}

type AuthorityProtocolMode string

const (
	AuthorityProtocolGen1 AuthorityProtocolMode = "Gen1"
	AuthorityProtocolFull AuthorityProtocolMode = "FULL"
)

type ExposureSpec struct {
	Type        string            `json:"type,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type AccessSpec struct {
	Domain                 string             `json:"domain"`
	TrustDomain            string             `json:"trustDomain"`
	RegistryToken          RegistryTokenSpec  `json:"registryToken"`
	TrustedForwarderSANs   []string           `json:"trustedForwarderSANs"`
	ServiceNameForm        string             `json:"serviceNameForm,omitempty"`
	ClientTokenBodyCeiling int64              `json:"clientTokenBodyCeiling,omitempty"`
	BootstrapMint          *BootstrapMintSpec `json:"bootstrapMint,omitempty"`
	EncryptionKeys         EncryptionKeysSpec `json:"encryptionKeys,omitzero"`
}

type RegistryTokenSpec struct {
	Issuer  string `json:"issuer"`
	Service string `json:"service"`
}

type BootstrapMintSpec struct {
	SigningKeySecretRef BootstrapSigningKeyRef `json:"signingKeySecretRef"`
	PublicKeySHA256     string                 `json:"publicKeySHA256"`
	AllowedClientSANs   []string               `json:"allowedClientSANs"`
}

type BootstrapSigningKeyRef struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

type EncryptionKeysSpec struct {
	Source EncryptionKeySource `json:"source,omitzero"`
}

type EncryptionKeySource struct {
	Generated       *struct{}        `json:"generated,omitempty"`
	Secret          *ObjectReference `json:"secret,omitempty"`
	SecretsStoreCSI *ObjectReference `json:"secretsStoreCSI,omitempty"`
}

type MailSpec struct {
	Relay    string `json:"relay"`
	From     string `json:"from"`
	TLSMode  string `json:"tlsMode,omitempty"`
	LoginURL string `json:"loginURL,omitempty"`
}

type ObjectReference struct {
	APIGroup  string `json:"apiGroup,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

type PostgresSpec struct {
	Provider      string              `json:"provider"`
	Database      string              `json:"database"`
	ReclaimPolicy string              `json:"reclaimPolicy,omitempty"`
	Endpoint      *PostgresEndpoint   `json:"endpoint,omitempty"`
	Roles         PostgresRoles       `json:"roles,omitzero"`
	Credentials   PostgresCredentials `json:"credentials,omitzero"`
	TLS           PostgresTLS         `json:"tls,omitempty"`
	CloudNativePG *CloudNativePGSpec  `json:"cloudNativePG,omitempty"`
}

type PostgresEndpoint struct {
	Host string `json:"host"`
	Port int32  `json:"port,omitempty"`
}

type PostgresRoles struct {
	Runtime    string `json:"runtime,omitempty"`
	Migrator   string `json:"migrator,omitempty"`
	RoleWriter string `json:"roleWriter,omitempty"`
}

type PostgresCredentials struct {
	Runtime    CredentialSource `json:"runtime,omitzero"`
	Migrator   CredentialSource `json:"migrator,omitzero"`
	RoleWriter CredentialSource `json:"roleWriter,omitzero"`
}

// CredentialSource keeps the declared source wrapper common to runtime and migrator.
type CredentialSource struct {
	Source CredentialReference `json:"source"`
}

type CredentialReference struct {
	Secret          *ObjectReference `json:"secret,omitempty"`
	SecretsStoreCSI *ObjectReference `json:"secretsStoreCSI,omitempty"`
}

type PostgresTLS struct {
	SSLMode string `json:"sslMode,omitempty"`
}

type CloudNativePGSpec struct {
	Cluster    *CNPGClusterSpec `json:"cluster,omitempty"`
	ClusterRef *ObjectReference `json:"clusterRef,omitempty"`
}

type CNPGClusterSpec struct {
	Instances  int32              `json:"instances,omitempty"`
	Storage    CNPGStorageSpec    `json:"storage"`
	PostgreSQL CNPGPostgreSQLSpec `json:"postgresql,omitempty"`
	ImageName  string             `json:"imageName,omitempty"`
}

type CNPGStorageSpec struct {
	Size         string `json:"size"`
	StorageClass string `json:"storageClass,omitempty"`
}

type CNPGPostgreSQLSpec struct {
	MaxConnections int32                `json:"maxConnections,omitempty"`
	Synchronous    *CNPGSynchronousSpec `json:"synchronous,omitempty"`
}

type CNPGSynchronousSpec struct {
	Method         string `json:"method"`
	Number         int32  `json:"number"`
	DataDurability string `json:"dataDurability,omitempty"`
}

type TLSSpec struct {
	TrustBundles TrustBundleSpec            `json:"trustBundles"`
	Certificates map[string]CertificateSpec `json:"certificates"`
	Issuers      map[string]ManagedIssuer   `json:"issuers,omitempty"`
}

type TrustBundleSpec struct {
	Enabled    *bool          `json:"enabled,omitempty"`
	SecretRefs []SecretKeyRef `json:"secretRefs,omitempty"`
	Target     BundleTarget   `json:"target"`
}

type SecretKeyRef struct {
	Name       string `json:"name,omitempty"`
	NameSuffix string `json:"nameSuffix,omitempty"`
	Key        string `json:"key,omitempty"`
}

type BundleTarget struct {
	Kind       string `json:"kind,omitempty"`
	NameSuffix string `json:"nameSuffix,omitempty"`
	Key        string `json:"key,omitempty"`
}

type CertificateSpec struct {
	DNSNames    []string          `json:"dnsNames,omitempty"`
	Duration    string            `json:"duration,omitempty"`
	RenewBefore string            `json:"renewBefore,omitempty"`
	Source      CertificateSource `json:"source"`
}

type CertificateSource struct {
	InternalCA     *IssuerReference     `json:"internalCA,omitempty"`
	ExistingSecret *ObjectReference     `json:"existingSecret,omitempty"`
	CertManager    *CertManagerDelivery `json:"certManager,omitempty"`
}

type CertManagerDelivery struct {
	IssuerRef IssuerReference `json:"issuerRef"`
	Delivery  string          `json:"delivery,omitempty"`
}

type IssuerReference struct {
	Group string `json:"group,omitempty"`
	Kind  string `json:"kind,omitempty"`
	Name  string `json:"name"`
}

type ManagedIssuer struct {
	Mode     string `json:"mode"`
	Duration string `json:"duration,omitempty"`
}

type InstallationStatus struct {
	ObservedGeneration   int64              `json:"observedGeneration,omitempty"`
	Phase                string             `json:"phase,omitempty"`
	KanameVersion        string             `json:"kanameVersion,omitempty"`
	Image                string             `json:"image,omitempty"`
	DatabaseEndpoint     string             `json:"databaseEndpoint,omitempty"`
	ReadyReplicas        int32              `json:"readyReplicas"`
	DesiredReplicas      int32              `json:"desiredReplicas"`
	Endpoint             string             `json:"endpoint,omitempty"`
	RegistryEndpoint     string             `json:"registryEndpoint,omitempty"`
	MigrationRevision    string             `json:"migrationRevision,omitempty"`
	DeliveryGeneration   string             `json:"deliveryGeneration,omitempty"`
	DeliveryDatabase     string             `json:"deliveryDatabase,omitempty"`
	DeliveryBaseRevision string             `json:"deliveryBaseRevision,omitempty"`
	DeliveryRefresh      string             `json:"deliveryRefresh,omitempty"`
	DeliveryReceipt      string             `json:"deliveryReceipt,omitempty"`
	DeliveryHandoff      *DeliveryHandoff   `json:"deliveryHandoff,omitempty"`
	Inventory            []InventoryItem    `json:"inventory,omitempty"`
	Conditions           []metav1.Condition `json:"conditions,omitempty"`

	DeliveryActivation         *deliveryhandoff.Decision `json:"deliveryActivation,omitempty"`
	PreviousProcessesChallenge string                    `json:"previousProcessesChallenge,omitempty"`
}

type DeliveryHandoff = deliveryhandoff.Handoff

type InventoryItem struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid,omitempty"`
}

type KanameInstallationList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []KanameInstallation `json:"items"`
}

func cloneRef[T any](source *T) *T {
	if source == nil {
		return nil
	}
	copy := *source
	return &copy
}

func (i *KanameInstallation) DeepCopyObject() runtime.Object {
	if i == nil {
		return nil
	}
	copy := *i
	copy.ObjectMeta = *i.ObjectMeta.DeepCopy()
	copy.Spec.ImagePullSecrets = slices.Clone(i.Spec.ImagePullSecrets)
	copy.Spec.Exposure.Annotations = maps.Clone(i.Spec.Exposure.Annotations)
	copy.Spec.Access.TrustedForwarderSANs = slices.Clone(i.Spec.Access.TrustedForwarderSANs)
	copy.Spec.Access.BootstrapMint = cloneRef(i.Spec.Access.BootstrapMint)
	if copy.Spec.Access.BootstrapMint != nil {
		copy.Spec.Access.BootstrapMint.AllowedClientSANs = slices.Clone(i.Spec.Access.BootstrapMint.AllowedClientSANs)
	}
	copy.Spec.Access.EncryptionKeys.Source.Generated = cloneRef(i.Spec.Access.EncryptionKeys.Source.Generated)
	copy.Spec.Access.EncryptionKeys.Source.Secret = cloneRef(i.Spec.Access.EncryptionKeys.Source.Secret)
	copy.Spec.Access.EncryptionKeys.Source.SecretsStoreCSI = cloneRef(i.Spec.Access.EncryptionKeys.Source.SecretsStoreCSI)
	copy.Spec.Postgres.deepCopyReferences()
	copy.Spec.TLS.TrustBundles.Enabled = cloneRef(i.Spec.TLS.TrustBundles.Enabled)
	copy.Spec.TLS.TrustBundles.SecretRefs = slices.Clone(i.Spec.TLS.TrustBundles.SecretRefs)
	copy.Spec.TLS.Issuers = maps.Clone(i.Spec.TLS.Issuers)
	copy.Spec.TLS.Certificates = maps.Clone(i.Spec.TLS.Certificates)
	for name, certificate := range copy.Spec.TLS.Certificates {
		certificate.DNSNames = slices.Clone(certificate.DNSNames)
		certificate.Source.InternalCA = cloneRef(certificate.Source.InternalCA)
		certificate.Source.ExistingSecret = cloneRef(certificate.Source.ExistingSecret)
		certificate.Source.CertManager = cloneRef(certificate.Source.CertManager)
		copy.Spec.TLS.Certificates[name] = certificate
	}
	copy.Status.Conditions = slices.Clone(i.Status.Conditions)
	copy.Status.Inventory = slices.Clone(i.Status.Inventory)
	copy.Status.DeliveryHandoff = cloneRef(i.Status.DeliveryHandoff)
	if decision := cloneRef(i.Status.DeliveryActivation); decision != nil {
		decision.Pods = slices.Clone(decision.Pods)
		decision.ReplicaSets = slices.Clone(decision.ReplicaSets)
		copy.Status.DeliveryActivation = decision
	}
	return &copy
}

func (p *PostgresSpec) deepCopyReferences() {
	p.Endpoint = cloneRef(p.Endpoint)
	p.Credentials.Runtime.Source.Secret = cloneRef(p.Credentials.Runtime.Source.Secret)
	p.Credentials.Runtime.Source.SecretsStoreCSI = cloneRef(p.Credentials.Runtime.Source.SecretsStoreCSI)
	p.Credentials.Migrator.Source.Secret = cloneRef(p.Credentials.Migrator.Source.Secret)
	p.Credentials.Migrator.Source.SecretsStoreCSI = cloneRef(p.Credentials.Migrator.Source.SecretsStoreCSI)
	p.Credentials.RoleWriter.Source.Secret = cloneRef(p.Credentials.RoleWriter.Source.Secret)
	p.Credentials.RoleWriter.Source.SecretsStoreCSI = cloneRef(p.Credentials.RoleWriter.Source.SecretsStoreCSI)
	p.CloudNativePG = cloneRef(p.CloudNativePG)
	if p.CloudNativePG != nil {
		p.CloudNativePG.ClusterRef = cloneRef(p.CloudNativePG.ClusterRef)
		p.CloudNativePG.Cluster = cloneRef(p.CloudNativePG.Cluster)
		if p.CloudNativePG.Cluster != nil {
			p.CloudNativePG.Cluster.PostgreSQL.Synchronous = cloneRef(p.CloudNativePG.Cluster.PostgreSQL.Synchronous)
		}
	}
}

func (l *KanameInstallationList) DeepCopyObject() runtime.Object {
	if l == nil {
		return nil
	}
	copy := *l
	copy.ListMeta = *l.ListMeta.DeepCopy()
	if l.Items != nil {
		copy.Items = make([]KanameInstallation, len(l.Items))
		for index := range l.Items {
			copy.Items[index] = *l.Items[index].DeepCopyObject().(*KanameInstallation)
		}
	}
	return &copy
}

func AddToScheme(scheme *runtime.Scheme) {
	scheme.AddKnownTypes(groupVersion, &KanameInstallation{}, &KanameInstallationList{})
	metav1.AddToGroupVersion(scheme, groupVersion)
}

func (i *KanameInstallation) replicas() int32 {
	if i.Spec.Replicas == 0 {
		return 3
	}
	return i.Spec.Replicas
}

// Plan the template for the upper end of the declared scale range. Rollout
// surge is additional. Older installations keep budgeting for the current size.
func (i *KanameInstallation) replicaCapacity() int32 {
	if i.Spec.MaxReplicas == 0 {
		return i.replicas()
	}
	return i.Spec.MaxReplicas
}
