// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"fmt"
	"maps"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/yaml"

	"github.com/PRO-Robotech/kaname/operator/internal/deliveryhandoff"
	"github.com/PRO-Robotech/kaname/operator/internal/initialization"
)

const (
	serviceUID                    = 65532
	configPath                    = "/etc/kaname/config.yaml"
	bundlePath                    = "/run/kaname/trust/ca.crt"
	postgresMount                 = "/run/kaname/postgres"
	roleWriterMount               = "/run/kaname/role-writer"
	wrappingKeysMount             = "/run/kaname/authn"
	launcherPath                  = "/run/kaname/tools/kaname-launch"
	tlsDirectory                  = "/run/kaname/tls"
	databaseCheckName             = "db-check"
	databaseCheckPath             = "/run/kaname/db-check"
	databaseInitName              = "initialize-db"
	initializerAuthorityModeEnv   = "KANAME_INITIALIZER_AUTHORITY_MODE"
	authReadyPath                 = "/run/kaname/authn-ready"
	migrationVolume               = "migration-database"
	workloadLabel                 = "install.kaname.cloud/workload"
	revisionAnnotation            = "install.kaname.cloud/revision"
	initializerRevisionAnnotation = "install.kaname.cloud/initializer-revision"
	bootstrapSigningKeyEnv        = "KANAME_BOOTSTRAP_SA_PRIVATE_KEY_PEM"
	bootstrapVerifierSHAEnv       = "KANAME_BOOTSTRAP_PEM_SHA256"
	defaultClientTokenBodyCeiling = 65536
)

type listener struct {
	portName       string
	port           int32
	envPrefix      string
	certificate    string
	clientAuthMode string
}

var publicListeners = []listener{
	{"grpc", 9090, "PUBLIC", "public-grpc", "mutual"},
	{"http-rest", 9098, "REST", "public-rest", "server-tls-only"},
	{"registry-token", 9096, "REGISTRYTOKEN", "registry-token", "optional-mutual"},
}

var internalListeners = []listener{
	{"grpc-internal", 9091, "INTERNAL", "internal-grpc", "mutual"},
	{"http-rest-int", 9099, "INTERNALREST", "internal-rest", "mutual"},
	{"http-login-lane", 9100, "LOGINLANE", "login-lane", "mutual"},
	{"http-jwks", 9097, "JWKSPROXY", "jwks", "optional-mutual"},
}

var metricsListener = listener{"metrics", 9095, "METRICS", "metrics", "server-tls-only"}

type workloadPlan struct {
	i             *KanameInstallation
	image         string
	operatorImage string
	database      databasePlan
	tls           tlsPlan
	authn         corev1.Volume
}

func (w workloadPlan) apiName() string { return w.i.Name + "-api" }

func (w workloadPlan) labels() map[string]string {
	return map[string]string{instanceLabel: string(w.i.UID), workloadLabel: "api"}
}

func (w workloadPlan) config() (*corev1.ConfigMap, error) {
	access, mail := w.i.Spec.Access, w.i.Spec.Mail
	issuer := "https://" + access.Domain
	loginURL := mail.LoginURL
	if loginURL == "" {
		loginURL = issuer
	}
	tlsMode := mail.TLSMode
	if tlsMode == "" {
		tlsMode = "starttls"
	}
	forwarders := make([]string, 0, len(access.TrustedForwarderSANs))
	serviceAccounts := make([]string, 0, len(access.TrustedForwarderSANs))
	serviceNameForm := access.ServiceNameForm
	for _, san := range access.TrustedForwarderSANs {
		_, identity, found := strings.Cut(san, "/ns/")
		namespace, serviceAccount, scoped := strings.Cut(identity, "/sa/")
		if !found || !scoped || namespace == "" || serviceAccount == "" {
			return nil, fmt.Errorf("trusted forwarder must specify a namespace and ServiceAccount SPIFFE identity")
		}
		forwarders = append(forwarders, namespace+"/"+serviceAccount+"=edge@internal")
		serviceAccounts = append(serviceAccounts, serviceAccount)
		if serviceNameForm == "" {
			if prefix, ok := strings.CutSuffix(serviceAccount, "api-gateway"); ok && prefix != "" {
				serviceNameForm = prefix + "{service}"
			}
		}
	}
	prefix, ok := strings.CutSuffix(serviceNameForm, "{service}")
	if !ok || prefix == "" {
		return nil, fmt.Errorf("access.serviceNameForm must name an installation service prefix followed by {service}")
	}
	if !slices.Contains(serviceAccounts, prefix+"api-gateway") {
		return nil, fmt.Errorf("access.trustedForwarderSANs must include the login gateway ServiceAccount %s", prefix+"api-gateway")
	}
	bodyCeiling := access.ClientTokenBodyCeiling
	if bodyCeiling == 0 {
		bodyCeiling = defaultClientTokenBodyCeiling
	}
	authn := map[string]any{
		"mode": "production-strict", "domain": access.Domain, "trust-domain": access.TrustDomain, "service-name-form": serviceNameForm,
		"trusted-forwarder-sans": access.TrustedForwarderSANs,
		"module-identities":      forwarders, "client-issuers": []string{"internal=" + bundlePath},
		"login": map[string]any{
			"session-ttl": "24h", "cookie-domain": "none", "address-attempts": 5,
			"address-window": "15m", "source-attempts": 50, "source-window": "15m",
			"password-min-length": 8, "breach-check": "disabled", "hasher-format": "argon2id",
			"hasher-memory": 65536, "hasher-iterations": 3, "hasher-parallelism": 4,
			"verifier-capacity": 8, "memory-reserve-bytes": 268435456,
			"recovery-code-ttl": "5m", "verification-code-ttl": "30m", "verification-code-attempts": 5,
			"verification-resend-interval": "60s", "verification-resend-limit": 5, "verification-resend-window": "24h",
		},
		"registration":           map[string]any{"admissions-per-window": 3, "admission-window": "1h"},
		"ceremony":               map[string]any{"code-ttl": "60s", "refresh-ttl": "168h"},
		"self-service-freshness": "15m",
		"access-keys":            map[string]any{"rp-id": access.Domain, "origins": []string{issuer}, "algorithms": []int{-7, -8, -257}},
		"token-signing": map[string]any{
			"enabled": true, "issuer": issuer, "algorithm": "ES256", "allowed-algorithms": "ES256",
			"key-set-path": "/.well-known/kaname/jwks.json", "key-lifetime": "2160h",
		},
		"presented-credential": map[string]any{"enabled": true, "audience": issuer, "revocation-cache-ttl": "30s"},
		"client-token": map[string]any{
			"enabled": true, "allowed-audiences": access.RegistryToken.Service + "," + issuer, "default-audience": issuer,
			"token-ttl": "15m", "body-ceiling": bodyCeiling, "in-flight-ceiling": 32, "exchanges-per-client-per-sec": 5,
			"failed-proofs-per-source": 50, "failed-proof-window": "15m", "authorize-per-source-per-sec": 10,
			"authorize-in-flight-ceiling": 32,
		},
	}
	if mint := access.BootstrapMint; mint != nil {
		authn["bootstrap-mint"] = map[string]any{
			"signing-key-env": bootstrapSigningKeyEnv, "allowed-client-sans": mint.AllowedClientSANs,
		}
	}
	authorityProtocol := map[string]any{"participation": "participant"}
	if w.i.Spec.AuthorityProtocol.Mode == AuthorityProtocolFull {
		authorityProtocol["full-semantics"] = true
	}
	logger := map[string]any{"level": "INFO"}
	if w.i.Spec.Diagnostics.BindingTiming {
		logger["binding-timing"] = true
	}
	config := map[string]any{
		"authority-protocol": authorityProtocol,
		"logger":             logger,
		"own-ceilings": map[string]any{
			"accounts-per-identity": 5, "credentials-per-user": 12,
			"credentials-per-service-account": 24, "access-keys-per-user": 3,
		},
		"api-server": map[string]any{
			"endpoint": "tcp://0.0.0.0:9090", "internal-endpoint": "tcp://0.0.0.0:9091",
			"metrics-endpoint": "tcp://0.0.0.0:9095", "rest-endpoint": "tcp://0.0.0.0:9098",
			"internal-rest-endpoint": "tcp://0.0.0.0:9099", "login-lane-endpoint": "tcp://0.0.0.0:9100",
			"graceful-shutdown": "10s",
			"subscription":      map[string]any{"max-streams": subscriptionStreams},
			"registry-token": map[string]any{
				"endpoint": "tcp://0.0.0.0:9096", "issuer": access.RegistryToken.Issuer, "service": access.RegistryToken.Service,
			},
			"jwks-proxy": map[string]any{"endpoint": "tcp://0.0.0.0:9097"},
		},
		"repository": map[string]any{"type": "POSTGRES", "postgres": map[string]any{
			"url":       "postgres://" + net.JoinHostPort(w.database.Host, strconv.Itoa(int(w.database.Port))) + "/" + w.database.Database,
			"max-conns": runtimePoolSize, "ssl-mode": "verify-full", "replica-budget": int64(w.i.replicaCapacity()) + apiMaxSurge,
			"role-writer": map[string]any{"password-from-env": "KANAME_ROLE_WRITER_DB_PASSWORD", "max-conns": roleWriterPoolSize},
		}},
		"registration-account-writers": map[string]any{"assignments": []any{}, "disabled": []any{}},
		"invite-mail": map[string]any{
			"relay": mail.Relay, "from": mail.From, "tls-mode": tlsMode, "login-url": loginURL, "ca-bundle-file": bundlePath,
		},
		"invite": map[string]any{
			"mail-rate-limit": map[string]any{"max-per-window": 3, "window": "1h"},
		},
		"authn": authn,
	}
	data, err := yaml.Marshal(config)
	if err != nil {
		return nil, err
	}
	return &corev1.ConfigMap{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{Name: w.i.Name + "-config", Namespace: w.i.Namespace},
		Data:       map[string]string{"config.yaml": string(data)},
	}, nil
}

func (w workloadPlan) serviceAccount(name string) *corev1.ServiceAccount {
	return &corev1.ServiceAccount{
		TypeMeta:                     metav1.TypeMeta{APIVersion: "v1", Kind: "ServiceAccount"},
		ObjectMeta:                   metav1.ObjectMeta{Name: name, Namespace: w.i.Namespace},
		AutomountServiceAccountToken: ptr.To(false),
	}
}

func readOnlyMount(name, location string) corev1.VolumeMount {
	return corev1.VolumeMount{Name: name, MountPath: location, ReadOnly: true}
}

func (w workloadPlan) pod() corev1.PodSpec {
	return corev1.PodSpec{
		ServiceAccountName: w.apiName(), AutomountServiceAccountToken: ptr.To(false),
		// Service discovery uses DNS. Kubernetes' generated KANAME_*_PORT
		// variables would otherwise be read as Kaname configuration.
		EnableServiceLinks: ptr.To(false),
		// Four dots identify a full service name in cluster.local. Try that
		// name before inherited search domains, while keeping the namespace
		// search path for shorter names such as the CNPG writer service.
		DNSConfig: &corev1.PodDNSConfig{Options: []corev1.PodDNSConfigOption{
			{Name: "ndots", Value: ptr.To("4")},
		}},
		ImagePullSecrets: w.i.Spec.ImagePullSecrets,
		SecurityContext: &corev1.PodSecurityContext{
			RunAsNonRoot: ptr.To(true), RunAsUser: ptr.To(int64(serviceUID)), RunAsGroup: ptr.To(int64(serviceUID)), FSGroup: ptr.To(int64(serviceUID)),
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		},
		Volumes: []corev1.Volume{
			{Name: "tools", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
			{Name: databaseCheckName, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{
				Medium: corev1.StorageMediumMemory, SizeLimit: ptr.To(resource.MustParse("1Mi")),
			}}},
			secretVolume("trust", w.tls.BundleSecretName, []corev1.KeyToPath{{Key: w.tls.BundleKey, Path: "ca.crt"}}),
			credentialsVolume("database", w.database.Runtime.Source, []corev1.KeyToPath{{Key: "username", Path: "username"}, {Key: "password", Path: "password"}}),
		},
		InitContainers: []corev1.Container{{
			Name: "install-launcher", Image: w.operatorImage,
			Command:         []string{"/kaname-launch", "install", launcherPath},
			VolumeMounts:    []corev1.VolumeMount{{Name: "tools", MountPath: path.Dir(launcherPath)}},
			SecurityContext: hardened(), Resources: tasksResources(),
		}},
	}
}

func (w workloadPlan) workloadContainer(name, databaseVolume string, command ...string) corev1.Container {
	return corev1.Container{
		Name: name, Image: w.image, ImagePullPolicy: corev1.PullIfNotPresent,
		Command: append([]string{launcherPath}, command...), SecurityContext: hardened(),
		Resources: tasksResources(),
		VolumeMounts: []corev1.VolumeMount{
			readOnlyMount("tools", path.Dir(launcherPath)), readOnlyMount("trust", path.Dir(bundlePath)), readOnlyMount(databaseVolume, postgresMount),
		},
		Env: []corev1.EnvVar{
			{Name: "KANAME_PG_HOST", Value: w.database.Host}, {Name: "KANAME_PG_PORT", Value: strconv.Itoa(int(w.database.Port))},
			{Name: "KANAME_PG_DATABASE", Value: w.database.Database}, {Name: "KANAME_PG_ROOT_CA", Value: bundlePath},
		},
	}
}

func hardened() *corev1.SecurityContext {
	return &corev1.SecurityContext{
		AllowPrivilegeEscalation: ptr.To(false), ReadOnlyRootFilesystem: ptr.To(true),
		Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
	}
}

func tasksResources() corev1.ResourceRequirements {
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("100m"), corev1.ResourceMemory: resource.MustParse("64Mi")},
		Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("512Mi")},
	}
}

func secretVolume(name, secret string, items []corev1.KeyToPath) corev1.Volume {
	return corev1.Volume{Name: name, VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
		SecretName: secret, Items: items, DefaultMode: ptr.To(int32(0440)),
	}}}
}

func credentialsVolume(name string, ref CredentialReference, items []corev1.KeyToPath) corev1.Volume {
	if ref.SecretsStoreCSI != nil {
		return corev1.Volume{Name: name, VolumeSource: corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{
			Driver: "secrets-store.csi.k8s.io", ReadOnly: ptr.To(true),
			VolumeAttributes: map[string]string{"secretProviderClass": ref.SecretsStoreCSI.Name},
		}}}
	}
	return secretVolume(name, ref.Secret.Name, items)
}

func (w workloadPlan) deployment(config *corev1.ConfigMap) *appsv1.Deployment {
	pod := w.pod()
	check := w.workloadContainer(databaseCheckName, "database", "check-runtime")
	check.Env = append(check.Env, corev1.EnvVar{Name: "KANAME_PG_RUNTIME_ROLE", Value: w.database.RuntimeRole})
	check.VolumeMounts = append(check.VolumeMounts, corev1.VolumeMount{Name: databaseCheckName, MountPath: databaseCheckPath})

	initialize := w.workloadContainer(databaseInitName, migrationVolume, "initialize")
	writerBinding := w.database.writerBinding(w.i)
	initialize.Env = append(initialize.Env,
		corev1.EnvVar{Name: "KANAME_INSTALLATION_UID", Value: string(w.i.UID)},
		corev1.EnvVar{Name: initialization.WriterBindingEnv, Value: writerBinding},
		corev1.EnvVar{Name: "KANAME_INITIALIZER_REVISION", ValueFrom: &corev1.EnvVarSource{
			FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.annotations['" + initializerRevisionAnnotation + "']"},
		}},
	)
	if w.i.Spec.AuthorityProtocol.Mode == AuthorityProtocolFull {
		initialize.Env = append(initialize.Env, corev1.EnvVar{Name: initializerAuthorityModeEnv, Value: string(AuthorityProtocolFull)})
	}
	if w.database.CreationID != "" {
		initialize.Env = append(initialize.Env, corev1.EnvVar{Name: initialization.CreationIDEnv, Value: w.database.CreationID})
	}
	if w.i.Spec.Postgres.Provider == "CloudNativePG" {
		initialize.Env = append(initialize.Env, corev1.EnvVar{Name: "KANAME_INITIALIZER_CNPG", Value: "true"})
	}
	initialize.VolumeMounts = append(initialize.VolumeMounts, readOnlyMount("role-writer", roleWriterMount),
		readOnlyMount(databaseCheckName, databaseCheckPath))
	container := w.workloadContainer("kaname", "database", "serve", "/usr/local/bin/kaname", "serve")
	podUID := corev1.EnvVar{Name: deliveryhandoff.PodUIDEnv, ValueFrom: &corev1.EnvVarSource{
		FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.uid"},
	}}
	check.Env = append(check.Env, podUID)
	// A rolling update must prove the same writer in init and in the
	// long-lived readiness probe, including the read-only handoff phase.
	container.Env = append(container.Env, podUID,
		corev1.EnvVar{Name: initialization.WriterBindingEnv, Value: writerBinding})
	if secret := w.authn.Secret; secret != nil && ptr.Deref(secret.Optional, false) {
		// Kubelet must be able to start db-check before the first key rings
		// exist. Only the non-secret marker is projected into the migrator.
		gate := secretVolume("authn-ready", secret.SecretName, []corev1.KeyToPath{{Key: w.i.keyReadinessMarker(), Path: "ready"}})
		gate.Secret.Optional = ptr.To(true)
		pod.Volumes = append(pod.Volumes, gate)
		initialize.VolumeMounts = append(initialize.VolumeMounts, readOnlyMount(gate.Name, authReadyPath))
		initialize.Env = append(initialize.Env, corev1.EnvVar{Name: "KANAME_AUTHN_READY_FILE", Value: path.Join(authReadyPath, "ready")})
		container.Env = append(container.Env, corev1.EnvVar{Name: "KANAME_WAIT_FOR_AUTHN", Value: "true"})
	}
	if mint := w.i.Spec.Access.BootstrapMint; mint != nil {
		// The migration owner enrolls the public verifier. Only the serving
		// process needs the Secret with its corresponding private key.
		initialize.Env = append(initialize.Env, corev1.EnvVar{Name: bootstrapVerifierSHAEnv, Value: mint.PublicKeySHA256})
		container.Env = append(container.Env, corev1.EnvVar{
			Name: bootstrapSigningKeyEnv,
			ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: mint.SigningKeySecretRef.Name},
				Key:                  mint.SigningKeySecretRef.Key,
			}},
		})
	}
	pod.InitContainers = append(pod.InitContainers, check, initialize)
	pod.Volumes = append(pod.Volumes,
		credentialsVolume(migrationVolume, w.database.Migrator.Source, []corev1.KeyToPath{
			{Key: "username", Path: "username"}, {Key: "password", Path: "password"},
		}),
		credentialsVolume("role-writer", w.database.RoleWriter.Source, []corev1.KeyToPath{
			{Key: "username", Path: "username"}, {Key: "password", Path: "password"},
		}),
	)
	pod.Volumes = append(pod.Volumes, w.authn, corev1.Volume{Name: "config", VolumeSource: corev1.VolumeSource{
		ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: w.i.Name + "-config"}},
	}})
	container.Env = append(container.Env, corev1.EnvVar{Name: "KANAME_CONFIG_PATH", Value: configPath})
	container.VolumeMounts = append(container.VolumeMounts, readOnlyMount("role-writer", roleWriterMount),
		readOnlyMount("config", path.Dir(configPath)), readOnlyMount(w.authn.Name, wrappingKeysMount))
	container.Resources = corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("250m"), corev1.ResourceMemory: resource.MustParse("256Mi")},
		Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("1280Mi")},
	}
	var csiDirectories []string
	attach := func(key string) string {
		parent := path.Join(tlsDirectory, key)
		material := w.tls.Certificates[key]
		volume := secretVolume(key, material.SecretName, nil)
		if material.CSI != nil {
			volume.VolumeSource = corev1.VolumeSource{CSI: material.CSI}
			csiDirectories = append(csiDirectories, parent)
		}
		pod.Volumes = append(pod.Volumes, volume)
		container.VolumeMounts = append(container.VolumeMounts, readOnlyMount(key, parent))
		return parent
	}
	listeners := append(append(append([]listener{}, publicListeners...), internalListeners...), metricsListener)
	for _, surface := range listeners {
		directory := attach(surface.certificate)
		prefix := "KANAME_" + surface.envPrefix + "_SERVER_MTLS_"
		container.Ports = append(container.Ports, corev1.ContainerPort{Name: surface.portName, ContainerPort: surface.port})
		container.Env = append(container.Env,
			corev1.EnvVar{Name: prefix + "ENABLE", Value: "true"},
			corev1.EnvVar{Name: prefix + "CERTFILE", Value: path.Join(directory, "tls.crt")},
			corev1.EnvVar{Name: prefix + "KEYFILE", Value: path.Join(directory, "tls.key")},
			corev1.EnvVar{Name: prefix + "CLIENTAUTHMODE", Value: surface.clientAuthMode},
		)
		if surface.clientAuthMode != "server-tls-only" {
			container.Env = append(container.Env, corev1.EnvVar{Name: prefix + "CLIENTCAFILES", Value: bundlePath})
		}
	}
	upstream := attach("rest-upstream-client")
	if len(csiDirectories) != 0 {
		container.Env = append(container.Env, corev1.EnvVar{Name: "KANAME_CSI_TLS_DIRS", Value: strings.Join(csiDirectories, " ")})
		pod.TerminationGracePeriodSeconds = ptr.To(int64(40))
	}
	container.Env = append(container.Env,
		corev1.EnvVar{Name: "KANAME_REST_UPSTREAM_MTLS_ENABLE", Value: "true"},
		corev1.EnvVar{Name: "KANAME_REST_UPSTREAM_MTLS_CERTFILE", Value: path.Join(upstream, "tls.crt")},
		corev1.EnvVar{Name: "KANAME_REST_UPSTREAM_MTLS_KEYFILE", Value: path.Join(upstream, "tls.key")},
		corev1.EnvVar{Name: "KANAME_REST_UPSTREAM_MTLS_CAFILES", Value: bundlePath},
		corev1.EnvVar{Name: "KANAME_REST_UPSTREAM_MTLS_SERVERNAME", Value: w.apiName() + "." + w.i.Namespace + ".svc.cluster.local"},
	)
	container.StartupProbe = diagnosticProbe("/healthz", 5, 60)
	container.LivenessProbe = diagnosticProbe("/healthz", 10, 3)
	container.ReadinessProbe = diagnosticProbe("/readyz", 3, 2)
	pod.Containers = []corev1.Container{container}
	selector := &metav1.LabelSelector{MatchLabels: w.labels()}
	minDomains := int32(2)
	if w.i.replicaCapacity() > 1 {
		pod.TopologySpreadConstraints = []corev1.TopologySpreadConstraint{
			{
				MaxSkew: 1, MinDomains: &minDomains, TopologyKey: corev1.LabelHostname,
				WhenUnsatisfiable: corev1.DoNotSchedule, LabelSelector: selector,
				NodeTaintsPolicy: ptr.To(corev1.NodeInclusionPolicyHonor),
				MatchLabelKeys:   []string{appsv1.DefaultDeploymentUniqueLabelKey},
			},
			{MaxSkew: 1, TopologyKey: corev1.LabelTopologyZone, WhenUnsatisfiable: corev1.ScheduleAnyway, LabelSelector: selector},
		}
	}
	revision := shortHash(pod, config.Data, w.tls.Revision, w.i.Spec.RestartToken)
	initializerRevision := revision
	if w.i.Spec.Diagnostics.BindingTiming {
		// Only the serving container reads binding timing. Preserve the exact
		// initializer stamp used to resume an interrupted database bootstrap.
		// The generated YAML sorts binding-timing first under logger.
		const bindingTiming = "\nlogger:\n  binding-timing: true\n"
		configYAML := config.Data["config.yaml"]
		if strings.Contains(configYAML, bindingTiming) {
			initializerData := maps.Clone(config.Data)
			initializerData["config.yaml"] = strings.Replace(configYAML, bindingTiming, "\nlogger:\n", 1)
			initializerRevision = shortHash(pod, initializerData, w.tls.Revision, w.i.Spec.RestartToken)
		}
	}
	annotations := map[string]string{
		revisionAnnotation:            revision,
		initializerRevisionAnnotation: initializerRevision,
		"prometheus.io/scrape":        "true",
		"prometheus.io/port":          strconv.Itoa(int(metricsListener.port)),
		"prometheus.io/path":          "/metrics",
		"prometheus.io/scheme":        "https",
	}
	return &appsv1.Deployment{
		TypeMeta:   metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
		ObjectMeta: metav1.ObjectMeta{Name: w.apiName(), Namespace: w.i.Namespace},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(w.i.replicas()), Selector: selector, MinReadySeconds: 10, ProgressDeadlineSeconds: ptr.To(int32(600)),
			Strategy: appsv1.DeploymentStrategy{Type: appsv1.RollingUpdateDeploymentStrategyType, RollingUpdate: &appsv1.RollingUpdateDeployment{
				MaxSurge: ptr.To(intstr.FromInt(apiMaxSurge)), MaxUnavailable: ptr.To(intstr.FromInt(0)),
			}},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: w.labels(), Annotations: annotations}, Spec: pod},
		},
	}
}

func diagnosticProbe(route string, period, failures int32) *corev1.Probe {
	return &corev1.Probe{
		ProbeHandler:  corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: route, Port: intstr.FromString("metrics"), Scheme: corev1.URISchemeHTTPS}},
		PeriodSeconds: period, TimeoutSeconds: 2, FailureThreshold: failures,
	}
}

func (w workloadPlan) disruptionBudget() *policyv1.PodDisruptionBudget {
	return &policyv1.PodDisruptionBudget{
		TypeMeta:   metav1.TypeMeta{APIVersion: "policy/v1", Kind: "PodDisruptionBudget"},
		ObjectMeta: metav1.ObjectMeta{Name: w.apiName(), Namespace: w.i.Namespace},
		Spec: policyv1.PodDisruptionBudgetSpec{
			Selector: &metav1.LabelSelector{MatchLabels: w.labels()}, MaxUnavailable: ptr.To(intstr.FromInt(1)),
			UnhealthyPodEvictionPolicy: ptr.To(policyv1.AlwaysAllow),
		},
	}
}

func (w workloadPlan) service(name string, listeners []listener) *corev1.Service {
	service := &corev1.Service{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
		ObjectMeta: metav1.ObjectMeta{Name: w.i.Name + "-" + name, Namespace: w.i.Namespace},
		Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP, Selector: w.labels()},
	}
	for _, listener := range listeners {
		service.Spec.Ports = append(service.Spec.Ports, corev1.ServicePort{
			Name: listener.portName, Port: listener.port, Protocol: corev1.ProtocolTCP, TargetPort: intstr.FromString(listener.portName),
		})
	}
	return service
}

func (w workloadPlan) edgeService(name string, surface listener) *corev1.Service {
	service := w.service(name, []listener{surface})
	service.Annotations = w.i.Spec.Exposure.Annotations
	service.Spec.Type = corev1.ServiceTypeLoadBalancer
	service.Spec.ExternalTrafficPolicy = corev1.ServiceExternalTrafficPolicyLocal
	service.Spec.Ports[0].Port = 443
	return service
}
