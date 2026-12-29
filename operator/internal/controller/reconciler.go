// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
)

const (
	finalizer = "install.kaname.cloud/uninstall"
	resync    = 10 * time.Second
)

var serviceName = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,34}[a-z0-9])?$`)

type Reconciler struct {
	client.Client
	Reader         client.Reader
	ReleaseVersion string
	ReleaseImage   string
	OperatorImage  string
}

func (r *Reconciler) SetupWithManager(manager ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(manager).
		For(&KanameInstallation{}).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&corev1.ConfigMap{}).
		Complete(r)
}

func (r *Reconciler) Reconcile(ctx context.Context, request ctrl.Request) (ctrl.Result, error) {
	i := &KanameInstallation{}
	if err := r.Reader.Get(ctx, request.NamespacedName, i); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !i.DeletionTimestamp.IsZero() {
		return r.uninstall(ctx, i)
	}
	if !controllerutil.ContainsFinalizer(i, finalizer) {
		base := i.DeepCopyObject().(*KanameInstallation)
		controllerutil.AddFinalizer(i, finalizer)
		if err := r.Patch(ctx, i, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})); err != nil {
			return ctrl.Result{}, err
		}
	}
	status := i.Status
	status.Conditions = slices.Clone(status.Conditions)
	status.Inventory = slices.Clone(status.Inventory)
	status.ObservedGeneration = i.Generation
	status.DesiredReplicas = i.replicas()
	status.Endpoint = "https://" + i.Spec.Access.Domain
	status.RegistryEndpoint = i.Spec.Access.RegistryToken.Issuer
	state := &installationRun{Reconciler: r, i: i, status: status, desired: map[string]bool{}}
	phase, reason, message, syncErr := state.sync(ctx)
	state.status.Phase = phase
	state.condition("Ready", reason == "Ready", reason, message)
	return ctrl.Result{RequeueAfter: resync}, errors.Join(syncErr, state.writeStatus(ctx))
}

type installationRun struct {
	*Reconciler
	i       *KanameInstallation
	status  InstallationStatus
	desired map[string]bool
}

func (s *installationRun) condition(name string, ready bool, reason, message string) {
	value := metav1.ConditionFalse
	if ready {
		value = metav1.ConditionTrue
	}
	meta.SetStatusCondition(&s.status.Conditions, metav1.Condition{
		Type: name, Status: value, Reason: reason, Message: message, ObservedGeneration: s.i.Generation,
	})
}

func (s *installationRun) writeStatus(ctx context.Context) error {
	if equality.Semantic.DeepEqual(s.status, s.i.Status) {
		return nil
	}
	base := s.i.DeepCopyObject().(*KanameInstallation)
	s.i.Status = s.status
	s.i.Status.Inventory = slices.Clone(s.status.Inventory)
	s.i.Status.Conditions = slices.Clone(s.status.Conditions)
	return s.Status().Patch(ctx, s.i, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
}

func (s *installationRun) apply(ctx context.Context, objects ...client.Object) error {
	// Record intents before creating children. A restart between Create and a
	// status update must still leave enough information for safe pruning.
	positions := make(map[string]int, len(s.status.Inventory))
	for index, item := range s.status.Inventory {
		positions[inventoryKey(item)] = index
	}
	newIntents := false
	indices := make([]int, 0, len(objects))
	for _, object := range objects {
		item := inventoryItem(object)
		key := inventoryKey(item)
		s.desired[key] = true
		index, found := positions[key]
		if !found {
			index = len(s.status.Inventory)
			s.status.Inventory = append(s.status.Inventory, item)
			positions[key] = index
			newIntents = true
		}
		indices = append(indices, index)
	}
	if newIntents {
		if err := s.writeStatus(ctx); err != nil {
			return err
		}
	}
	for index, object := range objects {
		if err := s.ensure(ctx, s.i, object, false); err != nil {
			return err
		}
		s.status.Inventory[indices[index]].UID = string(object.GetUID())
	}
	return nil
}

func (s *installationRun) sync(ctx context.Context) (string, string, string, error) {
	i := s.i
	if !serviceName.MatchString(i.Name) {
		return "Validate", "InvalidName", "The installation name must be a Service-compatible DNS label of at most 36 characters", nil
	}
	switch i.Spec.AuthorityProtocol.Mode {
	case "", AuthorityProtocolGen1:
	case AuthorityProtocolFull:
		pg := i.Spec.Postgres
		if pg.Provider != "CloudNativePG" || pg.CloudNativePG == nil || pg.CloudNativePG.Cluster == nil || pg.CloudNativePG.ClusterRef != nil {
			return "Validate", "FullAuthorityRequiresManagedCluster", "FULL requires a new CloudNativePG cluster provisioned by this installation", nil
		}
	default:
		return "Validate", "InvalidAuthorityProtocolMode", "spec.authorityProtocol.mode must be Gen1 or FULL", nil
	}
	image := i.Spec.Image
	if image == "" {
		image = s.ReleaseImage
	}
	if image == "" || s.OperatorImage == "" || s.ReleaseVersion == "" {
		return "Validate", "ReleaseMissing", "The operator release must specify its own image, the Kaname image and the Kaname version", nil
	}
	// The old read-only probes can be removed even if this installation is
	// blocked on a dependency. Never interrupt a migration from an old release.
	if err := s.pruneLegacyChecks(ctx); err != nil {
		return phaseFailure("Cleanup", err)
	}
	workloads := workloadPlan{i: i, image: image, operatorImage: s.OperatorImage}
	if i.Spec.Exposure.Type != string(corev1.ServiceTypeLoadBalancer) {
		for _, edge := range []*corev1.Service{workloads.edgeService("https", publicListeners[1]), workloads.edgeService("tokens", publicListeners[2])} {
			if _, err := s.deleteInventory(ctx, i, inventoryItem(edge)); err != nil {
				return phaseFailure("Exposure", err)
			}
		}
	}

	tls, err := s.syncTLS(ctx)
	if err != nil {
		return phaseFailure("Certificates", err)
	}
	if !tls.Ready {
		s.condition("CertificatesReady", false, "CertificatesPending", tls.Message)
		return "Certificates", "CertificatesPending", tls.Message, nil
	}
	s.condition("CertificatesReady", true, "TLSConfigured", "Configured the trust bundle and certificate delivery")
	workloads.tls = tls

	database, err := planDatabase(i, tls.BundleSecretName, tls.Certificates["postgres-server"].SecretName, tls.Certificates["postgres-replication"].SecretName)
	if err != nil {
		return phaseFailure("PostgreSQL", err)
	}
	if database.Cluster != nil && tls.BundleKey != "ca.crt" {
		return "PostgreSQL", "InvalidDatabaseTrust", "CloudNativePG uses ca.crt from the trust Secret", nil
	}
	if err := validateCredentials(i.Namespace, database.Runtime.Source); err != nil {
		return phaseFailure("PostgreSQL", err)
	}
	if err := validateCredentials(i.Namespace, database.Migrator.Source); err != nil {
		return phaseFailure("PostgreSQL", err)
	}
	if err := validateCredentials(i.Namespace, database.RoleWriter.Source); err != nil {
		return phaseFailure("PostgreSQL", err)
	}
	if equality.Semantic.DeepEqual(database.Runtime.Source, database.Migrator.Source) ||
		equality.Semantic.DeepEqual(database.Runtime.Source, database.RoleWriter.Source) ||
		equality.Semantic.DeepEqual(database.Migrator.Source, database.RoleWriter.Source) {
		return "PostgreSQL", "SharedDatabaseCredentials", "Runtime, migration and role-writer credentials must come from separate sources", nil
	}
	if ready, reason, err := s.ensureDatabase(ctx, &database); err != nil {
		phase, failure, message, reconcileErr := phaseFailure("PostgreSQL", err)
		s.condition("DatabaseReady", false, failure, message)
		return phase, failure, message, reconcileErr
	} else if !ready {
		s.condition("DatabaseReady", false, reason, "Waiting for CloudNativePG to reconcile its current generation")
		return "PostgreSQL", reason, "Waiting for CloudNativePG to reconcile its current generation", nil
	}
	workloads.database = database
	s.status.DatabaseEndpoint = net.JoinHostPort(database.Host, strconv.Itoa(int(database.Port)))
	if err := s.apply(ctx, workloads.serviceAccount(workloads.apiName())); err != nil {
		return phaseFailure("PostgreSQL", err)
	}
	auth, generateKeys, err := s.authVolume(ctx)
	if err != nil {
		return phaseFailure("Authentication", err)
	}
	workloads.authn = auth
	if legacyJob, err := s.activeLegacyMigration(ctx); err != nil {
		return phaseFailure("Migrations", err)
	} else if legacyJob != "" {
		message := fmt.Sprintf("Waiting for the previous release's migration Job %s to finish", legacyJob)
		s.condition("MigrationsReady", false, "PreviousMigrationPending", message)
		return "Migrations", "PreviousMigrationPending", message, nil
	}

	config, err := workloads.config()
	if err != nil {
		return phaseFailure("Rollout", err)
	}
	deployment := workloads.deployment(config)
	baseRevision := deployment.Spec.Template.Annotations[revisionAnnotation]
	if err := s.planDelivery(ctx, deployment, baseRevision); err != nil {
		s.condition("DeliveryReady", false, "DeliveryEvidencePending", "Could not verify the current Deployment revision")
		return phaseFailure("Delivery", err)
	}
	if err := s.planRuntimeCheckRefresh(ctx, deployment, baseRevision, database.RuntimeRole); err != nil {
		return phaseFailure("Migrations", err)
	}
	revision := deployment.Spec.Template.Annotations[revisionAnnotation]
	migrationRevision := shortHash(deployment.Spec.Template.Spec.InitContainers, database.Runtime, database.Migrator, database.RoleWriter, i.Spec.RestartToken)
	resources := []client.Object{config, workloads.service("api", publicListeners), workloads.service("internal", internalListeners)}
	approval, binding, approved := deliveryTemplateBinding(deployment, baseRevision)
	handoffPending := approved && s.status.DeliveryHandoff != nil
	if handoffPending {
		resources = append(resources, deliveryActivationResources(binding, s.status.DeliveryActivation)...)
	}
	resources = append(resources, deployment)
	if i.replicas() > 1 {
		resources = append(resources, workloads.disruptionBudget())
	}
	if err := s.apply(ctx, resources...); err != nil {
		return phaseFailure("Rollout", err)
	}
	if handoffPending {
		if err := s.observeDeliveryActivation(ctx, binding, approval); err != nil {
			return phaseFailure("Delivery", err)
		}
	}
	s.status.ReadyReplicas = deployment.Status.ReadyReplicas
	pods, err := s.workloadPods(ctx, deployment, revision)
	if err != nil {
		return phaseFailure("Rollout", err)
	}
	if phase, reason, message, err := s.observeInitialization(ctx, pods, database.RuntimeRole, generateKeys); phase != "" {
		s.condition("DeliveryReady", false, "DeliveryEvidencePending", "Waiting for database initialization in all current replicas")
		return phase, reason, message, err
	}
	s.status.MigrationRevision = migrationRevision
	s.condition("MigrationsReady", true, "Migrated", "Database initialization completed in the current Pods")
	if !deploymentReady(deployment, i.replicas()) {
		s.condition("DeliveryReady", false, "DeliveryEvidencePending", "Waiting for all replicas of the current Deployment generation")
		return "Rollout", "RolloutPending", "Waiting for all replicas of the current Deployment generation", nil
	}
	actualImage, err := deployedImage(pods, i.replicas())
	if err != nil {
		return phaseFailure("Rollout", err)
	}
	if actualImage == "" {
		s.condition("DeliveryReady", false, "DeliveryEvidencePending", "Waiting for an identical image in all current replicas")
		return "Rollout", "ImagePending", "Waiting for the image digest reported by each ready Pod", nil
	}
	if reason, message, err := s.observeDelivery(ctx, deployment, baseRevision, pods, actualImage); err != nil {
		return phaseFailure("Delivery", err)
	} else if reason != "" {
		return "Delivery", reason, message, nil
	}
	s.status.Image = actualImage
	s.status.KanameVersion = s.ReleaseVersion
	if i.Spec.Exposure.Type == string(corev1.ServiceTypeLoadBalancer) {
		https := workloads.edgeService("https", publicListeners[1])
		tokens := workloads.edgeService("tokens", publicListeners[2])
		if err := s.apply(ctx, https, tokens); err != nil {
			return phaseFailure("Exposure", err)
		}
		if !loadBalancerReady(https) || !loadBalancerReady(tokens) {
			return "Exposure", "LoadBalancerPending", "Waiting for the public TLS services to receive addresses", nil
		}
	}
	if pending, err := s.prune(ctx, func(item InventoryItem) bool { return !s.desired[inventoryKey(item)] }); err != nil {
		return phaseFailure("Cleanup", err)
	} else if pending {
		return "Cleanup", "Pruning", "Waiting for obsolete managed objects to terminate", nil
	}
	return "Ready", "Ready", "Kaname is running with its current migrations and desired replicas", nil
}

func (s *installationRun) syncTLS(ctx context.Context) (tlsPlan, error) {
	i := s.i
	plan, err := planTLS(ctx, s.Reader, i)
	if err != nil {
		return tlsPlan{}, err
	}
	for _, object := range plan.Retained {
		if err := s.ensure(ctx, i, object, true); err != nil {
			return tlsPlan{}, err
		}
	}
	// A leaf can still be mounted after it stops needing a write.
	for _, material := range plan.Certificates {
		if material.SecretName != "" {
			item := InventoryItem{APIVersion: corev1.SchemeGroupVersion.String(), Kind: "Secret", Name: material.SecretName}
			s.desired[inventoryKey(item)] = true
		}
	}
	var owned []client.Object
	for _, object := range plan.Objects {
		if keepDatabaseTLS(i, plan, object) {
			if err := s.ensure(ctx, i, object, true); err != nil {
				return tlsPlan{}, err
			}
			continue
		}
		owned = append(owned, object)
	}
	if err := s.apply(ctx, owned...); err != nil {
		return tlsPlan{}, err
	}
	return plan, s.linkCertificateSecrets(ctx, plan.SecretOwners, owned)
}

func (s *installationRun) linkCertificateSecrets(ctx context.Context, owners []certificateSecretOwner, objects []client.Object) error {
	for _, ownership := range owners {
		current := slices.ContainsFunc(objects, func(object client.Object) bool {
			return object.GetObjectKind().GroupVersionKind().Kind == "Certificate" &&
				object.GetName() == ownership.Owner.Name && object.GetUID() == ownership.Owner.UID &&
				object.GetDeletionTimestamp().IsZero()
		})
		if !current {
			return fmt.Errorf("Certificate %s changed before linking its issued Secret", ownership.Owner.Name)
		}
		// Only metadata belongs to this patch. cert-manager writes the contents.
		secret := ownership.Secret.DeepCopy()
		secret.OwnerReferences = append(secret.OwnerReferences, ownership.Owner)
		if err := s.Patch(ctx, secret, client.MergeFromWithOptions(ownership.Secret, client.MergeFromWithOptimisticLock{})); err != nil {
			return err
		}
	}
	return nil
}

func keepDatabaseTLS(i *KanameInstallation, plan tlsPlan, object client.Object) bool {
	if i.Spec.Postgres.Provider != "CloudNativePG" || i.Spec.Postgres.CloudNativePG == nil || i.Spec.Postgres.CloudNativePG.Cluster == nil {
		return false
	}
	name := object.GetName()
	switch object.GetObjectKind().GroupVersionKind().Kind {
	case "Issuer":
		for _, role := range []string{"postgres-server", "postgres-replication"} {
			certificate := i.Spec.TLS.Certificates[role].Source.CertManager
			if certificate == nil || certificate.IssuerRef.Kind == "ClusterIssuer" {
				continue
			}
			issuerName := i.Name + "-" + certificate.IssuerRef.Name
			if name == issuerName || name == issuerName+"-selfsigned" {
				return true
			}
		}
		return false
	case "Certificate":
		return name == i.Name+"-postgres-server" || name == i.Name+"-postgres-replication"
	case "Secret":
		return name == plan.BundleSecretName ||
			name == i.Name+"-postgres-server-tls" || name == i.Name+"-postgres-server-internal-tls" ||
			name == i.Name+"-postgres-replication-tls" || name == i.Name+"-postgres-replication-internal-tls"
	default:
		return false
	}
}

func phaseFailure(phase string, err error) (string, string, string, error) {
	if errors.Is(err, errResourceConflict) {
		return phase, "ResourceConflict", err.Error(), nil
	}
	if meta.IsNoMatchError(err) {
		return phase, "DependencyMissing", err.Error(), nil
	}
	return phase, phase + "Failed", err.Error(), err
}

func shortHash(parts ...any) string {
	return fullHash(parts...)[:12]
}

func fullHash(parts ...any) string {
	data, err := json.Marshal(parts)
	if err != nil {
		panic(err) // Every caller supplies primitive values or API types.
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func validateCredentials(namespace string, ref CredentialReference) error {
	if (ref.Secret == nil) == (ref.SecretsStoreCSI == nil) {
		return errors.New("credentials require exactly one Secret or SecretProviderClass")
	}
	if ref.Secret != nil {
		return checkReference(namespace, ref.Secret, "", "Secret")
	}
	return checkReference(namespace, ref.SecretsStoreCSI, "secrets-store.csi.x-k8s.io", "SecretProviderClass")
}

func checkReference(namespace string, ref *ObjectReference, group, kind string) error {
	if ref.Name == "" || (ref.Namespace != "" && ref.Namespace != namespace) ||
		(ref.APIGroup != "" && ref.APIGroup != group) || (ref.Kind != "" && ref.Kind != kind) {
		return fmt.Errorf("configure a %s in the installation namespace", kind)
	}
	return nil
}

func (s *installationRun) ensureDatabase(ctx context.Context, plan *databasePlan) (bool, string, error) {
	plan.CreationID = ""
	if plan.ClusterName == "" {
		return true, "External", nil
	}
	if plan.Cluster != nil {
		if err := s.ensureCNPGCluster(ctx, plan.Cluster); err != nil {
			return false, "ClusterPending", err
		}
	}
	cluster := &unstructured.Unstructured{}
	cluster.SetGroupVersionKind(cnpgGroupVersion.WithKind("Cluster"))
	key := client.ObjectKey{Name: plan.ClusterName, Namespace: s.i.Namespace}
	if err := s.Reader.Get(ctx, key, cluster); err != nil {
		return false, "ClusterPending", client.IgnoreNotFound(err)
	}
	if !databaseObjectReady(cluster) {
		return false, "ClusterPending", nil
	}
	plan.ClusterUID = string(cluster.GetUID())
	if plan.Cluster == nil {
		for _, mode := range []string{"initdb", "recovery", "pg_basebackup"} {
			owner, _, _ := unstructured.NestedString(cluster.Object, "spec", "bootstrap", mode, "owner")
			roles := s.i.Spec.Postgres.Roles
			if owner != "" && (owner == roles.Migrator || owner == roles.Runtime || owner == roles.RoleWriter) {
				return false, "DatabaseRolesConflict", errors.New("the referenced CNPG Cluster already manages one of the requested role names as its bootstrap owner")
			}
		}
	}
	// Submit all independent roles in this pass. The Database depends on all
	// of them, so wait for each current generation before reconciling it.
	rolesReady := true
	for _, role := range plan.Roles {
		if err := s.ensure(ctx, s.i, role, true); err != nil {
			return false, "DatabaseObjectsPending", err
		}
		if !databaseObjectReady(role) {
			rolesReady = false
		}
	}
	if !rolesReady {
		return false, "DatabaseObjectsPending", nil
	}
	if err := s.ensure(ctx, s.i, plan.DatabaseObject, true); err != nil {
		return false, "DatabaseObjectsPending", err
	}
	if !databaseObjectReady(plan.DatabaseObject) {
		return false, "DatabaseObjectsPending", nil
	}
	if plan.Cluster != nil {
		plan.CreationID = cnpgCreationID(s.i, plan.Cluster.GetUID(), cluster)
	}
	return true, "CNPGReady", nil
}

const (
	jwksKey   = "jwks-encryption-key-hex"
	factorKey = "second-factor-encryption-key-hex"
)

// A restored Secret from a different installation must not release a Pod
// that is still waiting for its own keys, even when the names are identical.
func (i *KanameInstallation) keyReadinessMarker() string {
	return "ready-" + string(i.UID)
}

// The boolean requests first-time key generation after a successful db-check.
// Existing Secret and CSI references always remain mandatory and read-only.
func (s *installationRun) authVolume(ctx context.Context) (corev1.Volume, bool, error) {
	const name = "authn"
	source := s.i.Spec.Access.EncryptionKeys.Source
	items := []corev1.KeyToPath{{Key: jwksKey, Path: "jwks-keyring"}, {Key: factorKey, Path: "second-factor-keyring"}}
	if source.SecretsStoreCSI != nil || source.Secret != nil {
		ref := CredentialReference{SecretsStoreCSI: source.SecretsStoreCSI, Secret: source.Secret}
		if source.Generated != nil {
			return corev1.Volume{}, false, errors.New("choose only one source for the authentication key rings")
		}
		if err := validateCredentials(s.i.Namespace, ref); err != nil {
			return corev1.Volume{}, false, err
		}
		return credentialsVolume(name, ref, items), false, nil
	}
	key := client.ObjectKey{Namespace: s.i.Namespace, Name: s.i.Name + "-authn"}
	volume := secretVolume(name, key.Name, items)
	secret := &corev1.Secret{}
	if err := s.Reader.Get(ctx, key, secret); err != nil {
		if !apierrors.IsNotFound(err) {
			return corev1.Volume{}, false, err
		}
		if s.status.MigrationRevision != "" || meta.FindStatusCondition(s.status.Conditions, "GeneratedKeysReady") != nil {
			const message = "Restore the original authentication key rings for the existing installation"
			s.condition("GeneratedKeysReady", false, "KeyRecoveryRequired", message)
			return corev1.Volume{}, false, errors.New(message)
		}
		volume.Secret.Optional = ptr.To(true)
		return volume, true, nil
	}
	if !owns(s.i, secret, true) || len(secret.Data[jwksKey]) == 0 || len(secret.Data[factorKey]) == 0 {
		return corev1.Volume{}, false, errors.New("authentication Secret has another owner or is missing required key rings")
	}
	// Pre-upgrade Secrets have no marker. Keep their mandatory mount and
	// exact contents, including when the Secret is immutable.
	if marker, ok := secret.Data[s.i.keyReadinessMarker()]; ok {
		if string(marker) != "true" {
			return corev1.Volume{}, false, errors.New("invalid authentication Secret readiness marker")
		}
		volume.Secret.Optional = ptr.To(true)
	}
	s.condition("GeneratedKeysReady", true, "KeysAvailable", "The retained authentication key rings are available")
	return volume, false, nil
}

func (s *installationRun) createAuthSecret(ctx context.Context) error {
	// Create only. Never apply freshly generated keys over a concurrent restore.
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: s.i.Name + "-authn", Namespace: s.i.Namespace,
			Labels:      map[string]string{instanceLabel: string(s.i.UID)},
			Annotations: map[string]string{retainedByAnnotation: string(s.i.UID)},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{jwksKey: generatedWrappingKey(), factorKey: generatedWrappingKey(), s.i.keyReadinessMarker(): []byte("true")},
	}
	if err := s.Create(ctx, secret, fieldManager); err != nil {
		return err
	}
	s.condition("GeneratedKeysReady", true, "KeysAvailable", "The retained authentication key rings are available")
	return nil
}

func generatedWrappingKey() []byte {
	key := make([]byte, 32)
	// crypto/rand.Read terminates the process if the platform RNG fails.
	_, _ = rand.Read(key)
	encoded := make([]byte, hex.EncodedLen(len(key)))
	hex.Encode(encoded, key)
	return encoded
}

func deploymentReady(deployment *appsv1.Deployment, replicas int32) bool {
	status := deployment.Status
	return deployment.Generation != 0 && status.ObservedGeneration == deployment.Generation &&
		status.Replicas == replicas && status.UpdatedReplicas == replicas &&
		status.ReadyReplicas == replicas && status.AvailableReplicas == replicas
}

func (s *installationRun) pruneLegacyChecks(ctx context.Context) error {
	name := s.i.Name + "-db-check"
	_, err := s.prune(ctx, func(item InventoryItem) bool {
		return item.APIVersion == "batch/v1" && item.Kind == "Job" &&
			(item.Name == name || strings.HasPrefix(item.Name, name+"-"))
	})
	return err
}

func (s *installationRun) activeLegacyMigration(ctx context.Context) (string, error) {
	for _, item := range s.status.Inventory {
		if item.APIVersion != batchv1.SchemeGroupVersion.String() || item.Kind != "Job" ||
			!strings.HasPrefix(item.Name, s.i.Name+"-migrate-") {
			continue
		}
		job := &batchv1.Job{}
		if err := s.Reader.Get(ctx, client.ObjectKey{Namespace: s.i.Namespace, Name: item.Name}, job); err != nil {
			if apierrors.IsNotFound(err) {
				continue
			}
			return "", err
		}
		if !owns(s.i, job, false) || (item.UID != "" && item.UID != string(job.UID)) {
			continue
		}
		if !slices.ContainsFunc(job.Status.Conditions, func(condition batchv1.JobCondition) bool {
			return condition.Status == corev1.ConditionTrue && (condition.Type == batchv1.JobComplete || condition.Type == batchv1.JobFailed)
		}) {
			return item.Name, nil
		}
	}
	return "", nil
}

func (s *installationRun) listWorkloadPods(ctx context.Context) ([]corev1.Pod, error) {
	pods := &corev1.PodList{}
	if err := s.Reader.List(ctx, pods, client.InNamespace(s.i.Namespace), client.MatchingLabels{
		instanceLabel: string(s.i.UID), workloadLabel: "api",
	}); err != nil {
		return nil, err
	}
	return pods.Items, nil
}

func (s *installationRun) workloadPods(ctx context.Context, deployment *appsv1.Deployment, revision string) ([]corev1.Pod, error) {
	pods, err := s.listWorkloadPods(ctx)
	if err != nil {
		return nil, err
	}
	// A successful db-check can authorize initial key generation. Only use
	// results from the current Deployment's ReplicaSets, never labels alone.
	replicaSets := make(map[string]*appsv1.ReplicaSet)
	var current []corev1.Pod
	for _, pod := range pods {
		if !pod.DeletionTimestamp.IsZero() || pod.Annotations[revisionAnnotation] != revision ||
			pod.Status.Phase == corev1.PodFailed || pod.Status.Phase == corev1.PodSucceeded {
			continue
		}
		ref := metav1.GetControllerOf(&pod)
		if ref == nil || ref.Kind != "ReplicaSet" || ref.APIVersion != appsv1.SchemeGroupVersion.String() {
			continue
		}
		rs := replicaSets[ref.Name]
		if rs == nil {
			rs = &appsv1.ReplicaSet{}
			if err := s.Reader.Get(ctx, client.ObjectKey{Namespace: pod.Namespace, Name: ref.Name}, rs); err != nil {
				if apierrors.IsNotFound(err) {
					continue
				}
				return nil, err
			}
			replicaSets[ref.Name] = rs
		}
		if ref.UID == rs.UID && rs.DeletionTimestamp.IsZero() &&
			deliveryControlledBy(rs, deployment, appsv1.SchemeGroupVersion.String(), "Deployment") &&
			rs.Spec.Template.Annotations[revisionAnnotation] == revision {
			current = append(current, pod)
		}
	}
	return current, nil
}

func deployedImage(pods []corev1.Pod, replicas int32) (string, error) {
	var image string
	var count int32
	for _, pod := range pods {
		for _, status := range pod.Status.ContainerStatuses {
			if status.Name != "kaname" || !status.Ready || status.ImageID == "" {
				continue
			}
			if image != "" && image != status.ImageID {
				return "", errors.New("ready replicas are running different image digests")
			}
			image = status.ImageID
			count++
		}
	}
	if count != replicas {
		return "", nil
	}
	return image, nil
}

func loadBalancerReady(service *corev1.Service) bool {
	for _, point := range service.Status.LoadBalancer.Ingress {
		if point.IP != "" || point.Hostname != "" {
			return true
		}
	}
	return false
}

func (s *installationRun) prune(ctx context.Context, obsolete func(InventoryItem) bool) (bool, error) {
	remaining := make([]InventoryItem, 0, len(s.status.Inventory))
	pending := false
	for _, item := range s.status.Inventory {
		if !obsolete(item) {
			remaining = append(remaining, item)
			continue
		}
		absent, err := s.deleteInventory(ctx, s.i, item)
		if err != nil {
			return false, err
		}
		if !absent {
			pending = true
			remaining = append(remaining, item)
		}
	}
	s.status.Inventory = remaining
	return pending, nil
}

func (r *Reconciler) uninstall(ctx context.Context, i *KanameInstallation) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(i, finalizer) {
		return ctrl.Result{}, nil
	}
	allGone := true
	for _, item := range i.Status.Inventory {
		absent, err := r.deleteInventory(ctx, i, item)
		if err != nil {
			return ctrl.Result{}, err
		}
		allGone = allGone && absent
	}
	if !allGone {
		return ctrl.Result{RequeueAfter: resync}, nil
	}
	base := i.DeepCopyObject().(*KanameInstallation)
	controllerutil.RemoveFinalizer(i, finalizer)
	return ctrl.Result{}, r.Patch(ctx, i, client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{}))
}
