// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"slices"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	"github.com/PRO-Robotech/kaname/operator/internal/initialization"
)

func TestAuthorityProtocolWorkloadProfile(t *testing.T) {
	w := newOwnWorkload()
	w.i.UID = "test-installation"
	w.i.Spec.MaxReplicas = 5
	w.i.Spec.Replicas = 1
	w.database.ClusterUID = "test-cluster"
	w.database.Host, w.database.Port, w.database.Database = "pg-rw.test.svc", 5432, "kaname"

	render := func(mode AuthorityProtocolMode) (*corev1.ConfigMap, *appsv1.Deployment) {
		t.Helper()
		w.i.Spec.AuthorityProtocol.Mode = mode
		config, err := w.config()
		if err != nil {
			t.Fatal(err)
		}
		return config, w.deployment(config)
	}
	assertPod := func(deployment *appsv1.Deployment, full bool, binding string) {
		t.Helper()
		pod := deployment.Spec.Template.Spec
		mode := corev1.EnvVar{Name: "KANAME_INITIALIZER_AUTHORITY_MODE", Value: "FULL"}
		writer := corev1.EnvVar{Name: initialization.WriterBindingEnv, Value: binding}
		for _, container := range append(slices.Clone(pod.InitContainers), pod.Containers...) {
			var modes, writers []corev1.EnvVar
			for _, env := range container.Env {
				switch env.Name {
				case mode.Name:
					modes = append(modes, env)
				case writer.Name:
					writers = append(writers, env)
				}
			}
			var wantModes, wantWriters []corev1.EnvVar
			if container.Name == databaseInitName && full {
				wantModes = []corev1.EnvVar{mode}
			}
			if container.Name == databaseInitName || container.Name == "kaname" {
				wantWriters = []corev1.EnvVar{writer}
			}
			if !reflect.DeepEqual(modes, wantModes) || !reflect.DeepEqual(writers, wantWriters) {
				t.Errorf("%s: modes=%+v, writer bindings=%+v", container.Name, modes, writers)
			}
		}
	}
	authorityConfig := func(config *corev1.ConfigMap) map[string]any {
		t.Helper()
		var parsed struct {
			AuthorityProtocol map[string]any `json:"authority-protocol"`
		}
		if err := yaml.Unmarshal([]byte(config.Data["config.yaml"]), &parsed); err != nil {
			t.Fatal(err)
		}
		return parsed.AuthorityProtocol
	}

	defaultConfig, defaultDeployment := render("")
	gen1Config, gen1Deployment := render(AuthorityProtocolGen1)
	if !maps.Equal(defaultConfig.Data, gen1Config.Data) || !reflect.DeepEqual(defaultDeployment, gen1Deployment) {
		t.Fatal("explicit Gen1 changed the default workload")
	}
	if got := authorityConfig(gen1Config); !maps.Equal(got, map[string]any{"participation": "participant"}) {
		t.Fatalf("Gen1 authority-protocol: %v", got)
	}
	legacyBinding := fullHash("operation-writer/v1", w.i.UID, "CloudNativePG", w.database.Host, w.database.Port, w.database.Database, w.database.ClusterUID)
	assertPod(defaultDeployment, false, legacyBinding)
	assertPod(gen1Deployment, false, legacyBinding)

	fullConfig, fullDeployment := render(AuthorityProtocolFull)
	if got := authorityConfig(fullConfig); !maps.Equal(got, map[string]any{"participation": "participant", "full-semantics": true}) {
		t.Fatalf("FULL authority-protocol: %v", got)
	}
	fullBinding := w.database.writerBinding(w.i)
	if len(fullBinding) != 64 || fullBinding == legacyBinding {
		t.Fatal("FULL must bind the selected mode to the writer identity")
	}
	assertPod(fullDeployment, true, fullBinding)
	for _, annotation := range []string{revisionAnnotation, initializerRevisionAnnotation} {
		base := fullDeployment.Spec.Template.Annotations[annotation]
		if base == "" || base == gen1Deployment.Spec.Template.Annotations[annotation] {
			t.Errorf("FULL must have a distinct %s", annotation)
		}
	}
	for _, replicas := range []int32{3, 5, 1} {
		w.i.Spec.Replicas = replicas
		config, deployment := render(AuthorityProtocolFull)
		assertReplicaBudget(t, config, 6)
		if !maps.Equal(fullConfig.Data, config.Data) || !reflect.DeepEqual(fullDeployment.Spec.Template, deployment.Spec.Template) {
			t.Errorf("scaling FULL to %d replicas changed the configuration or template", replicas)
		}
	}
	w.i.Spec.RestartToken = "new-restart-token"
	_, restarted := render(AuthorityProtocolFull)
	assertPod(restarted, true, fullBinding)
	if restarted.Spec.Template.Annotations[initializerRevisionAnnotation] == fullDeployment.Spec.Template.Annotations[initializerRevisionAnnotation] {
		t.Fatal("FULL restart must request fresh initialization")
	}
}

func TestReconcileRejectsUnknownAuthorityProtocolMode(t *testing.T) {
	i := newDatabaseTestInstallation()
	i.Generation = 3
	i.Spec.AuthorityProtocol.Mode = "full"
	assertInvalidAuthorityProfile(t, i, "InvalidAuthorityProtocolMode")
}

func TestFullAuthorityRequiresManagedCluster(t *testing.T) {
	for _, provider := range []string{"External", "CloudNativePG"} {
		t.Run(provider, func(t *testing.T) {
			i := newDatabaseTestInstallation()
			i.Generation = 7
			i.Spec.AuthorityProtocol.Mode = AuthorityProtocolFull
			i.Spec.Postgres.Provider = provider
			if provider == "CloudNativePG" {
				i.Spec.Postgres.CloudNativePG = &CloudNativePGSpec{ClusterRef: &ObjectReference{Name: "shared"}}
			} else {
				i.Spec.Postgres.CloudNativePG = nil
				i.Spec.Postgres.Endpoint = &PostgresEndpoint{Host: "database.test", Port: 5432}
			}
			assertInvalidAuthorityProfile(t, i, "FullAuthorityRequiresManagedCluster")
		})
	}
}

func assertInvalidAuthorityProfile(t *testing.T, i *KanameInstallation, reason string) {
	t.Helper()
	c := databaseReconcileClient(t, i)
	r := &Reconciler{Client: c, Reader: c, ReleaseVersion: "test", ReleaseImage: "kaname:test", OperatorImage: "operator:test"}
	key := client.ObjectKeyFromObject(i)
	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: key}); err != nil {
		t.Fatal(err)
	}
	current := &KanameInstallation{}
	if err := c.Get(t.Context(), key, current); err != nil {
		t.Fatal(err)
	}
	ready := meta.FindStatusCondition(current.Status.Conditions, "Ready")
	if current.Status.Phase != "Validate" || len(current.Status.Inventory) != 0 ||
		ready == nil || ready.Status != metav1.ConditionFalse || ready.Reason != reason ||
		ready.ObservedGeneration != i.Generation {
		t.Fatalf("invalid mode must stop reconciliation before preparing resources: %+v", current.Status)
	}
}

func TestAuthorityProtocolCRDSchema(t *testing.T) {
	data, err := os.ReadFile("../../config/crd.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd apiextensionsv1.CustomResourceDefinition
	if err := yaml.Unmarshal(data, &crd); err != nil {
		t.Fatal(err)
	}
	for _, version := range crd.Spec.Versions {
		t.Run(version.Name, func(t *testing.T) {
			root := version.Schema.OpenAPIV3Schema
			spec := root.Properties["spec"]
			protocol := spec.Properties["authorityProtocol"]
			mode := protocol.Properties["mode"]
			if protocol.Type != "object" || mode.Type != "string" ||
				slices.Contains(spec.Required, "authorityProtocol") || slices.Contains(protocol.Required, "mode") {
				t.Fatal("authorityProtocol and mode must be optional with object and string types respectively")
			}
			var profileDefault AuthorityProtocolSpec
			if protocol.Default == nil ||
				json.Unmarshal(protocol.Default.Raw, &profileDefault) != nil || profileDefault.Mode != AuthorityProtocolGen1 ||
				mode.Default == nil || string(mode.Default.Raw) != `"Gen1"` {
				t.Fatal("any absent authority protocol mode must default to Gen1")
			}
			var modes []string
			for _, value := range mode.Enum {
				modes = append(modes, string(value.Raw))
			}
			if !slices.Equal(modes, []string{`"Gen1"`, `"FULL"`}) {
				t.Fatalf("unexpected mode enum: %v", modes)
			}
			const transition = "(has(self.spec) && has(self.spec.authorityProtocol) && has(self.spec.authorityProtocol.mode) ? self.spec.authorityProtocol.mode : 'Gen1') == " +
				"(has(oldSelf.spec) && has(oldSelf.spec.authorityProtocol) && has(oldSelf.spec.authorityProtocol.mode) ? oldSelf.spec.authorityProtocol.mode : 'Gen1')"
			if !slices.ContainsFunc(root.XValidations, func(rule apiextensionsv1.ValidationRule) bool {
				return rule.Rule == transition && rule.FieldPath == ".spec.authorityProtocol.mode" && rule.OptionalOldSelf == nil
			}) {
				t.Fatal("the root transition rule must compare effective modes, including unpersisted defaults")
			}
		})
	}
}
