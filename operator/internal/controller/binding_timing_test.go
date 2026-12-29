// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package controller

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"sigs.k8s.io/yaml"
)

func TestBindingTimingWorkload(t *testing.T) {
	for _, mode := range []AuthorityProtocolMode{AuthorityProtocolGen1, AuthorityProtocolFull} {
		t.Run(string(mode), func(t *testing.T) {
			w := newOwnWorkload()
			w.i.Spec.AuthorityProtocol.Mode = mode
			render := func(spec string) (*corev1.ConfigMap, *appsv1.Deployment) {
				t.Helper()
				var settings InstallationSpec
				if err := json.Unmarshal([]byte(spec), &settings); err != nil {
					t.Fatal(err)
				}
				w.i.Spec.Diagnostics = settings.Diagnostics
				config, err := w.config()
				if err != nil {
					t.Fatal(err)
				}
				return config, w.deployment(config)
			}

			baseConfig, baseDeployment := render(`{}`)
			enabledConfig, enabledDeployment := render(`{"diagnostics":{"bindingTiming":true}}`)
			disabledConfig, disabledDeployment := render(`{"diagnostics":{"bindingTiming":false}}`)
			if !reflect.DeepEqual(disabledConfig, baseConfig) || !reflect.DeepEqual(disabledDeployment, baseDeployment) {
				t.Fatal("disabling binding timing must restore the original ConfigMap and Deployment")
			}

			const baseLogger = "\nlogger:\n  level: INFO\n"
			baseYAML := baseConfig.Data["config.yaml"]
			if !strings.Contains(baseYAML, baseLogger) || strings.Contains(baseYAML, "binding-timing:") {
				t.Fatal("the default logger configuration must omit binding timing")
			}
			want := strings.Replace(baseYAML, baseLogger, "\nlogger:\n  binding-timing: true\n  level: INFO\n", 1)
			if enabledConfig.Data["config.yaml"] != want {
				t.Fatal("the enabled configuration must only add logger.binding-timing")
			}
			base := baseDeployment.Spec.Template.Annotations
			enabled := enabledDeployment.Spec.Template.Annotations
			previous := shortHash(baseDeployment.Spec.Template.Spec, baseConfig.Data, w.tls.Revision, w.i.Spec.RestartToken)
			if base[revisionAnnotation] != previous || base[initializerRevisionAnnotation] != previous {
				t.Fatal("the default revisions must preserve the pre-diagnostics stamp")
			}
			if enabled[initializerRevisionAnnotation] != previous {
				t.Fatal("enabling binding timing must preserve the exact initializer stamp for bootstrap resume")
			}
			if enabled[revisionAnnotation] == "" || enabled[revisionAnnotation] == base[revisionAnnotation] {
				t.Fatal("enabling binding timing must change the Deployment revision")
			}
			podTemplate := enabledDeployment.Spec.Template.DeepCopy()
			podTemplate.Annotations[revisionAnnotation] = base[revisionAnnotation]
			if !reflect.DeepEqual(podTemplate, &baseDeployment.Spec.Template) {
				t.Fatal("enabling binding timing must use the existing Deployment rollout")
			}

			w.i.Spec.Diagnostics.BindingTiming = true
			changed := enabledConfig.DeepCopy()
			changed.Data["config.yaml"] = strings.Replace(want, "  level: INFO\n", "  level: DEBUG\n", 1)
			if w.deployment(changed).Spec.Template.Annotations[initializerRevisionAnnotation] == previous {
				t.Fatal("changing another logger field must change the initializer stamp")
			}
			w.i.Spec.RestartToken = "new-restart-token"
			if w.deployment(enabledConfig).Spec.Template.Annotations[initializerRevisionAnnotation] == previous {
				t.Fatal("requesting a restart must change the initializer stamp with diagnostics enabled")
			}
		})
	}
}

func TestBindingTimingRuntimeCheckRefreshRequiresExactRevisions(t *testing.T) {
	const base, initializer = "diagnostic-deployment", "original-initializer"
	for _, test := range []struct {
		name, currentBase, currentInitializer string
		want                                  bool
	}{
		{"matching distinct revisions", base, initializer, true},
		{"different rollout revision", "old-deployment", initializer, false},
		{"different initializer revision", base, "old-initializer", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, current := runtimeRefreshFixture(t, func(deployment *appsv1.Deployment, replicaSet *appsv1.ReplicaSet, pod *corev1.Pod) {
				deployment.Spec.Template.Annotations[revisionAnnotation] = test.currentBase
				deployment.Spec.Template.Annotations[initializerRevisionAnnotation] = test.currentInitializer
				replicaSet.Spec.Template.Annotations[revisionAnnotation] = test.currentBase
				pod.Annotations[revisionAnnotation] = test.currentBase
			})
			desired := deliveryDesiredTemplate(current)
			annotations := desired.Spec.Template.Annotations
			annotations[revisionAnnotation] = base
			annotations[initializerRevisionAnnotation] = initializer
			if err := s.planRuntimeCheckRefresh(t.Context(), desired, base, runtimeRefreshTestRole); err != nil {
				t.Fatal(err)
			}
			wantRevision, wantRefresh := base, ""
			if test.want {
				wantRevision, wantRefresh = runtimeCheckRefreshRevision(base, initialRuntimeRefreshID), initialRuntimeRefreshID
			}
			if annotations[revisionAnnotation] != wantRevision || annotations[runtimeCheckRefreshAnnotation] != wantRefresh ||
				annotations[initializerRevisionAnnotation] != initializer {
				t.Fatal("runtime-check replacement must use the exact Deployment and initializer revisions")
			}
		})
	}
}

func TestBindingTimingCRDSchema(t *testing.T) {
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
			spec := version.Schema.OpenAPIV3Schema.Properties["spec"]
			diagnostics := spec.Properties["diagnostics"]
			bindingTiming := diagnostics.Properties["bindingTiming"]
			if diagnostics.Type != "object" || bindingTiming.Type != "boolean" ||
				slices.Contains(spec.Required, "diagnostics") || slices.Contains(diagnostics.Required, "bindingTiming") ||
				diagnostics.Default != nil || bindingTiming.Default != nil {
				t.Fatal("spec.diagnostics.bindingTiming must be an optional boolean without API defaulting")
			}
		})
	}
}
