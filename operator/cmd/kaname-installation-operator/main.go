// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/PRO-Robotech/kaname/operator/internal/controller"
)

func main() {
	loggerOptions := zap.Options{}
	loggerOptions.BindFlags(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&loggerOptions)))
	if err := run(); err != nil {
		ctrl.Log.Error(err, "Kaname installation operator stopped")
		os.Exit(1)
	}
}

func run() error {
	namespace := os.Getenv("WATCH_NAMESPACE")
	if namespace == "" {
		return errors.New("WATCH_NAMESPACE is required")
	}
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		return err
	}
	controller.AddToScheme(scheme)
	config, err := ctrl.GetConfig()
	if err != nil {
		return fmt.Errorf("load Kubernetes configuration: %w", err)
	}
	manager, err := ctrl.NewManager(config, ctrl.Options{
		Scheme:                        scheme,
		Cache:                         cache.Options{DefaultNamespaces: map[string]cache.Config{namespace: {}}},
		Metrics:                       metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress:        ":8081",
		LeaderElection:                true,
		LeaderElectionNamespace:       namespace,
		LeaderElectionID:              "kaname-installation-operator.install.kaname.cloud",
		LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		return fmt.Errorf("create controller manager: %w", err)
	}
	if err := manager.AddHealthzCheck("process", healthz.Ping); err != nil {
		return err
	}
	if err := manager.AddReadyzCheck("process", healthz.Ping); err != nil {
		return err
	}
	reconciler := controller.Reconciler{
		Client: manager.GetClient(), Reader: manager.GetAPIReader(),
		ReleaseVersion: os.Getenv("KANAME_RELEASE_VERSION"),
		ReleaseImage:   os.Getenv("KANAME_RELEASE_IMAGE"),
		OperatorImage:  os.Getenv("OPERATOR_IMAGE"),
	}
	if err := reconciler.SetupWithManager(manager); err != nil {
		return fmt.Errorf("register Kaname installation controller: %w", err)
	}
	return manager.Start(ctrl.SetupSignalHandler())
}
