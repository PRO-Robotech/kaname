// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestSupervisorWaitsForCompleteCSIRotation(t *testing.T) {
	const poll = 10 * time.Millisecond
	directory := t.TempDir()
	installCSITestCertificate(t, directory)
	ready, stopped, exited := startSupervisorTest(t, directory, "graceful", poll, time.Second)
	waitForSupervisorMarker(t, ready)

	certificate, key := supervisorTestKeyPair(t)
	writeCSITestFile(t, directory, "tls.crt", certificate)
	select {
	case err := <-exited:
		t.Fatalf("supervisor stopped after only the certificate changed: %v", err)
	case <-time.After(8 * poll):
	}

	writeCSITestFile(t, directory, "tls.key", key)
	if err := waitForSupervisorExit(t, exited); !errors.Is(err, errCSIRotation) {
		t.Fatalf("want restart after a complete update, got %v", err)
	}
	waitForSupervisorMarker(t, stopped)
}

func TestSupervisorCancelsAndReapsUnresponsiveChild(t *testing.T) {
	directory := t.TempDir()
	installCSITestCertificate(t, directory)
	ready := filepath.Join(directory, "ready")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	exited := make(chan error, 1)
	go func() {
		exited <- superviseWithTiming(ctx, supervisorTestCommand(), supervisorTestEnv(directory, "unresponsive"),
			[]string{directory}, time.Second, 30*time.Millisecond)
	}()
	waitForSupervisorMarker(t, ready)
	cancel()
	if err := waitForSupervisorExit(t, exited); err != nil {
		t.Fatalf("shutdown returned %v", err)
	}
}

func TestSupervisorRejectsIncompleteStartupMaterial(t *testing.T) {
	directory := t.TempDir()
	certificate, _ := supervisorTestKeyPair(t)
	writeCSITestFile(t, directory, "tls.crt", certificate)
	err := superviseWithTiming(context.Background(), supervisorTestCommand(), supervisorTestEnv(directory, "graceful"),
		[]string{directory}, time.Second, time.Second)
	if err == nil {
		t.Fatal("started Kaname with incomplete CSI TLS material")
	}
	if _, err := os.Stat(filepath.Join(directory, "ready")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("child start marker should not exist, stat returned %v", err)
	}
}

func startSupervisorTest(t *testing.T, directory, childMode string, poll, grace time.Duration) (string, string, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	exited := make(chan error, 1)
	go func() {
		exited <- superviseWithTiming(ctx, supervisorTestCommand(), supervisorTestEnv(directory, childMode),
			[]string{directory}, poll, grace)
	}()
	return filepath.Join(directory, "ready"), filepath.Join(directory, "stopped"), exited
}

func supervisorTestCommand() []string {
	return []string{os.Args[0], "-test.run=^TestSupervisorChildProcess$"}
}

func supervisorTestEnv(directory, mode string) []string {
	return append(os.Environ(), "KANAME_TEST_CHILD_MODE="+mode, "KANAME_TEST_CHILD_DIRECTORY="+directory)
}

func TestSupervisorChildProcess(t *testing.T) {
	mode, directory := os.Getenv("KANAME_TEST_CHILD_MODE"), os.Getenv("KANAME_TEST_CHILD_DIRECTORY")
	if mode == "" || directory == "" {
		return
	}
	termination := make(chan os.Signal, 1)
	if mode == "unresponsive" {
		signal.Ignore(syscall.SIGTERM)
	} else {
		signal.Notify(termination, syscall.SIGTERM)
		defer signal.Stop(termination)
	}
	if err := os.WriteFile(filepath.Join(directory, "ready"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	select {
	case <-termination:
	case <-time.After(20 * time.Second):
		t.Fatal("launcher did not terminate its child")
	}
	if err := os.WriteFile(filepath.Join(directory, "stopped"), nil, 0600); err != nil {
		t.Fatal(err)
	}
}

func waitForSupervisorMarker(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for child marker %s", filepath.Base(path))
}

func waitForSupervisorExit(t *testing.T, exited <-chan error) error {
	t.Helper()
	select {
	case err := <-exited:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for supervisor exit")
		return nil
	}
}

func installCSITestCertificate(t *testing.T, directory string) {
	t.Helper()
	certificate, key := supervisorTestKeyPair(t)
	writeCSITestFile(t, directory, "tls.crt", certificate)
	writeCSITestFile(t, directory, "tls.key", key)
}

func writeCSITestFile(t *testing.T, directory, file string, data []byte) {
	t.Helper()
	temporary := filepath.Join(directory, file+".next")
	if err := os.WriteFile(temporary, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(temporary, filepath.Join(directory, file)); err != nil {
		t.Fatal(err)
	}
}

func supervisorTestKeyPair(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"kaname.example"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKey})
}
