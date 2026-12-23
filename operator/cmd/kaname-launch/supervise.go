// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

var errCSIRotation = errors.New("CSI TLS material rotated; restarting Kaname")

// supervise watches certificate directories provisioned by the cert-manager CSI
// driver. Kaname loads TLS material on startup. A controlled container restart
// loads the new certificates and lets kubelet reset the startup and readiness gates.
func supervise(ctx context.Context, command, appEnv, paths []string) error {
	return superviseWithTiming(ctx, command, appEnv, paths, 5*time.Second, 28*time.Second)
}

func superviseWithTiming(ctx context.Context, command, appEnv, paths []string, poll, grace time.Duration) error {
	if len(command) == 0 {
		return errors.New("missing program to supervise")
	}
	ctx, cancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer cancel()

	baseline, err := fingerprintCSICertificates(paths, time.Now())
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return nil
	}
	child := exec.Command(command[0], command[1:]...)
	child.Env = appEnv
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := child.Start(); err != nil {
		return fmt.Errorf("start Kaname: %w", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- child.Wait() }()

	var candidate [sha256.Size]byte
	var candidateSince time.Time
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		select {
		case err := <-exited:
			return err
		case <-ctx.Done():
			return stopKaname(child.Process, exited, grace)
		case <-ticker.C:
			observed, err := fingerprintCSICertificates(paths, time.Now())
			if err != nil || observed == baseline {
				candidateSince = time.Time{}
				continue
			}
			now := time.Now()
			if candidateSince.IsZero() || observed != candidate {
				candidate, candidateSince = observed, now
				continue
			}
			if now.Sub(candidateSince) < poll {
				continue
			}
			// Cert and key may be published separately. Require the same complete
			// changed set on two successive reads, including just before shutdown.
			if err := stopKaname(child.Process, exited, grace); err != nil {
				return err
			}
			if ctx.Err() != nil {
				return nil
			}
			return errCSIRotation
		}
	}
}

func stopKaname(process *os.Process, exited <-chan error, grace time.Duration) error {
	if err := process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("signal Kaname: %w", err)
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-exited:
		return nil
	case <-timer.C:
		if err := process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return fmt.Errorf("kill unresponsive Kaname process: %w", err)
		}
		<-exited
		return nil
	}
}

func fingerprintCSICertificates(directories []string, now time.Time) ([sha256.Size]byte, error) {
	digest := sha256.New()
	for _, directory := range directories {
		pair, err := tls.LoadX509KeyPair(filepath.Join(directory, "tls.crt"), filepath.Join(directory, "tls.key"))
		if err != nil {
			return [sha256.Size]byte{}, fmt.Errorf("CSI TLS directory %s lacks a readable matching certificate and key", directory)
		}
		for index, der := range pair.Certificate {
			certificate, err := x509.ParseCertificate(der)
			if err != nil || now.Before(certificate.NotBefore) || !now.Before(certificate.NotAfter) || (index == 0 && certificate.IsCA) {
				return [sha256.Size]byte{}, fmt.Errorf("CSI TLS directory %s contains an invalid or expired certificate", directory)
			}
			_, _ = digest.Write(der)
		}
		_, _ = digest.Write([]byte{0})
	}
	var fingerprint [sha256.Size]byte
	digest.Sum(fingerprint[:0])
	return fingerprint, nil
}
