// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/initializationtx"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"
)

const (
	managedAuthorityEnv       = "KANAME_MANAGED_AUTHORITY_V1"
	managedAuthorityTurnstile = int32(0x4d494752)
)

var (
	errManagedAuthorityCommand = errors.New("managed authority handoff requires a supported image-only Gen1 command")
	errManagedAuthorityTicket  = errors.New("invalid managed authority handoff")
	errManagedAuthorityTarget  = errors.New("managed authority PostgreSQL target or LOGIN differs from the initialization handoff")
	errManagedAuthorityParent  = errors.New("managed authority parent no longer holds the initialization handoff")
	errManagedAuthorityBarrier = errors.New("managed authority commit barrier is busy")
)

type managedAuthorityLogin struct {
	Name string
	OID  uint32
}

type managedAuthorityTicket struct {
	up       managedUpTicket
	owner    managedAuthorityLogin
	runtime  managedAuthorityLogin
	executor managedAuthorityLogin
}

func parseManagedAuthorityTicket(raw string) (managedAuthorityTicket, error) {
	var request struct {
		Up       json.RawMessage       `json:"up"`
		Owner    string                `json:"owner"`
		Runtime  managedAuthorityLogin `json:"runtime"`
		Executor managedAuthorityLogin `json:"executor"`
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return managedAuthorityTicket{}, errManagedAuthorityTicket
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return managedAuthorityTicket{}, errManagedAuthorityTicket
	}
	up, err := parseManagedUpTicket(string(request.Up))
	if err != nil || !up.Reserved || strings.TrimSpace(request.Owner) == "" ||
		strings.TrimSpace(request.Runtime.Name) == "" || strings.TrimSpace(request.Executor.Name) == "" ||
		request.Runtime.OID == 0 || request.Executor.OID == 0 ||
		request.Owner == request.Runtime.Name || request.Owner == request.Executor.Name ||
		request.Runtime.Name == request.Executor.Name || up.RoleOID == request.Runtime.OID ||
		up.RoleOID == request.Executor.OID || request.Runtime.OID == request.Executor.OID {
		return managedAuthorityTicket{}, errManagedAuthorityTicket
	}
	return managedAuthorityTicket{
		up: up, owner: managedAuthorityLogin{Name: request.Owner, OID: up.RoleOID},
		runtime: request.Runtime, executor: request.Executor,
	}, nil
}

type managedAuthorityContextKey struct{}

func managedAuthorityPreRun(group *cobra.Command, cmd *cobra.Command, args []string) error {
	if root := cmd.Root(); root != group && root.PersistentPreRunE != nil {
		if err := root.PersistentPreRunE(cmd, args); err != nil {
			return err
		}
	}
	raw, managed := os.LookupEnv(managedAuthorityEnv)
	if !managed {
		return nil
	}
	switch cmd.Name() {
	case "bootstrap", "activate", "verify", applyModuleRolesAction, stageModuleSeedAction,
		"enroll-credential-writers", "enroll-project-create-gen1", "enroll-role-gen1",
		"enroll-user-unblock", "enroll-service-account-writers", "enroll-module-seed":
	default:
		return errManagedAuthorityCommand
	}
	ticket, err := parseManagedAuthorityTicket(raw)
	if err != nil {
		return err
	}
	imageOnly, _ := cmd.Flags().GetBool("image-only")
	if !imageOnly {
		return errManagedAuthorityCommand
	}
	if cmd.Flags().Lookup("gen1") != nil {
		gen1, _ := cmd.Flags().GetBool("gen1")
		if !gen1 {
			return errManagedAuthorityCommand
		}
	}
	for _, flag := range []struct{ name, login string }{
		{"runtime-role", ticket.runtime.Name}, {"executor-role", ticket.executor.Name},
	} {
		if cmd.Flags().Lookup(flag.name) != nil {
			if selected, _ := cmd.Flags().GetString(flag.name); selected != flag.login {
				return errManagedAuthorityTarget
			}
		}
	}
	ctx := context.WithValue(cmd.Context(), managedAuthorityContextKey{}, ticket)
	cmd.SetContext(initializationtx.WithFence(ctx, ticket))
	return nil
}

func openAuthorityPool(ctx context.Context, dsn string, executor bool, invalidDSN string) (*pgxpool.Pool, error) {
	ticket, managed := ctx.Value(managedAuthorityContextKey{}).(managedAuthorityTicket)
	if !managed {
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil && invalidDSN != "" {
			return nil, errors.New(invalidDSN)
		}
		return pool, err
	}
	login := ticket.owner
	if executor {
		login = ticket.executor
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errManagedAuthorityTarget
	}
	cfg.MaxConns = 1
	cfg.PrepareConn = func(ctx context.Context, conn *pgx.Conn) (bool, error) {
		err := ticket.check(ctx, conn, login)
		return err == nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, errManagedAuthorityTarget
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		pool.Close()
		if errors.Is(err, errManagedAuthorityParent) {
			return nil, err
		}
		return nil, errManagedAuthorityTarget
	}
	conn.Release()
	return pool, nil
}

type managedAuthorityQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (t managedAuthorityTicket) check(ctx context.Context, conn managedAuthorityQueryer, login managedAuthorityLogin) error {
	const target = managedUpTargetSQL + `
		AND session_user::text=$6
		AND EXISTS (SELECT FROM pg_catalog.pg_roles WHERE oid=$7::oid AND rolname::text=$8 AND rolcanlogin)
		AND EXISTS (SELECT FROM pg_catalog.pg_roles WHERE oid=$9::oid AND rolname::text=$10 AND rolcanlogin)
		AND EXISTS (SELECT FROM pg_catalog.pg_roles WHERE oid=$11::oid AND rolname::text=$12 AND rolcanlogin)`
	var same bool
	if err := conn.QueryRow(ctx, target, t.up.DatabaseOID, login.OID, t.up.PostmasterMicros, t.up.Host, t.up.Port,
		login.Name, t.owner.OID, t.owner.Name, t.runtime.OID, t.runtime.Name, t.executor.OID, t.executor.Name).Scan(&same); err != nil || !same {
		return errManagedAuthorityTarget
	}
	const parent = managedUpParentSQL + `
		AND EXISTS (SELECT FROM held WHERE mode='ExclusiveLock' AND objsubid=2 AND classid=$3::oid AND objid=$9::oid)`
	args := append(managedUpParentArgs(t.up), uint32(managedAuthorityTurnstile))
	var held bool
	if err := conn.QueryRow(ctx, parent, args...).Scan(&held); err != nil || !held {
		return errManagedAuthorityParent
	}
	return nil
}

func (t managedAuthorityTicket) Check(ctx context.Context, tx pgx.Tx) error {
	return t.check(ctx, tx, t.owner)
}

func (t managedAuthorityTicket) BeforeCommit(ctx context.Context, tx pgx.Tx) error {
	// Product drain and installation entry require a fresh transaction.
	// The locks taken here keep the next initializer/importer out until
	// COMMIT even if the launcher exits after the last ownership check.
	if err := tryManagedUpBarrier(tx.QueryRow(ctx, managedUpTryBarrierSQL, managedUpBarrierArgs(t.up)...)); err != nil {
		return errManagedAuthorityBarrier
	}
	return t.Check(ctx, tx)
}
