// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/moby/moby/api/types/container"
	dockernetwork "github.com/moby/moby/api/types/network"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcnetwork "github.com/testcontainers/testcontainers-go/network"
)

const (
	liveTransferSource   = "live-source"
	liveTransferSelected = "live-selected"
	liveTransferOther    = "live-other"
)

type liveTransferTestNode struct {
	name, address, dsn, runtimeDSN string
	container                      testcontainers.Container
}

func startLiveTransferTestCluster(t *testing.T, ctx context.Context) (source, selected, other liveTransferTestNode) {
	t.Helper()
	network, err := tcnetwork.New(ctx)
	require.NoError(t, err)
	testcontainers.CleanupNetwork(t, network)
	const port = "5432/tcp"
	for i, n := range []*liveTransferTestNode{&source, &selected, &other} {
		n.name = []string{liveTransferSource, liveTransferSelected, liveTransferOther}[i]
		postgres, err := testcontainers.Run(ctx, "postgres:16-alpine",
			// PID 1 must exit on TERM during cleanup. A bare tail ignores
			// the default signal as PID 1 and costs a full timeout per node.
			testcontainers.WithEntrypoint("sh"), testcontainers.WithCmd("-c", `trap 'exit 0' TERM INT; tail -f /dev/null & wait`),
			tcnetwork.WithNetwork([]string{n.name}, network),
			testcontainers.WithExposedPorts(port),
			testcontainers.WithHostConfigModifier(func(config *container.HostConfig) {
				config.PortBindings = dockernetwork.PortMap{
					dockernetwork.MustParsePort(port): {{HostIP: netip.MustParseAddr("127.0.0.1"), HostPort: "0"}},
				}
			}),
		)
		testcontainers.CleanupContainer(t, postgres)
		require.NoError(t, err)
		n.container = postgres
		n.dsn = operationTransferTestDSN(t, ctx, postgres, port, "postgres")
		n.runtimeDSN = operationTransferTestDSN(t, ctx, postgres, port, "transfer_runtime")
		n.address, err = postgres.ContainerIP(ctx)
		require.NoError(t, err)
		address, err := netip.ParseAddr(n.address)
		require.NoError(t, err)
		require.True(t, address.Is4())
	}
	require.True(t, source.address != selected.address && source.address != other.address && selected.address != other.address)

	// Every postmaster uses the same relative data layout and its own
	// settings file outside PGDATA. A backup or rewind can copy the database
	// configuration without copying the identity of its upstream.
	source.exec(t, ctx, "initialize live source", `
		printf '%s\n' "$1" > password
		initdb --pgdata=data --username=postgres --auth-local=peer --auth-host=scram-sha-256 --pwfile=password --data-checksums
		rm password
		database=$2
		shift 2
		gateway=$(ip -4 route show default | awk '/^default via / { print $3; exit }')
		test -n "$gateway"
		printf 'host %s postgres,transfer_runtime %s/32 scram-sha-256\n' "$database" "$gateway" >> data/pg_hba.conf
		for peer do
			printf 'host %s postgres %s/32 scram-sha-256\n' "$database" "$peer" >> data/pg_hba.conf
			printf 'host replication postgres %s/32 scram-sha-256\n' "$peer" >> data/pg_hba.conf
		done
		cat >> data/postgresql.conf <<'CONF'
listen_addresses = '*'
unix_socket_directories = '/tmp/operation-transfer-live'
fsync = on
full_page_writes = on
synchronous_commit = on
wal_level = replica
wal_keep_size = '128MB'
wal_retrieve_retry_interval = '250ms'
include = '/tmp/operation-transfer-live/node.conf'
CONF
		touch node.conf
		pg_ctl --pgdata=data --log=postgres.log --timeout=20 --wait start
		createdb --host=/tmp/operation-transfer-live --username=postgres "$database"
	`, transferTestPassword, transferTestDatabase, source.address, selected.address, other.address)
	return source, selected, other
}

func (n liveTransferTestNode) exec(t *testing.T, ctx context.Context, step, script string, args ...string) {
	t.Helper()
	operationTransferTestExec(t, ctx, n.container, step, `
		umask 077
		mkdir -p /tmp/operation-transfer-live
		cd /tmp/operation-transfer-live
	`+script, args...)
}

func (n liveTransferTestNode) configure(t *testing.T, ctx context.Context, upstream, synchronous string) {
	t.Helper()
	n.exec(t, ctx, "configure live replication", `
		printf 'synchronous_standby_names = %s\n' "'$3'" > node.conf.tmp
		if test -n "$1"; then
			printf '%s:5432:replication:postgres:%s\n' "$1" "$4" > replication.pass
			printf "primary_conninfo = 'host=%s port=5432 user=postgres application_name=%s passfile=/tmp/operation-transfer-live/replication.pass sslmode=disable connect_timeout=2'\n" "$1" "$2" >> node.conf.tmp
			printf "recovery_target_timeline = 'latest'\n" >> node.conf.tmp
		fi
		mv node.conf.tmp node.conf
	`, upstream, n.name, synchronous, transferTestPassword)
}

func (n liveTransferTestNode) backup(t *testing.T, ctx context.Context, upstream string) {
	t.Helper()
	n.exec(t, ctx, "take streaming base backup", `
		PGPASSWORD="$2" pg_basebackup --host="$1" --username=postgres --pgdata=data --wal-method=stream --checkpoint=fast --no-password
		touch data/standby.signal
		pg_ctl --pgdata=data --log=postgres.log --timeout=20 --wait start
	`, upstream, transferTestPassword)
}

func (n liveTransferTestNode) reload(t *testing.T, ctx context.Context) {
	t.Helper()
	n.exec(t, ctx, "reload live replication configuration", "pg_ctl --pgdata=data reload")
}

func requireLiveTransferSynchronous(t *testing.T, ctx context.Context, primary *pgx.Conn, names string, first, second liveTransferTestNode) {
	t.Helper()
	waitLiveTransferTest(t, ctx, 15*time.Second, "both expected replicas must be streaming and synchronous", func(ctx context.Context) bool {
		var ready bool
		err := primary.QueryRow(ctx, `SELECT NOT pg_is_in_recovery()
			AND current_setting('fsync')='on' AND current_setting('full_page_writes')='on'
			AND current_setting('synchronous_commit')='on'
			AND current_setting('synchronous_standby_names')=$1
			AND count(*)=2 AND bool_and(state='streaming' AND sync_state='sync' AND flush_lsn IS NOT NULL)
			AND count(*) FILTER (WHERE application_name=$2 AND client_addr=$3::text::inet)=1
			AND count(*) FILTER (WHERE application_name=$4 AND client_addr=$5::text::inet)=1
			FROM pg_stat_replication`, names, first.name, first.address, second.name, second.address).Scan(&ready)
		return err == nil && ready
	})
}

func liveTransferSynchronousNames(first, second liveTransferTestNode) string {
	return "FIRST 2 (" + strings.Join([]string{`"` + first.name + `"`, `"` + second.name + `"`}, ", ") + ")"
}

func waitLiveTransferTest(t *testing.T, ctx context.Context, timeout time.Duration, condition string, observed func(context.Context) bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		if observed(ctx) {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(condition)
		case <-tick.C:
		}
	}
}
