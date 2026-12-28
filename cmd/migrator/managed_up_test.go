// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

func marshalManagedUpTicket(t *testing.T, ticket managedUpTicket) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"parentPid": ticket.ParentPID, "challenge": ticket.Challenge, "reserved": ticket.Reserved,
		"databaseOID": ticket.DatabaseOID, "roleOID": ticket.RoleOID, "postmasterMicros": ticket.PostmasterMicros,
		"host": ticket.Host, "port": ticket.Port, "ledger": ticket.Ledger, "binding": ticket.Binding,
	})
	require.NoError(t, err)
	return string(raw)
}

func TestManagedUpTicketStrict(t *testing.T) {
	ticket := managedUpTicket{
		ParentPID: 123, Challenge: 9876543210, Reserved: false,
		DatabaseOID: 12, RoleOID: 34, PostmasterMicros: 123456789,
		Host: "127.0.0.1", Port: 5432, Ledger: strings.Repeat("a", 64), Binding: strings.Repeat("b", 64),
	}
	raw := marshalManagedUpTicket(t, ticket)
	got, err := parseManagedUpTicket(raw)
	require.NoError(t, err)
	require.Equal(t, ticket, got)

	for label, malformed := range map[string]string{
		"empty": "", "null": "null", "array": "[" + raw + "]",
		"trailing": raw + "{}", "unknown": raw[:len(raw)-1] + `,"unknown":true}`,
		"duplicate":          raw[:len(raw)-1] + `,"reserved":false}`,
		"wrong case":         strings.Replace(raw, `"parentPid"`, `"ParentPid"`, 1),
		"missing false":      strings.Replace(raw, `"reserved":false,`, "", 1),
		"null bool":          strings.Replace(raw, `"reserved":false`, `"reserved":null`, 1),
		"float":              strings.Replace(raw, `"parentPid":123`, `"parentPid":123.0`, 1),
		"overflow":           strings.Replace(raw, `"parentPid":123`, `"parentPid":2147483648`, 1),
		"wrong type":         strings.Replace(raw, `"challenge":9876543210`, `"challenge":"9876543210"`, 1),
		"negative challenge": strings.Replace(raw, `"challenge":9876543210`, `"challenge":-1`, 1),
		"uppercase binding":  strings.Replace(raw, ticket.Binding, strings.ToUpper(ticket.Binding), 1),
		"empty binding":      strings.Replace(raw, ticket.Binding, "", 1),
		"ledger length":      strings.Replace(raw, ticket.Ledger, ticket.Ledger[:63], 1),
	} {
		t.Run(label, func(t *testing.T) {
			_, err := parseManagedUpTicket(malformed)
			require.ErrorIs(t, err, errManagedUpTicket)
		})
	}
}

func TestManagedUpCommandSelection(t *testing.T) {
	t.Setenv(managedUpEnv, "")
	for _, args := range [][]string{
		{"down"}, {"status"}, {"authority-bundle", "activate"}, {},
		{"up", "--target="}, {"up", "--fresh-iori-history=false"}, {"up", "--dialect=mysql"},
	} {
		_, _, err := runCommandFS(t, fstest.MapFS{}, args, nil)
		require.ErrorIs(t, err, errManagedUpCommand, "args=%v", args)
	}
	_, _, err := runCommandFS(t, fstest.MapFS{}, []string{"up"}, nil)
	require.ErrorIs(t, err, errManagedUpTicket)
}

type failedManagedUpConnector struct {
	driver.Connector
	calls atomic.Int32
}

func (c *failedManagedUpConnector) Connect(context.Context) (driver.Conn, error) {
	c.calls.Add(1)
	return nil, errors.New("fixture connection failure")
}

func TestManagedUpConnectorOnlyAttemptsOnce(t *testing.T) {
	source := &failedManagedUpConnector{}
	connector := &managedUpConnector{Connector: source}
	var concurrent sync.WaitGroup
	var denied atomic.Int32
	for range 20 {
		concurrent.Go(func() {
			if _, err := connector.Connect(context.Background()); errors.Is(err, errManagedUpConnectionLost) {
				denied.Add(1)
			}
		})
	}
	concurrent.Wait()
	require.EqualValues(t, 1, source.calls.Load())
	require.EqualValues(t, 19, denied.Load())
}
