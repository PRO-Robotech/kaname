// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package kaname

import "golang.org/x/sys/unix"

// The Kind observer checks that it shares the monotonic clock namespace
// of the emitting process before using these stamps as absolute times.
func BindingClockNS() int64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts) != nil {
		return 0
	}
	return ts.Nano()
}
