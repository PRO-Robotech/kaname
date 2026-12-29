// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package kaname

// No comparable Linux monotonic clock. Leave evidence unavailable.
func BindingClockNS() int64 { return 0 }
