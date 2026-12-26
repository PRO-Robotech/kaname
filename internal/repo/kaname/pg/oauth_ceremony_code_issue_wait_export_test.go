// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"context"
	"time"
)

// SetCodeIssueWaitForTest puts a barrier after the code read released its
// connection and before the authorization code transaction can begin.
func SetCodeIssueWaitForTest(v *CeremonyVaults, wait func(context.Context, time.Time, time.Time, time.Time) error) {
	v.waitForCodeIssueSecond = wait
}
