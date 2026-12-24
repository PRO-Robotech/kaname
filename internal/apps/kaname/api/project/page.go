// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package project

import (
	"github.com/PRO-Robotech/corelib/pagetoken"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/scopedpage"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/project"
)

const projectPagePrefix = "pv2."

func invalidProjectPage() error {
	return shared.InvalidArg("page_token", "Illegal argument page_token")
}

func parseProjectPage(raw string, size int64) (*pagetoken.Cursor, error) {
	return scopedpage.Parse(projectPagePrefix, raw, size)
}

func projectPage(login authzguard.ReadLogin, f project.ListFilter) scopedpage.View {
	return scopedpage.View{Prefix: projectPagePrefix, Login: login, Account: f.AccountID, Filter: f.Filter}
}
