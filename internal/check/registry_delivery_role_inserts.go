// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/migrations"
)

const (
	roleGen1Apply         = "_authority_role_gen1_apply_v1"
	roleGen1Prior         = "0a80b178e1cf7684d1f05aa641a2bfaef82720f0a3565d7d528c842be594b156"
	roleGen1WithLabels    = "c02eea92d884eddefdcc36cb24e5d8ee75ab9593faa8860f1b83fe5d372b7221"
	roleFullInsert        = "_authority_role_own_label_full_insert_v1"
	roleFullBody          = "bbb788d1dec1fd305e037b8708ac315f655e2836002bd5222b2485c7d9a8820e"
	roleGen1UpPatchBody   = "7ad43f2a5c489ee93751f94079f12d245f12fdfdc3a22cb8831200eb7f823880"
	roleGen1DownPatchBody = "33c5a92ac8a328b240153178901beca603f9a227b25ef1bf86ff95e1164cb573"
)

var roleRewriteRow = regexp.MustCompile(`\('` + regexp.QuoteMeta(roleGen1Apply) +
	`\(jsonb,jsonb,oid,text,timestamptz\)','([0-9a-f]{64})','([0-9a-f]{64})',\$edits\$([\s\S]*?)\$edits\$::jsonb\)`)

type roleMigrationProof struct {
	tenant, rewriteEdits map[int]bool
}

func (p roleMigrationProof) complete() bool {
	return len(p.tenant) == 2 && len(p.rewriteEdits) == 2
}

func migrationBodySHA256(body string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
}

// A verifier for direct declarations. The digest binds the exact SQL body,
// while prefix and token checks bind its position to a top-level declaration.
func registryDeliveryRoutine(src string, toks []sqlTok, name, prefix, digest string) (sqlTok, bool) {
	var found sqlTok
	for i := 0; i+5 < len(toks); i++ {
		if (i > 0 && !isOp(toks[i-1], ';')) || !isWordAt(toks, i, "create") ||
			!isWordAt(toks, i+1, "function") || !isWordAt(toks, i+2, "kaname") ||
			!isOp(toks[i+3], '.') || !isWordAt(toks, i+4, name) || !isOp(toks[i+5], '(') {
			continue
		}
		if found.verbatim {
			return sqlTok{}, false
		}
		for j := i + 6; j+1 < len(toks) && !isOp(toks[j], ';'); j++ {
			body := toks[j]
			if body.kind != sqlTokString || !body.verbatim || !isOp(toks[j+1], ';') ||
				!isWordAt(toks, j-1, "as") {
				continue
			}
			if src[toks[i].at:body.at] != prefix || migrationBodySHA256(body.readings[0]) != digest {
				return sqlTok{}, false
			}
			found = body
			break
		}
	}
	return found, found.verbatim
}

// The two writers copy tenant rows with a fixed INSERT projection that omits
// cluster_id, is_system and owner_module. In 0001_initial.sql the first and
// last default to NULL, is_system is generated from cluster_id, and
// roles_custom_name_check disallows a module-qualified name in a tenant row.
// Gen1's expected image is built by _authority_role_gen1_row_image_v1.
// FULL assigns it from the selected signed role INSERT origin. Both compare
// RETURNING with that image. The byte checks bind those paths to the reviewed
// routines, while these checks identify the individual INSERTs.
func tenantRoleInsert(body string, accessLabels bool) (int, bool) {
	cols := "id,account_id,project_id,name,description,permissions,rules,created_at,updated_at,labels"
	vals := "r.id,r.account_id,r.project_id,r.name,r.description,r.permissions,r.rules,r.created_at,r.updated_at,r.labels"
	if accessLabels {
		cols += ",access_labels"
		vals += ",r.access_labels"
	}
	const insert = "INSERT INTO kaname.roles AS t("
	at := strings.Index(body, insert)
	if at < 0 || strings.Count(body, insert) != 1 {
		return 0, false
	}
	stmt, _, ok := strings.Cut(body[at:], ";")
	return at, ok && normalizeSpace(stmt) == insert+cols+") VALUES("+vals+") RETURNING to_jsonb(t) INTO STRICT actual"
}

func registryDeliveryRoleProof(src string, toks []sqlTok) roleMigrationProof {
	p := roleMigrationProof{tenant: map[int]bool{}, rewriteEdits: map[int]bool{}}
	gen, genOK := registryDeliveryRoutine(src, toks, roleGen1Apply, `CREATE FUNCTION kaname._authority_role_gen1_apply_v1(p_actor jsonb,p_request jsonb,p_runtime oid,p_login text,p_at timestamptz)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS `, roleGen1Prior)
	full, fullOK := registryDeliveryRoutine(src, toks, roleFullInsert, `CREATE FUNCTION kaname._authority_role_own_label_full_insert_v1(p_program jsonb,p_budget jsonb)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS `, roleFullBody)
	if genOK {
		if at, ok := tenantRoleInsert(gen.readings[0], false); ok {
			p.tenant[gen.at+gen.bodyOff+at] = true
		}
	}
	if fullOK {
		if at, ok := tenantRoleInsert(full.readings[0], true); ok {
			p.tenant[full.at+full.bodyOff+at] = true
		}
	}
	if !genOK {
		return p
	}

	up := len(migrations.MigrationUpText(src))
	upAt, modified, ok := roleGen1Patch(toks, up, true, gen.readings[0], roleGen1Prior, roleGen1WithLabels, roleGen1UpPatchBody)
	if !ok {
		return p
	}
	downAt, restored, ok := roleGen1Patch(toks, up, false, modified, roleGen1WithLabels, roleGen1Prior, roleGen1DownPatchBody)
	if ok && restored == gen.readings[0] {
		p.rewriteEdits[upAt], p.rewriteEdits[downAt] = true, true
	}
	return p
}

// Each exact DO body resolves an owner-bound function definition, checks the
// predecessor hash and one occurrence of each JSON edit, and checks the new
// hash around execution of CREATE OR REPLACE. Replaying the named row proves
// that its string constants are edits to the same tenant writer in both
// directions. A changed or additional DO continues through the ordinary census.
func roleGen1Patch(toks []sqlTok, upEnd int, up bool, previous, prior, installed, patchDigest string) (int, string, bool) {
	at := -1
	var output string
	for i, tok := range toks {
		if (tok.at < upEnd) != up || i+2 >= len(toks) || (i > 0 && !isOp(toks[i-1], ';')) ||
			!isWordAt(toks, i, "do") || !isOp(toks[i+2], ';') {
			continue
		}
		body := toks[i+1]
		if body.kind != sqlTokString || !body.verbatim || !strings.Contains(body.readings[0], roleGen1Apply) ||
			migrationBodySHA256(body.readings[0]) != patchDigest {
			continue
		}
		rows := roleRewriteRow.FindAllStringSubmatch(body.readings[0], 2)
		if at >= 0 || len(rows) != 1 || rows[0][1] != prior || rows[0][2] != installed {
			return 0, "", false
		}
		output = replayPeopleFreshness(previous, prior, rows[0][3], installed)
		if _, ok := tenantRoleInsert(output, up); !ok {
			return 0, "", false
		}
		for _, edit := range sqlTokens(body.readings[0]) {
			if edit.kind == sqlTokString && edit.verbatim && edit.readings[0] == rows[0][3] {
				if at >= 0 {
					return 0, "", false
				}
				at = body.at + body.bodyOff + edit.at
			}
		}
	}
	return at, output, at >= 0
}
