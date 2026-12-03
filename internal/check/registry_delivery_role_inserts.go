// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/migrations"
)

const (
	roleGen1Apply  = "_authority_role_gen1_apply_v1"
	roleGen1Prior  = "0a80b178e1cf7684d1f05aa641a2bfaef82720f0a3565d7d528c842be594b156"
	roleFullInsert = "_authority_role_own_label_full_insert_v1"
	roleFullBody   = "bbb788d1dec1fd305e037b8708ac315f655e2836002bd5222b2485c7d9a8820e"
)

// The consolidated migration rewrites the same tenant writer in four
// ordered steps and reverses them in Down. Pin each complete DO body.
var roleGen1Rewrites = [...]struct {
	installed, upBody, downBody string
}{
	{"c02eea92d884eddefdcc36cb24e5d8ee75ab9593faa8860f1b83fe5d372b7221",
		"fd66827c8f8962b4e5827706f59cbd32a0d345eebc8d7be9a9da6244bf71fd12",
		"e49ebcd652f4739ceb65fb696df63b7e75db70718165453cd649a5f36046193f"},
	{"556df7fb5a0051830ec9bb04d1f4f43d72b654c0caeb0121a39c2126e25d9fe0",
		"36434fb1ed12e57b76a18c8dd12380472ee230e93e5316ac99642a83a26247ac",
		"d0260920e6d019725dbc75a5dc16c7140a41db357aacd0c7d2b4e948802769dc"},
	{"0bc9ef3ec93076437aef60fb74ca94884cb13ceaf89a2e57f4c9f22e612e17de",
		"4bff910d54bd6860b4da9bfe6c1a6f6a782e8ce447e3a693b15f0f258791bff9",
		"2ff00b1e8b0c0b906f3e4e859d69ec8bb90c4b757de91eeb34f2b0d49dcd9454"},
	{"19e98419896032e7945df5e78380a3c8a0898d1112c5e956345b11626d65dd74",
		"8c1fa66b4d118b5b84b6281298314ce3c620ad27ad8ba2686bedb5f7b5b8e84e",
		"0cd2b7796ef708f5c6992f4b76d8122bad11ae3d2c47c879a246feba61fa1733"},
}

var roleRewriteRow = regexp.MustCompile(`\('` + regexp.QuoteMeta(roleGen1Apply) +
	`\(jsonb,jsonb,oid,text,timestamptz\)','([0-9a-f]{64})','([0-9a-f]{64})',` +
	`(?:\$edits\$([\s\S]*?)\$edits\$::jsonb|jsonb_build_array\(\s*` +
	`jsonb_build_array\(\$previous\$([\s\S]*?)\$previous\$,\$changed\$([\s\S]*?)\$changed\$\)\s*\))\)`)

type roleMigrationProof struct {
	tenant, rewriteEdits map[int]bool
	rewritesVerified     bool
}

func (p roleMigrationProof) complete() bool {
	return len(p.tenant) == 2 && p.rewritesVerified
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

	upEnd := len(migrations.MigrationUpText(src))
	edits := make(map[int]bool, 2*len(roleGen1Rewrites))
	versions := [len(roleGen1Rewrites) + 1]string{roleGen1Prior}
	body := gen.readings[0]
	previousAt := gen.at
	for i, step := range roleGen1Rewrites {
		patch, ok := roleGen1Patch(toks, upEnd, true, body, versions[i], step.installed, step.upBody)
		if !ok || patch.at <= previousAt {
			return p
		}
		versions[i+1] = step.installed
		if patch.editsAt >= 0 {
			edits[patch.editsAt] = true
		}
		body, previousAt = patch.body, patch.at
	}
	previousAt = upEnd
	for i := len(roleGen1Rewrites) - 1; i >= 0; i-- {
		patch, ok := roleGen1Patch(toks, upEnd, false, body, versions[i+1], versions[i], roleGen1Rewrites[i].downBody)
		if !ok || patch.at <= previousAt {
			return p
		}
		if patch.editsAt >= 0 {
			edits[patch.editsAt] = true
		}
		body, previousAt = patch.body, patch.at
	}
	if body == gen.readings[0] {
		p.rewriteEdits = edits
		p.rewritesVerified = true
	}
	return p
}

type roleGen1Rewrite struct {
	at, editsAt int
	body        string
}

// Each exact DO body resolves an owner-bound function definition, checks the
// predecessor hash and one occurrence of each JSON edit, and checks the new
// hash around execution of CREATE OR REPLACE. Replaying the named row proves
// that its string constants are edits to the same tenant writer in both
// directions. A changed or additional DO continues through the ordinary census.
func roleGen1Patch(toks []sqlTok, upEnd int, up bool, previous, prior, installed, patchDigest string) (roleGen1Rewrite, bool) {
	var found roleGen1Rewrite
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
		source := body.readings[0]
		rows := roleRewriteRow.FindAllStringSubmatchIndex(source, 2)
		if found.body != "" || len(rows) != 1 {
			return roleGen1Rewrite{}, false
		}
		row := rows[0]
		if source[row[2]:row[3]] != prior || source[row[4]:row[5]] != installed {
			return roleGen1Rewrite{}, false
		}
		found.at, found.editsAt = tok.at, -1
		var edits string
		if row[6] >= 0 {
			edits = source[row[6]:row[7]]
			found.editsAt = body.at + body.bodyOff + row[6] - len("$edits$")
		} else {
			// These two SQL literals stay visible to the normal role census.
			pair := [2]string{source[row[8]:row[9]], source[row[10]:row[11]]}
			encoded, _ := json.Marshal([1][2]string{pair})
			edits = string(encoded)
		}
		found.body = replayPeopleFreshness(previous, prior, edits, installed)
		if _, ok := tenantRoleInsert(found.body, installed != roleGen1Prior); !ok {
			return roleGen1Rewrite{}, false
		}
	}
	return found, found.body != ""
}
