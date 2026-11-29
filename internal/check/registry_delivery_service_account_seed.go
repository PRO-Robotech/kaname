// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import "strings"

const (
	saApplyName        = "authority_sa_create_apply_v1"
	saApplySignature   = saApplyName + "(timestamptz,integer,integer,oid,text)"
	saInstallName      = "authority_sa_create_install_v1"
	saInstallSignature = saInstallName + "(regrole,regrole)"
)

// The combined migration holds the migration-owner drain. The INSERT belongs
// to the separately enrolled runtime executor: ready checks its session_user
// and executor-table row, and the proof and prepared pg_temp row belong to
// that signed resource decision. The migration creates the enrollment table
// empty. The separate owner installer declares its only enrollment write.
// Registry references to the apply and install signatures configure catalog
// checks and ACLs; a call or trigger binding is a finding.
func registryDeliveryServiceAccountRuntime(src string, toks []sqlTok) []int {
	apply, ok := registryDeliveryRoutine(src, toks, saApplyName, `CREATE FUNCTION kaname.authority_sa_create_apply_v1(p_decision timestamptz,p_rows integer,p_reads integer,
    p_runtime oid,p_runtime_name text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS `,
		"6935ba07439c32243bc48015bef4cdb81a7ae14b3cdac7656ab229e635694050")
	if !ok {
		return nil
	}
	if _, ok := registryDeliveryRoutine(src, toks, "authority_sa_create_ready_v1", `CREATE FUNCTION kaname.authority_sa_create_ready_v1(p_runtime oid,p_runtime_name text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS `,
		"e292dcf532087a0016193a7c9ed528ae3d6b0ed54d79250f567223e3426c5b13"); !ok {
		return nil
	}
	if _, ok := registryDeliveryRoutine(src, toks, "_authority_sa_create_proof_v1", `CREATE FUNCTION kaname._authority_sa_create_proof_v1() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS `,
		"b5475b6741ea3220e46d0f5eed641960965eb52f63016d8c39ec666c10bab498"); !ok {
		return nil
	}
	install, ok := registryDeliveryRoutine(src, toks, saInstallName, `CREATE FUNCTION kaname.authority_sa_create_install_v1(p_runtime regrole,p_executor regrole) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS `,
		"35c9397f372979b2a428bda0d6982a4638b3725df62596885e5aa8f6b24a7267")
	if !ok || hasServiceAccountRuntimeCall(toks, 0) {
		return nil
	}

	body := apply.readings[0]
	const insert = "INSERT INTO kaname.service_accounts AS s("
	at := strings.Index(body, insert)
	if at < 0 || strings.Count(body, insert) != 1 {
		return nil
	}
	stmt, _, ok := strings.Cut(body[at:], ";")
	if !ok || !strings.Contains(stmt, "body->>'description'") ||
		strings.Count(src, "INSERT INTO kaname.authority_sa_create_executor") != 1 ||
		!strings.Contains(install.readings[0], "INSERT INTO kaname.authority_sa_create_executor") {
		return nil
	}
	return append([]int{apply.at + apply.bodyOff + at}, registryDeliveryModuleSeedRuntime(src, toks)...)
}

func hasServiceAccountRuntimeCall(toks []sqlTok, depth int) bool {
	for i, tok := range toks {
		if tok.kind == sqlTokName && (tok.name == saApplyName || tok.name == saInstallName) {
			// The verified top-level CREATE declarations are the only executable
			// token contexts permitted to name either routine.
			if depth != 0 || !isWordAt(toks, i-4, "create") || !isWordAt(toks, i-3, "function") ||
				!isWordAt(toks, i-2, "kaname") || !isOp(toks[i-1], '.') {
				return true
			}
		}
		if tok.kind != sqlTokString {
			continue
		}
		for _, reading := range tok.readings {
			if !sqlWordFold(reading, saApplyName) && !sqlWordFold(reading, saInstallName) {
				continue
			}
			signature := strings.TrimPrefix(reading, "kaname.")
			if signature == saApplySignature || signature == saInstallSignature {
				continue
			}
			if depth == sqlMaxNesting || hasServiceAccountRuntimeCall(sqlTokens(reading), depth+1) {
				return true
			}
		}
	}
	return false
}

const (
	moduleSeedExecuteName          = "authority_module_seed_execute_v1"
	moduleSeedExecuteSignature     = moduleSeedExecuteName + "(text,text,bigint,text,text,text,bytea,integer,text,text,text,bigint,text)"
	moduleSeedMaterializeName      = "_authority_module_seed_materialize_v1"
	moduleSeedMaterializeSignature = moduleSeedMaterializeName + "()"
)

// Only the two ServiceAccount statements in the reviewed materializer are
// runtime effects. The entry checks the enrolled LOGIN and exact owner
// approval, and the creation guard checks the current frozen effect.
func registryDeliveryModuleSeedRuntime(src string, toks []sqlTok) []int {
	execute, ok := registryDeliveryRoutine(src, toks, moduleSeedExecuteName, `CREATE FUNCTION kaname.authority_module_seed_execute_v1(
    p_module text,p_selection text,p_document_revision bigint,p_document_digest text,p_raw_digest text,
    p_effect_digest text,p_action_wire bytea,p_writer_contract integer,p_model text,p_catalog text,p_projector text,
    p_publication_revision bigint,p_publication_digest text
) RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS `,
		"8fa103a976f44e6bfa93c14e6f1bab2be176e1b1a21502b091483867b256fb1b")
	if !ok || hasUnprovenModuleSeedCall(toks, 0, execute.at) {
		return nil
	}
	if _, ok := registryDeliveryRoutine(src, toks, "_authority_module_seed_creation_v1", `CREATE FUNCTION kaname._authority_module_seed_creation_v1(p_rel oid,p_new jsonb) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS `,
		"bdf271c7d728f38f258abdf50d28691138c57f66063fb21614b8658af786cddb"); !ok {
		return nil
	}
	materialize, ok := registryDeliveryRoutine(src, toks, moduleSeedMaterializeName, `CREATE FUNCTION kaname._authority_module_seed_materialize_v1() RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS `,
		"f43b6855619576049fcc4e1cbd008ad6be4c9f916e46b345628c3c1ea16ed4ed")
	if !ok {
		return nil
	}

	body := materialize.readings[0]
	var writes []int
	for _, statement := range []string{
		"INSERT INTO kaname.service_accounts AS s",
		"UPDATE ONLY kaname.service_accounts AS s SET description=",
	} {
		at := strings.Index(body, statement)
		if at < 0 || strings.Count(body, statement) != 1 {
			return nil
		}
		writes = append(writes, materialize.at+materialize.bodyOff+at)
	}
	return writes
}

func hasUnprovenModuleSeedCall(toks []sqlTok, depth, executeBodyAt int) bool {
	for i, tok := range toks {
		if tok.kind == sqlTokName && (tok.name == moduleSeedExecuteName || tok.name == moduleSeedMaterializeName) {
			if depth != 0 || !isWordAt(toks, i-4, "create") || !isWordAt(toks, i-3, "function") ||
				!isWordAt(toks, i-2, "kaname") || !isOp(toks[i-1], '.') {
				return true
			}
		}
		if tok.kind != sqlTokString || (depth == 0 && tok.at == executeBodyAt && tok.verbatim) {
			continue
		}
		for _, reading := range tok.readings {
			if !sqlWordFold(reading, moduleSeedExecuteName) && !sqlWordFold(reading, moduleSeedMaterializeName) {
				continue
			}
			signature := strings.TrimPrefix(reading, "kaname.")
			if signature == moduleSeedExecuteSignature || signature == moduleSeedMaterializeSignature {
				continue
			}
			if depth == sqlMaxNesting || hasUnprovenModuleSeedCall(sqlTokens(reading), depth+1, executeBodyAt) {
				return true
			}
		}
	}
	return false
}
