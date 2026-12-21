// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

const (
	lmPersonalBootstrapFrontier = "kaname._authority_personal_bootstrap_frontier_v1(jsonb)"
	lmResetPrepareABI           = "(uuid,text,text,text,text,bytea,bigint,text,text)"
	lmResetEffectABI            = "(uuid,text,text,text,text,bytea,bigint,text,text,timestamptz,text,text,bytea)"
	lmResetCreateABI            = "(oid,text,text,text,text,text,text,text,bytea,text,text,text,timestamptz)"
	lmResetFullCreateABI        = "(oid,text,text,text,text,text,text,text,bytea,text,text,text,timestamptz,bigint,text)"
	lmResetPreflightArguments   = "p_nonce p_actor_type p_actor_id p_user p_op p_metadata p_revision p_digest"
	lmResetPrepareArguments     = lmResetPreflightArguments + " p_audit"
	lmResetEffectArguments      = lmResetPrepareArguments + " p_created_at p_user_xmin p_user_ctid p_response"
	lmResetCreateArguments      = "p_runtime p_login p_model p_catalog p_projector p_user p_account p_op p_metadata p_actor_type p_actor_id p_display_name p_created_at"
	lmTimestampResult           = "timestamp with time zone"
	lmAccountFactor             = "kaname.account_access_factor_current(text,text,timestamp with time zone)"
	lmAccountLock               = "kaname.account_access_lock(text,text,text,boolean)"
)

// Объявления закрепляют проверенные Up-тела миграции 20261130153500,
// включая тела, собранные в миграции из предшественников. Frontier берёт
// блокировку, Unblock проверяет наличие способа из сохранённых координат,
// Reset проверяет состояние способов или удаляет их с RETURNING 1.
// Ни одно тело не читает verifier. ACL относится к мигрированному шаблону
// до установки выделенных исполнителей, в котором работает гейт.
var lmCustodyPins = []struct {
	signature, bodySHA, result, arguments string
	securityDefiner                       bool
}{
	// The factor check reads only the presence of an active TOTP method.
	// The command holds that row through commit and never selects its verifier.
	{lmAccountFactor, "0810417bf8a3c8e5621a557f09c4d21b84e95761db4c6e1c90f9eedea16a2174", "boolean", "person sid at_time", false},
	{lmAccountLock, "3f6628b148b1e0418ca9de450c26b9b5ed380770516bbed82016e60bc2f74e16", "TABLE(is_owner boolean, is_suspended boolean, current_revision bigint, last_change timestamp with time zone, instance uuid)", "person sid target changing is_owner is_suspended current_revision last_change instance", true},
	{lmPersonalBootstrapFrontier, "94642272750d2587b19d1a019128aa657f79eff3535fece237a051f497aca377", "void", "p_intent", true},
	{"kaname._authority_user_unblock_effect_reserve_v1(uuid,text,text)", "7f55e485baffb6d69307dee09f4c1aa54cbeddccd3980d5e78b9ad423f221e84", "void", "p_nonce p_request p_audit", false},
	{"kaname._authority_reset_second_factor_custody_v1()", "1a8e1c95fce4112da1d03d3f2382490c891cef80cb65fa12033ce03f2b9df1c9", "trigger", "", false},
	{"kaname._authority_reset_second_factor_preflight_v1(uuid,text,text,text,text,bytea,bigint,text)", "09dda423f76d2639d0afb2eaef66401e234125074831d3de6edb42aa315af9bb", lmTimestampResult, lmResetPreflightArguments, false},
	{"kaname._authority_reset_second_factor_effect_prepare_v1" + lmResetPrepareABI, "29ad29cf4693b0e452eecda277fb9f9dff001a7ca5febab7b75a5944baceff7b", lmTimestampResult, lmResetPrepareArguments, false},
	{"kaname._authority_reset_second_factor_effect_v1" + lmResetEffectABI, "695b4ee69a6d1d3b47a20f4873073fd36e1c4bb658f1c07f49ea33b4eb3b5942", lmTimestampResult, lmResetEffectArguments, false},
	{"kaname._authority_reset_second_factor_staged_prepare_v1" + lmResetPrepareABI, "21ff8922f5bdb12bc0b56ce78f33b5e74dfad5a5b07051e41613832424a50343", lmTimestampResult, lmResetPrepareArguments, false},
	{"kaname._authority_reset_second_factor_staged_effect_v1" + lmResetEffectABI, "7eb47a15a1d01ef07811ed90d273a03e3bca9980f7126fa1e1b199c89b4d9d94", lmTimestampResult, lmResetEffectArguments, false},
	{"kaname._authority_reset_second_factor_full_prepare_v1" + lmResetPrepareABI, "283d241a343e9c40b7f3825af2d26f19f8b6507205492bf6712fa2c11f407eab", lmTimestampResult, lmResetPrepareArguments, false},
	{"kaname._authority_reset_second_factor_full_effect_v1" + lmResetEffectABI, "c5baaba9a7cc7bbfc0731c7b8549cee4990a16802e4b83f4fe3ee18e0ecb5de5", lmTimestampResult, lmResetEffectArguments, false},
	{"kaname.authority_reset_second_factor_staged_create_v1" + lmResetCreateABI, "2df41e5a6fc82d6353d1f6fee520a58290e6c02cd43301669e4214f11ed239ac", "void", lmResetCreateArguments, true},
	{"kaname.authority_reset_second_factor_full_create_v1" + lmResetFullCreateABI, "d76f0ecbaa404567663b24a5887a7cb405f95b75d380117b79d58b01770238fa", "void", lmResetCreateArguments + " p_revision p_digest", true},
}

func lmCustodyApprovals(t *testing.T, pool *pgxpool.Pool, runtimeRole string) (map[uint32]string, []string) {
	t.Helper()
	approved := make(map[uint32]string, len(lmCustodyPins))
	var defects []string
	for _, pin := range lmCustodyPins {
		// Empty means no arguments. The lock also pins its TABLE output names.
		args := append([]string{}, strings.Fields(pin.arguments)...)
		routine := lmRoutinePin{
			signature: pin.signature, bodySHA: pin.bodySHA, language: "plpgsql", volatility: "v",
			result: pin.result, securityDefiner: pin.securityDefiner,
		}
		if pin.signature == lmAccountFactor {
			routine.language, routine.volatility, routine.publicExecute = "sql", "s", true
		}
		oid, defect := lmPinnedRoutineOID(t, pool, routine, args, runtimeRole)
		if defect != "" {
			defects = append(defects, defect)
			continue
		}
		approved[oid] = pin.signature
	}
	return approved, defects
}

func lmRequireCustodyOIDs(t *testing.T, pool *pgxpool.Pool, c lmContainment) {
	t.Helper()
	require.Empty(t, c.CustodyDefects)
	require.Len(t, c.ApprovedCustody, len(lmCustodyPins))
	for _, pin := range lmCustodyPins {
		var oid uint32
		require.NoError(t, pool.QueryRow(context.Background(), `SELECT to_regprocedure($1)::oid`, pin.signature).Scan(&oid))
		require.Equal(t, oid, c.ApprovedCustody[pin.signature], pin.signature)
	}
	require.Equal(t, map[string]int{lmSecretHome: 2}, c.Hits)
}

func TestLoginVerifierCustodyApprovalInjection(t *testing.T) {
	cases := []struct {
		name string
		ddl  string
	}{
		{"same_oid_body_drift", ""},
		{"public_execute", "GRANT EXECUTE ON FUNCTION " + lmPersonalBootstrapFrontier + " TO PUBLIC"},
		{"execute_with_grant_option", "GRANT EXECUTE ON FUNCTION " + lmPersonalBootstrapFrontier + " TO pg_read_all_data WITH GRANT OPTION"},
	}
	for _, sc := range cases {
		t.Run(sc.name, func(t *testing.T) {
			pool := lmPool(t)
			ctx := context.Background()
			lmWriteSentinel(t, pool, "lmcustody")

			const catalog = `SELECT p.oid, p.oid::regprocedure::text, p.prosrc,
			                      coalesce(p.proacl,acldefault('f',p.proowner))::text
			                   FROM pg_proc p WHERE p.oid=to_regprocedure($1)`
			var oid, afterOID uint32
			var name, body, acl, afterName, afterBody, afterACL string
			require.NoError(t, pool.QueryRow(ctx, catalog, lmPersonalBootstrapFrontier).Scan(&oid, &name, &body, &acl))
			ddl := sc.ddl
			if ddl == "" {
				// Добавляем пустой оператор и сохраняем настоящее имя,
				// ABI, ACL и упоминание таблицы в заменённом теле.
				const start = "\nBEGIN\n"
				require.Equal(t, 1, strings.Count(body, start))
				require.NotContains(t, body, "$lm_custody_body$")
				changed := strings.Replace(body, start, start+"    NULL;\n", 1)
				ddl = `CREATE OR REPLACE FUNCTION kaname._authority_personal_bootstrap_frontier_v1(p_intent jsonb)
					RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
					AS $lm_custody_body$` + changed + `$lm_custody_body$`
			}
			_, err := pool.Exec(ctx, ddl)
			require.NoError(t, err)
			require.NoError(t, pool.QueryRow(ctx, catalog, lmPersonalBootstrapFrontier).Scan(&afterOID, &afterName, &afterBody, &afterACL))
			require.Equal(t, oid, afterOID)
			require.Equal(t, name, afterName)
			if sc.ddl == "" {
				require.NotEqual(t, body, afterBody)
				require.Equal(t, acl, afterACL)
			} else {
				require.Equal(t, body, afterBody)
				require.NotEqual(t, acl, afterACL)
			}

			c := lmScanContainment(t, pool, lmSentinel, "")
			lmRequireCensus(t, c)
			require.Equal(t, map[string]int{lmSecretHome: 2}, c.Hits)
			require.Equal(t, 1, c.ApprovedInviteLock)
			require.Empty(t, c.InviteLockDefects)
			require.Len(t, c.ApprovedCustody, len(lmCustodyPins)-1)
			require.NotContains(t, c.ApprovedCustody, lmPersonalBootstrapFrontier)
			require.Len(t, c.CustodyDefects, 1)
			require.Contains(t, c.CustodyDefects[0], lmPersonalBootstrapFrontier)
			require.Equal(t, []string{name}, c.NamingRoutines)
			require.Contains(t, strings.Join(c.Findings(), "\n"), lmPersonalBootstrapFrontier)
		})
	}
}
