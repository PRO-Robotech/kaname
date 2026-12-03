// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/PRO-Robotech/kaname/internal/migrations"
)

const peopleFreshnessPredecessor = "_authority_metadata_access_label_freshness_v1"
const peopleFreshnessFunction = "_authority_metadata_user_access_label_freshness_v1"
const peopleFreshnessRoutine = peopleRowsSchema + "." + peopleFreshnessFunction
const peopleFreshnessMigration = MigrationsDirRel + "/" + migrations.RegistryDeliveryFile

const peopleFreshnessCreate = `CREATE FUNCTION ` + peopleFreshnessRoutine + `() RETURNS trigger LANGUAGE plpgsql
        VOLATILE SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS `
const peopleFreshnessExecute = "EXECUTE format('"

// The installation guards bind the exact source bytes before and after the
// edits. Match the guard and its use of the same src in format's sole argument.
var peopleFreshnessInstall = regexp.MustCompile(
	regexp.QuoteMeta(`DO $freshness$
DECLARE src text; change jsonb;
BEGIN
    SELECT p.prosrc INTO STRICT src FROM pg_catalog.pg_proc p
    WHERE p.oid='kaname._authority_metadata_access_label_freshness_v1()'::regprocedure AND p.proowner=current_user::regrole;
    IF encode(sha256(convert_to(src,'UTF8')),'hex')<>'`) +
		`([0-9a-f]{64})` +
		regexp.QuoteMeta(`' THEN
        RAISE EXCEPTION 'user freshness storage predecessor differs' USING ERRCODE='55000';
    END IF;
    FOR change IN SELECT value FROM jsonb_array_elements($changes$`) +
		`([\s\S]*?)` +
		regexp.QuoteMeta(`$changes$::jsonb) LOOP
        IF octet_length(src)-octet_length(replace(src,change->>0,''))<>octet_length(change->>0) THEN
            RAISE EXCEPTION 'user freshness storage anchor differs' USING ERRCODE='55000';
        END IF;
        src:=replace(src,change->>0,change->>1);
    END LOOP;
    IF encode(sha256(convert_to(src,'UTF8')),'hex')<>'`) +
		`([0-9a-f]{64})` +
		regexp.QuoteMeta(`' THEN
        RAISE EXCEPTION 'user freshness installation body differs' USING ERRCODE='55000';
    END IF;
    `+peopleFreshnessExecute+peopleFreshnessCreate+`%L',src);
END;
$freshness$;`))

var peopleFreshnessRewrite = regexp.MustCompile(
	`(?m)^[ \t]*\('` + regexp.QuoteMeta(peopleFreshnessPredecessor) +
		`\(\)','([0-9a-f]{64})','([0-9a-f]{64})',\s*(\$(?:pairs|change|changes)\$)`)

// installedPeopleFreshness recovers the dynamic trigger definition only when
// every source edit and both installation hashes agree. Its result is SQL for
// the ordinary address judge. An unresolved body stays unresolved at the
// trigger's declaration.
func installedPeopleFreshness(src string, tokens []sqlTok) (int, string, bool) {
	sql := []byte(src)
	up := string(migrations.RegistryDeliveryUpSection(sql, "20261128019500_user_metadata_freshness.sql"))
	install := peopleFreshnessInstall.FindAllStringSubmatch(up, 2)
	if len(install) != 1 {
		return 0, "", false
	}
	definition := install[0]
	at := strings.Index(src, definition[0])
	if at < 0 || strings.Count(src, definition[0]) != 1 ||
		!isPeopleFreshnessDO(tokens, at, at+len(definition[0])-1) {
		return 0, "", false
	}
	base := migrations.RegistryDeliveryUpSection(sql, "20261124230000_access_label_metadata_freshness_program.sql")
	body := directSQLRoutine(base, peopleFreshnessPredecessor, "$freshness$")
	for _, name := range []string{
		"20261125150000_service_account_access_label_metadata_writer.sql",
		"20261126080000_external_metadata_exact_writer.sql",
		"20261126225000_role_selector_move_root_triggers.sql",
		"20261128004000_group_metadata_triggers.sql",
	} {
		section := string(migrations.RegistryDeliveryUpSection(sql, name))
		rewrite := peopleFreshnessRewrite.FindAllStringSubmatch(section, 2)
		if len(rewrite) != 1 {
			return 0, "", false
		}
		row := rewrite[0]
		_, args, _ := strings.Cut(section, row[0])
		edits, _, closed := strings.Cut(args, row[3]+"::jsonb)")
		if !closed {
			return 0, "", false
		}
		body = replayPeopleFreshness(body, row[1], edits, row[2])
		if body == "" {
			return 0, "", false
		}
	}
	body = replayPeopleFreshness(body, definition[1], definition[2], definition[3])
	const delimiter = "$recovered_freshness_body$"
	if body == "" || strings.Contains(body, delimiter) {
		return 0, "", false
	}
	return at + strings.LastIndex(definition[0], peopleFreshnessExecute), peopleFreshnessCreate + delimiter + body + delimiter + ";", true
}

// Only an actual DO statement witnesses installation. The same text inside a
// comment, a literal, or another routine is insufficient.
func isPeopleFreshnessDO(tokens []sqlTok, at, end int) bool {
	for i := 0; i+2 < len(tokens); i++ {
		if tokens[i].at == at {
			return (i == 0 || isOp(tokens[i-1], ';')) &&
				isWordAt(tokens, i, "do") && tokens[i+1].kind == sqlTokString &&
				isOp(tokens[i+2], ';') && tokens[i+2].at == end
		}
	}
	return false
}

func replayPeopleFreshness(body, prior, edits, installed string) string {
	digest := func(text string) string {
		sum := sha256.Sum256([]byte(text))
		return hex.EncodeToString(sum[:])
	}
	var pairs [][]*string
	if body == "" || digest(body) != prior || json.Unmarshal([]byte(edits), &pairs) != nil || len(pairs) == 0 {
		return ""
	}
	for _, pair := range pairs {
		if len(pair) != 2 || pair[0] == nil || pair[1] == nil || *pair[0] == "" ||
			strings.Count(body, *pair[0]) != 1 {
			return ""
		}
		body = strings.Replace(body, *pair[0], *pair[1], 1)
	}
	if digest(body) != installed {
		return ""
	}
	return body
}
