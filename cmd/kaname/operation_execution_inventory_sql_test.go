// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const operationInventoryEffectMigration = "internal/migrations/20261227070000_operation_execution.sql"

var operationInventorySQLToken = regexp.MustCompile(`--[^\r\n]*|(?s:/\*.*?\*/)|'(?:''|[^'])*'|"(?:""|[^"])*"|\$(?:[a-zA-Z_][a-zA-Z0-9_]*)?\$|[a-zA-Z_][a-zA-Z0-9_]*|[0-9]+|::|:=|<>|<=|>=|\S`)

var operationInventoryEffectSQLDeclaration = regexp.MustCompile(` create (?:or replace )?function kaname \. record_operation_effect_v1 \( `)

func operationInventorySQLTokens(source string) []string {
	var tokens []string
	for _, tok := range operationInventorySQLToken.FindAllString(source, -1) {
		switch {
		case strings.HasPrefix(tok, "--"), strings.HasPrefix(tok, "/*"):
			continue
		case strings.HasPrefix(tok, "'"), strings.HasPrefix(tok, `"`):
			tokens = append(tokens, tok)
		default:
			tokens = append(tokens, strings.ToLower(tok))
		}
	}
	return tokens
}

// Look at the isolated executor's actual migration function, using the
// statement delimiters and predicate conjunctions so comments, neighboring
// routines and unrelated guards cannot satisfy the effect contract.
func checkOperationInventoryEffectSQL(source string) []string {
	const routine = "record_operation_effect_v1"
	finding := func(guard string) string { return routine + ": missing " + guard }
	source = " " + strings.Join(operationInventorySQLTokens(source), " ") + " "
	decl := operationInventoryEffectSQLDeclaration.FindStringIndex(source)
	if decl == nil {
		return []string{finding("function")}
	}
	header, definition, ok := strings.Cut(source[decl[1]:], " as ")
	tag, definitionAfterTag, split := strings.Cut(definition, " ")
	if !ok || strings.Contains(header, " ; ") || !split || !strings.HasPrefix(tag, "$") || !strings.HasSuffix(tag, "$") {
		return []string{finding("function body")}
	}
	routineBody, _, ok := strings.Cut(" "+definitionAfterTag, " "+tag+" ")
	if !ok {
		return []string{finding("function body delimiter")}
	}
	body := routineBody + " "

	var issues []string
	for _, step := range []struct{ name, sql string }{
		{"enrolled executor", `IF pg_trigger_depth()<>0 OR kaname._authority_role_actor_login_current_v1() IS NULL THEN
          RAISE EXCEPTION 'operation executor is not enrolled' USING ERRCODE='42501'; END IF;`},
		{"same transaction terminal proof", `SELECT o.execution_started_at,o.execution_due_at,o.done,
          o.error_code IS NULL AND o.response_type IS NOT NULL AND
          o.xmin::text::bigint=(pg_current_xact_id_if_assigned()::text::numeric % 4294967296),
          o.execution_instance,o.execution_epoch
          INTO at_start,deadline,terminal,own_success,admitted_instance,admitted_epoch`},
		{"held operation and delivery protocol", `FOR NO KEY UPDATE NOWAIT;
          IF NOT FOUND OR NOT EXISTS (SELECT FROM ONLY kaname.delivery_protocol
          WHERE singleton AND NOT response_review_pending
          AND operation_instance=admitted_instance AND operation_epoch=admitted_epoch
          AND (operation_instance,operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)
          FOR SHARE SKIP LOCKED) THEN RETURN false; END IF;`},
		{"database deadline after lock", `observed := clock_timestamp();
          IF (at_start<=observed AND deadline>observed) IS NOT TRUE THEN RETURN false; END IF;`},
		{"rejection of another terminal transaction", `IF terminal THEN RETURN own_success IS TRUE; END IF;`},
		{"effect update", `UPDATE ONLY kaname.operations SET execution_effect='applied'`},
	} {
		_, rest, found := strings.Cut(body, " "+strings.Join(operationInventorySQLTokens(step.sql), " ")+" ")
		if !found {
			issues = append(issues, finding(step.name))
			continue
		}
		body = " " + rest
	}

	// Recover the two write-bound predicates from their own statements.
	// Additional conjuncts can bind an incarnation, generation or other
	// admission facts without rewriting these expectations.
	for _, check := range []struct {
		name, start, end string
		required         []string
	}{
		{"locked attempt predicate", `FROM ONLY kaname.operations o WHERE`, `FOR NO KEY UPDATE NOWAIT;`,
			[]string{"o.id=p_id", "o.execution_token=p_attempt", "o.execution_review IS NULL", "o.execution_effect IS NULL"}},
		{"effect update attempt predicate", `UPDATE ONLY kaname.operations SET execution_effect='applied' WHERE`, ";",
			[]string{"id=p_id", "execution_token=p_attempt", "NOT done", "execution_effect IS NULL"}},
	} {
		_, clause, found := strings.Cut(routineBody, " "+strings.Join(operationInventorySQLTokens(check.start), " ")+" ")
		conditions, rest, ended := strings.Cut(clause, " "+strings.Join(operationInventorySQLTokens(check.end), " ")+" ")
		if found && ended && check.end == ";" && !strings.HasPrefix(rest, "return found ; ") {
			issues = append(issues, finding("proof from affected row"))
		}
		conjuncts := operationInventorySQLConjuncts(strings.Fields(conditions))
		for _, predicate := range check.required {
			if !found || !ended || !slices.Contains(conjuncts, strings.Join(operationInventorySQLTokens(predicate), " ")) {
				issues = append(issues, finding(fmt.Sprintf("%s %s", check.name, predicate)))
			}
		}
	}
	return issues
}

func operationInventorySQLConjuncts(tokens []string) []string {
	var clauses []string
	depth, start := 0, 0
	for i, tok := range tokens {
		switch tok {
		case "(":
			depth++
		case ")":
			depth--
		case "or", ";":
			if depth == 0 {
				return nil
			}
		case "and":
			if depth == 0 {
				clauses = append(clauses, strings.Join(tokens[start:i], " "))
				start = i + 1
			}
		}
	}
	return append(clauses, strings.Join(tokens[start:], " "))
}

func TestOperationExecutionInventoryRejectsMissingSQLProof(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", operationInventoryEffectMigration))
	if err != nil {
		t.Fatal(err)
	}
	if issues := checkOperationInventoryEffectSQL(string(raw)); len(issues) != 0 {
		t.Fatalf("unmodified migration failed: %v", issues)
	}
	for _, check := range []struct{ name, before, after, finding string }{
		{"attempt lock", "o.id=p_id AND o.execution_token=p_attempt", "o.id=p_id /* AND o.execution_token=p_attempt */", "locked attempt predicate o.execution_token=p_attempt"},
		{"effect update attempt", "id=p_id AND execution_token=p_attempt AND NOT done AND execution_effect IS NULL;", "id=p_id AND NOT done AND execution_effect IS NULL;", "effect update attempt predicate execution_token=p_attempt"},
		{"attempt bypass", "o.id=p_id AND o.execution_token=p_attempt", "o.id=p_id OR o.execution_token=p_attempt", "locked attempt predicate o.execution_token=p_attempt"},
		{"commit ownership", "o.xmin::text::bigint=(pg_current_xact_id_if_assigned()::text::numeric % 4294967296)", "true", "same transaction terminal proof"},
		{"copy without authority", "operation_instance=admitted_instance", "true", "held operation and delivery protocol"},
		{"stale epoch", "operation_epoch=admitted_epoch", "true", "held operation and delivery protocol"},
		{"copied approval", "AND (operation_instance,operation_timeline)=(SELECT instance_id,primary_timeline FROM kaname.operation_execution_instance)\n        FOR SHARE SKIP LOCKED) THEN", "FOR SHARE SKIP LOCKED) THEN", "held operation and delivery protocol"},
		{"unconditional terminal success", "RETURN own_success IS TRUE;", "RETURN true;", "rejection of another terminal transaction"},
		{"stale executor", "deadline>observed", "deadline<=observed", "database deadline after lock"},
		{"unverified effect update", "RETURN FOUND;\nEND\n$effect$;", "RETURN true;\nEND\n$effect$;", "proof from affected row"},
	} {
		t.Run(check.name, func(t *testing.T) {
			mutated := strings.Replace(string(raw), check.before, check.after, 1)
			if mutated == string(raw) {
				t.Fatalf("SQL control did not change %q", check.before)
			}
			issues := checkOperationInventoryEffectSQL(mutated)
			if !slices.ContainsFunc(issues, func(issue string) bool { return strings.Contains(issue, check.finding) }) {
				t.Fatalf("SQL control missed %q, found %v", check.finding, issues)
			}
		})
	}
	t.Run("additional admission predicate", func(t *testing.T) {
		mutated := strings.Replace(string(raw), "o.id=p_id AND o.execution_token=p_attempt", "o.id=p_id AND o.execution_token=p_attempt AND (o.id<>'' OR o.id IS NOT NULL)", 1)
		if mutated == string(raw) {
			t.Fatal("SQL control did not add the admission predicate")
		}
		if issues := checkOperationInventoryEffectSQL(mutated); len(issues) != 0 {
			t.Fatalf("additional conjunction failed the effect inventory: %v", issues)
		}
	})
}
