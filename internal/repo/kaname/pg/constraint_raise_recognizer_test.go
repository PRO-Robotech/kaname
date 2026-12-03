// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package pg

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	constraintNameLiteral = regexp.MustCompile(`^'[A-Za-z0-9_]+'$`)
	constraintVariable    = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)
)

func raisedConstraintNames(src string, catalogSearchPath bool) (names []string, unrecognized bool) {
	body := constraintSQLTokens(src)
	var previous []string
	for tokens := body; len(tokens) > 0; {
		end := slices.Index(tokens, ";")
		if end < 0 {
			end = len(tokens)
		}
		stmt := tokens[:end]
		adjacent, options := constraintRaiseOptions(stmt)
		for _, option := range options {
			if len(option) < 2 || option[0] != "constraint" || (option[1] != "=" && option[1] != ":=") {
				continue
			}
			if len(option) != 3 {
				unrecognized = true
				continue
			}
			value := option[2]
			if constraintNameLiteral.MatchString(value) {
				names = append(names, value[1:len(value)-1])
				continue
			}
			if adjacent && constraintVariable.MatchString(value) && plainConstraintVariable(body, value, catalogSearchPath) {
				code := constraintRaiseCode(options)
				if code == "sqlstate" && forwardedConstraintName(previous, value) {
					continue
				}
				if choices := assignedConstraintNames(previous, value); code == "'23505'" && choices != nil {
					names = append(names, choices...)
					continue
				}
			}
			unrecognized = true
		}
		if end == len(tokens) {
			break
		}
		previous, tokens = stmt, tokens[end+1:]
	}
	return names, unrecognized
}

// The supported bodies declare the variable in the outer block as PostgreSQL
// text. A narrower or coercing type can change a literal or caught constraint
// name before RAISE reads it. Nested declarations and implicit loop variables
// require scope analysis that this gate does not attempt.
func plainConstraintVariable(body []string, variable string, catalogSearchPath bool) bool {
	begin := slices.Index(body, "begin")
	if begin < 1 || body[0] != "declare" {
		return false
	}
	quotedVariable := `"` + variable + `"`
	found := false
	for declarations := body[1:begin]; len(declarations) > 0; {
		end := slices.Index(declarations, ";")
		if end < 0 {
			return false
		}
		declaration := declarations[:end]
		if len(declaration) > 0 && (declaration[0] == variable || declaration[0] == quotedVariable) {
			qualified := slices.Equal(declaration[1:], []string{"pg_catalog", ".", "text"})
			unqualified := catalogSearchPath && slices.Equal(declaration[1:], []string{"text"})
			if found || (!qualified && !unqualified) {
				return false
			}
			found = true
		}
		declarations = declarations[end+1:]
	}
	for i := begin + 1; i < len(body); i++ {
		if body[i] == "declare" {
			return false
		}
		if body[i] == "for" && i+1 < len(body) && (body[i+1] == variable || body[i+1] == quotedVariable) {
			return false
		}
	}
	return found
}

func constraintStatementStart(tokens []string, at int) bool {
	if at == 0 {
		return true
	}
	switch tokens[at-1] {
	case "begin", "then", "else", "loop":
		return true
	}
	return false
}

// constraintRaiseOptions reads only top-level options of a RAISE statement.
// A comma in a format argument or inside an option expression is not a separator.
func constraintRaiseOptions(stmt []string) (adjacent bool, options [][]string) {
	raise := -1
	for i, token := range stmt {
		if token == "raise" && constraintStatementStart(stmt, i) {
			raise = i
			break
		}
	}
	if raise < 0 {
		return false, nil
	}
	start, depth := -1, 0
	messageOnly := false
	if raise+1 < len(stmt) {
		switch stmt[raise+1] {
		case "debug", "log", "info", "notice", "warning":
			return false, nil
		}
	}
	for i := raise + 1; i < len(stmt); i++ {
		switch stmt[i] {
		case "(", "[":
			depth++
		case ")", "]":
			depth--
		case "using":
			if depth == 0 && start < 0 {
				prefix := stmt[raise+1 : i]
				if len(prefix) > 0 && prefix[0] == "exception" {
					prefix = prefix[1:]
				}
				messageOnly = len(prefix) == 1 && strings.HasPrefix(prefix[0], "'")
				start = i + 1
			}
		case ",":
			if depth == 0 && start >= 0 {
				options = append(options, stmt[start:i])
				start = i + 1
			}
		}
	}
	if start >= 0 {
		options = append(options, stmt[start:])
	}
	return raise == 0 && messageOnly, options
}

// The dynamic forms have exactly one constraint and one explicit SQLSTATE
// option. Duplicated options can raise a different error.
func constraintRaiseCode(options [][]string) string {
	if len(options) == 2 {
		for _, option := range options {
			if len(option) == 3 && option[0] == "errcode" && option[1] == "=" {
				return option[2]
			}
		}
	}
	return ""
}

// The adjacent handler forwards the same caught SQLSTATE and CONSTRAINT_NAME.
// It contributes no name of its own. A changed code or intervening statement
// leaves the origin unproven.
func forwardedConstraintName(previous []string, variable string) bool {
	want := []string{"exception", "when", "integrity_constraint_violation", "then", "get", "stacked", "diagnostics", variable, "=", "constraint_name"}
	return len(previous) >= len(want) && slices.Equal(previous[len(previous)-len(want):], want)
}

// Only the immediately preceding assignment of a single searched CASE with
// two literal results establishes a finite set of names. The CASE guard may
// read data, but it cannot supply a name.
func assignedConstraintNames(previous []string, variable string) []string {
	if len(previous) < 10 {
		return nil
	}
	then := len(previous) - 5
	if previous[then] != "then" || previous[then+2] != "else" || previous[then+4] != "end" {
		return nil
	}
	left, right := previous[then+1], previous[then+3]
	if !constraintNameLiteral.MatchString(left) || !constraintNameLiteral.MatchString(right) {
		return nil
	}
	for i := then - 1; i >= 3; i-- {
		switch previous[i] {
		case "case", "then", "else", "end":
			return nil
		case "when":
			if i < then-1 && constraintStatementStart(previous, i-3) &&
				slices.Equal(previous[i-3:i], []string{variable, ":=", "case"}) {
				return []string{left[1 : len(left)-1], right[1 : len(right)-1]}
			}
			return nil
		}
	}
	return nil
}

// constraintSQLTokens preserves literals as single tokens, folds bare words
// and discards comments. prosrc contains the body without its outer quotes.
func constraintSQLTokens(src string) []string {
	var tokens []string
	for i := 0; i < len(src); {
		c := src[i]
		end := i + 1
		switch {
		case c == ' ' || c >= '\t' && c <= '\r':
			i++
			continue
		case strings.HasPrefix(src[i:], "--"):
			end = strings.IndexAny(src[i:], "\r\n")
			if end < 0 {
				return tokens
			}
			i += end + 1
			continue
		case strings.HasPrefix(src[i:], "/*"):
			i = constraintBlockCommentEnd(src, i)
			continue
		case c == '\'' || c == '"':
			end = constraintQuoteEnd(src, i, false)
		case (c == 'e' || c == 'E') && end < len(src) && src[end] == '\'':
			end = constraintQuoteEnd(src, end, true)
		case c == '$':
			end = constraintDollarQuoteEnd(src, i)
		case constraintWordByte(c):
			for end < len(src) && (constraintWordByte(src[end]) || src[end] == '$') {
				end++
			}
			tokens = append(tokens, strings.ToLower(src[i:end]))
			i = end
			continue
		case strings.HasPrefix(src[i:], ":="):
			end++
		}
		tokens = append(tokens, src[i:end])
		i = end
	}
	return tokens
}

func constraintWordByte(c byte) bool {
	return c == '_' || c >= 0x80 || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func constraintBlockCommentEnd(src string, start int) int {
	i, depth := start+2, 1
	for i < len(src) && depth > 0 {
		switch {
		case strings.HasPrefix(src[i:], "/*"):
			depth++
			i += 2
		case strings.HasPrefix(src[i:], "*/"):
			depth--
			i += 2
		default:
			i++
		}
	}
	return i
}

func constraintQuoteEnd(src string, start int, escape bool) int {
	for i := start + 1; i < len(src); i++ {
		if escape && src[i] == '\\' {
			i++
			continue
		}
		if src[i] == src[start] {
			if i+1 < len(src) && src[i+1] == src[start] {
				i++
				continue
			}
			return i + 1
		}
	}
	return len(src)
}

func constraintDollarQuoteEnd(src string, start int) int {
	end := start + 1
	if end < len(src) && src[end] >= '0' && src[end] <= '9' {
		return end // positional parameter
	}
	for end < len(src) && constraintWordByte(src[end]) {
		end++
	}
	if end == len(src) || src[end] != '$' {
		return start + 1
	}
	tag := src[start : end+1]
	if closeAt := strings.Index(src[end+1:], tag); closeAt >= 0 {
		return end + 1 + closeAt + len(tag)
	}
	return len(src)
}

func TestRaisedConstraintNameForms(t *testing.T) {
	const handlerDeclaration = `DECLARE failed_constraint text; BEGIN `
	const caseDeclaration = `DECLARE conflict_name pg_catalog.text; BEGIN `
	const handler = `EXCEPTION WHEN integrity_constraint_violation THEN
  GET STACKED DIAGNOSTICS failed_constraint=CONSTRAINT_NAME;`
	const forward = `RAISE EXCEPTION 'sanitized constraint error' USING ERRCODE=SQLSTATE, CONSTRAINT=failed_constraint;`
	const assignment = `conflict_name:=CASE WHEN held#>>'{new,account_id}' IS NOT NULL THEN 'account_name_unique' ELSE 'project_name_unique' END;`
	const raiseConflict = `RAISE EXCEPTION 'name already exists' USING ERRCODE='23505', CONSTRAINT=conflict_name;`

	for _, tc := range []struct {
		name, body         string
		want               []string
		unrecognized       bool
		withoutCatalogPath bool
	}{
		{
			name: "only executable slots count",
			body: `BEGIN
-- RAISE EXCEPTION 'x' USING CONSTRAINT=ignored_dynamic;
/* /* nested */ RAISE EXCEPTION 'x' USING CONSTRAINT='ignored_comment'; */
PERFORM '; RAISE EXCEPTION ''x'' USING CONSTRAINT=''ignored_string'';';
PERFORM E'\'; RAISE EXCEPTION ''x'' USING CONSTRAINT=''ignored_escape'';';
PERFORM $q$; RAISE EXCEPTION 'x' USING CONSTRAINT='ignored_dollar';$q$;
PERFORM "ignored_identifier; RAISE EXCEPTION 'x' USING CONSTRAINT='ignored_identifier'";
RAISE EXCEPTION 'bad -- value: %', coalesce('x','y')
  USING CONSTRAINT /* slot */ = 'Real_Constraint', DETAIL = 'CONSTRAINT=ignored_detail';
END;`,
			want: []string{"Real_Constraint"},
		},
		{
			name: "adjacent diagnostics forwarding",
			body: handlerDeclaration + "NULL; " + handler + " /* same handler */ " + forward + " END;",
		},
		{
			name:               "adjacent two-literal CASE",
			body:               caseDeclaration + "IF found THEN " + assignment + " -- same branch\n" + raiseConflict + " END IF; END;",
			want:               []string{"account_name_unique", "project_name_unique"},
			withoutCatalogPath: true,
		},
		{
			name:         "diagnostics target may truncate its value",
			body:         "DECLARE failed_constraint name; BEGIN NULL; " + handler + " " + forward + " END;",
			unrecognized: true,
		},
		{
			name:               "unqualified type without a confirmed search path",
			body:               handlerDeclaration + "NULL; " + handler + " " + forward + " END;",
			unrecognized:       true,
			withoutCatalogPath: true,
		},
		{
			name: "CASE assigned through a coercing type",
			body: "DECLARE conflict_name boolean; BEGIN " +
				"conflict_name:=CASE WHEN found THEN 'on' ELSE 'off' END; " + raiseConflict + " END;",
			unrecognized: true,
		},
		{
			name: "CASE variable shadowed by a nested declaration",
			body: caseDeclaration + "DECLARE conflict_name boolean; BEGIN " +
				"conflict_name:=CASE WHEN found THEN 'on' ELSE 'off' END; " + raiseConflict + " END; END;",
			unrecognized: true,
		},
		{
			name: "CASE variable shadowed by an implicit loop declaration",
			body: caseDeclaration + `FOR "conflict_name" IN 1..2 LOOP ` +
				"conflict_name:=CASE WHEN found THEN '001' ELSE '002' END; " + raiseConflict + " END LOOP; END;",
			unrecognized: true,
		},
		{
			name:         "carriage return ends a line comment",
			body:         "BEGIN -- comment\r" + "RAISE EXCEPTION 'bad' USING CONSTRAINT=supplied; END;",
			unrecognized: true,
		},
		{
			name:         "diagnostics reassigned",
			body:         handlerDeclaration + "NULL; " + handler + " failed_constraint := supplied; " + forward + " END;",
			unrecognized: true,
		},
		{
			name:         "diagnostics wrong variable",
			body:         handlerDeclaration + "NULL; " + handler + strings.ReplaceAll(forward, "failed_constraint", "other") + " END;",
			unrecognized: true,
		},
		{
			name:         "diagnostics wrong error code",
			body:         handlerDeclaration + "NULL; " + handler + strings.ReplaceAll(forward, "SQLSTATE", "'23505'") + " END;",
			unrecognized: true,
		},
		{
			name: "diagnostics with two error codes",
			body: handlerDeclaration + "NULL; " + handler +
				strings.ReplaceAll(forward, " USING ", " USING ERRCODE='23505', ") + " END;",
			unrecognized: true,
		},
		{
			name: "diagnostics with a preset error code",
			body: handlerDeclaration + "NULL; " + handler +
				strings.ReplaceAll(forward, "'sanitized constraint error'", "unique_violation") + " END;",
			unrecognized: true,
		},
		{
			name:         "diagnostics wrong handler",
			body:         handlerDeclaration + "NULL; " + strings.ReplaceAll(handler, "integrity_constraint_violation", "OTHERS") + " " + forward + " END;",
			unrecognized: true,
		},
		{
			name:         "CASE reassigned",
			body:         caseDeclaration + assignment + " conflict_name := supplied; " + raiseConflict + " END;",
			unrecognized: true,
		},
		{
			name:         "CASE in a different branch",
			body:         caseDeclaration + "IF found THEN " + assignment + " ELSE " + raiseConflict + " END IF; END;",
			unrecognized: true,
		},
		{
			name: "CASE with nonliteral result",
			body: caseDeclaration + strings.ReplaceAll(assignment, "'project_name_unique'", "coalesce(supplied, 'project_name_unique')") +
				raiseConflict + " END;",
			unrecognized: true,
		},
		{
			name: "CASE with additional dynamic branch",
			body: caseDeclaration + strings.ReplaceAll(assignment, "WHEN held", "WHEN enabled THEN supplied WHEN held") +
				raiseConflict + " END;",
			unrecognized: true,
		},
		{
			name:         "CASE hidden in a comment",
			body:         caseDeclaration + "/* " + assignment + " */ " + raiseConflict + " END;",
			unrecognized: true,
		},
		{
			name:         "CASE hidden in a string",
			body:         caseDeclaration + "PERFORM $$" + assignment + "$$; " + raiseConflict + " END;",
			unrecognized: true,
		},
		{
			name:         "literal expression has a dynamic suffix",
			body:         `BEGIN RAISE EXCEPTION 'x' USING CONSTRAINT='name' || supplied; END;`,
			unrecognized: true,
		},
		{
			name: "notice does not raise a storage error",
			body: `BEGIN RAISE NOTICE 'x' USING CONSTRAINT='notice_only'; END;`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, unrecognized := raisedConstraintNames(tc.body, !tc.withoutCatalogPath)
			if !slices.Equal(got, tc.want) || unrecognized != tc.unrecognized {
				t.Fatalf("names %v, unrecognized %t; want names %v, unrecognized %t", got, unrecognized, tc.want, tc.unrecognized)
			}
		})
	}
}
