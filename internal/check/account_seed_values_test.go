// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"fmt"
	"strings"
)

// SeedID records the original literal, before renames in subsequent migrations.
type SeedID struct {
	Table, ID string
}

// SeedIDs reads INSERTs executed by the migration. Stored routine definitions
// are strings, whereas the body of an anonymous DO block executes immediately.
func SeedIDs(src string) ([]SeedID, error) {
	var out []SeedID
	ts := sqlTokens(src)
	for i, t := range ts {
		if t.name == "do" && i+1 < len(ts) && ts[i+1].kind == sqlTokString {
			nested, err := SeedIDs(ts[i+1].readings[0])
			if err != nil {
				return nil, err
			}
			out = append(out, nested...)
		}
		if t.name != "insert" || i+1 >= len(ts) || ts[i+1].name != "into" {
			continue
		}
		rows, err := seedInsertIDs(ts[i+2:])
		if err != nil {
			return nil, fmt.Errorf("INSERT line %d: %w", 1+strings.Count(src[:t.at], "\n"), err)
		}
		out = append(out, rows...)
	}
	return out, nil
}

func seedInsertIDs(ts []sqlTok) ([]SeedID, error) {
	if len(ts) == 0 || ts[0].kind != sqlTokName {
		return nil, fmt.Errorf("missing target")
	}
	table := "kaname." + ts[0].name
	if len(ts) >= 3 && ts[1].op == '.' {
		table = ts[0].name + "." + ts[2].name
		ts = ts[3:]
	} else {
		ts = ts[1:]
	}
	// These rows carry counters, event keys, copies of already issued IDs
	// or singleton protocol state. None of them defines a resource identity.
	// An unknown target with an id column still has to pass the audit.
	switch table {
	case "kaname.account_admission_rate_limits", "kaname.audit_outbox", "kaname.fga_outbox",
		"kaname.issued_account_ids", "kaname.issued_user_ids",
		"kaname.authority_semantic_identity", "kaname.authority_writer_contract",
		"kaname.authority_writer_protocol", "kaname.registration_lineage_origin":
		return nil, nil
	}
	if len(ts) >= 2 && ts[0].name == "as" {
		ts = ts[2:]
	}
	cols, rest := seedFields(ts)
	if len(cols) == 0 {
		return nil, fmt.Errorf("%s: missing explicit columns", table)
	}
	id := -1
	for i, col := range cols {
		if len(col) != 1 || col[0].kind != sqlTokName {
			return nil, fmt.Errorf("%s: unsupported column", table)
		}
		if col[0].name == "id" {
			id = i
		}
	}
	if id == -1 {
		return nil, nil
	}
	if len(rest) == 0 || rest[0].name != "values" {
		return nil, fmt.Errorf("%s: expected literal ID in VALUES", table)
	}
	var out []SeedID
	for {
		values, next := seedFields(rest[1:])
		if len(values) != len(cols) {
			return nil, fmt.Errorf("%s: %d columns and %d values", table, len(cols), len(values))
		}
		v := values[id]
		if len(v) != 1 || v[0].kind != sqlTokString || len(v[0].readings) != 1 {
			return nil, fmt.Errorf("%s: expected unambiguous literal ID", table)
		}
		out = append(out, SeedID{Table: table, ID: v[0].readings[0]})
		if len(next) == 0 || next[0].op != ',' {
			return out, nil
		}
		rest = next
	}
}

// seedFields splits a parenthesized list at its own nesting level.
func seedFields(ts []sqlTok) ([][]sqlTok, []sqlTok) {
	if len(ts) == 0 || ts[0].op != '(' {
		return nil, nil
	}
	var fields [][]sqlTok
	start, depth := 1, 0
	for i, tok := range ts {
		switch tok.op {
		case '(', '[':
			depth++
		case ')', ']':
			depth--
			if depth == 0 {
				return append(fields, ts[start:i]), ts[i+1:]
			}
		case ',':
			if depth == 1 {
				fields = append(fields, ts[start:i])
				start = i + 1
			}
		}
	}
	return nil, nil
}
