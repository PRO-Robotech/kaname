// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// census_fixture_producer_injection_test.go — доказательство падучести
// JudgeCensusFixtures / CensusFactsOf в обе стороны.
package check_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/PRO-Robotech/kaname/internal/check"
)

const censusInjectedRawWriteSrc = `package badcensus

func TestFullness(t *T) {
	_ = ` + "`" + `SELECT count(*) FROM kaname.resource_mirror m JOIN kaname.resource_parent_edge e ON e.child_id = m.id` + "`" + `
	_ = ` + "`" + `INSERT INTO kaname.resource_parent_edge (child_id, parent_id) VALUES ($1, $2)` + "`" + `
}
`

const censusInjectedNoProducerSrc = `package orphancensus

func TestFullness(t *T) {
	_ = ` + "`" + `SELECT count(*) FROM kaname.resource_mirror m JOIN kaname.resource_parent_edge e ON e.child_id = m.id` + "`" + `
}
`

const censusLawfulProducerSeedSrc = `package goodcensus

import "github.com/example/x/internal/repo/kaname/pg/resource_mirror"

func seed(tx T) {
	resource_mirror.UpsertTx(nil, tx, resource_mirror.Row{})
}
`

const censusLawfulSameSrc = `package goodcensus

func TestFullness(t *T) {
	_ = ` + "`" + `SELECT count(*) FROM kaname.resource_mirror m JOIN kaname.resource_parent_edge e ON e.child_id = m.id` + "`" + `
}
`

// TestCensusFixtureProducerInjection_RawWrite — прямая запись рёбер в том же
// файле, что и перепись, — находка.
func TestCensusFixtureProducerInjection_RawWrite(t *testing.T) {
	t.Parallel()
	facts, err := check.CensusFactsOf("bad.go", []byte(censusInjectedRawWriteSrc), "resource_mirror")
	if err != nil {
		t.Fatalf("разбор синтетики: %v", err)
	}
	if !facts.Census || !facts.RawWrite {
		t.Fatalf("разбор не увидел перепись и/или прямую запись: %+v", facts)
	}
	findings := check.JudgeCensusFixtures(map[string][]check.CensusFileFacts{"bad": {facts}})
	if len(findings) != 1 || !strings.Contains(findings[0], "прямой записью") {
		t.Fatalf("ИНЪЕКЦИЯ: ожидалась находка о прямой записи, получено %v", findings)
	}
}

// TestCensusFixtureProducerInjection_NoProducerInPackage — перепись есть,
// пакет производителя не зовёт вовсе — находка.
func TestCensusFixtureProducerInjection_NoProducerInPackage(t *testing.T) {
	t.Parallel()
	facts, err := check.CensusFactsOf("orphan.go", []byte(censusInjectedNoProducerSrc), "resource_mirror")
	if err != nil {
		t.Fatalf("разбор синтетики: %v", err)
	}
	findings := check.JudgeCensusFixtures(map[string][]check.CensusFileFacts{"orphan": {facts}})
	if len(findings) != 1 || !strings.Contains(findings[0], "не зовёт производителя") {
		t.Fatalf("ИНЪЕКЦИЯ: ожидалась находка «не зовёт производителя», получено %v", findings)
	}
}

// TestCensusFixtureProducerInjection_LawfulProducerSeed — перепись в одном
// файле, производитель зовётся из СОСЕДНЕГО файла того же пакета — молчание
// (единица суждения — пакет, а не файл).
func TestCensusFixtureProducerInjection_LawfulProducerSeed(t *testing.T) {
	t.Parallel()
	seedFacts, err := check.CensusFactsOf("seed.go", []byte(censusLawfulProducerSeedSrc), "resource_mirror")
	if err != nil {
		t.Fatalf("разбор seed: %v", err)
	}
	censusFacts, err := check.CensusFactsOf("census.go", []byte(censusLawfulSameSrc), "resource_mirror")
	if err != nil {
		t.Fatalf("разбор census: %v", err)
	}
	if !seedFacts.Producer {
		t.Fatalf("разбор не увидел вызов производителя в seed.go: %+v", seedFacts)
	}
	findings := check.JudgeCensusFixtures(map[string][]check.CensusFileFacts{
		"good": {seedFacts, censusFacts},
	})
	if len(findings) != 0 {
		t.Fatalf("ЗАКОННЫЙ БЛИЗНЕЦ: производитель зовётся соседним файлом пакета, "+
			"а гейт покраснел: %v", findings)
	}
}

// TestCensusFixtureProducerInjection_ReaderTwin — законный близнец: проба
// читателя (без переписи, quantифицирующего литерала) вправе класть рёбра
// прямо — молчание.
func TestCensusFixtureProducerInjection_ReaderTwin(t *testing.T) {
	t.Parallel()
	readerSrc := `package reader

func TestOneObject(t *T) {
	_ = ` + "`" + `INSERT INTO kaname.resource_parent_edge (child_id, parent_id) VALUES ($1, $2)` + "`" + `
	_ = ` + "`" + `SELECT * FROM kaname.resource_parent_edge WHERE child_id = $1` + "`" + `
}
`
	facts, err := check.CensusFactsOf("reader.go", []byte(readerSrc), "resource_mirror")
	if err != nil {
		t.Fatalf("разбор синтетики: %v", err)
	}
	if facts.Census {
		t.Fatalf("разбор ошибочно признал одностороннее чтение переписью: %+v", facts)
	}
	findings := check.JudgeCensusFixtures(map[string][]check.CensusFileFacts{"reader": {facts}})
	if len(findings) != 0 {
		t.Fatalf("ЗАКОННЫЙ БЛИЗНЕЦ: проба читателя (не перепись) дала находку: %v", findings)
	}
}

func TestCensusFixtureProducerInjection_MixedSetup(t *testing.T) {
	t.Parallel()
	// Полный литерал из TestNestedProtectedProjectRequiresSameAccount:
	// схемы, определения таблиц, наследование и строки с константами.
	const setup = `CREATE SCHEMA kaname;
 CREATE TABLE kaname.accounts(id text PRIMARY KEY, access_labels jsonb);
 CREATE TABLE kaname.projects(id text PRIMARY KEY, account_id text NOT NULL, access_labels jsonb);
 CREATE TABLE kaname.resource_mirror(object_type text, object_id text, parent_account_id text, parent_project_id text, labels jsonb, access_labels jsonb DEFAULT '{}');
 CREATE TABLE kaname.catalog_resource(dotted text, object_type text, live boolean);
 INSERT INTO kaname.catalog_resource VALUES ('iam.project','project',true),('iam.account','account',true);
 CREATE TABLE kaname.resource_parent_edge(object_id text, parent_id text, depth integer, object_type text DEFAULT 'project', parent_type text DEFAULT 'account');
 CREATE TABLE kaname.edge_copy() INHERITS (kaname.resource_parent_edge);
 INSERT INTO kaname.accounts VALUES ('own','{"trust":"yes"}'),('foreign','{"trust":"yes"}');
 INSERT INTO kaname.projects VALUES
 ('project','own','{"trust":"yes"}'),('outdated','own','{"trust":"yes"}'),
 ('indirect','own','{"trust":"yes"}'),('repeated','own','{"trust":"yes"}'),
 ('ordinary','own','{}'),('fallback','own','{"trust":"yes"}'),('copied','own','{"trust":"yes"}');
 INSERT INTO kaname.resource_mirror VALUES
 ('iam.project','project','own','','{"trust":"yes"}'),
 ('iam.project','outdated','foreign','','{"trust":"yes"}'),
 ('iam.project','ordinary','own','','{"trust":"yes"}'),
 ('iam.project','fallback','','project','{"trust":"yes"}'),
 ('iam.project','copied','own','','{"trust":"yes"}'),
 ('iam.project','indirect','own','','{"trust":"yes"}'),('iam.project','repeated','own','','{"trust":"yes"}');
 INSERT INTO kaname.resource_parent_edge(object_id,parent_id,depth) VALUES
 ('project','own',1),('project','foreign',2),('outdated','own',1),('outdated','foreign',2),
 ('ordinary','own',1),('fallback','own',1),('indirect','own',2),('repeated','own',1),('repeated','own',2);
 INSERT INTO kaname.edge_copy(object_id,parent_id,depth) VALUES ('copied','own',1);`
	const scopedRead = `SELECT * FROM kaname.resource_parent_edge WHERE object_id = $1 AND parent_id = $2`
	const source = `package reader

import (
	"context"
	"fmt"
	"testing"

	"github.com/PRO-Robotech/corelib/pgtest"
	"github.com/jackc/pgx/v5/pgxpool"
)

var _ = fmt.Sprintf

type otherExecutor struct{}
func (otherExecutor) Exec(context.Context, string) {}

func probe(t *testing.T, tail string, options ...any) {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, pgtest.NewEmptyDB(t))
	if err != nil { t.Fatal(err) }
	defer pool.Close()
`

	for _, tc := range []struct {
		name, sqlTail, before, exec string
		census                      bool
	}{
		{name: "isolated reader"},
		{name: "case and comments", sqlTail: "/* fixture */ create schema extra -- end of setup"},
		{name: "quoted constant", sqlTail: "INSERT INTO kaname.accounts VALUES ('select; ''with''', NULL);"},
		{name: "quoted identifier", sqlTail: `CREATE SCHEMA "user";`},
		{name: "real census", sqlTail: "SELECT count(*) FROM kaname.resource_mirror m JOIN kaname.resource_parent_edge e ON e.object_id = m.object_id;", census: true},
		{name: "create as query", sqlTail: "CREATE TABLE kaname.archive AS SELECT * FROM kaname.resource_mirror;", census: true},
		{name: "like clause", sqlTail: "CREATE TABLE kaname.archive (LIKE jsonb);", census: true},
		{name: "select into insert", sqlTail: "INSERT INTO kaname.edge_copy SELECT * FROM kaname.resource_parent_edge;", census: true},
		{name: "cte", sqlTail: "WITH rows AS (SELECT * FROM kaname.resource_mirror) SELECT * FROM rows;", census: true},
		{name: "returning", sqlTail: "INSERT INTO kaname.edge_copy VALUES ('x','y',1) RETURNING *;", census: true},
		{name: "value expression", sqlTail: "INSERT INTO kaname.edge_copy VALUES ('x','y',now());", census: true},
		{name: "parameter", sqlTail: "INSERT INTO kaname.edge_copy VALUES ($1,'y',1);", census: true},
		{name: "dynamic sql", sqlTail: "DO $$ BEGIN EXECUTE 'SELECT * FROM kaname.resource_mirror'; END $$;", census: true},
		{name: "unclosed comment", sqlTail: "/* broken", census: true},
		{name: "missing parenthesis", sqlTail: "INSERT INTO kaname.edge_copy VALUES ('x','y',1;", census: true},
		{name: "unequal rows", sqlTail: "INSERT INTO kaname.edge_copy VALUES ('x','y',1),('x','y');", census: true},
		{name: "missing separator", sqlTail: "CREATE SCHEMA extra CREATE TABLE extra.x(id text);", census: true},
		{name: "ambiguous line comment", sqlTail: "-- setup\rSELECT * FROM kaname.resource_mirror;", census: true},
		{name: "reserved schema name", sqlTail: "CREATE SCHEMA ALL;", census: true},
		{name: "reserved column name", sqlTail: "CREATE TABLE kaname.archive (where text);", census: true},
		{name: "cast as schema name", sqlTail: "CREATE SCHEMA CAST;", census: true},
		{name: "collate as column name", sqlTail: "CREATE TABLE kaname.archive (collate text);", census: true},
		{name: "grant as insert column", sqlTail: "INSERT INTO kaname.edge_copy (grant) VALUES ('object');", census: true},
		{name: "go concatenation", exec: "_, err = pool.Exec(ctx, @setup + tail)", census: true},
		{name: "stored variable", exec: "setup := @setup\n_, err = pool.Exec(ctx, setup)", census: true},
		{name: "stored constant", exec: "const setup = @setup\n_, err = pool.Exec(ctx, setup)", census: true},
		{name: "formatter", exec: `_, err = pool.Exec(ctx, fmt.Sprintf("%s", @setup))`, census: true},
		{name: "extra option", exec: "_, err = pool.Exec(ctx, @setup, options[0])", census: true},
		{name: "variadic options", exec: "_, err = pool.Exec(ctx, @setup, options...)", census: true},
		{name: "method value", exec: "execute := pool.Exec\n_, err = execute(ctx, @setup)", census: true},
		{name: "pool rebound", before: "pool, err = pgxpool.New(ctx, pgtest.NewEmptyDB(t))", census: true},
		{name: "pool alias", before: "alias := pool\n_ = alias", census: true},
		{name: "shadowed pool", exec: "{ pool := otherExecutor{}; pool.Exec(ctx, @setup) }", census: true},
		{name: "other executor", exec: "other := otherExecutor{}\nother.Exec(ctx, @setup)", census: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exec := tc.exec
			if exec == "" {
				exec = "_, err = pool.Exec(ctx, @setup)"
			}
			sql := setup
			if tc.sqlTail != "" {
				sql += "\n" + tc.sqlTail
			}
			src := source + tc.before + "\n" + strings.Replace(exec, "@setup", strconv.Quote(sql), 1) +
				"\n_ = pool.QueryRow(ctx, " + strconv.Quote(scopedRead) + ", \"object\", \"parent\")\n}\n"
			facts, err := check.CensusFactsOf("reader.go", []byte(src), "resource_mirror")
			if err != nil {
				t.Fatalf("разбор синтетики: %v", err)
			}
			if facts.Census != tc.census || !facts.RawWrite || facts.Producer {
				t.Fatalf("ожидался Census=%t, RawWrite=true, Producer=false, получено %+v", tc.census, facts)
			}
			findings := check.JudgeCensusFixtures(map[string][]check.CensusFileFacts{"reader": {facts}})
			if tc.census {
				if len(findings) != 1 || !strings.Contains(findings[0], "прямой записью") {
					t.Fatalf("ожидалась находка о прямой записи, получено %v", findings)
				}
			} else if len(findings) != 0 {
				t.Fatalf("изолированный читатель дал находку: %v", findings)
			}
		})
	}
}
