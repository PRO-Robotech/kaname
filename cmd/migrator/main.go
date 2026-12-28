// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package main — отдельный binary `kaname-migrator`: единая точка сборки CLI
// миграций (cmd-binary не смешивает обязанности). Обслуживает миграции БД
// сервиса kaname (схема `kaname`).
//
// API совпадает с goose-flavour:
//
//	kaname-migrator up [--target <номер>]
//	kaname-migrator down [--target <номер>]
//	kaname-migrator status
//
// # Глагола `create` здесь НЕТ — и это решение, а не пропуск (kacho#566)
//
// Он был и выдавал `goose.Create` без `SetSequential`. Имя миграции в этом
// дереве пишет АВТОР: форма номера — решение, а инструмент принял бы его молча
// и всегда одинаково.
//
// Действующая форма — метка времени заведения `YYYYMMDDHHMMSS_<что_делает>.sql`
// (`date -u +%Y%m%d%H%M%S`). Объявлена она в ОДНОМ месте и здесь НЕ
// переписывается: docs/engineering/architecture/migration-version-namespace.md. Своей
// редакции у справки быть не должно — две редакции об одном предмете расходятся
// молча, и расходились (kacho#1026).
//
// Флаги верхнего уровня:
//
//	--dialect postgres                    (default; единственный поддерживаемый)
//	--dsn     <connection-string>         (или ENV MIGRATOR_DSN; прежнее написание KACHO_MIGRATOR_DSN — окном общего пакета)
//
// Источников адреса базы три — `--dsn`, переменная наката, конфигурация службы
// (`config.Load()`, viper: одно helm-values задаёт БД-параметры обоим binary, не
// дублируя DSN), — и объявленным может быть РОВНО ОДИН. Два объявленных разом —
// отказ, называющий каждый: то же правило, что у службы при двух её формах адреса
// (#532, см. resolveDSN). Старшинства между источниками нет намеренно: выбранное
// молча, оно накатывало схему на одну базу, пока служба того же пода читала другую.
package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib" // регистрирует "pgx" driver для sql.Open
	"github.com/spf13/cobra"

	"github.com/PRO-Robotech/corelib/dbready"
	"github.com/PRO-Robotech/corelib/envknob"
	"github.com/PRO-Robotech/corelib/migratorcli"
	"github.com/PRO-Robotech/corelib/migratorcli/cobraargs"
	"github.com/PRO-Robotech/corelib/migratorrun"

	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/migrations"
)

const (
	defaultDialect       = "postgres"
	defaultMigrationsDir = "."
	// envDSN — имя переменной окружения наката. НЕ литерал: оно же
	// печатается в тексте отказа предусловий через общий пакет, и два места об
	// одном имени разошлись бы молча — оператор прочитал бы в подсказке одно, а
	// сервис читал бы другое (kacho#1383).
	envDSN = migratorcli.EnvDSN
)

// serviceName — чью цепочку применяет эта точка наката. Живой счёт строк перед
// сносом называет им то, что стережёт, поэтому безымянной точки наката не
// бывает: предусловия отказывают ей в старте.
const serviceName = "iam"

// dsnExtraSources — чем ЭТА служба заполняет DSN СВЕРХ двух общих (`--dsn` и
// MIGRATOR_DSN). Два общих здесь НЕ
// перечисляются намеренно: их печатает сам общий пакет, поэтому умолчать
// источник, который перебивает названные, нельзя by construction. Ровно это и
// случилось однажды — текст отказа называл третий источник и умалчивал второй.
var dsnExtraSources = []string{"kaname config (KANAME_CONFIG_PATH)"}

// rootOptions — shared параметры всех subcommand'ов, накапливаются persistent-флагами.
type rootOptions struct {
	dialect  string
	dsn      string
	rollback bool
}

// Коды выхода — то, ЧЕМ накатчик называет класс своего отказа читателю-машине.
//
// Читатель исхода наката — шаг конвейера и init-контейнер, а не человек: он
// обязан отличить «условие не создано» (базы нет, вердикта о дереве НЕТ НИ
// ОДНОГО) от «находка о дереве» (накат отвергнут по существу). Названный КОД —
// единственная форма этого различия, которая не зависит от того, какие слова
// попали в текст отказа: текст накатчика вкладывает в себя обеззараженную строку
// подключения, то есть ЭХО ВВОДА, и читатель, ищущий в нём слова, судил бы
// собственную посадку, а не причину отказа.
const (
	// exitFinding — НАХОДКА: отказ есть утверждение о дереве. Неверная посадка,
	// негодная миграция, отвергнутое предусловие, ответивший сервер, который
	// назвал негодный пароль или отсутствующую базу.
	exitFinding = 1
	// exitUnmet — УСЛОВИЕ НЕ СОЗДАНО: базы на месте нет, и о миграциях не
	// известно НИЧЕГО. Величина совпадает с той, которой этот класс называют
	// прочие шаги конвейера, — иначе читателю пришлось бы держать вторую таблицу.
	exitUnmet = 75
)

func main() {
	if err := newRootCmd(migrations.FS).Execute(); err != nil {
		os.Exit(exitCodeFor(err))
	}
}

// exitCodeFor — класс отказа наката, названный ТЕМ ЖЕ предикатом, которым накат
// решает, имеет ли смысл ждать.
//
// СЛОВАРЬ ОДИН, И ЭТО НЕСУЩЕЕ СВОЙСТВО. Класс «база ещё не принимает соединения»
// уже объявлен в дереве — `dbready.IsNotReady`, — и объявлен узко: транспорт
// (dial/DNS/обрыв), класс SQLSTATE 08 и явные «сервер стартует / выключается /
// перегружен». Негодный пароль, отсутствующая база, отказ привилегий и любой
// отказ самих миграций в него НЕ входят и входить не должны: их ожидание не
// лечит. Своя редакция того же класса здесь разошлась бы с барьером готовности
// молча — накат ждал бы две минуты и объявлял бы исход по другому правилу, чем
// то, по которому ждал.
//
// ЧЕГО ЗДЕСЬ НЕТ И НЕ БУДЕТ — разбора текста отказа. Сообщение наката вкладывает
// в себя обеззараженную строку подключения, то есть ЭХО ВВОДА, и поиск слов в
// нём отвечает на вопрос «что оператор подставил», а не «почему отказано».
//
// Класс доезжает до читателя ЧЕРЕЗ ОБЁРТКИ: открытие базы оборачивает барьер
// готовности, барьер — последнюю причину, и обе обёртки через `%w`. Поэтому
// предикат зовётся на цепочке целиком, а не на её верхнем звене.
func exitCodeFor(err error) int {
	if err == nil {
		return 0
	}
	if dbready.IsNotReady(err) {
		return exitUnmet
	}
	return exitFinding
}

// newRootCmd собирает дерево команд. Вынесено в отдельный конструктор, чтобы
// тесты могли инстанцировать и парсить args без os.Exit.
// migrationsFS принимается параметром: в production — `internal/migrations.FS`,
// в тестах — пустая `fstest.MapFS{}`.
func newRootCmd(migrationsFS fs.FS) *cobra.Command {
	opts := &rootOptions{}

	root := &cobra.Command{
		Use:   "kaname-migrator",
		Short: "Database migrations runner for kaname",
		Long: "kaname-migrator — отдельный CLI для управления миграциями БД сервиса kaname.\n" +
			"Одна точка сборки на use-case (cmd-binary не смешивает обязанности).\n\n" +
			"Новая миграция заводится РУКОЙ: internal/migrations/YYYYMMDDHHMMSS_<что>.sql\n" +
			"(метка времени заведения: date -u +%Y%m%d%H%M%S).\n" +
			"Подробности — docs/engineering/architecture/migration-version-namespace.md.",
		SilenceUsage: true,
		// Пустая командная строка — ОТКАЗ, а не успех (kacho#1461). Cobra при корне без
		// исполнения печатает помощь и выходит успехом; прямая форма отвечает
		// отказом. Скрипт или init-контейнер, потерявший аргумент, объявлялся бы
		// выполнившим накат — успех на невыполненной работе.
		//
		// Отказ по неизвестной подкоманде производит общий пакет — тем же текстом,
		// что и прямая форма, и с перечнем известных подкоманд.
		Args: cobraargs.OnlyKnownCommands,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if _, managed := os.LookupEnv(managedUpEnv); managed && cmd.Name() != "up" {
				return errManagedUpCommand
			}
			if _, managed := os.LookupEnv(managedAuthorityEnv); managed &&
				(cmd.Parent() == nil || cmd.Parent().Name() != "authority-bundle") {
				return errManagedAuthorityCommand
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			_ = cmd.Help()
			// Сентинел общий: своя редакция того же текста разошлась бы молча.
			return migratorcli.ErrNoCommand
		},
	}
	root.PersistentFlags().StringVar(&opts.dialect, "dialect", defaultDialect,
		"SQL dialect (postgres)")
	root.PersistentFlags().StringVar(&opts.dsn, "dsn", "",
		"database DSN; exactly one of --dsn, ENV "+envDSN+" or the kaname config may declare it — two at once are refused")

	root.AddCommand(
		newUpCmd(opts, migrationsFS),
		newDownCmd(opts, migrationsFS),
		newStatusCmd(opts, migrationsFS),
		newOperationWriterCmd(opts, migrationsFS),
		newAuthorityBundleCmd(opts),
	)
	// Дополнения оболочки cobra доводит сама; у прямой формы такой команды нет и
	// не будет. Перечень команд читает оператор — значит он тоже поверхность.
	cobraargs.HideShellCompletion(root)
	return root
}

func newUpCmd(opts *rootOptions, migrationsFS fs.FS) *cobra.Command {
	var target string
	var freshIORIHistory bool
	cmd := &cobra.Command{
		Use: "up",
		// Лишний позиционный аргумент — отказ, а не молчаливый накат: у cobra
		// умолчание Args принимает произвольные, и `up 800001` (догадка о том, как
		// задать цель) уезжал накатывать до головы. Версия задаётся --target (kacho#1461).
		// Текст отказа производит общий пакет — один на семь.
		Args:  cobraargs.NoExtraArguments,
		Short: "Apply migrations up to latest (or --target version)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if raw, managed := os.LookupEnv(managedUpEnv); managed {
				if opts.dialect != defaultDialect || cmd.Flags().Changed("target") ||
					cmd.Flags().Changed("fresh-iori-history") {
					return errManagedUpCommand
				}
				return runManagedUp(cmd.Context(), opts, migrationsFS, raw)
			}
			if freshIORIHistory && target != "" {
				return errors.New("--fresh-iori-history requires the complete initial migration")
			}
			source, err := registrationMigrationSource(cmd.Context(), opts, migrationsFS, target, false, nil)
			if err != nil {
				return err
			}
			r, err := buildRunner(opts, source)
			if err != nil {
				return err
			}
			if freshIORIHistory {
				return migrateWithFreshIORIHistory(cmd.Context(), opts, func() error { return r.Up(cmd.Context(), target) })
			}
			return r.Up(cmd.Context(), target)
		},
	}
	cmd.Flags().StringVar(&target, "target", "", "stop at this version (inclusive); default — latest")
	cmd.Flags().BoolVar(&freshIORIHistory, "fresh-iori-history", false, "Start complete Iori registration history during a virgin installation")
	return cmd
}

func newDownCmd(opts *rootOptions, migrationsFS fs.FS) *cobra.Command {
	var target string
	var deliveryWorkersStopped bool
	cmd := &cobra.Command{
		Use: "down",
		// Лишний позиционный аргумент — отказ, а не молчаливый накат: у cobra
		// умолчание Args принимает произвольные, и `up 800001` (догадка о том, как
		// задать цель) уезжал накатывать до головы. Версия задаётся --target (kacho#1461).
		// Текст отказа производит общий пакет — один на семь.
		Args:  cobraargs.NoExtraArguments,
		Short: "Rollback the most recent migration (or down to --target)",
		RunE: func(cmd *cobra.Command, args []string) error {
			// СТРАЖ СВОДА СТОИТ ПЕРВЫМ, И ЭТО ПОРЯДОК, А НЕ СТИЛЬ. Обратный ход,
			// который снёс бы свод, отвергается ДО открытия базы: иначе оператор
			// ждал бы её две минуты ради ответа, известного заранее, — а на
			// достижимой базе снос успел бы начаться. Разбор — baseline_rollback.go.
			return runMigrationDown(cmd.Context(), opts, migrationsFS, target, deliveryWorkersStopped)
		},
	}
	cmd.Flags().StringVar(&target, "target", "", "rollback down to this version (inclusive); default — one step back")
	cmd.Flags().BoolVar(&deliveryWorkersStopped, "confirm-delivery-workers-stopped", false,
		"Confirm all delivery generations have stopped, cannot reconnect during rollback, and external attempts have been reconciled; required to remove the delivery fence")
	return cmd
}

func newStatusCmd(opts *rootOptions, migrationsFS fs.FS) *cobra.Command {
	return &cobra.Command{
		Use: "status",
		// Лишний позиционный аргумент — отказ, а не молчаливый накат: у cobra
		// умолчание Args принимает произвольные, и `up 800001` (догадка о том, как
		// задать цель) уезжал накатывать до головы. Версия задаётся --target (kacho#1461).
		// Текст отказа производит общий пакет — один на семь.
		Args:  cobraargs.NoExtraArguments,
		Short: "Show migration status (applied / pending)",
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := buildRunner(opts, migrationsFS)
			if err != nil {
				return err
			}
			return r.Status(cmd.Context(), cmd.OutOrStdout())
		},
	}
}

// resolveDSN — ЕДИНСТВЕННОЕ место, где точка наката выбирает адрес базы.
//
// Назван функцией, а не лямбдой внутри `buildRunner`, потому что читателей у
// строки подключения ДВА — сборка наката и страж обратного хода свода, — и две
// редакции одного правила разошлись бы молча ровно так, как уже расходились
// тексты отказа у iam, vpc и общего пакета (kacho#1544): `down` спросил бы голову
// цепочки у одной базы, а откатывал бы другую.
//
// # Правило то же, что у службы: объявленный источник ровно один (#532)
//
// Источников у адреса три: `--dsn`, переменная наката (нейтральное либо прежнее
// написание — окно общего пакета) и конфигурация службы. Служба при двух своих
// формах разом отказывает в старте (`config.refuseAmbiguousDSN`): молчаливое
// старшинство в любую сторону выбрасывает одну из настроек оператора. Здесь
// старшинство прежде выбиралось — и заданная переменная наката молча побеждала
// конфигурацию службы: схему накатывали на одну базу, служба того же пода
// читала другую, под был Ready. Поэтому и здесь — отказ, называющий КАЖДЫЙ
// объявленный источник, именами, а не значениями: значения несут пароль базы.
//
// Объявлена ли конфигурация службы, говорит её загрузка (`LoadWithAddressSources`),
// а не непустота строки: у ключа адреса есть умолчание, и строка непуста
// всегда. Поэтому конфигурация грузится ВСЕГДА, а не только как запасной
// источник: не загрузив её, нельзя знать, не спорит ли она с `--dsn`. Отказ
// загрузки при этом — отказ наката (fail-closed), а не молчаливый проход по
// флагу.
//
// Когда объявлен ровно один источник, порядок общего пакета
// (`migratorcli.ResolveDSN`) выбирать уже не из чего; он зовётся ради своих
// текстов отказа о незаданном адресе — своей редакции их здесь не заводится.
func resolveDSN(flagDSN string) (string, error) {
	cfg, service, cerr := config.LoadWithAddressSources(os.Getenv("KANAME_CONFIG_PATH"))
	if cerr != nil {
		return "", fmt.Errorf("service config load failed (%s): %w", dsnExtraSources[0], cerr)
	}

	var declared []string
	if strings.TrimSpace(flagDSN) != "" {
		declared = append(declared, "--dsn")
	}
	if v, name, ok := envknob.Lookup(migratorcli.EnvDSN, migratorcli.LegacyEnvDSN); ok && strings.TrimSpace(v) != "" {
		declared = append(declared, "ENV "+name)
	}
	if len(service) > 0 {
		declared = append(declared, "kaname config ("+strings.Join(service, ", ")+")")
	}
	if len(declared) > 1 {
		return "", fmt.Errorf(
			"адрес базы объявлен несколькими источниками, и старшинство между ними не выбрано: %s. "+
				"Оставьте один — точка наката и служба обязаны читать одну и ту же базу",
			strings.Join(declared, "; "))
	}

	return migratorcli.ResolveDSN(flagDSN, func() (string, error) { return cfg.MigrateDSN(), nil })
}

// buildRunner собирает накат из persistent-флагов, ENV и конфигурации службы.
//
// Адрес базы выбирает resolveDSN — одно место на оба читателя; там же правило
// «объявленный источник ровно один».
func buildRunner(opts *rootOptions, migrationsFS fs.FS) (*migratorrun.Runner, error) {
	dsn, err := validatedMigrationDSN(opts)
	if err != nil {
		return nil, err
	}

	return migratorrun.New(migratorrun.Config{
		Service:         serviceName,
		Dialect:         opts.dialect,
		DSN:             dsn,
		FS:              migrationsFS,
		MigrationsDir:   defaultMigrationsDir,
		DSNExtraSources: dsnExtraSources,
	})
}

// validatedMigrationDSN разделяет предусловия адреса между runner и проверкой происхождения.
func validatedMigrationDSN(opts *rootOptions) (string, error) {
	// ДИАЛЕКТ СВЕРЯЕТСЯ ПЕРВЫМ, и это порядок, а не стиль. Общий накат сверяет
	// его тоже — но уже приняв DSN, а до DSN лежит загрузка конфигурации службы.
	// Оператор, назвавший несуществующий диалект, получал бы тогда отказ
	// КОНФИГУРАЦИИ: длинный, про совсем другое и не называющий причины, по
	// которой запуск отвергнут. У прямой четвёрки этот порядок держит сам разбор
	// (migratorcli.Parse отвергает диалект до всего прочего); cobra такой
	// проверки не делает, поэтому здесь она стоит явно. Функция та же — двух
	// редакций одного текста не заводится.
	if _, err := migratorcli.ResolveDialectSpec(opts.dialect); err != nil {
		return "", err
	}

	// Запасная конфигурация iam — тот же DB_HOST/PORT/USER/PASSWORD/NAME/SSLMODE,
	// что и у kaname.
	//
	// ЗДЕСЬ СТОЯЛО «config.Load проваливает Validate» — это неверно, и неверно
	// было всё время. `config.Load` стража НЕ зовёт: его шапка прямо говорит, что
	// `Validate()` зовёт вызывающий, а вызывающий здесь — эта функция, и до
	// правки она его не звала. То есть комментарий обещал проверку, которой на
	// этом пути не существовало, а поставка ставит эту точку ПЕРВОЙ.
	//
	// Полного стража здесь по-прежнему нет, и это решение: в боевом режиме он
	// требует секретов поставщика личности, которых init-контейнер не несёт и
	// нести не должен. Судится ровно употребляемая величина — строка подключения,
	// ниже по тексту.
	dsn, err := resolveDSN(opts.dsn)
	if err != nil {
		return "", err
	}

	// АДРЕС БАЗЫ ОБЯЗАН НАЗЫВАТЬ ХОСТ — иначе ожидание её не сойдётся НИКОГДА.
	//
	// В поставке эта точка исполняется ПЕРВОЙ (init-контейнер чарта перед
	// службой), поэтому неверная настройка оператора разбивается о неё, а не о
	// стража службы. До этой проверки она адрес не судила вовсе: накат уходил
	// ждать базу по адресу без хоста и оставался в `running` с НУЛЁМ байт
	// журнала — оператор видел под в `Init:0/1` и ни одного слова о причине.
	//
	// Ожидание базы само по себе законно: она поднимается рядом и может быть не
	// готова. Незаконно НЕ РАЗЛИЧАТЬ «ещё не поднялась» (сходится само) и «адрес
	// не задан» (не сойдётся никогда).
	//
	// Проверка стоит ПОСЛЕ выбора источника (resolveDSN), поэтому покрывает
	// все три (`--dsn`, переменная окружения, конфигурация службы) и не заводит
	// четвёртого места, где правило выбора пришлось бы повторить. Предикат — ТОТ ЖЕ, что
	// зовёт страж службы: своя редакция разошлась бы молча.
	//
	// Полного `Config.Validate` здесь нет намеренно: в боевом режиме он требует
	// секретов поставщика личности, которых init-контейнер не несёт и нести не
	// должен — накат их не употребляет. Позвав его, мы уронили бы ШТАТНУЮ
	// установку.
	if !config.DSNNamesAHost(dsn) {
		return "", fmt.Errorf("database address names no host: it is not set, and waiting for "+
			"the database would never converge; set --dsn, ENV %s, or the chart's db.host", envDSN)
	}

	if opts.rollback {
		return rollbackDSN(dsn)
	}
	return dsn, nil
}
