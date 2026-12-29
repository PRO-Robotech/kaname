// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// serve.go — runServe: полный жизненный цикл исполняемого файла kaname.
// Соединяет пулы → репозитории → сервисы → серверы gRPC, слушатели HTTP и исполнителей очередей,
// затем запускает их параллельно с общим сигналом завершения от
// SIGTERM / SIGINT или ошибки любой задачи.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/PRO-Robotech/corelib/authz"
	coredb "github.com/PRO-Robotech/corelib/db"
	"github.com/PRO-Robotech/corelib/grpcsrv"
	"github.com/PRO-Robotech/corelib/observability"
	"github.com/PRO-Robotech/corelib/operations"
	"github.com/PRO-Robotech/corelib/servicecontract"
	"github.com/PRO-Robotech/corelib/servicehost"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/access_binding/reconcile"
	authorizeapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/authorize"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/api/humansession"
	moduleapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/module"
	registrytokenuc "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/registry_token"
	serviceaccountapp "github.com/PRO-Robotech/kaname/internal/apps/kaname/api/service_account"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/config"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/modulecatalog"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleroles"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/moduleseed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/seed"
	"github.com/PRO-Robotech/kaname/internal/apps/kaname/shared"
	"github.com/PRO-Robotech/kaname/internal/authzcascade"
	"github.com/PRO-Robotech/kaname/internal/authzguard"
	"github.com/PRO-Robotech/kaname/internal/authzmodel"
	"github.com/PRO-Robotech/kaname/internal/authzsnapshot"
	"github.com/PRO-Robotech/kaname/internal/catalog"
	"github.com/PRO-Robotech/kaname/internal/domain"
	"github.com/PRO-Robotech/kaname/internal/edgecredential"
	"github.com/PRO-Robotech/kaname/internal/granteffect"
	"github.com/PRO-Robotech/kaname/internal/handler/ceremonyhttp"
	"github.com/PRO-Robotech/kaname/internal/handler/clienttokenhttp"
	"github.com/PRO-Robotech/kaname/internal/handler/diagnostics"
	"github.com/PRO-Robotech/kaname/internal/handler/jwksproxyhttp"
	"github.com/PRO-Robotech/kaname/internal/handler/tokenintrospecthttp"
	"github.com/PRO-Robotech/kaname/internal/handler/workloadkeysethttp"
	"github.com/PRO-Robotech/kaname/internal/issuingsource"
	"github.com/PRO-Robotech/kaname/internal/manifest"
	"github.com/PRO-Robotech/kaname/internal/oauthquota"
	"github.com/PRO-Robotech/kaname/internal/observability/metrics"
	"github.com/PRO-Robotech/kaname/internal/presentedcred"
	"github.com/PRO-Robotech/kaname/internal/refusaldomain"
	"github.com/PRO-Robotech/kaname/internal/registrytokenwire"
	kanamerepo "github.com/PRO-Robotech/kaname/internal/repo/kaname"
	kanamepg "github.com/PRO-Robotech/kaname/internal/repo/kaname/pg"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/personmarks"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/relverdict"
	"github.com/PRO-Robotech/kaname/internal/repo/kaname/pg/resource_mirror"
	"github.com/PRO-Robotech/kaname/internal/restfront"
	"github.com/PRO-Robotech/kaname/internal/tokensigner"
	"github.com/PRO-Robotech/kaname/internal/workloadfed"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc"
)

// grpcStopper — поверхность graceful/forced остановки gRPC-сервера. *grpc.Server
// реализует ее; интерфейс делает stopGRPCBounded юнит-тестируемым без реального
// сервера и сетевого слушателя.
type grpcStopper interface {
	GracefulStop()
	Stop()
}

// stopGRPCBounded даёт серверу gracefulTimeout на завершение текущих RPC,
// затем принудительно вызывает Stop(): иначе зависший унарный обработчик удерживал бы GracefulStop
// навсегда, и завершение процесса никогда бы не закончилось.
func stopGRPCBounded(srv grpcStopper, timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		srv.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		srv.Stop()
	}
}

type installationServeDependencies struct {
	decorateInstallationRelations      func(authzguard.RelationChecker) authzguard.RelationChecker
	beforeInstallationDelegationWriter func(context.Context) error
	observeCredential                  func(string, string)
	decorateInstallationReader         func(*kanamepg.InstallationReader) installationReadSource
	installationPageSize               int
	afterCompletedInstallationPair     func(context.Context, installationCompletedPair) error
}

// An in-process observer may pause or return an error before the real writer
// opens. It receives neither the proposal nor a transaction it can replace.
// The published entry point, configuration and RPCs have no such observer.
type installationDelegationWriterObserver struct {
	factory kanamerepo.GrantDelegationWriterFactory
	before  func(context.Context) error
}

func (o installationDelegationWriterObserver) GrantDelegationWriter(ctx context.Context, mutation kanamerepo.GrantDelegationMutation, proposed domain.GrantDelegation) (kanamerepo.Writer, error) {
	if err := o.before(ctx); err != nil {
		return nil, err
	}
	return o.factory.GrantDelegationWriter(ctx, mutation, proposed)
}

func runServe(cfg config.Config, optional ...installationServeDependencies) error {
	var installationDependencies installationServeDependencies
	if len(optional) > 0 {
		installationDependencies = optional[0]
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()

	// Страж стоит ЗДЕСЬ, а не только в main: сборка, поднявшая слушатели в обход
	// объявления, отвечала бы клиенту отказом с ПУСТЫМ доменом — то есть молча
	// перестала бы называть себя. Умолчания у величины нет намеренно: то, что
	// построение подставляет молча, предметом стража быть не может (задача
	// продукта kacho#2099, сценарий WIRE-3-03 приёмки WIRE-1).
	if err := refusaldomain.Require(); err != nil {
		return startupFailureAt(fmt.Errorf("refusal domain: %w", err))
	}

	// logger.level проверен в main (cfg.Validate); SlogLevel здесь не может отказать.
	// Защитный возврат к INFO оставляет корень сборки определённым для любого входа.
	logLevel, _ := cfg.Logger.SlogLevel()
	logger := observability.NewSloggerLevel(os.Stdout, logLevel)
	slog.SetDefault(logger)

	for _, w := range cfg.InsecureDevWarnings() {
		logger.Warn(w)
	}
	logAuthnMode(logger, cfg.AuthN.Mode)

	// Посадка процесса — ЧЕРЕЗ ЦЕНТРАЛЬНЫЙ ДЕСКРИПТОР, и до первого соединения
	// с базой (задача продукта kacho#1406). Место выбрано не по вкусу: страж
	// шифрования до собственной базы, стоящий ПОСЛЕ открытия пула, судит
	// соединение, которое уже открыто, — то есть на боевой посадке с
	// `sslmode=disable` открытый канал успел бы состояться.
	posture, perr := describePosture(cfg, logger)
	if perr != nil {
		return startupFailureAt(fmt.Errorf("посадка процесса: %w", perr))
	}

	pool, err := coredb.NewPool(ctx, cfg.DSN())
	if err != nil {
		return startupFailureAt(err)
	}
	defer pool.Close()

	// kaname#1034: проверка реального runtime LOGIN до первой startup-записи.
	// Owner DSN допустим лишь прежнему режиму; participant не делает SET ROLE.
	if err := cfg.AuthorityProtocol.Validate(); err != nil {
		return startupFailureAt(err)
	}
	if cfg.AuthorityProtocol.Participant() {
		if err := kanamepg.New(pool, nil).ValidateAuthorityRuntime(ctx); err != nil {
			return startupFailureAt(fmt.Errorf("authority-protocol runtime LOGIN: %w", err))
		}
	}

	// Загрузочный страж: служба не поднимается поверх базы прежней установки.
	//
	// Стоит ПЕРВЫМ из стражей базы и до любой записи: он спрашивает не «посильна
	// ли эта база», а «та ли это база вообще». Схема переименована, переноса нет
	// (решение владельца — только чистая установка), и старт поверх прежней базы
	// завёл бы пустую схему рядом, оставив прежние строки невидимыми. Отказ,
	// отложенный за другие проверки, пришёл бы позже и назвал бы не тот предмет.
	if err := assertNoRetiredSchema(ctx, pool); err != nil {
		return startupFailureAt(err)
	}

	// Загрузочный страж: посадка не вправе обещать базе больше соединений, чем
	// та принимает. Стоит СРАЗУ за созданием пула — до того, как процесс начнёт
	// открывать соединения по работе: проверка, отложенная дальше, узнаёт о
	// расхождении тогда же, когда о нём узнаёт арендатор.
	if err := assertConnBudgetFits(ctx, pool, cfg.Repository.Postgres.ReplicaBudget, cfg.APIServer.Subscription.MaxStreams); err != nil {
		return startupFailureAt(err)
	}

	// ПРОЕКЦИЯ СОБСТВЕННЫХ ПОТОЛКОВ — до любого слушателя (приёмка `KAN-QUOTA-1`,
	// `П25`; довод и цена — own_ceilings_apply.go).
	//
	// Величину объявляет посадка, а списывает единственный атомарный оператор в
	// базе: триггер не читает настройку процесса ни при каком построении, поэтому
	// объявленное обязано доехать до схемы. Это единственный её перевозчик.
	//
	// Стоит ЗДЕСЬ, а не ниже: первый же принятый запрос вправе создать ресурс,
	// чей потолок эта проекция и объявляет. Слушатель, поднятый раньше, открыл бы
	// окно, в котором действует величина ПРЕДЫДУЩЕГО пуска, а журнал уже сообщил
	// новую.
	// Full profile проверяется read-only ДО любых startup/maintenance writes.
	// false-ветка также отказывает поверх уже активированного full2.
	ctx, fullStartup, err := prepareFullStartupMode(ctx, cfg, pool, logger, true)
	if err != nil {
		return startupFailureAt(err)
	}
	var publication *publishedStartupProfile
	if fullStartup != nil {
		publication = fullStartup.publication
	}

	rolePool, roleWriters, err := prepareRolePolicyPool(ctx, cfg, pool, fullStartup)
	if err != nil {
		return startupFailureAt(err)
	}
	defer func() {
		if rolePool != nil {
			rolePool.Close()
		}
	}()
	if cfg.AuthorityProtocol.Participant() && rolePool == nil {
		return startupFailureAt(fmt.Errorf("signed module seed requires the configured separate role-writer LOGIN"))
	}

	if err := projectOwnCeilings(ctx, logger, kanamepg.NewOwnCeilingRepo(pool), cfg.OwnCeilings); err != nil {
		return startupFailureAt(err)
	}
	// ПРОЕКЦИЯ ТЕМПА ЗАВЕДЕНИЯ (Ф4 Р5, kacho#1270) — тем же местом и по той же
	// причине: триггер читает величину из строки авторитета, и её объявляет
	// профиль (незаданная — отказ старта стражем полосы).
	if err := projectAdmissionRate(ctx, logger, kanamepg.NewOwnCeilingRepo(pool), cfg); err != nil {
		return startupFailureAt(err)
	}

	if fullStartup != nil && fullStartup.initialDelivery != nil {
		// Stock writers are bound to the previous profile. Close the separate
		// role pool before applying the catalog and bind it afresh on activation.
		rolePool.Close()
		rolePool = nil
		ctx, fullStartup, err = completeInitialFullInstallation(ctx, cfg, pool, logger, fullStartup, installationDependencies)
		if err != nil {
			return startupFailureAt(err)
		}
		rolePool, roleWriters, err = prepareRolePolicyPool(ctx, cfg, pool, fullStartup)
		if err != nil {
			return startupFailureAt(err)
		}
		if err := awaitInitialFullSeedApprovals(ctx, fullStartup.primary, rolePool, fullStartup); err != nil {
			return startupFailureAt(fmt.Errorf("wait for initial FULL installation seed approval: %w", err))
		}
	}

	// slave-pool wiring (read-replica). Если slave-url
	// настроен и отличается от master URL — отдельный pgxpool для read-TX'ов;
	// иначе slavePool = nil и kanamepg.New() сделает fallback на master.
	var slavePool *pgxpool.Pool
	if slaveDSN := cfg.SlaveDSN(); slaveDSN != "" {
		slavePool, err = coredb.NewPool(ctx, slaveDSN)
		if err != nil {
			return startupFailureAt(fmt.Errorf("new slave pool: %w", err))
		}
		defer slavePool.Close()
		logger.Info("kaname CQRS slave-pool enabled (read-replica)",
			"slave_url_masked", maskDSN(cfg.Repository.Postgres.SlaveURL))
	} else {
		logger.Info("kaname CQRS slave-pool disabled — Reader-TX fallback to master")
	}

	// Schema = `kaname`. cfg.DSN() уже несет
	// `options=-c search_path=kaname,public` — unqualified-references из repo-кода
	// резолвятся в kaname. operations-repo дополнительно передает схему явно
	// для квалификации SQL-операций.
	//
	// ОБЁРНУТ надстройкой, выбирающей текст отказа по НОСИТЕЛЮ (приёмка kacho#2439):
	// совет «повтори запрос» верен там, где вызывающий держит соединение, и не
	// верен на терминальном исходе операции — там повторять некому, потому что
	// тело исполняется один раз. Оборачивание здесь, в композиционном корне, и
	// РОВНО ОДИН раз: сырой репозиторий, попавший в use-case мимо надстройки,
	// вернул бы синхронный текст в строку операции, и заметить это можно было бы
	// только у арендатора.
	opsRepo, err := kanamepg.NewOperationRepo(pool, shared.NewTerminalRefusalRepo(operations.NewRepo(pool, "kaname")))
	if err != nil {
		return startupFailureAt(err)
	}

	if err := opsRepo.RequireOperationAccountGate(ctx); err != nil {
		return startupFailureAt(err)
	}

	// Фоновая уборка терминальных строк таблицы операций.
	//
	// Строка заводится КАЖДОЙ мутацией — контракт объявляет мутации асинхронными,
	// и `Operation` возвращается вместо ресурса, — а снятия строк не было ни у
	// одного из восьми владельцев. Порог, предикат и расписание объявлены в
	// `pkg/operations` и `pkg/retention` ОДИН раз: восемь расписаний об одном
	// предмете разошлись бы молча.
	if _, err := operations.StartRetentionSweep(
		ctx, opsRepo, operations.DefaultRetentionConfig(),
		logger,
	); err != nil {
		return startupFailureAt(fmt.Errorf("фоновая уборка таблицы операций: %w", err))
	}

	// Межсервисные соединения gRPC: kaname — конечный владелец Account/Project,
	// поэтому исходящих клиентов соседей сейчас нет; другие сервисы обращаются сюда
	// за `iam.v1.ProjectService.Get` и подобными вызовами.

	// kanameRepo общий для всех сценариев отдельных ресурсов.
	kanameRepo := kanamepg.New(pool, slavePool)
	if fullStartup != nil {
		kanameRepo, err = kanameRepo.WithFullWriterContract(fullStartup.contract)
		if err != nil {
			return startupFailureAt(err)
		}
	}

	// ВЫБОРА ПОСТАВЩИКА РЕШЕНИЯ О ДОСТУПЕ ЗДЕСЬ БОЛЬШЕ НЕТ.
	//
	// Он существовал, пока решение принимал внешний движок отношений: переменная
	// окружения выбирала адаптер, адаптер поднимался клиентом, клиент восстанавливался
	// конкретным типом ради полей, которых нет у порта. Ничего этого не осталось —
	// решение вычисляет реляционная форма в базе самой службы, и собирается она там же,
	// где всё остальное, что читает эту базу (см. buildServices).

	// Реестр Prometheus владеет сборщиками /metrics. Создаётся один раз
	// и используется HTTP-слушателем метрик, перехватчиками серверов gRPC обоих
	// слушателей и декоратором проверки прав. Чистая архитектура: prometheus
	// импортируется только здесь, в корне сборки, и в пакете адаптера метрик.
	metricsReg := metrics.NewRegistry()

	// ЧТО ЭТОТ ДВОИЧНЫЙ ФАЙЛ ГОВОРИТ О СЕБЕ — первым рядом витрины, до всего
	// прочего. Первый вопрос дежурного — «какая версия у меня работает», и служба
	// поставляется ОТДЕЛЬНО от платформы, где такие вопросы закрывает чужой
	// инвентарь. Величины приходят со штампа сборки (buildstamp.go), а не с ручки
	// профиля; непроставленный штамп называет себя словом, а не притворяется
	// версией.
	metricsReg.RegisterBuildInfo(buildVersion, buildRevision)

	// Состояние пулов соединений. До этой строки насыщение пула не наблюдалось
	// ничем: снаружи «запрос ждал свободного соединения» и «запрос сам по себе
	// медленный» выглядят одинаково — растянутой задержкой RPC, — а лечатся
	// противоположным (потолок пула против правки запроса). Разбор величин — у
	// коллектора в pkg/db.
	//
	// Пулов два, и метка `pool` их различает: без неё занятость реплики читалась
	// бы как занятость ведущего. Реплика регистрируется БЕЗУСЛОВНО, даже когда
	// slave-url не настроен и slavePool == nil: решение «пула нет — серий нет»
	// принимает коллектор, поэтому ветки здесь не нужно, а отсутствие серий
	// pool="replica" и есть честный ответ на «есть ли отдельный пул чтений».
	metricsReg.RegisterPoolStats("primary", pool)
	metricsReg.RegisterPoolStats("replica", slavePool)
	metricsReg.RegisterPoolStats("role-writer", rolePool)

	// КАТАЛОГ МОДУЛЯ: одно чтение, страж паритета и снимок — в таком порядке и
	// ДО сборки служб (задача kacho#1816).
	//
	// Читатель живого множества ОДИН (`kanamepg.NewCatalogRepo`), и вызывающих у
	// него двое: страж, сверяющий строки с литералом, и снимок, которым отвечают
	// читатели на пути запроса. Дай каждому свой запрос — получишь два места об
	// одном предмете, и разойдутся они молча. Отсюда величина, которую
	// утверждает проба `IAM-CT-2-01`: операторов к таблицам каталога за время
	// старта ровно столько, сколько шлёт сам страж.
	//
	// ПОЧЕМУ ЗДЕСЬ, А НЕ В ЗАДАЧАХ СТАРТА, где страж стоял прежде. Снимок нужен
	// use-case'ам создания и правки роли, реконсайлеру и адаптеру выдач — то
	// есть до `buildServices`. Порядок, ради которого страж заводился, при этом
	// СОХРАНЁН: пересчёт проекции «роль → тип × глагол» идёт задачей ниже, то
	// есть по-прежнему ПОСЛЕ стража, и расхождение не проявляется отказом
	// пересчёта.
	//
	// Отказ ФАТАЛЕН и приходит РАНЬШЕ, чем прежде: расхождение не рассасывается
	// повторами, а снаружи выглядит как «прав не выдали». Пустой каталог — это
	// «условие не создано» (миграции не применены), и он тоже обязан назваться
	// прямо, а не отвергать все правила арендатора разом.
	// ДОСТАВКА МАНИФЕСТОВ — ПЕРЕД стражем паритета (задача kacho#1875).
	//
	// Манифест и есть та опорная сторона, на которую страж переезжает (kacho#1861).
	// Сорванная доставка обязана назваться своим именем РАНЬШЕ, чем о
	// расхождении заговорит страж: иначе оператор прочтёт отказ доставки как
	// расхождение каталога и пойдёт чинить не то.
	// Full mode использует те же immutable входы раннего read-only preflight.
	var deliveredManifests []*manifest.Manifest
	var deliveredDocuments []manifest.DeliveredDocument
	if fullStartup != nil {
		deliveredManifests = fullStartup.manifests
		deliveredDocuments = fullStartup.documents
	} else {
		var mErr error
		deliveredManifests, deliveredDocuments, mErr = loadDeliveredManifests(logger, cfg.Manifests)
		if mErr != nil {
			return startupFailureAt(mErr)
		}
	}

	// ОПОРА ПАРИТЕТА — сразу за чтением доставки и ДО первой записи (kacho#1861).
	//
	// Опора складывается из ДВУХ слагаемых: перечень, порождённый сборкой, и то,
	// что объявила доставка. Пока слагаемое было одно, живая строка, которой
	// образ не несёт, отвергалась при любом входе — то есть объявить свой модуль
	// данными было нельзя, и установка в чужом облаке требовала пересборки
	// образа. При этом соседняя половина того же старта — композиция модели
	// прав — новый тип уже принимает; две половины противоречили друг другу.
	//
	// Отказ ФАТАЛЕН и приходит РАНЬШЕ применения: он означает ровно одно —
	// доставка ПЕРЕОПРЕДЕЛЯЕТ форму строки, которую образ уже объявил. Мягкий
	// проход здесь отдал бы данным оператора власть переписывать имя типа, по
	// которому выдаются права.
	var catalogAnchor seed.Anchor
	if publication == nil {
		var anErr error
		catalogAnchor, anErr = modulecatalog.AnchorOfDelivery(deliveredManifests)
		if anErr != nil {
			return startupFailureAt(anErr)
		}
		// Расширение опоры называется поимённо в журнале старта.
		if added := catalogAnchor.AddedRows(); len(added) > 0 {
			logger.Info("доставка расширила опору паритета сверх образа",
				slog.Int("added", len(added)),
				slog.Any("rows", added))
		}
	}

	// МОДЕЛЬ ПРАВ — сразу за чтением доставки и ДО всего, что её читает
	// (задачи kacho#1969, kacho#2002).
	//
	// Место выбрано не «поближе к манифестам»: установка запрещена после первого
	// чтения модели, а читают её пути вердикта и разбора прав ниже. Значит
	// композиция обязана встать здесь — раньше первого читателя и позже
	// доставки, из которой она собирается. Другого окна между этими двумя
	// границами нет.
	//
	// Отказ ФАТАЛЕН на каждом звене: собранная модель, не прошедшая допуск, —
	// это данные оператора, расширяющие модель прав установки, и мягкий проход
	// здесь означал бы контроль, который не откажет ни разу.
	//
	// Отчёт композиции корень сохраняет: из него шаг «модель против каталога»
	// ниже узнаёт, какой модуль принёс в модель процесса тип вне канона
	// (kaname#865, Д10) — второй композиции для этого не заводится.
	var preparedModel preparedModel
	if fullStartup != nil {
		preparedModel = fullStartup.model
	} else {
		var cErr error
		preparedModel, cErr = prepareComposedModel(logger, deliveredManifests)
		if cErr != nil {
			return startupFailureAt(cErr)
		}
	}

	// Предварительная проверка поставки предшествует всем её записям.
	ownManifest, err := loadOwnManifest(logger)
	if err != nil {
		return startupFailureAt(err)
	}
	if err := moduleseed.Preflight(ownManifest, deliveredManifests); err != nil {
		return startupFailureAt(err)
	}
	if hasInstallationDelegations(deliveredManifests) {
		if err := validateInstallationInput(cfg.ModuleSeedInstaller); err != nil {
			return startupFailureAt(failInstallation(logger, "input", "tenantAccountId", "", "", 0, err))
		}
		if _, _, err := loadInstallationCredential(cfg.ModuleSeedInstaller.CredentialFile); err != nil {
			return startupFailureAt(failInstallation(logger, "input", "credentialFile", "", "", 0, err))
		}
	}
	installationCtx := ctx
	if publication != nil {
		installationCtx, err = authzsnapshot.WithContext(ctx, publication.snapshot)
		if err != nil {
			return startupFailureAt(err)
		}
	}
	signingKeystore, tokenSigner, err := buildTokenSigning(ctx, pool, cfg, logger)
	if err != nil {
		return startupFailureAt(fmt.Errorf("shared issuance preparation: %w", err))
	}
	presentedReader, err := preparePresentedReader(pool, cfg, signingKeystore, logger)
	if err != nil {
		return startupFailureAt(err)
	}
	var installationRelations authzguard.RelationChecker = authzcascade.WrapAdmitted(relverdict.NewPreparedAsker(pool, preparedModel.plans), personmarks.New(pool))
	if installationDependencies.decorateInstallationRelations != nil {
		installationRelations = installationDependencies.decorateInstallationRelations(installationRelations)
	}
	realInstallationReader := kanamepg.NewInstallationReader(pool)
	var installationReader installationReadSource = realInstallationReader
	if installationDependencies.decorateInstallationReader != nil {
		installationReader = installationDependencies.decorateInstallationReader(realInstallationReader)
	}
	installationPageSize := 256
	if installationDependencies.installationPageSize > 0 {
		installationPageSize = installationDependencies.installationPageSize
	}
	var installationAuthn *installationAuthentication
	if hasInstallationDelegations(deliveredManifests) {
		installationAuthn, err = prepareInstallationAuthentication(pool, cfg, tokenSigner, presentedReader, logger)
		if err != nil {
			return startupFailureAt(failInstallation(logger, "input", "credentialFile", "", "", 0, err))
		}
		// Только неизменяемые копии: наблюдение не может заменить удостоверения,
		// субъекта, издателя, проверяющего или любое решение о полномочиях.
		installationAuthn.observeCredential = installationDependencies.observeCredential
		installationAuthn.observeMaterial("")
		verified, err := installationAuthn.Authenticate(installationCtx)
		if err != nil {
			return startupFailureAt(failInstallation(logger, "authentication", "", "", "", 0, err))
		}
		if err := requireInitialFullInstallationCreator(verified, fullStartup, installationAuthn.credential); err != nil {
			return startupFailureAt(failInstallation(logger, "authentication", "", "", "", 0, err))
		}
		if err := authzguard.RequireClusterAdmin(verified, installationRelations); err != nil {
			return startupFailureAt(failInstallation(logger, "preflight-authority", "moduleSeedInstaller.credentialFile", "", "", 0, err))
		}
		if installationTarget(cfg.ModuleSeedInstaller) != "" {
			if _, _, err := installationReader.InstallationAccounts(installationCtx, installationTarget(cfg.ModuleSeedInstaller), installationPageSize); err != nil {
				return startupFailureAt(failInstallation(logger, "input", "tenantAccountId", "", "", 0, shared.MapRepoErrAt(installationCtx, err)))
			}
		}
	}
	if err := authzmodel.Install(preparedModel.text); err != nil {
		return startupFailureAt(err)
	}
	composedReport := preparedModel.report

	// ПРИМЕНЕНИЕ ДОСТАВЛЕННОГО — между чтением доставки и стражем паритета
	// (задача kacho#1034).
	//
	// Применитель — ЕДИНСТВЕННЫЙ писатель строк каталога в прод-коде; до этой
	// провязки его не звал никто, и каталог наполнял посев миграции, то есть
	// объявленное манифестом состояние доезжало до базы только пересборкой
	// образа. Довод о месте, порядке и о том, почему отказ фатален, —
	// `docs/engineering/architecture/module-catalog-applier-runs-at-boot.md`;
	// порядок держит гейт `module_catalog_apply_wiring_test.go`, а не этот
	// комментарий.
	//
	// Страж НИЖЕ судит то, что применитель ТОЛЬКО ЧТО записал: ConfigMap с
	// манифестами — данные оператора, а не релиза, и в одиночку он не вправе
	// расширить каталог за пределы того, что знает образ.
	var appliedManifests []*manifest.Manifest
	var catalogCensus seed.CatalogParityCensus
	catalogRepo := kanamepg.NewCatalogRepo(pool)
	var catalogInput catalog.RowSource = catalogRepo
	if publication == nil {
		catalogApplier := modulecatalog.NewApplier(kanamepg.NewCatalogWriteRepo(pool))
		// Наблюдатель — ОТДЕЛЬНЫМ оператором, а не цепочкой к конструктору: гейт
		// провязки (`module_catalog_apply_wiring_test.go`) опознаёт связывание по
		// вызову конструктора в правой части, и цепочка увела бы применителя
		// из-под его наблюдения — молча.
		catalogApplier = catalogApplier.WithObserver(metricsReg.NewModuleCatalogRecorder())
		catalogApplier = catalogApplier.WithDeliveryContract(cfg.Manifests.Contract)
		// Применённые ПОЛНОСТЬЮ — ровно они едут применителям ролей и посева ниже
		// (kaname#865, Д3): модуль, пропущенный как младшая редакция либо
		// отвергнутый конфликтом содержимого, не получает и их. Опора паритета выше
		// и страж ниже судят доставку целиком, как прежде.
		var notAppliedManifests []modulecatalog.RevisionSkip
		var aErr error
		if fullStartup != nil && fullStartup.initialDelivery != nil {
			if err := confirmInitialFullInstallationEditions(ctx, catalogRepo, deliveredManifests); err != nil {
				return startupFailureAt(fmt.Errorf("confirm initial FULL installation editions: %w", err))
			}
			appliedManifests = deliveredManifests
		} else {
			appliedManifests, notAppliedManifests, aErr = applyDeliveredManifests(ctx, logger, catalogApplier, deliveredManifests)
			if aErr != nil {
				return startupFailureAt(aErr)
			}
		}

		// МОДЕЛЬ ПРОТИВ КАТАЛОГА — сразу за применителем каталога и ДО стража
		// паритета, ролей и посева (kaname#865, Д10). Модель процесса выше собрана
		// из всей доставки; модуль, документ которого каталог пропустил либо
		// отверг и который принёс в модель тип вне канона, останавливает пуск:
		// модель доступа не собирается из документа, который каталог отверг. Довод
		// — шапка `model_catalog_agreement.go`; порядок и доводы держит гейт
		// `model_catalog_agreement_wiring_test.go`.
		if mcErr := assertModelAgreesWithCatalog(logger, notAppliedManifests, composedReport); mcErr != nil {
			return startupFailureAt(mcErr)
		}

		var catErr error
		catalogCensus, catErr = seed.AssertCatalogParity(ctx, catalogRepo, catalogAnchor)
		// Перепись печатается ВСЕГДА, независимо от исхода: без неё «ноль
		// расхождений» неотличимо от «ноль прочитанного».
		logger.Info("перепись каталога модуля",
			slog.Int("anchor_modules", catalogCensus.AnchorModules),
			slog.Int("anchor_resources", catalogCensus.AnchorResources),
			slog.Int("anchor_verbs", catalogCensus.AnchorVerbs),
			slog.Int("row_modules", catalogCensus.RowModules),
			slog.Int("row_resources", catalogCensus.RowResources),
			slog.Int("row_verbs", catalogCensus.RowVerbs),
			slog.Int("retired_modules", catalogCensus.RetiredModules),
			slog.Int("retired_resources", catalogCensus.RetiredResources),
			slog.Int("retired_verbs", catalogCensus.RetiredVerbs),
			slog.Int("missing", len(catalogCensus.MissingRows)),
			slog.Int("withdrawn", len(catalogCensus.WithdrawnRows)),
			slog.Int("extra", len(catalogCensus.ExtraRows)),
			slog.Int("anchor_added_by_delivery", len(catalogCensus.AnchorAdded)))
		// Снятое называется ПОИМЁННО, а не одним счётчиком. Счётчик отвечает на
		// вопрос «сколько», а оператору, читающему журнал старта, нужен другой:
		// ЧТО именно перестало выдаваться. Снятие проходит молча по построению —
		// оно и заведено затем, чтобы не ронять пуск, — поэтому единственное место,
		// где его видно, это здесь.
		if len(catalogCensus.WithdrawnRows) > 0 {
			logger.Info("строки каталога сняты решением — старт продолжается",
				slog.Any("rows", catalogCensus.WithdrawnRows))
		}
		if catErr != nil {
			return startupFailureAt(fmt.Errorf("каталог модуля: %w", catErr))
		}
	} else {
		// Published startup has already selected the configured payload against
		// this active catalog. Delegated installation receives the same manifests.
		appliedManifests = fullStartup.manifests
		catalogCensus.Live = publication.halves.Live
		catalogCensus.Retired = publication.halves.Retired
		catalogInput = publication.rows
		logger.Info("каталог модуля загружен из подтверждённой публикации", slog.Int64("revision", publication.snapshot.Revision))
	}
	// Снимок наполняется ТЕМИ ЖЕ строками, которые прочитал страж, — своего
	// чтения не заводит. ОБЕИМИ половинами: снятые строки страж читает и так, и
	// до этой правки они здесь выбрасывались — отчего свежезапущенный процесс
	// отвечал арендатору пустым перечнем снятого до первого обновления
	// (kacho#1814). Пара берётся одним методом переписи, чтобы её нельзя было
	// разлучить по дороге.
	catalogSnapshot, csErr := catalog.NewSnapshot(catalogCensus.Halves(), catalogInput,
		logger.With(slog.String("component", "catalog_snapshot")),
		metricsReg.NewCatalogSnapshotRecorder())
	if csErr != nil {
		return startupFailureAt(fmt.Errorf("снимок каталога модуля: %w", csErr))
	}

	// Каталог прав — ОДНО чтение на процесс, и оно здесь, потому что первым его
	// спрашивает производитель правил роли (ниже). Прежде реестр загружался
	// перед порогом acr; все его читатели берут ЭТО связывание. Второй
	// загрузки не заводится: она разошлась бы с первой молча.
	//
	// Число читателей здесь НЕ называется: оно живёт в шапке самого зеркала
	// под машинным маркером и сверяется гейтом с разбором дерева. Здесь
	// стояло «три читателя» — второе место об одном числе, и оно состарилось
	// молча на четвёртом.
	permRegistry, err := seed.LoadPermissionRegistry(ctx, logger)
	if err != nil {
		return startupFailureAt(fmt.Errorf("load permission catalog: %w", err))
	}
	var stagedCredentialBundle *granteffect.Bundle
	if cfg.AuthorityProtocol.Participant() && fullStartup == nil {
		stagedCredentialBundle, err = loadGroupParticipationBundle(ctx, cfg.AuthorityProtocol, kanameRepo, preparedModel)
		if err != nil {
			return startupFailureAt(err)
		}
	}

	// ПРИМЕНЕНИЕ РОЛЕЙ ДОСТАВЛЕННОГО — ПОСЛЕ стража паритета каталога
	// (задача kacho#2010).
	//
	// Применитель ролей — единственный писатель строк `kaname.roles` в
	// прод-коде помимо миграции; до этой провязки его не звал никто, и
	// объявленная манифестом роль доезжала до базы только пересборкой образа.
	// Довод о месте, порядке и о том, почему отказ фатален, — шапка
	// `module_roles_apply.go`; порядок держит гейт
	// `module_roles_apply_wiring_test.go`, а не этот комментарий.
	//
	// Каталожный факт берётся из ТЕХ ЖЕ живых строк, которые прочитал страж:
	// третьего чтения каталога на старте не заводится.
	if publication == nil {
		rolesRights, rightsActions, rightsUnattributed, rrErr := buildModuleRoleRights(
			catalogCensus.Live, permRegistry)
		logger.Info("производитель правил роли модуля",
			slog.Int("catalog_actions", rightsActions),
			slog.Int("unattributed_entries", rightsUnattributed))
		if rrErr != nil {
			return startupFailureAt(fmt.Errorf("роли модуля: %w", rrErr))
		}
		rolesTx := moduleroles.NewRepoTxRunner(kanameRepo)
		if cfg.AuthorityProtocol.Participant() {
			roleBundle := stagedCredentialBundle
			if fullStartup != nil {
				roleBundle = fullStartup.bundle
			}
			rolesTx = withModuleSeedRoleProjection(rolesTx, roleBundle, ownManifest, appliedManifests)
		}
		rolesApplier := moduleroles.NewApplier(rolesTx, rolesRights)
		if raErr := applyDeliveredModuleRoles(ctx, logger, rolesApplier, appliedManifests); raErr != nil {
			return startupFailureAt(raErr)
		}
		// Роли СВОЕГО манифеста службы (kaname#1003) — тем же применителем, после
		// доставленных: новая роль модуля iam заводится объявлением манифеста образа,
		// а не миграцией. Довод — шапка `applyImageModuleRoles`. Свой манифест читается
		// здесь и тот же связанный идентификатор уходит ниже применителю посева.
		if riErr := applyImageModuleRoles(ctx, logger, rolesApplier, ownManifest); riErr != nil {
			return startupFailureAt(riErr)
		}

	}

	// После применения ролей посев получает свой документ и только выбранную
	// часть доставки. Зарегистрированный участник использует подписанный вход.
	var installationDelegationWriter kanamerepo.GrantDelegationWriterFactory
	if cfg.AuthorityProtocol.Participant() {
		if hasInstallationDelegations(appliedManifests) {
			primary, bundle := kanameRepo, stagedCredentialBundle
			if fullStartup != nil {
				primary, bundle = fullStartup.primary, fullStartup.bundle
			}
			installationDelegationWriter, err = kanamepg.NewGrantDelegationParticipant(installationCtx, primary, bundle)
			if err != nil {
				return startupFailureAt(fmt.Errorf("installation delegation authority: %w", err))
			}
		}
		seedExecutor, err := prepareSignedModuleSeedExecutor(installationCtx, kanameRepo, rolePool, fullStartup, stagedCredentialBundle)
		if err != nil {
			return startupFailureAt(err)
		}
		if seErr := applySignedModuleSeed(installationCtx, logger, seedExecutor, ownManifest, appliedManifests, deliveredDocuments); seErr != nil {
			return startupFailureAt(seErr)
		}
	} else {
		seedApplier := moduleseed.NewApplier(kanamepg.NewModuleSeedWriteRepo(pool))
		if seErr := applyModuleSeed(ctx, logger, seedApplier, ownManifest, appliedManifests); seErr != nil {
			return startupFailureAt(seErr)
		}
	}

	enrolledBindingMetadata, err := prepareEnrolledBindingMetadata(ctx, kanameRepo, rolePool, fullStartup, preparedModel)
	if err != nil {
		return startupFailureAt(err)
	}

	// Подключаем Prometheus-Recorder и логгер к default-registry LRO-worker'а и
	// поднимаем его dispatcher ДО приема трафика. Без этого default-registry держит
	// NopRecorder (live terminal-write/inflight метрики мертвы), а operations.Ready()
	// остается false до первого Run, поэтому readiness не отражает worker.
	// ConfigureDefault обязан предшествовать Start.
	lroRec := metricsReg.NewLRORecorder()
	// AccessBinding.Create направляет вызов через этот реестр по умолчанию. Operation.done означает,
	// что привязка надёжно закоммичена; доступ к её объектам материализуется
	// с конечной согласованностью (синхронное согласование после коммита, событие того же коммита
	// и страховочный периодический обход) и не обусловлен op.done.
	if err := operations.ConfigureDefault(
		operations.WithRecorder(lroRec),
		operations.WithLogger(logger),
	); err != nil {
		return startupFailureAt(fmt.Errorf("configure LRO default-registry: %w", err))
	}
	operations.Start()
	var installationRepo kanamerepo.Repository = kanamepg.New(pool, nil)
	if fullStartup != nil {
		installationRepo = fullStartup.primary
	}
	if before := installationDependencies.beforeInstallationDelegationWriter; before != nil {
		if installationDelegationWriter == nil {
			return startupFailureAt(fmt.Errorf("installation writer observer requires a protected delegation writer"))
		}
		installationDelegationWriter = installationDelegationWriterObserver{factory: installationDelegationWriter, before: before}
	}
	if err := applyInstallationDelegations(installationCtx, logger, installationAuthn, installationRepo, installationReader,
		opsRepo, catalogSnapshot, installationRelations, preparedModel.plans, installationTarget(cfg.ModuleSeedInstaller),
		installationPageSize, appliedManifests, installationDelegationWriter, installationDependencies.afterCompletedInstallationPair); err != nil {
		return startupFailureAt(err)
	}

	// Orphan-reconciler backstop: разрешает осиротевшие done=false операции умершего
	// процесса (kill-9 / истекший terminal-write budget) в терминал по
	// committed-реальности ресурса. Boot-sweep + периодический фон; non-fatal.

	// Целый handoff после реального catalog/seed, до фоновых LRO и API.
	// Stage/activation принадлежат отдельному privileged command и здесь не запускаются.
	var membershipParticipant *kanamepg.GroupMembershipParticipant
	var admissionParticipant *kanamepg.HumanAdmissionParticipant
	var inviteDecisions *kanamepg.InviteDecisions
	var clusterAdminParticipant *kanamepg.ClusterAdminParticipant
	var resourceParticipant *kanamepg.ResourceObjectParticipant
	var resourceBundle *granteffect.Bundle
	var resourceObjectParticipant *reconcile.Reconciler
	var groupObjectParticipant *reconcile.Reconciler
	var bindingStageParticipant reconcile.StagedBindingReconciler
	var gen1BindingStage *kanamepg.BindingStageParticipant
	var stagedMetadataWriters *kanamepg.MetadataMutationWriters
	var stagedUserMetadata kanamerepo.UserAccessLabelsWriter
	var stagedGroupCreation kanamerepo.GroupCreationWriter
	var stagedAccountCreation kanamerepo.AccountCreationCommand
	var stagedServiceAccountCreation serviceaccountapp.ServiceAccountCreateCommand
	var gen1ServiceAccountState kanamerepo.ServiceAccountStateWriterFactory
	if cfg.AuthorityProtocol.Participant() && fullStartup == nil {
		bundle := stagedCredentialBundle
		var loadErr error
		stagedGroupCreation, loadErr = kanamepg.NewStagedGroupCreation(ctx, kanameRepo, kanamepg.New(rolePool, nil), bundle)
		if loadErr != nil {
			return startupFailureAt(fmt.Errorf("group creation authority participant: %w", loadErr))
		}
		stagedAccountCreation, loadErr = kanamepg.NewStagedAccountCreation(ctx, kanameRepo, kanamepg.New(rolePool, nil), bundle)
		if loadErr != nil {
			return startupFailureAt(fmt.Errorf("account creation authority participant: %w", loadErr))
		}
		command, loadErr := kanamepg.NewStagedServiceAccountCreation(ctx, kanameRepo, kanamepg.New(rolePool, nil), bundle)
		if loadErr != nil {
			return startupFailureAt(fmt.Errorf("service account creation authority participant: %w", loadErr))
		}
		if command != nil {
			stagedServiceAccountCreation = command
		}
		// Тот же installed handoff: boot model и actual catalog уже сверены
		// LoadAuthorityBundle. Staged не создаёт identity и не выбирает raw
		// writer при ошибке защищённой metadata-фабрики.
		stagedMetadataWriters, loadErr = kanamepg.NewStagedMetadataMutationWriters(ctx, kanameRepo, bundle)
		if loadErr != nil {
			return startupFailureAt(fmt.Errorf("metadata authority participant: %w", loadErr))
		}
		if stagedMetadataWriters == nil {
			return startupFailureAt(fmt.Errorf("metadata authority participant is absent"))
		}
		stagedUserMetadata, loadErr = kanamepg.NewStagedUserMetadataWriter(ctx, kanameRepo, kanamepg.New(rolePool, nil), bundle)
		if loadErr != nil {
			return startupFailureAt(fmt.Errorf("user metadata authority participant: %w", loadErr))
		}
		state, loadErr := stagedMetadataWriters.WithInstalledServiceAccountState(ctx)
		if loadErr != nil {
			return startupFailureAt(fmt.Errorf("service account state authority participant: %w", loadErr))
		}
		gen1ServiceAccountState = state
		clusterAdminParticipant, loadErr = kanamepg.NewClusterAdminParticipant(ctx, kanameRepo, bundle)
		if loadErr != nil {
			return startupFailureAt(loadErr)
		}
		admissionParticipant, loadErr = kanamepg.NewHumanAdmissionParticipant(ctx, kanameRepo, bundle)
		if loadErr == nil {
			admissionParticipant, loadErr = admissionParticipant.WithPersonalBootstrapExecutor(ctx, kanamepg.New(rolePool, nil))
		}
		if loadErr != nil {
			return startupFailureAt(loadErr)
		}
		inviteDecisions, loadErr = kanamepg.NewInviteDecisionRunner(ctx, kanameRepo, bundle)
		if loadErr == nil {
			inviteDecisions, loadErr = inviteDecisions.WithInviteServiceOriginIssuer(ctx, kanamepg.New(rolePool, nil))
		}
		if loadErr != nil {
			return startupFailureAt(fmt.Errorf("invite authority participant: %w", loadErr))
		}
		resourceParticipant, loadErr = kanamepg.NewResourceObjectParticipant(ctx, kanameRepo, bundle)
		if loadErr != nil {
			return startupFailureAt(loadErr)
		}
		resourceBundle = bundle
		resourceObjectParticipant, loadErr = resourceParticipant.NewObjectReconciler(logger)
		if loadErr != nil {
			return startupFailureAt(loadErr)
		}
		membershipParticipant, loadErr = kanamepg.NewGroupMembershipParticipant(ctx, kanameRepo, bundle)
		if loadErr != nil {
			return startupFailureAt(loadErr)
		}
		gen1BindingStage, loadErr = membershipParticipant.NewBindingStageParticipant(ctx, logger)
		if loadErr != nil {
			return startupFailureAt(loadErr)
		}
		bindingStageParticipant = gen1BindingStage
		groupObjectParticipant, loadErr = membershipParticipant.NewGroupObjectReconciler(logger)
		if loadErr != nil {
			return startupFailureAt(loadErr)
		}
	}
	// Надёжная страховка одноразовых секретов, помещённых в ответы ЗАВЕРШЁННЫХ операций.
	// Восстановление LRO не покрывает их: его захват требует done=false, а
	// эти строки к моменту помещения секрета уже имеют done=true.
	if err := startSecretBackstop(ctx, pool, cfg, logger); err != nil {
		return startupFailureAt(fmt.Errorf("secret backstop: %w", err))
	}

	// Снятие истёкших удостоверений (задача kacho#1264). Провязка ОБЯЗАТЕЛЬНА и
	// стоит рядом с уборщиком секретов: уборщик без вызывающего — механизм,
	// который выглядит существующим и не делает ничего, а таких в этом сервисе
	// уже два.
	startExpiredCredentialReclaim(ctx, pool, cfg, metricsReg, logger)

	// Своя чеканка токенов (задача kacho#897): ключница, подписывающий ключ и
	// подписант. Собирается ДО поверхностей, потому что от неё зависят обе —
	// выдача докер-токена и публикация нашей записи набора.
	startSigningKeyMaintenance(ctx, signingKeystore, logger)

	// ЛИЧНОСТИ МОДУЛЕЙ (kaname#984) — ОДИН перечень на все пути признания
	// вызывающего, прочитанный ОДИН раз и ДО сборки служб (kaname#987): обе
	// политики вызывающего, пол системного читателя, посредник записи отношений,
	// допуск пира у службы решений, обработчик внутреннего Check, полоса входа и
	// поверхность выдачи получают ЭТОТ объект. Второго чтения нет: у нулевого
	// перечня разная семантика у потребителей — политике это отказ, обработчику
	// Check «сужать некого», — и чтение, глотающее ошибку, развело бы их молча.
	// Модулем признаётся только объявленная пара, и признанная личность зовёт
	// только методы своего профиля.
	//
	// Центры, к которым привязаны личности (kaname#988), читаются ЗДЕСЬ, при
	// подъёме: нечитаемый файл центра — отказ старта, а не перечень, молча
	// признающий меньше, чем объявила установка.
	moduleRoster, err := cfg.AuthN.LoadModuleRoster()
	if err != nil {
		return startupFailureAt(fmt.Errorf("module identities: %w", err))
	}
	opsRepo = opsRepo.WithRevocationAuthority(moduleRoster, cfg.AuthN.TrustDomain())
	defer startLROReconciler(ctx, opsRepo, lroRec, logger)()

	// Явный план установки применяется атомарно до открытия обоих
	// слушателей регистрации. Ранее отозванные назначения остаются окончательно закрытыми.
	if err := cfg.ValidateRegistrationAccountWriters(); err != nil {
		return startupFailureAt(err)
	}
	if cfg.RegistrationAccountWriters != nil {
		plan := seed.RegistrationWriterPlan{Assignments: cfg.RegistrationAccountWriters.Assignments, Disabled: cfg.RegistrationAccountWriters.Disabled, RetireClusterWriter: cfg.RegistrationAccountWriters.RetireClusterWriter}
		if err := seed.ApplyRegistrationAccountWriters(ctx, kanamepg.NewRegistrationAccountWriterStore(pool), moduleRoster, plan); err != nil {
			return startupFailureAt(fmt.Errorf("registration-account-writers: %w", err))
		}
	}

	listSubjectsAliases := buildListSubjectsAliases(permRegistry.All())
	svcs := buildServices(pool, slavePool, opsRepo, kanameRepo, kanameRepo, catalogSnapshot, listSubjectsAliases,
		// Тот же экземпляр читателя, что прочитал строки для стража паритета
		// и для снимка: третьего чтения каталога на старте не заводится.
		catalogRepo,
		metricsReg, cfg, moduleRoster, tokenSigner, logger, preparedModel.plans)
	if enrolledBindingMetadata != nil {
		svcs.accessBindingHandler.WithEnrolledBindingMetadata(enrolledBindingMetadata)
	} else if cfg.AuthorityProtocol.Participant() && fullStartup == nil {
		svcs.accessBindingHandler.WithEnrolledBindingMetadata(nil)
	}
	if err := wireGen1BindingCreation(ctx, svcs.accessBindingHandler, enrolledBindingMetadata); err != nil {
		return startupFailureAt(err)
	}
	if err := wireGen1GroupMetadata(ctx, svcs.groupHandler, kanameRepo, enrolledBindingMetadata, fullStartup); err != nil {
		return startupFailureAt(err)
	}
	if err := wireGen1RoleMutations(ctx, svcs.roleHandler, kanameRepo, enrolledBindingMetadata, fullStartup); err != nil {
		return startupFailureAt(err)
	}
	if publication != nil && presentedReader != nil {
		const manifestMaxBytes = 2 * 1024 * 1024
		checker := authzcascade.WrapAdmitted(relverdict.NewAsker(pool), personmarks.New(pool))
		uc, ucErr := moduleapp.NewPublicationUseCase(publication.store, publication.writers, checker, opsRepo, manifestMaxBytes, logger)
		if ucErr != nil {
			return startupFailureAt(ucErr)
		}
		svcs.catalogPublicationHandler = moduleapp.NewPublicationHandler(uc)
	}
	if fullStartup == nil {
		// Enable восстанавливает доступ и требует подписанный writer.
		svcs.serviceAccountEnable.WithServiceAccountStateWriter(gen1ServiceAccountState)
	}
	if gen1ServiceAccountState != nil {
		svcs.serviceAccountDisable.WithServiceAccountStateWriter(gen1ServiceAccountState)
	}
	if cfg.AuthorityProtocol.Participant() && fullStartup == nil {
		bindingDecisions, bindingErr := kanamepg.NewGrantPolicyWriters(ctx, kanameRepo, stagedCredentialBundle)
		if bindingErr != nil {
			return startupFailureAt(fmt.Errorf("binding create authority participant: %w", bindingErr))
		}
		svcs.accessBindingHandler.WithBindingCreateDecisions(bindingDecisions)
		if err := svcs.wireGen1ProjectCreation(kanameRepo, rolePool, stagedCredentialBundle); err != nil {
			return startupFailureAt(err)
		}
		if svcs.accountMetadataUpdate == nil || svcs.projectMetadataUpdate == nil || svcs.serviceAccountMetadataUpdate == nil {
			return startupFailureAt(fmt.Errorf("metadata authority participant public handlers are absent"))
		}
		if svcs.serviceAccountCreate == nil {
			return startupFailureAt(fmt.Errorf("service account creation authority participant public handler is absent"))
		}
		if svcs.serviceAccountDelete == nil {
			return startupFailureAt(fmt.Errorf("service account deletion authority participant public handler is absent"))
		}
		if svcs.accountCreate == nil {
			return startupFailureAt(fmt.Errorf("account creation authority participant public handler is absent"))
		}
		svcs.accountCreate.WithAccountCreationCommand(stagedAccountCreation)
		svcs.serviceAccountCreate.WithServiceAccountCreateCommand(stagedServiceAccountCreation)
		svcs.serviceAccountDelete.WithServiceAccountDeleteWriter(bindingDecisions)
		// Это те же UC, что получили публичные handlers в buildServices.
		// Ordinary repository, маски и operation lifecycle остаются прежними.
		metadataPorts, metadataErr := stagedMetadataWriters.WithInstalledAccessLabels(ctx)
		if metadataErr != nil {
			return startupFailureAt(fmt.Errorf("metadata access label installation: %w", metadataErr))
		}
		svcs.accountMetadataUpdate.WithAccountMetadataWriter(metadataPorts)
		svcs.projectMetadataUpdate.WithProjectMetadataWriter(metadataPorts)
		svcs.serviceAccountMetadataUpdate.WithServiceAccountMetadataWriter(metadataPorts)
		if err := svcs.wireGen1ResourceRegistration(ctx, kanameRepo, resourceBundle, resourceParticipant, pool, rolePool); err != nil {
			return startupFailureAt(err)
		}
		resourceObjectParticipant.WithSizeRecorder(svcs.bindingSizeRecorder)
		if err := svcs.bindingReconciler.WithObjectReconciler(resourceObjectParticipant); err != nil {
			return startupFailureAt(err)
		}
		svcs.internalClusterHandler.WithAdminTxBeginner(clusterAdminParticipant)
		svcs.userHandler.WithIdentityLifecycleWriter(admissionParticipant).WithUserAccessLabelsWriter(stagedUserMetadata)
		svcs.wireGen1UserUnblock(kanameRepo, opsRepo, rolePool, stagedCredentialBundle)
		// TTL, ограничение писем и post-commit callbacks заданы при его сборке.
		svcs.userInvite.WithInviteDecisions(inviteDecisions)
		svcs.groupHandler.WithMembershipWriter(membershipParticipant).WithLifecycleWriter(membershipParticipant).WithGroupCreationWriter(stagedGroupCreation)
		if err := svcs.wireGen1BindingLifecycle(gen1BindingStage); err != nil {
			return startupFailureAt(err)
		}
		if err := svcs.bindingReconciler.WithGroupObjectReconciler(groupObjectParticipant); err != nil {
			return startupFailureAt(err)
		}
	}
	var metadataWriters resourceMetadataUpdateInstaller
	if stagedMetadataWriters != nil {
		metadataWriters = stagedMetadataWriters
	}
	if fullStartup != nil {
		var roleDependencies []*kanamepg.RolePolicyWriters
		if roleWriters != nil {
			roleDependencies = append(roleDependencies, roleWriters)
		}
		participants, composeErr := wireFullStartupServices(ctx, fullStartup, kanameRepo, svcs, pool, roleDependencies...)
		if composeErr != nil {
			return startupFailureAt(fmt.Errorf("authority-protocol full public composition: %w", composeErr))
		}
		// Публичные службы уже провязаны сборщиком; сохраняем тех же участников
		// для полосы входа и фонового согласования.
		admissionParticipant = participants.admission
		resourceObjectParticipant = participants.objects
		groupObjectParticipant, bindingStageParticipant = participants.groups, participants.bindings
		if publication != nil {
			metadataWriters = publication.writers
		} else if participants.metadata != nil {
			metadataWriters = participants.metadata
		}
	}
	if cfg.AuthorityProtocol.Participant() {
		if err := svcs.wireAccountSuspension(ctx, kanameRepo, opsRepo, fullStartup, stagedCredentialBundle); err != nil {
			return startupFailureAt(fmt.Errorf("account suspension authority: %w", err))
		}
	}
	if err := svcs.wireSAKeyIssueAdmission(ctx, kanameRepo, fullStartup, roleWriters, rolePool, stagedCredentialBundle); err != nil {
		return startupFailureAt(fmt.Errorf("SA key issue admission: %w", err))
	}
	if err := svcs.wireUserTokenIssueAdmission(ctx, kanameRepo, fullStartup, roleWriters, rolePool, stagedCredentialBundle); err != nil {
		return startupFailureAt(fmt.Errorf("user token issue admission: %w", err))
	}
	if err := svcs.wireResourceMetadataUpdate(ctx, permRegistry, metadataWriters, opsRepo); err != nil {
		logger.Warn("обновление меток внешних ресурсов недоступно", slog.Any("error", err))
	}

	// Полоса входа паролем, регистрация и наша сессия (Ф3 kacho#1269, Ф4
	// kacho#1270) — строится на каждом старте (kaname#363): отказ сборки есть
	// отказ старта с именем ручки. Регистрация и активация приглашения
	// сохраняют задание сверки владельца в транзакции запроса. Исполнители
	// очереди на всех репликах используют общий измеритель размера привязки.
	var publishedWriters []*publishedWriterGenerations
	if publication != nil {
		publishedWriters = append(publishedWriters, publication.writers)
	}
	lane, err := buildLoginLane(ctx, cfg, moduleRoster, pool, kanameRepo, admissionParticipant, metricsReg, logger, publishedWriters...)
	if err != nil {
		return startupFailureAt(err)
	}

	// Фоновая уборка таблиц, чей рост задаёт внешний (задача kacho#1292). Три
	// предмета обслуживает ОДНА петля: три расписания об одном предмете
	// разошлись бы молча. Здесь — только СБОРКА: запуск стоит после последнего
	// отказа старта (`startRetentionSweeps`, #253).
	retentionSweeper, err := buildRetentionSweeper(pool, cfg, metricsReg, lane.retentionReapers(), logger)
	if err != nil {
		return startupFailureAt(err)
	}
	// `InternalHumanSessionService.Resolve` — внутренний слушатель, исполнитель
	// от полосы (Ф3-45).
	svcs.humanSessionHandler = lane.resolveHandler()
	svcs.wireResetSecondFactor(kanameRepo, opsRepo, fullStartup, roleWriters, rolePool, stagedCredentialBundle)
	if fullStartup != nil {
		svcs.wireFullUserUnblock(kanameRepo, opsRepo, fullStartup, roleWriters)
	}
	// `UserService/ResetAccessKeys` (kaname#638) — теми же хранилищами, что
	// полоса: ключи и их испытания, отсечка личности.
	if reset := lane.resetAccessKeysUseCase(kanameRepo, opsRepo); reset != nil {
		svcs.userHandler.WithResetAccessKeys(reset)
	}
	// `AccessKeyService` (Ф7, kacho#1273) — шесть глаголов ключа доступа теми
	// же хранилищами, что полоса.
	svcs.accessKeyHandler, err = lane.accessKeyHandler(cfg, opsRepo, metricsReg, logger)
	if err != nil {
		return startupFailureAt(err)
	}
	if err := svcs.wireAccessKeyRegistration(ctx, kanameRepo, fullStartup, roleWriters, rolePool, stagedCredentialBundle); err != nil {
		return startupFailureAt(fmt.Errorf("access key registration admission: %w", err))
	}
	if cfg.Logger.BindingTiming {
		svcs.accessBindingHandler.EnableBindingTiming()
		svcs.bindingReconciler.EnableBindingMaterializationTiming(logger)
	}

	// Серверы gRPC. Перехватчик PrincipalExtract читает
	// заголовки метаданных x-kacho-principal-*, которые перехватчик личности api-gateway
	// передаёт после проверки JWT, и кладёт в контекст через operations.WithPrincipal.
	// Сценарии вызывают operations.NewFromContext(ctx, ...) → настоящий субъект
	// попадает в operations.principal_*.
	productionMode := cfg.AuthN.Mode.IsProduction()
	// SEC-H (corelib SEC-B): серверные удостоверения mTLS включаются отдельно для каждого слушателя.
	// enable=false (по умолчанию) → без защиты (обратная совместимость dev, сценарий
	// SEC-H-01); enable=true → RequireAndVerifyClientCert (серверный сертификат +
	// клиентский центр сертификации); закрытый отказ при отсутствующем или неверном наборе сертификатов (без молчаливого
	// ослабления защиты, сценарий SEC-H-02). Публичный и внутренний слушатели —
	// две независимые грани. Загружается отдельным загрузчиком envconfig
	// из KANAME_{PUBLIC,INTERNAL}_SERVER_MTLS_* (как в vpc).
	mtlsCfg, err := config.LoadMTLS()
	if err != nil {
		return startupFailureAt(fmt.Errorf("load server mTLS config: %w", err))
	}
	publicServerCreds, err := mtlsCfg.PublicServerCreds()
	if err != nil {
		return startupFailureAt(fmt.Errorf("public listener mTLS creds: %w", err))
	}
	internalServerCreds, err := mtlsCfg.InternalServerCreds()
	if err != nil {
		return startupFailureAt(fmt.Errorf("internal listener mTLS creds: %w", err))
	}

	// Серверный TLS слушателя HTTP: слушатель Prometheus /metrics (:9095)
	// был НЕШИФРОВАННЫМ. TLS отдельно для каждой грани, по умолчанию выключен (как SEC-H grpcsrv.TLSServer):
	// enable=false → nil *tls.Config → net.Listener остаётся нешифрованным
	// (побайтово как прежде, стенд dev/newman прежний); enable=true →
	// clientAuthMode отдельной грани, объявленный полем TLS профиля поверхности
	// (server-tls-only = только шифрование, по умолчанию для грани метрик без
	// сертификата сборщика; mutual = RequireAndVerifyClientCert). mtlsCfg.Validate()
	// отклоняет запуск, если ЛЮБАЯ грань включена с неполным набором сертификатов для
	// своего режима или с неизвестным clientAuthMode.
	if verr := mtlsCfg.Validate(); verr != nil {
		return startupFailureAt(fmt.Errorf("listener mTLS config invalid: %w", verr))
	}
	metricsTLSConfig, err := mtlsCfg.MetricsServerTLSConfig()
	if err != nil {
		return startupFailureAt(fmt.Errorf("metrics listener mTLS config: %w", err))
	}
	// Серверный TLS слушателя jwks-proxy: ОДНОСТОРОННИЙ (по умолчанию server-tls-only,
	// registry-verifier предъявляет только доверие серверу, никогда клиентский сертификат; mutual
	// нарушил бы свойство неизменности проверяющего). По умолчанию выключен → nil →
	// слушатель остаётся нешифрованным (в dev байты прежние).
	jwksProxyTLSConfig, err := mtlsCfg.JWKSProxyServerTLSConfig()
	if err != nil {
		return startupFailureAt(fmt.Errorf("jwks-proxy listener mTLS config: %w", err))
	}
	// docker-token listener (:9096) server-TLS: ONE-WAY. По нему едет HTTP Basic,
	// чей пароль — приватный ключ ключа служебной учётки (сервер его не хранит,
	// срок жизни не ограничен), поэтому в боевом режиме нешифрованный транспорт здесь запрещён —
	// requireRegistryTokenTLS ниже.
	registryTokenTLSConfig, err := mtlsCfg.RegistryTokenServerTLSConfig()
	if err != nil {
		return startupFailureAt(fmt.Errorf("registry-token listener mTLS config: %w", err))
	}
	restTLSConfig, err := mtlsCfg.RESTServerTLSConfig()
	if err != nil {
		return startupFailureAt(fmt.Errorf("public REST front mTLS config: %w", err))
	}
	internalRESTTLSConfig, err := mtlsCfg.InternalRESTServerTLSConfig()
	if err != nil {
		return startupFailureAt(fmt.Errorf("internal REST front mTLS config: %w", err))
	}

	// ОБЪЯВЛЕНИЕ собственных REST-фронтов — единственное, и читают его двое:
	// самоотчёт о посадке ниже и профили поверхностей, по которым фронты
	// поднимаются. Порознь прочитанные, эти двое разошлись бы молча (см.
	// ownRESTFront).
	restFront := ownRESTFront{addr: cfg.APIServer.RESTListenAddress(), tls: restTLSConfig}
	internalRESTFront := ownRESTFront{
		addr: cfg.APIServer.InternalRESTListenAddress(),
		tls:  internalRESTTLSConfig,
	}

	if err := requireGRPCListenerMTLS(productionMode, mtlsCfg); err != nil {
		return startupFailureAt(err)
	}
	if err := requireRegistryTokenTLS(productionMode,
		cfg.APIServer.RegistryToken.ListenAddress(), mtlsCfg); err != nil {
		return startupFailureAt(err)
	}
	if err := requireIssuingListenerAsksForACertificate(cfg, mtlsCfg); err != nil {
		return startupFailureAt(err)
	}
	if err := requireLoginLaneTLS(productionMode, cfg, mtlsCfg); err != nil {
		return startupFailureAt(err)
	}
	// Транспорт остальных HTTP-рёбер. Их ручки задавал ЗОНТИЧНЫЙ чарт монорепо;
	// у отдельно поставленной службы его нет, а адреса всех трёх приходят
	// умолчанием процесса и потому непусты всегда — то есть без этого стража
	// профиль, о них умолчавший, поднимал три слушателя открытым текстом.
	if err := requireHTTPEdgeTLS(productionMode, iamHTTPEdges(
		cfg.APIServer.MetricsListenAddress(),
		cfg.APIServer.JWKSProxy.ListenAddress(),
		cfg.APIServer.RESTListenAddress(),
		cfg.APIServer.InternalRESTListenAddress(),
		mtlsCfg,
	)); err != nil {
		return startupFailureAt(err)
	}
	// Раздельность поверхностей есть свойство СОКЕТА: «внутреннее не
	// опубликовано наружу» проверяемо ровно тогда, когда оно недосягаемо.
	// Совпавшие адреса делают требование невыполнимым по построению и делают
	// это МОЛЧА — порт занимает тот слушатель, что успел подняться первым.
	if err := requireRESTUpstreamCredential(productionMode,
		cfg.APIServer.RESTListenAddress(),
		cfg.APIServer.InternalRESTListenAddress(),
		mtlsCfg,
	); err != nil {
		return startupFailureAt(err)
	}
	// Рубеж внутреннего фронта бывает только транспортным: своего он не заводит,
	// а к собственному слушателю идёт СВОИМ удостоверением — значит «кому позволено
	// дотянуться» решает рукопожатие и больше ничто (см. internalrestclientauth.go).
	if err := requireInternalRESTMutualClientAuth(productionMode,
		cfg.APIServer.InternalRESTListenAddress(), mtlsCfg,
	); err != nil {
		return startupFailureAt(err)
	}
	// А ЧЕМ фронт называется дальше — предмет отдельный, и решается он здесь.
	// Рукопожатие выше отвечает «кому позволено дотянуться»; пер-RPC политика
	// вызывающего спрашивает следующее: чей лист предъявлен её слушателю. Лист
	// этот — собственный лист службы, и читается он из того файла, который фронт
	// фактически предъявляет (см. ownfronthop.go).
	ownFrontSAN, err := ownFrontHopSAN(mtlsCfg, cfg.AuthN.TrustDomain())
	if err != nil {
		return startupFailureAt(err)
	}
	if err := moduleRoster.RequireForwarders(cfg.AuthN.TrustDomain(), cfg.AuthN.TrustedForwarders().SANs(), ownFrontSAN); err != nil {
		return startupFailureAt(err)
	}
	if err := requireOwnFrontHopIdentity(productionMode,
		cfg.APIServer.InternalRESTListenAddress(),
		cfg.APIServer.RESTListenAddress(),
		mtlsCfg, cfg.AuthN.TrustDomain(), ownFrontSAN,
	); err != nil {
		return startupFailureAt(err)
	}
	// Различимость адресов поверхностей судится НЕ ЗДЕСЬ, а там, где собран срез
	// подъёма: сверять надо ВСЕ поверхности, а адреса не-gRPC приходят профилем
	// поверхности, которого на этом шаге ещё нет. Прежде страж стоял здесь и
	// сверял четыре адреса из восьми (kacho#2639).

	// Самоотчёт о security-posture: ПОСЛЕ boot-guard'ов (cfg.Validate() в main,
	// mtlsCfg.Validate() и production-гейт обоих gRPC-листенеров выше — конфиг
	// уже ПРИНЯТ процессом) и ДО подъёма листенеров. authz_check — факт проводки
	// PDP-бэкенда (iam гейтит свои RPC внутренними floor'ами поверх relation-store,
	// а не чужим Check). Production-posture гейт обязан утверждать на этом
	// наблюдаемом факте, а не на хранимом конфиге (см. observability.BootPosture).
	// Половина ПОЛНОТЫ ПРОВЯЗКИ у полосности посадки личности (задача kacho#1125).
	// Стоит ЗДЕСЬ, а не в config.Validate(): настройка собранных объектов не
	// видит и выразить их отсутствие не может. Отказ — отдельный текст, и он
	// НЕ заменяется посадочной проверкой.
	//
	// Перепись печатается и на успешном старте: «ноль недостижимых записей»
	// обязано быть отличимо от «каталог не читали».
	laneWiring := observeLaneWiring(ctx, tokenSigner, lane.signInMethods(), lane, logger)
	logger.Info("identity posture lane wiring", laneWiringCensus(laneWiring)...)
	if err := config.ValidateLaneWiring(cfg, laneWiring); err != nil {
		return startupFailureAt(fmt.Errorf("identity posture lane: %w", err))
	}

	observability.LogBootPosture(logger,
		bootPosture(posture, cfg, mtlsCfg, svcs.ownGates.FormReachable(),
			restFront, internalRESTFront))

	// Политика ВЫЗЫВАЮЩЕГО для каждого RPC внутреннего слушателя (аудит C1/C3/H3/M1). IAM
	// здесь НЕ повторяет ReBAC конечного пользователя: api-gateway — единственный вход
	// проверки прав платформы, который проверяет JWT и ReBAC пользователя через
	// iam.Check. :9091 проверяет только, КОМУ МОЖНО ВЫЗЫВАТЬ каждый RPC:
	// - Минимум: каждый внутренний RPC требует проверенный сертификат модуля mTLS (в боевом режиме
	// закрытый отказ; в dev пропуск, как у RelationWriteGate).
	// - Только gateway: привилегированные административные RPC за шлюзом
	// (GatewayFrontedInternalRPCs) доступны ТОЛЬКО служебной учётной записи api-gateway;
	// прямой вызов другого модуля → DENY в боевом режиме (закрывает C1/C3:
	// скомпрометированный модуль плоскости данных не повышает права через :9091).
	// - Ограничение SAN: MintBootstrapToken (SANRestrictedInternalRPCs) допускает ТОЛЬКО
	// SPIFFE SAN клиентских сертификатов, перечисленные оператором в
	// authn.bootstrap-mint.allowed-client-sans; действует в КАЖДОМ режиме,
	// пустой список отказывает всем (у выпуска токена администратора кластера нет вызывающего по умолчанию;
	// через api-gateway он тоже недоступен, поскольку REST-маршрута
	// для него нет). Config.Validate дополнительно отказывает в запуске боевого процесса,
	// если выпуск включён с пустым списком.
	// Записи прокси FGA (Register/Unregister) НЕ входят в набор
	// только для gateway; их обработчик проверяет RelationWriteGate (fga_writer):
	// их вызывают служебные учётные записи модулей vpc/compute/nlb, а не шлюза.
	//
	// Хоп собственного REST-фронта объявляется ЗДЕСЬ и допускается ровно к полу:
	// круг края он не проходит никогда, потому что краем не является и о том,
	// кто за ним стоит, ничего не сообщает. Величина взята из сертификата,
	// который фронт предъявляет, — разойтись с проводом ей нечем.
	//
	// ЛИЧНОСТИ МОДУЛЕЙ (kaname#984) — перечень прочитан выше, до сборки служб,
	// и это тот же объект, что получили обработчики (см. `moduleRoster`).
	internalCallerPolicy := authzguard.NewCallerPolicy(productionMode, authzguard.GatewayFrontedInternalRPCs()).
		WithSANAllowlist(map[string][]string{
			authzguard.BootstrapMintFullMethod: cfg.AuthN.BootstrapMint.AllowedSANs(),
		}).
		WithOwnFrontHop(ownFrontSAN).
		WithModuleRoster(moduleRoster)

	// Минимум `system_viewer` для каждого внутреннего RPC ЧТЕНИЯ
	// (аутентификация и права проверяются везде: уровень viewer для чтения). Для
	// ReadFloorRPCs требует от ВЫЗЫВАЮЩЕЙ СЛУЖЕБНОЙ УЧЁТНОЙ ЗАПИСИ МОДУЛЯ, выведенной из проверенного
	// SAN mTLS тем же способом, что у прокси FGA, общее отношение кластера
	// `system_viewer@cluster:cluster_root` через ТОТ ЖЕ
	// порт RelationChecker решателя, что у RelationWriteGate / iam.Check.
	// По умолчанию ВЫКЛЮЧЕН: dev/newman (prod=false) → пропуск без действия (стенд newman
	// побайтово прежний). В боевом режиме закрытый отказ: нет проверенного SAN → PermissionDenied;
	// ошибка хранилища FGA → Unavailable. ИСКЛЮЧЕНЫ из ReadFloorRPCs: PDP
	// Check (INV-FLOOR-5), быстрый IsRevoked (INV-FLOOR-6) и все изменения (fga_writer / system_admin / только gateway;
	// INV-FLOOR-8). Включён ПОСЛЕ internalCallerPolicy с тем же условием
	// боевого режима. Законные читатели — служебные учётные записи api-gateway, vpc и compute,
	// и только эти три — получают system_viewer@cluster миграцией 0014. У сетевого
	// оператора тоже было такое отношение из SEC-L 0010; миграция 0081 отозвала его вместе
	// с личностью, поэтому этот минимум могут пройти ровно три субъекта.
	//
	// Порт получает `svcs.ownGates`, а НЕ голый транспорт. Здесь долго стоял
	// транспорт, и это давало ровно тот класс, который под-фаза закрывает:
	// решение о доступе на каждом читающем RPC внутреннего слушателя уходило
	// движку мимо второго шанса и мимо сравнения форм. Страж при этом
	// присутствовал, был провязан и исполнялся — снаружи неотличимо от
	// исправного.
	internalSystemViewerFloor := authzguard.NewSystemViewerFloor(svcs.ownGates, authzguard.ReadFloorRPCs()).
		WithModuleRoster(moduleRoster).
		WithProductionMode(productionMode)

	// Минимум `required_acr_min` (повышение уровня) для каждого RPC внутреннего
	// слушателя из набора привилегированных RPC ЗА ШЛЮЗОМ (проверки личности и прав
	// везде; предположение «внутренний = доверенный, mTLS достаточно» ЗАПРЕЩЕНО).
	// `required_acr_min` проверяется на публичном пути (StepUpGate шлюза), но
	// шлюз ТЕРЯЕТ acr при новом соединении к :9091, поэтому RPC за шлюзом
	// с acr_min>0 (InternalClusterService/{Get,GrantAdmin,RevokeAdmin,
	// ListAdmins} уже несут acr_min=2) внутри не проверяет acr. Этот
	// минимум закрывает ветку: для каждого RPC за шлюзом с acr_min>0 в каталоге
	// проверяет `acr >= acr_min` (тем же порядком acrlevel.Satisfies, что и
	// шлюз), читая acr из доверенного по FD-4 контекста, переданного только на
	// проверенной mTLS грани gateway→iam. Служебные учётные записи модулей (vpc/compute
	// fgaproxy) освобождены от acr как не пользовательские субъекты; internalCallerPolicy
	// уже ОТКАЗЫВАЕТ чужому SAN на RPC за шлюзом ДО этого минимума,
	// поэтому исключением нельзя злоупотребить (5.4-06). По умолчанию ВЫКЛЮЧЕН: dev/newman
	// (prod=false) → пропуск без действия (стенд newman побайтово прежний, 5.4-07).
	// В боевом режиме закрытый отказ: отсутствующий, недостаточный или недоверенный acr на требующем его
	// RPC → PermissionDenied с сигналом повышения уровня RFC-9470 в деталях
	// статуса. FQN→acr_min берётся из встроенного каталога разрешений. Включён
	// ПОСЛЕ UnaryTrustedPrincipalExtract (ставит acr) и internalCallerPolicy.
	// Реестр прав загружен ВЫШЕ, вместе с производителем правил роли: одно
	// чтение встроенного каталога на процесс, три читателя.
	internalACRFloor := authzguard.NewACRFloor(permRegistry, authzguard.GatewayFrontedInternalRPCs()).
		WithProductionMode(productionMode)

	// Политика ВЫЗЫВАЮЩЕГО для каждого RPC ПУБЛИЧНОГО слушателя (:9090) — сосед
	// internalCallerPolicy выше по той же причине: IAM НЕ повторяет ReBAC
	// конечного пользователя на своих слушателях; api-gateway — единственный вход проверки прав,
	// поэтому достигший публичного RPC с пересланной личностью действует с
	// её полномочиями. :9090 доступен НЕ только шлюзу: пять модулей-потребителей
	// вызывают ProjectService.Get на пути запроса, а оператор пространств имён обходит
	// AccountService.List → ProjectService.List, но им нужны только
	// эти чтения. Политика допускает шлюз везде, а
	// каждый другой проверенный модуль — только на называющий его RPC
	// (PublicPeerCallableRPCs), поэтому скомпрометированный сосед не достигает CRUD
	// арендаторов, записи выдач и выпуска секретов. В боевом режиме закрытый отказ; в dev
	// пропуск без действия (у стенда newman нет mTLS, следовательно, нет проверенного сертификата для
	// решения). Это вторая половина сужения: список доверенных пересыльщиков ниже
	// решает, КТО МОЖЕТ ГОВОРИТЬ ОТ ИМЕНИ ПОЛЬЗОВОВАТЕЛЯ, а эта политика — НА КАКОМ RPC.
	publicCallerPolicy := authzguard.NewPublicCallerPolicy(
		productionMode, authzguard.PublicPeerCallableRPCs(), permRegistry,
		// Реализация порта присутствия удостоверения: КЛЮЧ метаданных и
		// объявленная схема предъявления живут у читателя, и второй их разбор
		// разошёлся бы с первым молча — на входе, который оба считают годным.
		presentedcred.Presented).
		WithModuleRoster(moduleRoster)

	// РУБЕЖ ПОЛОЖЕНИЯ ПОДТВЕРЖДЕНИЯ (kaname#456, Р4б, Р4в) — ОДНО значение на
	// оба слушателя и обе полосы, сразу после политики вызывающего: человек с
	// неподтверждённым адресом получает отказ Р3 раньше пола системного
	// читателя, пола ступени, анти-анонима, двери и обработчика. Вид принципала
	// — строкой людей (`personmarks`), не утверждением токена.
	addressGate := authzguard.NewAddressGate(personmarks.New(pool)).
		WithRefusalObserver(func() {
			metricsReg.LoginLaneRecorder().AddressVerificationObserved(humansession.VerificationPositionRefusedListener)
		})

	// СОБСТВЕННАЯ ДВЕРЬ iam — пообъектный вопрос о доступе на публичном
	// слушателе.
	//
	// Отвечает на то, чего две политики выше не спрашивают ВООБЩЕ. Они судят,
	// КТО ЗВОНИТ (проверенный сертификат модуля) и ЗА КОГО ему позволено
	// говорить; вопроса «а можно ли ЭТОМУ субъекту ЭТОТ объект» на публичной
	// полосе не задавал никто, и комментарии обеих политик говорят это прямым
	// текстом: решение оставлено краю.
	//
	// Пока iam стоит за нашим краем, довод верен. Вынесенный в чужое облако iam
	// края не имеет по построению — и тогда «дверь держит кто-то другой»
	// означает, что её не держит никто: аутентифицированный арендатор читает
	// чужой аккаунт и удаляет чужой проект. Разбор и замер — в шапке
	// authzguard/own_door.go.
	//
	// Решатель — СВОЙ (`svcs.ownGates`, полоса `servicecontract.AuthzSelf`): iam
	// владелец модели, ребра к себе не бывает. Провязывается ЗДЕСЬ, а не у
	// носителя, по той же причине, что и измеритель задержки выше, — свои
	// слушатели iam строит сам.
	//
	// Дверь действует ВО ВСЕХ режимах, а не только в production. Полосы выше
	// вырождаются в dev намеренно (на стенде нет mTLS, и решать им не о чем);
	// здесь решать есть о чём при любой посадке, а режим, в котором пообъектной
	// проверки нет, и есть та самая dev-insecure посадка, которую запрещает
	// ban #16. Собственные пообъектные стражи iam (AllowsVGet) по этой же
	// причине никогда не были default-off.
	publicObjectDoor, err := authzguard.NewOwnDoor(authzguard.OwnDoorOptions{
		SelfCheck:       svcs.ownGates,
		ObjectDecisions: svcs.accountDecisions,
		Logger:          logger,
		// Окно отзыва — величина ОПЕРАТОРА посадки, а не платформы: кешируется
		// только положительный вердикт, поэтому срок жизни записи и есть время,
		// которое субъект с отобранным правом продолжает проходить.
		PositiveTTL: cfg.AuthZ.CacheTTL,
	})
	if err != nil {
		return startupFailureAt(err)
	}
	var publicationPin grpc.UnaryServerInterceptor
	if publication != nil {
		svcs.subscriptionPublication = publication.store
		publicationPin, err = authorizeapp.PublicationUnary(publication.store)
		if err != nil {
			return startupFailureAt(err)
		}
	}

	// Измеритель задержки — ОДИН на процесс, полос у него две.
	//
	// Тот же измеритель, что носитель входящего пути ставит остальным шести
	// сервисам: ряды iam ложатся в общее семейство платформы, и вопрос «где во
	// всей платформе вырос хвост» остаётся одним запросом. Слушателей iam строит
	// сам, минуя носитель, поэтому провязать измеритель обязан здесь — отказ
	// старта О13 сюда не достаёт.
	//
	// Две полосы: `OperationService` и пара `Internal*` служатся обоими
	// слушателями, и слитый ряд был бы средним двух разных величин — публичный
	// вызов приходит от арендатора через край, внутренний от соседнего модуля по
	// mTLS.
	//
	// Отказ регистрации — отказ подъёма, а не предупреждение: он означает
	// несогласованное объявление серии, и поднять процесс значило бы отдать ему
	// диагностическую поверхность без семейства, которого на ней не будет никогда.
	latency, err := grpcsrv.NewServerLatency(metricsReg.Registerer())
	if err != nil {
		return startupFailureAt(fmt.Errorf("измеритель задержки обслуженного вызова: %w", err))
	}

	// Читатель удостоверения, ПРЕДЪЯВЛЕННОГО самим вызывающим (kacho#2077).
	//
	// Без него личность на публичном слушателе производится ровно двумя
	// способами, и оба предполагают НАШУ инфраструктуру рядом: клиентский
	// сертификат проверенного пира и личность, переданная разрешённым
	// отправителем. В чужом облаке нет ни края, чтобы передать, ни модульного
	// сертификата у человека — арендатору нечем назваться, и все публичные
	// службы отвечают ему честным и бесполезным отказом.
	//
	// nil означает «приём выключен» и законен: под посадкой внешнего
	// поставщика личность приходит через край, и читателю нечего делать. Под
	// посадкой own выключенный приём отвергается стражем настройки, а не
	// молчаливым nil здесь.
	if presentedReader != nil {
		metricsReg.NewPresentedCredentialCollector(func() metrics.PresentedCredentialCounts {
			st := presentedReader.Stats()
			return metrics.PresentedCredentialCounts{Accepted: st.Accepted, Refused: st.Refused, Unavailable: st.Unavailable}
		})
	}

	// Each result reader gets only the handlers needed to re-authorize its view.
	publicOperations := opsRepo.PublicFederationResultReads(operationResourceGetter(&services{
		accountHandler:        svcs.accountHandler,
		projectHandler:        svcs.projectHandler,
		userHandler:           svcs.userHandler,
		serviceAccountHandler: svcs.serviceAccountHandler,
		groupHandler:          svcs.groupHandler,
		roleHandler:           svcs.roleHandler,
		accessBindingHandler:  svcs.accessBindingHandler,
	}, publicObjectDoor), federationOperationResourceGetter(&services{
		accountHandler:          svcs.accountHandler,
		identityProviderHandler: svcs.identityProviderHandler,
	}, publicObjectDoor))
	publicUnaryLinks, publicStreamLinks, err := publicListenerChain(cfg, logger, latency, permRegistry,
		presentedReader, publicCallerPolicy, addressGate, publicObjectDoor, publicationPin, publicOperations)
	if err != nil {
		return startupFailureAt(err)
	}
	grpcSrv := grpcsrv.NewServer(
		publicServerCreds,
		grpc.ChainUnaryInterceptor(publicUnaryLinks...),
		grpc.ChainStreamInterceptor(publicStreamLinks...),
	)
	// Внутренний слушатель (порт 9091) изолирован сетью, но НЕ пользуется доверием:
	// аутентификация и права проверяются на КАЖДОМ внутреннем RPC (§«проверки личности и прав
	// везде»; закрывает аудит C1/C3/H3/M1).
	//
	// Порядок цепочки перехватчиков (каждый выполняется перед следующим):
	// 1. UnaryCertIdentityExtract — SAN проверенного клиентского сертификата mTLS
	// (личность модуля) → контекст; незащищённый слушатель dev → без действия.
	// 2. UnaryTrustedPrincipalExtract — метаданные x-kacho-principal-* → контекст, но
	// с доверием только по инварианту FD-4 И списку доверенных пересыльщиков:
	// пересланный конечный пользователь доступен следующим слоям
	// (operations.principal_* / аудит / granted_by) ТОЛЬКО если шаг 1 подтвердил
	// проверенный mTLS узел И его сертификатную личность, которую оператор
	// перечислил в authn.trusted-forwarder-sans. У остальных метаданные
	// ОТБРАСЫВАЮТСЯ (носитель возвращается к SystemPrincipal), поэтому ни вызывающий без сертификата,
	// ни соседний модуль со своим законным сертификатом не может
	// ПОДДЕЛАТЬ субъект аудита (защита от подмены). На незащищённом слушателе dev
	// они принимаются для обратной совместимости. НЕ источник доверия для прав: шлюз
	// уже проверил права пользователя. ОБЯЗАТЕЛЬНО после UnaryCertIdentityExtract.
	// 3. internalCallerPolicy — политика вызывающего для каждого RPC: минимум проверенного сертификата
	// модуля на КАЖДОМ RPC и административные RPC только для
	// учётной записи api-gateway; в боевом режиме закрытый отказ, в dev без действия. ПЛЮС ограничение SAN
	// для выпуска токена администратора кластера: допускает только явно
	// разрешённые SPIFFE SAN клиентских сертификатов и действует в КАЖДОМ
	// режиме (пустой список отказывает всем).
	// 4. internalSystemViewerFloor — минимум `system_viewer` для каждого
	// RPC ЧТЕНИЯ (ReadFloorRPCs): служебная учётная запись модуля должна иметь
	// `system_viewer@cluster:cluster_root` (проверка уровня отношения сверх
	// общего минимума mTLS выше). В боевом режиме закрытый отказ (PermissionDenied /
	// Unavailable); в dev без действия. Исключены из ReadFloorRPCs: PDP
	// Check, быстрый IsRevoked, все изменения. ОБЯЗАТЕЛЬНО после
	// internalCallerPolicy: нужен уже пройденный минимум проверенного SAN
	// того же уровня.
	// 5. internalACRFloor — минимум `required_acr_min` с повышением уровня для каждого RPC
	// набора ЗА ШЛЮЗОМ: для такого RPC с каталожным
	// acr_min>0 пересланный и доверенный по FD-4 acr должен удовлетворять минимуму, иначе
	// PermissionDenied и сигнал повышения уровня. Служебные учётные записи и RPC вне шлюза
	// освобождены от acr. В боевом режиме закрытый отказ, в dev без действия. ОБЯЗАТЕЛЬНО после
	// UnaryTrustedPrincipalExtract (ставит acr) и internalCallerPolicy, который
	// сначала отказывает чужому SAN на RPC за шлюзом, чтобы исключение для служебной учётной записи
	// не позволяло злоупотребления.
	internalUnary := append([]grpc.UnaryServerInterceptor{
		// Измеритель задержки первым — здесь живёт горячий путь пер-RPC гейта
		// прав (`InternalIAMService.Check`), и его задержка есть задержка КАЖДОГО
		// вызова всей платформы: она входит слагаемым в чужие хвосты, поэтому
		// собственный ряд у неё обязан быть.
		latency.UnaryServerInterceptor(grpcsrv.ListenerInternal),
		// Перехват паники непосредственно внутри метрик по той же причине, что у
		// публичной цепочки: паника обработчика или перехватчика на горячем пути PDP
		// не должна ронять процесс с закрытым отказом для всего кластера; вместо этого
		// получаем записанный codes.Internal для одного запроса.
		grpcsrv.UnaryPanicRecovery(logger),
		// Та же причина и условия, что у публичной цепочки: отказ
		// этого слушателя тоже несёт машиночитаемую причину, поэтому
		// клиенту не нужно знать, какой слушатель или слой отказал.
		// Детали добавляются: PreconditionFailure повышения уровня, созданный минимумом acr
		// ниже, сохраняется как есть. См. deny_details.go.
		authzguard.DenyDetailUnary(permRegistry),
	}, identityUnary(cfg)...)
	internalUnary = append(internalUnary,
		internalCallerPolicy.Unary(),
		addressGate.Unary(),
	)
	if publicationPin != nil {
		internalUnary = append(internalUnary, publicationPin)
	}
	internalUnary = append(internalUnary,
		internalSystemViewerFloor.Unary(),
		internalACRFloor.Unary(),
	)
	internalStream := append([]grpc.StreamServerInterceptor{
		latency.StreamServerInterceptor(grpcsrv.ListenerInternal),
		grpcsrv.StreamPanicRecovery(logger),
	}, identityStream(cfg)...)
	internalStream = append(internalStream,
		internalCallerPolicy.Stream(),
		addressGate.Stream(),
		internalSystemViewerFloor.Stream(),
		internalACRFloor.Stream(),
	)
	internalSrv := grpcsrv.NewServer(
		internalServerCreds,
		grpc.ChainUnaryInterceptor(internalUnary...),
		grpc.ChainStreamInterceptor(internalStream...),
	)
	logger.Info("kaname listener mTLS",
		"public_mtls", mtlsCfg.PublicServerMTLS.Enable,
		"internal_mtls", mtlsCfg.InternalServerMTLS.Enable,
		"metrics_mtls", mtlsCfg.MetricsServerMTLS.Enable,
		"jwks_proxy_mtls", mtlsCfg.JWKSProxyServerMTLS.Enable)
	// Потолок темпа и одновременности НА ВЫЗЫВАЮЩЕГО. Регистрация идёт ЧЕРЕЗ
	// обёртку ограничителя: он получает дескриптор службы целиком и подставляет
	// допуск МЕЖДУ цепочкой звеньев и обработчиком — то есть ПОСЛЕ того, как
	// личность вызывающего установлена. Забыть метод здесь не на чем: перечня
	// методов у вызывающего нет.
	//
	// Служебные поверхности (здоровье, отражение) регистрирует конструктор
	// сервера ДО обёртки и под предел не попадают намеренно: отказ проверке
	// готовности означал бы перезапуск пода из-за нагрузки на API.
	publicAdmissionLimits, internalAdmissionLimits, err := admissionLimits(cfg)
	if err != nil {
		return startupFailureAt(err)
	}
	// Ключи у слушателей РАЗНЫЕ, и это не деталь: публичный ключуется личностью
	// конечного пользователя (за краем сидит арендатор, и предел объявлен на
	// него; аноним — адресом источника, а не общим ведром, и Check платит
	// бюджетом чтений, kaname#991), внутренний — личностью СЕРТИФИКАТА
	// вызывающего модуля, потому что запрос модуля несёт личности разных
	// арендаторов и ключ по арендатору дробил бы бюджет соседа на тысячу вёдер.
	// У внутреннего этот ключ — уровень модуля; под ним стоит уровень
	// экземпляра того же модуля (ниже).
	publicAdmission, err := grpcsrv.NewAdmission("public", publicAdmissionLimits,
		publicAdmissionSubject(ownFrontSAN), publicAdmissionOptions()...)
	if err != nil {
		return startupFailureAt(fmt.Errorf("ограничитель допуска публичного слушателя: %w", err))
	}
	// Внутренний слушатель — ДВА уровня (kaname#992): экземпляр вызывающего
	// (личность и адрес) и модуль в целом (SAN, прежние величины посадки).
	// Шумный экземпляр выбирает не больше своего ведра и соседа не душит.
	internalAdmissions, err := newInternalAdmissions(internalAdmissionLimits, instanceAdmissionLimits(internalAdmissionLimits))
	if err != nil {
		return startupFailureAt(fmt.Errorf("ограничитель допуска внутреннего слушателя: %w", err))
	}
	admission := listenerAdmission{public: publicAdmission,
		internal: internalAdmissions.internal, internalInstance: internalAdmissions.internalInstance}
	admission.arm(logger, cfg)

	registerPublicServices(publicAdmission.Registrar(grpcSrv), svcs, publicOperations)
	registerInternalServices(admission.internalRegistrar(internalSrv), svcs, pool, cfg, logger)

	publicAddr := cfg.APIServer.ListenAddress()
	internalAddr := cfg.APIServer.InternalListenAddress()
	listener, err := net.Listen("tcp", publicAddr)
	if err != nil {
		return startupFailureAt(err)
	}
	internalListener, err := net.Listen("tcp", internalAddr)
	if err != nil {
		_ = listener.Close()
		return startupFailureAt(err)
	}

	// ── НЕ-gRPC ПОВЕРХНОСТИ: четыре профиля ТОЙ ЖЕ функции ──────────────────
	//
	// Решение владельца (XC-7, в-1): не-gRPC слушатели входят в контур ОТДЕЛЬНЫМ
	// профилем, а не полями общего дескриптора. У iam их шесть, и предметы у них
	// РАЗНЫЕ — скрейп, выдача docker-токена, полоса входа, публикатор набора
	// ключей проверки, публичный и внутренний REST-фронты. Профиль их не смешивает: разницу несут
	// значения двух осей — откуда поверхность досягаема и чем аутентифицирует, — и
	// именно их пара судится (снаружи досягаемая поверхность с объявленным
	// ОТСУТСТВИЕМ аутентификации не поднимается вовсе).
	//
	// Что ушло вместе с ручной сборкой: каскад закрытий уже привязанных
	// слушателей на каждом последующем отказе (пять вложенных лестниц, из которых
	// одна теряла слушатель скрейпа), четыре одинаковых блока гашения в общем
	// триггере и четыре набора одних и тех же сроков, выписанных по месту.
	surfaceMode, merr := servicecontract.ParseMode(cfg.AuthN.Mode.String())
	if merr != nil {
		return startupFailureAt(fmt.Errorf("посадка процесса для профиля поверхностей: %w", merr))
	}

	// Контекст не-gRPC поверхностей. Отдельный от корневого: гасить их надо по
	// общему триггеру остановки, который срабатывает и от сигнала, и от краха
	// любого из двух gRPC-слушателей.
	surfaceCtx, stopSurfaces := context.WithCancel(context.Background())
	defer stopSurfaces()

	// Носитель готовности строится ЗДЕСЬ и отдаётся тому, кто его монтирует, и
	// гашению: оно переводит `/readyz` в 503 ДО остановки серверов (см.
	// triggerShutdown ниже). Без этого носитель был бы, а дёрнуть его было бы
	// некому (kacho#1752).
	//
	// Поверхности вебхуков внешнего поставщика личности здесь больше нет: хуки
	// сняты вместе с поставщиком (kaname#363), и дверь, которую некому звать, не
	// поднимается ни на каком старте.
	// Managed installations also use the staged participant profile without
	// a publication. Its writer is pinned by the same init and API template.
	var checkOperationAuthority func(context.Context) error
	if binding := os.Getenv("KANAME_OPERATION_WRITER_BINDING"); binding != "" || publication != nil {
		checkOperationAuthority = opsRepo.OperationReadiness(binding)
	}
	readiness := buildReadiness(pool, metricsReg, checkOperationAuthority)

	// (1) Скрейп. Никогда не публичная gRPC-поверхность: внутренняя
	// кардинальность туда не выносится.
	metricsAddr := cfg.APIServer.MetricsListenAddress()
	// Живость и готовность пода — на ЭТОЙ поверхности (kaname#360): она есть
	// на каждом старте.
	metricsMux := diagnostics.NewMux(diagnostics.Handlers{Health: readiness})
	metricsMux.Handle("/metrics", metricsReg.Handler())
	metricsSurface, err := iamHTTPSurface(servicecontract.Surface{
		Name:    "диагностика (/metrics)",
		Mode:    surfaceMode,
		Logger:  logger,
		Addr:    addrAxis(metricsAddr, knobMetrics+" не задан профилем развёртывания: скрейпа, живости и готовности пода на этой посадке нет"),
		Handler: metricsMux,
		Reach:   servicecontract.ReachClusterInternal,
		Auth: servicecontract.NotApplicable[servicecontract.SurfaceAuthMech](
			"снята осознанно: поверхность выставлена только на внутренний Service и несёт " +
				"счётчики процесса, живость и готовность по ИМЕНАМ зависимостей — ни секретов, " +
				"ни данных арендатора на проводе нет"),
		TLS: metricsTLSConfig,
	})
	if err != nil {
		return startupFailureAt(fmt.Errorf("профиль поверхности диагностики: %w", err))
	}

	// (2) Выдача токена Docker (`/iam/token`, сервер аутентификации Registry v2).
	//
	// Единственная ВНЕШНЕ досягаемая поверхность iam: `docker login` приходит
	// через вход кластера. Её аутентификация — предъявление БАЗОВОГО ТОКЕНА
	// ДОСТУПА (kacho#1142), от которого сервер хранит только свёртку. Ключевой
	// материал в поле пароля снят задачей kacho#1143 и принимается лишь пока открыто
	// объявленное оператором окно перехода (ручка ниже).
	registryTokenAddr := cfg.APIServer.RegistryToken.ListenAddress()
	// Вход сборки полосы ПЕРЕЛАГАЕТСЯ из настройки одной функцией
	// (registryTokenBuildConfig ниже): всякая ручка полосы доезжает до сборки
	// через неё, и проба переложения судит ровно то, что получает сборка.
	//
	// Неразборчивое значение сюда не доходит: его отвергает страж старта
	// `RegistryTokenConfig.Validate` — его зовёт `config.Config.Validate`, а её,
	// в свою очередь, `main` ДО `runServe`, и на её отказе процесс выходит
	// кодом 1. Отказ ниже поэтому недостижим на живой посадке и стоит здесь
	// затем, чтобы значение не оказалось использовано неразобранным, если
	// когда-нибудь эту функцию позовут в обход `main`.
	// Адрес источника осей темпа — ОДНО правило на все точки поверхности выдачи
	// (приёмка ceremony-pace-is-named-by-number.md, Р7): адрес от края только
	// при проверенном сертификате края, иначе адрес пира. Строится до сборки
	// докерной полосы: её анонимная выдача — тоже точка этой поверхности
	// (kaname#928), и на ней адрес берётся ещё и у объявленного доверенного
	// пересыльщика — прокси реестра (kaname#930). Режим слушателя, при котором
	// край и пересыльщик вообще узнаваемы, требует страж
	// requireIssuingListenerAsksForACertificate.
	issuingSource := issuingsource.New(cfg.AuthN.TrustDomain(), moduleRoster)
	registryTokenBuild, rtErr := registryTokenBuildConfig(cfg.APIServer.RegistryToken, registryTokenRuntime{
		logger: logger,
		source: issuingSource,
		// НАШ подписант — единственный издатель полосы. Выключенная своя
		// чеканка даёт здесь nil, и сборка отказывает в старте, называя оба
		// выхода (kaname#494): другого издателя у полосы нет.
		signer: tokenSigner,
		// Счётчик исходов провязывается БЕЗУСЛОВНО, а не вместе с окном:
		// он обязан считать и отказы прежнему виду, то есть работать именно
		// на посадке БЕЗ окна — иначе оператор, у которого обновление
		// сломало вход арендаторам, узнаёт об этом из жалобы.
		credentialKindObserver: metricsReg.RegistryTokenCredentialKindRecorder(),
		// Предел ОДНОГО обращения авторитета о базовом секрете к базе — тот
		// же, что у полос выдачи токена: оператор этой полосы для строки
		// человека читает и отсечку отзыва-всех (kaname#379).
		basicCredentialTimeout: credentialLanePeerTimeout,
	})
	if rtErr != nil {
		return startupFailureAt(fmt.Errorf("registry token shim: %w", rtErr))
	}
	if registryTokenKeyMaterialWindow := registryTokenBuild.KeyMaterialWindowUntil; !registryTokenKeyMaterialWindow.IsZero() {
		// Открытое окно — ОСЛАБЛЕНИЕ ПОСАДКИ, и оно обязано быть заметно в
		// самоотчёте процесса: посадка, о которой процесс молчит, отличима от
		// строгой только чтением настройки, а её при разборе инцидента читают
		// последней. Истёкшее окно называется тем же сообщением: ручка, которой
		// больше нечего открывать, — находка, а не норма.
		logger.Warn("docker token: key-material transition window is declared",
			"until", registryTokenKeyMaterialWindow.Format(time.RFC3339),
			"open_now", time.Now().Before(registryTokenKeyMaterialWindow),
			"knob", "api-server.registry-token.key-material-window-until",
			"effect", "the docker lane keeps accepting key material in the password field until that instant",
			"close_when", "kaname_registry_token_credential_kind_total{outcome=\"key_material_accepted_in_window\"} stops growing")
	}
	var registryTokenHandler http.Handler
	if registryTokenAddr != "" {
		mux, berr := registrytokenwire.Build(pool, registryTokenBuild)
		if berr != nil {
			return startupFailureAt(fmt.Errorf("registry token shim: %w", berr))
		}
		// Перепись точки анонимной выдачи правила адреса источника — вплотную
		// к сборке полосы (kaname#930): рост её клетки отличает неверно
		// названного пересыльщика от залпа одного клиента.
		metricsReg.NewRegistryTokenSourceFallbackCollector(registryTokenSourceFallbackReasons(), registryTokenSourceFallbackReader(issuingSource))
		// Токен-эндпоинт платформы (задача kacho#898) монтируется на ЭТУ ЖЕ
		// поверхность, а не заводит свою. Вид выдачи «учётные данные клиента»
		// задан формой запроса, а не нашим выбором порта; второй внешний
		// слушатель об одном предмете разошёлся бы с первым в периметре,
		// посадке TLS и профиле развёртывания — и разошёлся бы молча.
		//
		// Приземление, а не провязка на будущее: с этого места проверяющий
		// утверждение получает ПРОИЗВОДСТВЕННОГО вызывающего. Проверяющий без
		// него выглядит исправным ровно потому, что его пробы подают ему то,
		// что он умеет разобрать.
		// Церемония OAuth `authorization_code` нашими силами (приёмка LINE-A-1,
		// kaname#423) — при поднятом токен-эндпоинте: её полосы обмена живут на
		// нём, а эндпоинт авторизации и метаданные обнаружения монтируются на
		// ЭТУ ЖЕ внешнюю поверхность выдачи и нигде больше (сценарий 23). При
		// выключенном эндпоинте (только вне боевого режима) — nil, и её пути
		// здесь не резолвятся.
		//
		// Адрес источника осей темпа — то же правило issuingSource, что у
		// докерной полосы выше: одно на все точки поверхности.
		var quotas *oauthquota.Store
		if cfg.AuthN.Mode.IsProduction() && cfg.AuthN.CeremonyAssembled() {
			quotas, err = oauthquota.Open(ctx, pool, credentialLanePeerTimeout, logger)
			if err != nil {
				return startupFailureAt(fmt.Errorf("open shared OAuth quotas: %w", err))
			}
		}
		ceremony, cerr := buildCeremonySurface(pool, cfg, tokenSigner,
			ceremonyKeySource(signingKeystore), lane.secretChecker(), lane.secretCheckCost(),
			metricsReg.LoginLaneRecorder(), issuingSource, quotas, logger)
		if cerr != nil {
			return startupFailureAt(fmt.Errorf("ceremony: %w", cerr))
		}
		clientTokenHandler, cterr := buildClientTokenEndpoint(pool, cfg, tokenSigner, logger, ceremony, issuingSource, quotas)
		if cterr != nil {
			return startupFailureAt(fmt.Errorf("client token endpoint: %w", cterr))
		}
		if quotas != nil {
			go quotas.RunCleanup(ctx)
		}
		if clientTokenHandler != nil {
			mux.Handle(clienttokenhttp.TokenPath, clientTokenHandler)
			// ЧИТАТЕЛЬ ПЕРЕПИСИ ИСХОДОВ — ВПЛОТНУЮ К МОНТИРОВАНИЮ (kacho#2501), как у
			// двух соседних поверхностей выдачи. Обработчик несёт перепись с
			// пред-засевом по каждому объявленному исходу; без читателя она
			// оставалась в памяти процесса, и «ноль отказов за всю жизнь полосы»
			// было неотличимо от «полоса не исполнялась ни разу» — при том, что
			// через эту полосу в отдельной установке выдаётся ВСЯКОЕ
			// арендаторское удостоверение.
			//
			// Набор исходов приходит из того же закрытого словаря, которым засеяна
			// перепись: полнота витрины тогда не зависит от чужого засева.
			metricsReg.NewClientTokenOutcomeCollector(
				clienttokenhttp.DeclaredOutcomes(), clientTokenOutcomeReader(clientTokenHandler))
			// Перепись правила адреса источника — там же: её клетки есть
			// измеренное свидетельство того, что край и служба сошлись.
			metricsReg.NewIssuingSourceFallbackCollector(issuingSourceFallbackCells(), issuingSourceFallbackReader(issuingSource))
		}
		if ceremony != nil {
			// Объявление поверхности называет эти пути, потому что маршрутизатор
			// их разрешает (issuingSurfaceAuthOf ниже), а не по флагу рядом.
			mux.Handle(ceremonyhttp.AuthorizePath, ceremony.Authorize)
			mux.Handle(ceremonyhttp.DiscoveryPath, ceremony.Discovery)
			// Читатель переписи исходов — вплотную к монтажу, как у соседних
			// полос выдачи: наружу отказы церемонии неразличимы, различимость —
			// здесь.
			metricsReg.NewCeremonyOutcomeCollector(ceremonyhttp.DeclaredOutcomes(), ceremony.Census.Read)
		}
		registryTokenHandler = mux
	}
	registryTokenSurface, err := iamHTTPSurface(servicecontract.Surface{
		Name:    "выдача токенов (/iam/token, /iam/v1/token)",
		Mode:    surfaceMode,
		Logger:  logger,
		Addr:    addrAxis(registryTokenAddr, knobRegistryExchange+" не задан профилем развёртывания: docker login на этой посадке не обслуживается"),
		Handler: registryTokenHandler,
		Reach:   servicecontract.ReachExternal,
		Auth:    issuingSurfaceAuthOf(registryTokenHandler),
		// Транспорт поверхности — TLS, собранный из профиля развёртывания выше.
		TLS: registryTokenTLSConfig,
	})
	if err != nil {
		return startupFailureAt(fmt.Errorf("профиль поверхности выдачи docker-токена: %w", err))
	}

	// (3а) Полоса входа паролем — глаголы формы (перечень —
	// `loginlanehttp.Paths()`) на своём слушателе, взаимный TLS, вызывающий —
	// ровно край (Ф3, Р7). Полоса строится на каждом старте, и поверхность
	// поднимается вместе с ней.
	loginLaneSurface, err := loginLaneSurface(cfg, surfaceMode, logger, lane, mtlsCfg)
	if err != nil {
		return startupFailureAt(fmt.Errorf("профиль поверхности полосы входа: %w", err))
	}

	// (3) Публикатор ПУБЛИЧНЫХ ключей проверки — наша запись набора на пути
	// `authn.token-signing.key-set-path`.
	//
	// Здесь аутентификация снята — и это ЗАДОКУМЕНТИРОВАННОЕ исключение, а не
	// упущение (§AuthN+AuthZ ВЕЗДЕ): поверхность выставлена только на
	// внутренний Service, идёт по односторонней TLS и несёт исключительно
	// публичный материал. Профиль требует, чтобы это было СКАЗАНО — и говорит это
	// в журнале на каждом старте, а не только в чужом документе.
	//
	// Проверить обоснование можно по паре осей: снятие принято потому, что
	// досягаемость объявлена внутренней. Объяви кто-нибудь эту поверхность
	// внешней — старт бы отказал.
	jwksProxyAddr := cfg.APIServer.JWKSProxy.ListenAddress()
	var jwksProxyHandler http.Handler
	if jwksProxyAddr != "" {
		// (4а) ЗАПИСЬ ОДНА — НАША (kaname#361).
		//
		// Рядом с ней стояла запись зеркала публичного набора прежнего
		// издателя; она ушла вместе с ним, и её верхнего хопа, его якоря и
		// счётчиков в корне больше нет. Вторую запись привязка отвергает в
		// старте: вернувшись, она снова поставила бы ключ другого издателя
		// рядом с нашим на том же слушателе.
		//
		// Записи нет, когда своя чеканка выключена: публиковать тогда нечего, и
		// привязка отказывает в старте, называя ручку слушателя, — слушатель,
		// объявленный профилем и не несущий ни одной записи, отвечал бы каждому
		// спросившему отказом.
		var records []jwksproxyhttp.Record
		if signingKeystore != nil {
			ourKeySet := jwksproxyhttp.NewKeySetHandler(jwksproxyhttp.KeySetConfig{
				Source: signingKeystore,
				Logger: logger.With(slog.String("component", "jwks_own_keyset")),
			})
			// Читатели величин. Выданные считаются наравне с отказами: пока
			// наружу выходят одни отказы, ноль в них отвечает сразу на два
			// вопроса — «отказов не было» и «сюда никто не приходил».
			metricsReg.NewOwnKeySetCollector(func() metrics.OwnKeySetCounts {
				st := ourKeySet.Stats()
				return metrics.OwnKeySetCounts{Served: st.Served, Unavailable: st.Unavailable, Empty: st.Empty}
			})
			metricsReg.NewSigningKeyCollector(func() metrics.SigningKeyCounts {
				st := signingKeystore.Stats()
				return metrics.SigningKeyCounts{
					Generated: st.Generated, Activated: st.Activated, Retired: st.Retired,
					Removed: st.Removed, Compromised: st.Compromised, Failures: st.Failures,
					Sweeps: st.Sweeps,
				}
			})
			records = append(records, jwksproxyhttp.Record{
				Issuer:  cfg.AuthN.TokenSigning.Issuer,
				Path:    cfg.AuthN.TokenSigning.ResolveKeySetPath(),
				Handler: ourKeySet,
			})
		}
		binding, berr := jwksproxyhttp.NewBinding(records)
		if berr != nil {
			// Издатель без записи источника, вторая запись рядом с нашей или
			// слушатель без единой записи — ОТКАЗ В СТАРТЕ, а не молчаливый
			// перебор записей и не путь, выведенный из самого издателя.
			return startupFailureAt(fmt.Errorf("привязка «издатель → источник набора» (слушатель %s=%q, своя чеканка включена: %t): %w",
				knobJWKSProxy, jwksProxyAddr, signingKeystore != nil, berr))
		}
		jwksMux, merr := jwksproxyhttp.NewMux(binding)
		if merr != nil {
			return startupFailureAt(fmt.Errorf("маршруты публикации набора: %w", merr))
		}
		// (4б) Авторитет отзыва НАШИХ токенов — на том же внутреннем
		// слушателе. Отзыв, который читается только на выдаче, отзывом не
		// является: предъявленное продолжало бы проходить до истечения срока,
		// и это состояние не сходится само.
		if signingKeystore != nil {
			// Обоснование снятия authN, выданное НАБОРУ КЛЮЧЕЙ, на эту
			// поверхность НЕ распространяется: там на проводе только
			// публичный материал, здесь — предъявленный токен. Слушатель,
			// который сертификата даже не запрашивает, оставил бы авторитету
			// нечем отказать, поэтому такой стенд не поднимается вовсе.
			// УСЛОВИЕ ЖИВЁТ ИМЕНОВАННЫМ СТРАЖЕМ, а не встроенной ветвью.
			// Встроенной оно и было — и потому не судилось пробой боевого
			// профиля: та зовёт стражей ПОИМЁННО, и обещание её шапки
			// «появится у подъёма новое условие — профиль покраснеет»
			// не исполнялось для условия без имени (задача kacho#2476).
			if err := requireRevocationAuthorityCallerAuth(
				signingKeystore != nil, jwksProxyAddr, mtlsCfg); err != nil {
				return startupFailureAt(err)
			}
			introspect := tokenintrospecthttp.NewHandler(tokenintrospecthttp.Config{
				Issuer:            cfg.AuthN.TokenSigning.Issuer,
				Keys:              signingKeystore,
				Revocations:       kanamepg.NewMintedTokenRevocationRepo(pool),
				Logger:            logger.With(slog.String("component", "token_introspection")),
				RequireClientCert: true,
			})
			metricsReg.NewTokenIntrospectionCollector(func() metrics.IntrospectCounts {
				st := introspect.Stats()
				return metrics.IntrospectCounts{
					Active: st.Active, Inactive: st.Inactive, Unavailable: st.Unavailable,
				}
			})
			jwksMux.Handle(tokenintrospecthttp.IntrospectPath, introspect)
			workloadKeyset := workloadkeysethttp.NewHandler(workloadkeysethttp.Config{
				Store:             kanamepg.NewWorkloadFederationRepo(pool),
				RequireClientCert: true,
				Logger:            logger.With(slog.String("component", "workload_federation_keysets")),
			})
			workloadKeyset.Register(jwksMux)
		}
		jwksProxyHandler = jwksMux
	}
	jwksProxySurface, err := iamHTTPSurface(servicecontract.Surface{
		Name:    "публикатор набора ключей проверки (authn.token-signing.key-set-path)",
		Mode:    surfaceMode,
		Logger:  logger,
		Addr:    addrAxis(jwksProxyAddr, knobJWKSProxy+" не задан профилем развёртывания: плоскости данных реестра неоткуда взять ключи проверки, и её верификация останется закрытой"),
		Handler: jwksProxyHandler,
		Reach:   servicecontract.ReachClusterInternal,
		Auth: servicecontract.NotApplicable[servicecontract.SurfaceAuthMech](
			"снята ОСОЗНАННО и задокументированно (§AuthN+AuthZ ВЕЗДЕ): внутренний " +
				"Service, односторонняя TLS, на проводе только публичный материал проверки " +
				"подписи — ни секретов, ни данных арендатора"),
		TLS: jwksProxyTLSConfig,
	})
	if err != nil {
		return startupFailureAt(fmt.Errorf("профиль поверхности публикатора набора ключей: %w", err))
	}

	// (4) и (5) Собственные REST-фронты службы — публичный и внутренний.
	//
	// Пока служба стоит за краем платформы, её HTTP-поверхность принадлежит
	// краю. Вынесенная отдельным продуктом, края она не имеет по построению,
	// и её REST обязан существовать сам.
	//
	// Оба фронта — обычные КЛИЕНТЫ собственных gRPC-слушателей: запрос по HTTP
	// проходит ровно ту цепочку звеньев, что и тот же запрос по gRPC. Иначе к
	// одному обработчику вели бы два пути с разными решениями по дороге.
	restUpstream, err := mtlsCfg.RESTUpstreamDialOption()
	if err != nil {
		return startupFailureAt(fmt.Errorf("удостоверение REST-фронта для собственного слушателя: %w", err))
	}
	restDialOpts := []grpc.DialOption{restUpstream}

	restAddr := restFront.addr
	var restHandler http.Handler
	if restFront.Enabled() {
		// Потолки тела и одновременности (kaname#990): края у отдельно
		// поставленной службы нет, и держит их фронт сам.
		limits := restFrontLimits(cfg)
		logRESTFrontLimits(logger, limits)
		restHandler, err = restfront.NewPublic(surfaceCtx, restfront.DialTarget(publicAddr), restDialOpts, limits,
			restfront.PublicServices{
				ChildRegistration:  fullStartup != nil && svcs.childRegistrationHandler != nil,
				CatalogPublication: svcs.catalogPublicationHandler != nil,
			})
		if err != nil {
			return startupFailureAt(fmt.Errorf("публичный REST-фронт: %w", err))
		}
	}
	restSurface, err := iamHTTPSurface(servicecontract.Surface{
		Name:   "собственный публичный REST-фронт",
		Mode:   surfaceMode,
		Logger: logger,
		Addr: addrAxis(restAddr, knobPublicREST+" не задан профилем развёртывания: "+
			"собственной HTTP-поверхности у службы на этой посадке нет, и арендатор "+
			"дотянется до неё только через край платформы, которого у отдельно "+
			"поставленной службы нет"),
		Handler: restHandler,
		Reach:   servicecontract.ReachExternal,
		// Ось ВЫВОДИТСЯ из того, построено ли звено, а не вписывается: здесь
		// стояла константа, и она объявляла работу механизма на посадке, где
		// его нет (kacho#2194).
		Auth: restFrontAuthAxis(presentedReader != nil),
		TLS:  restFront.tls,
	})
	if err != nil {
		return startupFailureAt(fmt.Errorf("профиль поверхности публичного REST-фронта: %w", err))
	}

	internalRESTAddr := internalRESTFront.addr
	var internalRESTHandler http.Handler
	if internalRESTFront.Enabled() {
		internalRESTHandler, err = restfront.NewInternal(surfaceCtx, restfront.DialTarget(internalAddr), restDialOpts,
			// Кого фронт пускает, решает фронт: слушатель видит пиром сам фронт
			// (SEC-1017-1). Тот же перечень личностей, что у политик вызывающего.
			authzguard.InternalFrontAdmission(productionMode, moduleRoster, cfg.AuthN.TrustDomain()))
		if err != nil {
			return startupFailureAt(fmt.Errorf("внутренний REST-фронт: %w", err))
		}
	}
	internalRESTSurface, err := iamHTTPSurface(servicecontract.Surface{
		Name:   "собственный внутренний REST-фронт",
		Mode:   surfaceMode,
		Logger: logger,
		Addr: addrAxis(internalRESTAddr, knobInternalREST+" не задан "+
			"профилем развёртывания: служебные поверхности по HTTP на этой посадке "+
			"не обслуживаются"),
		Handler: internalRESTHandler,
		Reach:   servicecontract.ReachClusterInternal,
		// Ось ВЫВОДИТСЯ из фактического режима ребра, а не вписывается: здесь
		// стояла константа, называвшая проверенный сертификат модуля механизмом
		// аутентификации ВЫЗЫВАЮЩЕГО, — а этот сертификат называет ХОП. Тот же
		// приём, что применён к публичному фронту (kacho#2194).
		Auth: internalRESTFrontAuthAxis(mtlsCfg.InternalRESTRequiresClientCert()),
		TLS:  internalRESTFront.tls,
	})
	if err != nil {
		return startupFailureAt(fmt.Errorf("профиль поверхности внутреннего REST-фронта: %w", err))
	}

	// Срез подъёма несёт ПАРУ «ручка профиля + принятый профиль»: ручку не
	// вывести из дескриптора, а страж различимости адресов обязан назвать её в
	// отказе — иначе оператор знает, что не так, и не знает, где это чинить.
	httpSurfaces := []raisedSurface{
		{knobMetrics, metricsSurface},
		{knobRegistryExchange, registryTokenSurface},
		{knobLoginLane, loginLaneSurface},
		{knobJWKSProxy, jwksProxySurface},
		{knobPublicREST, restSurface},
		{knobInternalREST, internalRESTSurface},
	}

	// ВСЕ поверхности, которые поднимает корень, слушают разные адреса.
	//
	// Стоит ЗДЕСЬ, а не среди прочих стражей посадки: перечень берётся из того
	// самого среза, которым поверхности поднимаются, поэтому «сверено меньше,
	// чем поднимается» непредставимо. Цена размещения названа честно: сокеты
	// gRPC-слушателей к этому моменту уже привязаны, зато ни один сокет
	// поверхности — ещё нет, и отказ приходит до того, как хоть одна начнёт
	// слушать. Разбор — в шапке `restfrontaddr.go`.
	surfaceAddrCheck, err := requireDistinctSurfaceAddrs(append(
		[]surfaceAddr{
			{knobPublicGRPC, cfg.APIServer.ListenAddress()},
			{knobInternalGRPC, cfg.APIServer.InternalListenAddress()},
		},
		surfaceAddrsOfRaised(httpSurfaces)...,
	))
	if err != nil {
		return startupFailureAt(err)
	}
	// Перепись печатается и на успешном старте: «ноль совпадений» обязано быть
	// отличимо от «ничего не сверяли».
	logger.Info("раздельность адресов поверхностей", surfaceAddrCheck.Fields()...)

	// Про не-gRPC поверхности здесь больше не сообщается: о себе докладывает
	// каждая сама при подъёме, и доклад несёт то, чего эта строка не несла
	// никогда, — откуда поверхность досягаема и чем аутентифицирует. Числа тут
	// тоже нет: у него не оказалось владельца, и прежняя редакция говорила
	// «четыре» при шести.
	logger.Info("kaname listening",
		"public_endpoint", publicAddr,
		"internal_endpoint", internalAddr)

	gracefulTimeout := cfg.APIServer.GracefulShutdown
	if gracefulTimeout <= 0 {
		gracefulTimeout = 10 * time.Second
	}

	// Слушатели HTTP корпоративного SSO (SCIM + SAML) не входят в этот сервис;
	// вход, сессии и выпуск токенов принадлежат самому сервису, без внешнего
	// поставщика личности.

	// Параллельный запуск
	// публичного сервера, внутреннего сервера и ожидания завершения через
	// `errgroup.Group` (`golang.org/x/sync/errgroup`).
	// Изоляция отказов: первая ошибка / SIGTERM / SIGINT запускает
	// плавную остановку ОБОИХ серверов. sync.Once гарантирует, что параллельные
	// сигналы (SIGTERM одновременно с падением внутреннего сервера) не сделают
	// двойной GracefulStop.
	// Собственная отмена счётчика допуска: он обязан вернуть управление и тогда,
	// когда гашение начал крах слушателя, а не сигнал. Общего контекста для
	// этого мало — он сигнальный.
	admissionCtx, stopAdmission := context.WithCancel(context.Background())
	defer stopAdmission()

	// КОРЕНЬ ГАШЕНИЯ — ОДНА РУЧКА НА ОБЕ ПРИЧИНЫ (kacho#2506).
	//
	// Причин гашения две: сигнал среды и КРАХ слушателя, дренажа, поверхности.
	// Сигнальный контекст знает одну — отменить его изнутри нечем, его отмена
	// стоит `defer`-ом и срабатывает уже ПОСЛЕ `group.Wait()`. Поэтому фоновые
	// задачи берут контекст ОТСЮДА: он производен от сигнального (сигнал гасит
	// его транзитивно) и отменяется гашением по краху.
	//
	// Разбор цены прежнего устройства — в шапке `root_shutdown.go`; здесь он не
	// пересказывается.
	rootShutdown := newRootShutdown(ctx, func() {
		// ПЕРВЫМ делом — снять под из ротации: kubelet перестаёт слать
		// трафик ДО того, как серверы начнут отказывать. Порядок здесь и
		// есть предмет: флип после остановки не успевает ничего.
		readiness.SetShuttingDown()
		stopAdmission()
		stopGRPCBounded(internalSrv, gracefulTimeout)
		stopGRPCBounded(grpcSrv, gracefulTimeout)
		// Поверхности гасятся ОДНОЙ отменой их общего контекста. Прежде здесь
		// стояли одинаковые блоки со своим сроком в каждом, и каждая новая
		// поверхность требовала следующего — то есть место, где поверхность
		// забывают погасить, воспроизводилось при каждом добавлении. Числа
		// здесь нет намеренно: оно росло молча (в день заведения комментарий
		// говорил «четыре»), а перечень выводится из `httpSurfaces`.
		stopSurfaces()
	})
	defer rootShutdown.Stop()
	// taskCtx — контекст ФОНОВЫХ ЗАДАЧ. Отдельное имя, а не затенение `ctx`:
	// одно имя на два контекста читалось бы как один, и следующий взял бы
	// сигнальный, думая, что берёт корневой.
	taskCtx := rootShutdown.Context()
	triggerShutdown := rootShutdown.Trigger

	tasks := []func() error{
		// Cancellation returns an uncommitted recovery request to the
		// shared queue without exposing a partial code or letter.
		func() error {
			if lane != nil && lane.recovery != nil {
				lane.recovery.RunRecovery(taskCtx)
			}
			return nil
		},
		// Счёт допущенных и отвергнутых по каждому слушателю. Печатается ВСЕГДА,
		// включая нули: «ноль отказов за всю жизнь контроля» обязано быть
		// заметно, иначе мёртвый ограничитель невидим.
		func() error {
			admission.report(admissionCtx, logger)
			return nil
		},
		// Р4 invalidation watcher: работает ВСЕГДА (включая остановку новых обменов
		// WorkloadFederationExchangeEnabled=false), чтобы проверка и отзыв ранее
		// выданных токенов федерации продолжали сходиться без разрыва (kaname#1186,
		// ADR-0008). При временной недоступности БД OnFeedError не очищает локальный
		// кэш человеческих церемоний (authz-failclosed), т.к. presentedcred обходит
		// положительный кэш для токенов service_account и проверяет их напрямую
		// fail-closed через tokenrevocation.
		func() error {
			if presentedReader == nil {
				return nil
			}
			watcherLog := logger.With(slog.String("component", "workload_federation_invalidation_watcher"))
			watcher := workloadfed.NewInvalidationWatcher(workloadfed.InvalidationWatcherConfig{
				Feed:         kanamepg.NewWorkloadFederationRepo(pool),
				PollInterval: 250 * time.Millisecond,
				OnFlushAll:   presentedReader.InvalidateAll,
				OnFeedError: func(err error) {
					watcherLog.Warn("workload federation invalidation feed temporarily unreachable (SA tokens remain fail-closed via revocation store)",
						slog.String("err", err.Error()))
				},
				Logger: watcherLog,
			})
			watcher.Run(taskCtx)
			return nil
		},
		// публичный сервер gRPC
		func() error {
			err := grpcSrv.Serve(listener)
			if err != nil && !errors.Is(err, grpc.ErrServerStopped) {
				triggerShutdown()
				return fmt.Errorf("public grpc server: %w", err)
			}
			return nil
		},
		// внутренний сервер gRPC (административный, наружу не публикуется)
		func() error {
			err := internalSrv.Serve(internalListener)
			if err != nil && !errors.Is(err, grpc.ErrServerStopped) {
				logger.Error("internal grpc server stopped", "err", err)
				triggerShutdown()
				return fmt.Errorf("internal grpc server: %w", err)
			}
			return nil
		},
		// Задача-ожидатель: ЛЮБАЯ причина гашения → graceful-stop обоих + дрейн
		// LRO worker'ов. Ждёт КОРНЕВОЙ контекст, а не сигнальный: прежняя
		// редакция просыпалась только по сигналу, и при крахе слушателя
		// `group.Wait()` не возвращался вовсе (kacho#2506).
		func() error {
			rootShutdown.Await()
			drainCtx, cancelDrain := context.WithTimeout(context.Background(), 3*gracefulTimeout)
			defer cancelDrain()
			if err := operations.Wait(drainCtx); err != nil {
				logger.Warn("operations workers did not finish in time",
					"err", err, "active", operations.Active())
			}
			return nil
		},
	}

	// Опциональные фоновые задачи Р4 (OIDC_JWKS syncer и E05 SIEM outbox shipper).
	// По умолчанию выключены; некорректная конфигурация отказывает в старте до открытия слушателей.
	workloadOpsTasks, opsErr := buildWorkloadOpsTasks(taskCtx, pool, logger, os.Getenv)
	if opsErr != nil {
		stopSurfaces()
		return startupFailureAt(opsErr)
	}
	tasks = append(tasks, workloadOpsTasks...)

	// Не-gRPC поверхности. Порты привязываются ЗДЕСЬ, до постановки задач:
	// занятый адрес есть ошибка посадки, и узнать о ней надо до того, как процесс
	// объявит себя поднявшимся. Прежде подъём целиком уезжал в задачу супервизора,
	// и отказ привязки становился кодом возврата процесса, успевшего сколько
	// угодно проработать.
	//
	// Ожидание ставится задачей ВСЕГДА, даже когда поверхность объявлена
	// выключенной: тогда оно сразу возвращается, а причина уже названа в журнале.
	// Условная постановка вернула бы то самое молчание, ради устранения которого
	// выключение стало объявлением.
	for _, surface := range httpSurfaces {
		wait, serr := servicehost.ServeSurface(surfaceCtx, surface.desc)
		if serr != nil {
			stopSurfaces()
			return startupFailureAt(fmt.Errorf("поверхность %q (%s): %w",
				surface.desc.Spec().Name, surface.knob, serr))
		}
		tasks = append(tasks, func() error {
			if werr := wait(); werr != nil {
				logger.Error("не-gRPC поверхность остановлена с ошибкой",
					"surface", string(surface.desc.Spec().Name),
					"knob", surface.knob, "err", werr)
				triggerShutdown()
				return fmt.Errorf("поверхность %q (%s): %w",
					surface.desc.Spec().Name, surface.knob, werr)
			}
			return nil
		})
	}
	// Корпоративное SSO (SCIM + SAML) этим набором слушателей не обслуживается.

	// ДРЕНАЖА ЖУРНАЛА НАМЕРЕНИЙ ЗДЕСЬ НЕТ — снят вместе с адресатом.
	//
	// Он читал `kaname.fga_outbox` и применял каждую строку к внешнему движку
	// отношений. Движка нет; журнал ОСТАЁТСЯ и остаётся не «на всякий случай»:
	// прямой факт, из которого форма собирает вердикт, складывается ИЗ ЭТОГО ЖУРНАЛА
	// триггером (миграция 0098). Снять журнал вместе с дренажом значило бы обесточить
	// источник собственного вердикта — и обесточить тихо: таблица осталась бы на
	// месте, запросы продолжили бы исполняться, а ответы поехали бы в сторону отказа.

	// ТОЛЧКА К КРАЮ ЗДЕСЬ НЕТ — направление развёрнуто (задача kacho#1024).
	//
	// Здесь стоял дренаж `kaname.subject_change_outbox`, который дозванивался до
	// края и гасил его кэш решений. Это было ребро ИЗ ЛИСТА ОБРАТНО К ПОТРЕБИТЕЛЮ:
	// iam объявлен листом графа рёбер — его зовут, он не зовёт никого, — а адрес края
	// был вдобавок ОБЯЗАТЕЛЬНОЙ ручкой, поэтому владелец прав не поднимался там, где
	// края нет вовсе. Именно это делало вынос iam отдельным продуктом невыразимым.
	//
	// Соединение открывает ПОТРЕБИТЕЛЬ: край сам читает журнал смены субъекта
	// курсором (`InternalIAMService.PollSubjectChanges`, провязано у края) и гасит
	// свой кэш сам. Владелец прав о крае больше не знает и знать ему нечем.
	//
	// ЖУРНАЛ ОСТАЁТСЯ и остаётся не «на всякий случай»: он и есть то, что читает
	// потребитель. Изменилась его природа — из очереди с доставкой он стал журналом
	// с курсором: выборка идёт по `id > $1`. Величин доставки у него больше НЕТ —
	// `sent_at`/`attempt_count`/`last_error`/`notified_at` сняты вместе с частичным
	// индексом по неотправленным строкам, после того как писателей не осталось
	// (миграция 20260829181500, задача kacho#1396). Схема перестала обещать доставку,
	// которой нет, а не только перестала её выполнять.

	// Наблюдаемость очереди компенсаций: глубина, возраст самой старой
	// недоставленной строки, число отравленных. Дренажа у неё нет — нет ни
	// производителя, ни исполнителя (kaname#363), — и скан держит видимыми
	// строки, пережившие прежнюю посадку. Скан не мутирует таблицу и не может
	// уронить под — ошибки логируются.
	tasks = append(tasks, func() error {
		runProviderCompensationMetrics(taskCtx, pool, metricsReg.OutboxRecorder(), logger)
		return nil
	})

	// ПИСЬМО ПРИГЛАШЕНИЯ: дренаж очереди, возврат отравленных строк и
	// наблюдаемость (приёмка ID-MAIL-1, Р23/Р25; §10 пп. 20–21).
	//
	// Намерение отправить письмо со-коммичено строкой приглашения в её же
	// транзакции, а исполняется ЗДЕСЬ — at-least-once, поэтому оно переживает и
	// смерть процесса, и недоступность почтового узла. Дренаж поднимается
	// ВСЕГДА, в том числе при необъявленной почтовой полосе: тогда отправитель
	// на каждой попытке даёт наблюдаемый исход «настройка» — громко и в свою
	// клетку счётчика, — а не молчит. Не поднять его значило бы завести очередь,
	// у которой нет исполнителя: намерения копятся, письма не уходят, и всё
	// выглядит работающим, потому что приглашение-то создаётся.
	inviteMailDrainerTask, imerr := buildInviteMailDrainer(
		pool, cfg, metricsReg.InviteMailRecorder(), logger)
	if imerr != nil {
		_ = listener.Close()
		_ = internalListener.Close()
		return startupFailureAt(fmt.Errorf("invite mail drainer wiring: %w", imerr))
	}
	tasks = append(tasks, func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				logger.Error("invite mail drainer panicked", "panic", r)
				err = fmt.Errorf("invite mail drainer panic: %v", r)
			}
			if err != nil {
				triggerShutdown()
			}
		}()
		return inviteMailDrainerTask(taskCtx)
	})
	// Наблюдение и уборка доставленной почты. Сроки повторов хранит
	// общая очередь, которую читают отправители на каждой реплике.
	// Ошибка сборки останавливает старт: уборка, собранная молча и не
	// исполняющаяся, оставляет очередь расти вечно.
	if berr := startInviteMailBackstop(
		taskCtx, pool, cfg, metricsReg.OutboxRecorder(), logger); berr != nil {
		_ = listener.Close()
		_ = internalListener.Close()
		return startupFailureAt(fmt.Errorf("invite mail backstop wiring: %w", berr))
	}
	// СКАНА ЖУРНАЛА СМЕНЫ СУБЪЕКТА ЗДЕСЬ НЕТ — у него больше нет предмета.
	//
	// Он мерил ДОСТАВКУ: возраст самой старой неотправленной строки и число
	// отравленных. Обе величины имеют смысл, только пока строки кто-то помечает
	// отправленными. С разворотом направления (задача kacho#1024) таких не осталось:
	// потребитель читает журнал курсором. Колонки, по которым скан считал, сняты
	// следом (задача kacho#1396) — теперь его нельзя не только осмыслить, но и написать.
	//
	// Оставленный скан отвечал бы РАСТУЩИМ возрастом на исправной службе — тревога,
	// которая звонит всегда, есть тревога, которую отключают первой. Ровно это уже
	// случилось у соседней очереди, и её разбор стоит абзацем выше в
	// `outbox_metrics_wiring.go`.
	// Журнал аудита: состояние очереди. Теперь у неё есть доставка (вывоз
	// ниже), поэтому величины сканера читаются как обычно: глубина падает,
	// возраст головы ограничен сверху. До появления приёмника они лишь делали
	// молчание слышимым — растущая глубина и стареющая голова были верным
	// описанием, а не сигналом сбоя.
	tasks = append(tasks, func() error {
		runAuditOutboxMetrics(taskCtx, pool, metricsReg.OutboxRecorder(), logger)
		return nil
	})
	// Очередь сверки прав: состояние. У неё есть и доставка (дренаж ниже), и
	// отсечка (kacho#2050) — а отсечка без наблюдаемости делает отказ ТИХИМ: строка,
	// перешагнувшая порог, из клейма выпадает и перестаёт жаловаться. Разбор —
	// `reconcile_outbox_metrics_wiring.go`.
	tasks = append(tasks, func() error {
		runReconcileOutboxMetrics(taskCtx, pool, metricsReg.OutboxRecorder(), logger)
		return nil
	})
	// Журнал аудита: вывоз в приёмник. Строится ДО запуска задач, чтобы ошибка
	// сборки останавливала старт, а не всплывала фоном: журнал, который не
	// вывозится, снаружи неотличим от журнала, в котором нечего вывозить.
	auditShipper, err := buildAuditShipper(pool, metricsReg.OutboxRecorder(), logger)
	if err != nil {
		_ = listener.Close()
		_ = internalListener.Close()
		return startupFailureAt(fmt.Errorf("audit shipper wiring: %w", err))
	}
	tasks = append(tasks, func() error {
		return auditShipper.Run(taskCtx)
	})
	// ВОЗВРАТА ОТРАВЛЕННЫХ СТРОК у журнала нет, и это следствие контракта
	// приёмника, а не упущение: класса «не приму никогда» у него не существует,
	// поэтому травить нечего — непринятая запись ждёт следующей попытки.

	// Рост числа ЛИЧНОСТЕЙ. Потолок на аккаунты личности (484002) обходится
	// заведением личностей, и это накопление не производила ни одна величина:
	// «личностей за всё время» и «сколько их появилось за час» не спрашивал
	// никто. Замер читает НАКОПИТЕЛЬНЫЙ журнал (задача kacho#619) — падать этой величине
	// некуда, поэтому над ней определён рост, — и держит рядом счётчик своих
	// исходов, иначе ноль на витрине означал бы сразу и «личностей не было», и
	// «замер не снят». Это страховка, а не мера: отказ по такому порогу пришёл бы
	// следующему честному человеку, поэтому порог только наблюдается.
	// Петля обновления снимка каталога. БЕЗ НЕЁ снимок наполняется однажды на
	// старте и больше не перечитывается: снятие модуля перестаёт доезжать до
	// пути запроса до перезапуска службы, и состояние не сходится само (kacho#1945).
	// Отказ круга петлю не прерывает — он уже сообщён журналом и счётчиком, а
	// прекращение обновлений сменило бы ограниченное отставание на бессрочное.
	// Провязку держит гейт `TestIAM1945_CatalogSnapshotBuiltByTheRootIsAlsoStartedByIt`:
	// построенный корнем снимок обязан быть им же и запущен.
	tasks = append(tasks, func() error {
		catalogSnapshot.Run(taskCtx, catalogSnapshotRefreshPeriod())
		return nil
	})
	if publication != nil {
		tasks = append(tasks, func() error {
			return runPublishedAuthorization(taskCtx, publication.store, publication.poll, logger)
		})
	}

	identityGrowth := newIdentityGrowthSampler(kanamepg.NewIdentityGrowthRepo(pool))
	metricsReg.NewIdentityGrowthCollector(identityGrowth.Counts)
	tasks = append(tasks, func() error {
		identityGrowth.Run(taskCtx, logger)
		return nil
	})

	// Работник согласования начального администратора. Выдаёт `system_admin@cluster_root`
	// пользователю из KANAME_BOOTSTRAP_ROOT_EMAIL и ставит
	// кортеж FGA в транзакционную fga_outbox, откуда триггер складывает
	// прямой факт тем же коммитом. Строка пользователя зеркалируется только при первом входе /
	// UPSERT фикстуры, что состязается со стартом, поэтому одноразовый вызов пропустил бы её,
	// и кортеж администратора кластера не записался бы вообще (дефект B). Работник повторяет попытки, пока
	// выдача не закоммитится; по контракту нефатален (удобство запуска по возможности,
	// никогда не жёсткий страж). Без действия, когда переменная окружения не задана.
	bootstrapEmail := os.Getenv("KANAME_BOOTSTRAP_ROOT_EMAIL")
	bootstrapReconciler := seed.NewBootstrapReconciler(
		func(ctx context.Context) (seed.BootstrapAdminResult, error) {
			if publication != nil {
				pinned, generation, err := publication.writers.resolve(ctx)
				if err != nil {
					return seed.BootstrapAdminResult{}, err
				}
				ctx = generation.contract.Context(pinned)
			}
			return seed.RunBootstrapAdmin(ctx, pool, logger, seed.BootstrapAdminInput{Email: bootstrapEmail})
		},
		seed.BootstrapReconcilerConfig{
			Interval: 10 * time.Second,
			Logger:   logger.With(slog.String("component", "bootstrap_admin_reconciler")),
			// Исход КАЖДОЙ попытки уезжает счётчиком: петля незавершающая по
			// контракту и на неисполнимом посеве печатает только Debug, поэтому
			// «доступ не выдан ни разу» иначе неотличимо от «выдан сразу».
			Observer: metricsReg.NewBootstrapAdminRecorder(),
		},
	)
	tasks = append(tasks, bootstrapAdminTask(logger, bootstrapEmail, func() error {
		return bootstrapReconciler.Run(taskCtx)
	}))

	// γ — работник согласования (эпик «AccessBinding в области ресурса», D7). Вычитывает
	// resource_reconcile_outbox (Q1=(c): события, атомарно записанные
	// RegisterResource) → заново оценивает привязки, ссылающиеся на изменённый
	// объект (принадлежность селектору / включение byName / проверка PENDING→ACTIVE),
	// И периодически обходит все привязки с селектором (D12, дополнительная защита),
	// а также снимает привязки с истёкшим TTL (D9, немедленный отзыв). Работник внутри процесса, без нового
	// развёртывания; по контракту нефатален.
	reconcileAdapter := kanamepg.NewReconcileAdapter(pool, catalogSnapshot)
	reconcileEngine := reconcile.New(reconcileAdapter,
		logger.With(slog.String("component", "rsab_reconciler")), catalogSnapshot).
		WithSizeRecorder(svcs.bindingSizeRecorder)
	signedReconcile := publication != nil || cfg.AuthorityProtocol.Participant()
	if signedReconcile {
		if cfg.Logger.BindingTiming {
			reconcileEngine.EnableBindingMaterializationTiming(logger)
		}
		if err := wireBackgroundAuthorityParticipants(reconcileEngine, bindingStageParticipant, resourceObjectParticipant, groupObjectParticipant); err != nil {
			return startupFailureAt(err)
		}
	}
	if resourceParticipant != nil {
		if err := svcs.wireGen1RoleOrBindingGenerationWorker(reconcileEngine); err != nil {
			return startupFailureAt(err)
		}
	}

	// resource_reconcile_outbox дренажится NOTIFY-driven (паритет с fga_outbox drainer):
	// AFTER INSERT триггер (миграция 0042) шлет pg_notify на канал
	// kaname_resource_reconcile_outbox, reconcileAdapter LISTEN'ит его и будит worker —
	// смена меток ресурса материализует label-selector грант в пределах одного reconcile-
	// прохода, а не ждет poll-тика. DrainInterval теперь poll-fallback на пропущенный NOTIFY
	// (idle-conn-reset): NOTIFY несет latency, поэтому дефолт поднят со 150ms до 1s — реже
	// холостых claim'ов, а recovery при потере NOTIFY все равно ≤1s (и под 30s sweep'ом).
	// Sweep (полный проход) остается 30s как defense-in-depth. Оба интервала override-ятся env.
	//
	// Обе величины — ВТОРАЯ ступень цепочки отзыва гранта, и обе судятся при
	// старте: посадка, объявившая обход шире потолка политики, процесс не
	// поднимает. Пара читается ОДИН раз и той же парой уезжает в воркер —
	// прочтя ручку дважды, страж и воркер разошлись бы там, где переменную
	// меняли между вызовами. Разбор — `reconcile_window.go`.
	reconcileWindows := readReconcileWindows()
	if err := reconcileWindows.validate(authz.RevocationPolicy.MaterializationCeiling); err != nil {
		return startupFailureAt(err)
	}
	convergeWindows := readBindingConvergeWindows()
	hostname, err := os.Hostname()
	if err != nil {
		return startupFailureAt(fmt.Errorf("binding worker identity: %w", err))
	}
	bindingWork := kanamepg.NewBindingWorkQueue(pool, hostname).ForRelease(buildRevision)
	reconcileWorker := seed.NewReconcileWorker(reconcileEngine, reconcileAdapter, seed.ReconcileWorkerConfig{
		Work:                       bindingWork,
		BindingTimeout:             convergeWindows.BindingTimeout,
		SweepInterval:              reconcileWindows.Sweep,
		DrainInterval:              reconcileWindows.Drain,
		InitialSweepViaConvergence: signedReconcile,
		Notify:                     reconcileAdapter,
		Logger:                     logger.With(slog.String("component", "rsab_reconciler")),
	})
	tasks = append(tasks, func() error {
		logger.Info("rsab reconciler-worker starting (selector membership + containment + expiry)")
		return reconcileWorker.Run(taskCtx)
	})

	// Досев и сводящий проход на старте (старт не роняют): (1) выдача владельца
	// аккаунтам, которых миграция не видела (идемпотентный SQL); (2) СВОДЯЩИЙ
	// проход по одному снимку действующих выдач с общей очередью всех
	// реплик; (3) отчёт сверки, журналируемый как ворота.
	// Обход по таймеру реконсайлера выше держит сведёнными выдачи с селектором и
	// с двумя и более субъектами; у выдачи одному субъекту лишний кортеж после
	// смены вычисления снимает только сводящий проход, поэтому он повторяется по
	// такту (kaname#1006). Один BackfillAdapter над пулом — у прохода и у отчёта.
	backfillAdapter := kanamepg.NewBackfillAdapter(pool)
	// Сводящий проход — путь отзыва лишнего кортежа у выдачи одному субъекту
	// (kaname#1006): у каждой выдачи свой срок, исход по выдаче — в счётчик, и
	// проход повторяется по такту (задача ниже), а не только при старте. Ручки —
	// `binding_converge_wiring.go`, читаются один раз.
	backfillRunner := seed.NewBackfillRunner(
		reconcileEngine,
		backfillAdapter,
		seed.BackfillConfig{
			Work:           bindingWork,
			Interval:       convergeWindows.Interval,
			Logger:         logger.With(slog.String("component", "p8_backfill")),
			BindingTimeout: convergeWindows.BindingTimeout,
			Observer:       metricsReg.NewBindingConvergeRecorder(),
		},
	)
	// Такт стартует ПОСЛЕ стартовой задачи досева (на любом её исходе): первый
	// проход обязан идти после пересчёта проекций ролей, а не наперегонки с ним.
	startupSeedDone := make(chan struct{})
	tasks = append(tasks, func() error {
		select {
		case <-startupSeedDone:
		case <-taskCtx.Done():
			return nil
		}
		backfillRunner.RunEvery(taskCtx, convergeWindows.Interval)
		return nil
	})
	verifyGate := seed.NewVerifyGate(backfillAdapter,
		logger.With(slog.String("component", "p8_verify_gate"))).
		// Страж перехода на Design-B: НАСТОЯЩИЙ FGA Check требуемой тройки отношения
		// каждой активной привязки доказывает, что материализованный кортеж v_* РАЗРЕШАЕТ
		// отношение контроля из каталога, а не просто что журнал
		// не пуст (слепое пятно класса дефекта Design-A). Безопасен при nil: деградация FGA →
		// нефатальный пропуск.
		WithRelationChecker(svcs.ownGates)
	// Уборка выдач, чья область УЖЕ УДАЛЕНА (kacho#810, продолжение kacho#792).
	//
	// ПОЧЕМУ ПЕРЕД ПОДМЁТКОЙ РЕКОНСАЙЛА, А НЕ ПОСЛЕ. Подмётка обходит КАЖДУЮ
	// активную выдачу и материализует её кортежи — включая висячие. Пойди уборка
	// второй, тот же старт сперва выписал бы кортежи выдачам, которые сам же
	// сейчас снимет: лишняя работа, лишние строки очереди и пара «выдача-отзыв» на
	// одном ключе партиции. Уборка первой снимает строки до того, как подмётка их
	// увидит, и обходу нечего материализовать.
	//
	// ПОЧЕМУ ЭТО БЕЗОПАСНО ЗАПУСКАТЬ САМО. Обе таблицы — и `access_bindings`, и
	// `projects`/`accounts` — лежат в ОДНОЙ базе iam, то есть в одной единице
	// снятия и восстановления копии. Состояния «проекты потерялись, выдачи
	// остались» согласованное восстановление не производит по построению,
	// поэтому порога вида «слишком много, отказываюсь» здесь нет: на живом стенде
	// висячими были 145 выдач из 193, и любой правдоподобный порог отказал бы
	// ровно там, где уборка и нужна. Радиус одного старта ограничен потолком
	// прогона, каждая область оставляет событие аудита.
	orphanScopeLogger := logger.With(slog.String("component", "orphan_scope_sweep"))
	orphanScopeSweeper := newOrphanScopeSweeper(kanameRepo, kanamepg.NewOrphanScopeAdapter(pool).ForRelease(buildRevision),
		seed.OrphanScopeConfig{Logger: orphanScopeLogger}, publication)
	// Проход по строкам зеркала, оставшимся БЕЗ РОДИТЕЛЯ (`kacho#2051`).
	//
	// Провязан РЯДОМ с уборкой висячих областей и по тем же причинам: обе читают
	// собственную базу iam, обе ограничивают координацию одной переписью БД и
	// ограничены потолком прогона. Ключи замков РАЗНЫЕ ("OSSW" против "OMSW") —
	// два разных прохода не вправе исключать друг друга.
	//
	// Стартовый проход только называет строки. Изменения, выводимые из
	// сохранённой цепи, проводит владелец базы через отдельную команду migrator.
	orphanMirrorSweeper := seed.NewOrphanMirrorSweeper(kanamepg.NewOrphanMirrorAdapter(pool).ForRelease(buildRevision),
		seed.OrphanMirrorConfig{Logger: logger.With(slog.String("component", "orphan_mirror_sweep"))})
	// Проход по строкам зеркала, чей проект НАЗВАН и не резолвится (стадия S2
	// приёмки `non-empty-project-is-not-deleted.md`, kacho#1231).
	//
	// Предмет не пересекается с проходом выше: тот берёт строки без родителя
	// вовсе, этот — с родителем, которого нет. Это остаток, который отказ по
	// непустоте не закрывает по построению (окно доставки регистрации), и без
	// прохода он невидим: такую строку не видит ни одна выдача и не назовёт ни
	// один отказ. Проход ничего не удаляет и родителя не выдумывает — только
	// называет и печатает перепись; свой ключ замка ("OMPN"), свой потолок.
	danglingProjectMirrorSweeper := seed.NewDanglingProjectMirrorSweeper(
		kanamepg.NewDanglingProjectMirrorAdapter(pool).ForRelease(buildRevision),
		seed.DanglingProjectMirrorConfig{Logger: logger.With(slog.String("component", "dangling_project_mirror_sweep"))})
	// Счётчик исходов пересчёта проекции глаголов роли — по одной системной роли.
	// Успехи считаются наравне с отказами: без знаменателя «ноль отказов» не
	// отличается от «пересчёта не было вовсе».
	roleVerbReseed := metricsReg.NewRoleVerbReseedRecorder()
	// Счётчик исходов пересчёта проекции объявленных сегментов правила — своя
	// метрика, а не метка у соседней: у полос разные предметы, и общая метка
	// поднимала бы тревогу одинаково там, где арендатор получает отказ, и там,
	// где перестаёт работать наша собственная проверка (kacho#1821).
	ruleRefReseed := metricsReg.NewRuleRefReseedRecorder()
	runMaintenance := func(maintenanceCtx context.Context, atStartup bool) error {
		if err := maintenanceCtx.Err(); err != nil {
			return err
		}
		if atStartup {
			if ores, oerr := orphanScopeSweeper.RunOnce(maintenanceCtx); oerr != nil && maintenanceCtx.Err() == nil {
				orphanScopeLogger.Warn("orphan-scope sweep failed (scheduled for retry)",
					slog.Any("err", oerr),
					slog.Int("scopes_revoked", ores.ScopesRevoked),
					slog.Int("bindings_revoked", ores.BindingsRevoked))
			}
		} else if planned, count, err := orphanScopeSweeper.Plan(maintenanceCtx); err != nil {
			if maintenanceCtx.Err() == nil {
				orphanScopeLogger.Warn("orphan-scope census failed (scheduled for retry)", slog.Any("err", err))
			}
		} else if planned {
			orphanScopeLogger.Info("orphan-scope census complete", slog.Int("scopes_scheduled", count))
		}
		// Перепись прохода по зеркалу печатается НА ЛЮБОМ исходе, включая чистый:
		// «сирот ноль» обязано быть отличимо от «проход не состоялся», а строки
		// журнала у этих двух случаев иначе одинаковы — их нет.
		if err := maintenanceCtx.Err(); err != nil {
			return err
		}
		if mres, merr := orphanMirrorSweeper.RunOnce(maintenanceCtx); merr != nil {
			if maintenanceCtx.Err() == nil {
				logger.Warn("orphan-mirror sweep failed (scheduled for retry)",
					slog.Any("err", merr), slog.String("census", mres.Census()))
			}
		} else if mres.Executed {
			logger.Info("orphan-mirror sweep: "+mres.Census(),
				slog.Int("left_to_owner", len(mres.LeftToOwner)))
		}
		// Перепись прохода по родителю-проекту печатается на ЛЮБОМ исходе,
		// включая чистый, и на чистом дереве проход ПРОХОДИТ, а не падает:
		// проверка, падающая на достижении своей цели, толкает держать сироту
		// ради зелёного.
		if err := maintenanceCtx.Err(); err != nil {
			return err
		}
		if dres, derr := danglingProjectMirrorSweeper.RunOnce(maintenanceCtx); derr != nil {
			if maintenanceCtx.Err() == nil {
				logger.Warn("dangling-project-mirror sweep failed (scheduled for retry)",
					slog.Any("err", derr), slog.String("census", dres.Census()))
			}
		} else if dres.Executed {
			logger.Info("dangling-project-mirror sweep: "+dres.Census(),
				slog.Int("named", len(dres.Named)), slog.Bool("truncated", dres.Truncated))
		}
		return maintenanceCtx.Err()
	}
	startupMaintenanceDone := make(chan struct{})
	startupSeedTask := func(startupCtx context.Context) error {
		defer close(startupSeedDone)
		maintenanceErr := runMaintenance(startupCtx, true)
		close(startupMaintenanceDone)
		if maintenanceErr != nil {
			return maintenanceErr
		}
		// Разность зеркала и живого каталога — ЧИТАЕТСЯ, а не чинится
		// (kacho#1828). Держателем может быть только чтение: ключ на
		// `(dotted, live)` запретил бы снятие типа, пока у арендатора есть хоть
		// один такой ресурс, и довод записан у самого оператора вставки.
		//
		// Отзыв ОТНИМАЕТ доступ, поэтому проход ничего не отзывает и ничего не
		// роняет: решение по каждой неразрешимой строке принимает владелец. Чего
		// ему не хватало — ВЕЛИЧИНЫ: читатель в дереве был, а на поднятом стенде
		// его не спрашивал никто, и «разности нет» было неотличимо от «не
		// мерили» ни одной строкой журнала.
		//
		// Перепись печатается НА ЛЮБОМ исходе, включая чистый, и называет оба
		// числа. Уровень выбирается по НЕРАЗРЕШИМОЙ части: снятое с преемником —
		// объявленное свойство дерева, и жалоба на нём краснела бы после всякого
		// законного снятия типа.
		if err := startupCtx.Err(); err != nil {
			return err
		}
		if drows, dscanned, derr := resource_mirror.Divergence(startupCtx, pool); derr != nil {
			logger.Warn("resource-mirror divergence unread (next boot will retry)",
				slog.Any("err", derr))
		} else if census := resource_mirror.DivergenceCensus(drows, dscanned); len(
			resource_mirror.UnresolvableDivergence(drows)) > 0 {
			logger.Warn("resource-mirror divergence: "+census,
				slog.Int("unresolvable", len(resource_mirror.UnresolvableDivergence(drows))))
		} else {
			logger.Info("resource-mirror divergence: " + census)
		}
		if err := startupCtx.Err(); err != nil {
			return err
		}
		var oerr error
		startupFacts := catalogSnapshot.Facts()
		if publication == nil {
			oerr = seed.BackfillOwnerBindingsWithFacts(startupCtx, pool, startupFacts)
		} else {
			var pinned context.Context
			var generation *publishedWriterGeneration
			pinned, generation, oerr = publication.writers.resolve(startupCtx)
			if oerr == nil {
				oerr = seed.BackfillOwnerBindingsWithFacts(generation.contract.Context(pinned), pool, generation.snapshot.Facts)
			}
		}
		if oerr != nil {
			logger.Warn("p8 backfill: owner-binding data-backfill failed (sweep/next boot will retry)", slog.Any("err", oerr))
		}
		// Страж расхождения литерала и строк каталога отработал РАНЬШЕ — в
		// композиционном корне, до сборки служб (задача kacho#1816): его чтением
		// наполняется снимок каталога, а снимок нужен use-case'ам. Порядок,
		// ради которого страж заводился, этим не нарушен: пересчёт ниже
		// по-прежнему идёт ПОСЛЕ стража, поэтому расхождение не проявляется
		// отказом пересчёта — то есть чужой полосой.
		//
		// Пересчёт проекции «роль → тип объекта × глагол» — СВОЯ полоса отказа.
		//
		// Проекция есть то, из чего цепь вердикта собирает ответ «разрешено ли
		// действие». Пока её отказ приезжал сюда обёрнутым в ошибку досева выше,
		// он печатался уровнем ЧУЖОЙ полосы (`Warn` — «ожидаемое отклонение,
		// ретрай штатен»), и различить «база не ответила» от «механизм не
		// работает» было нечем. Полос две, и они расходятся по исходу:
		// транзиентная сообщается `Error` и старт не роняет (проекция
		// самолечащая, менять ограниченное отставание на полный отказ службы
		// нельзя); структурная — системные роли есть, пересеяна ни одна —
		// РОНЯЕТ старт, потому что «повтори позже» на ней есть ложь.
		if err := startupCtx.Err(); err != nil {
			return err
		}
		var verbs seed.RoleVerbReseedCensus
		var verr error
		var verbsSnapshot *authzsnapshot.Snapshot
		verbsCtx, verbsRepo, verbsFacts := startupCtx, kanameRepo, startupFacts
		if publication != nil {
			var generation *publishedWriterGeneration
			verbsCtx, generation, verr = publication.writers.resolve(startupCtx)
			if verr == nil {
				verbsSnapshot = generation.snapshot
				verbsRepo, verbsFacts = generation.repo, generation.snapshot.Facts
			} else if startupCtx.Err() == nil {
				logger.Error("пересчёт проекции глаголов роли отказал",
					slog.Any("err", verr),
					slog.Int("roles_examined", verbs.Examined),
					slog.Int("roles_reseeded", verbs.Reseeded),
					slog.Int("roles_failed", verbs.Failed))
			}
		}
		// Обе полосы выбирают входы одного пересчёта. Неподтверждённая
		// редакция не допускает отката к каталогу или писателю старого старта.
		if verr == nil {
			verbs, verr = seed.ReseedSystemRoleVerbs(verbsCtx, verbsRepo, pool, verbsFacts, roleVerbReseed)
			if verr != nil && (verbs.Completed || startupCtx.Err() == nil) {
				logger.Error("пересчёт проекции глаголов роли отказал",
					slog.Any("err", verr),
					slog.Int("roles_examined", verbs.Examined),
					slog.Int("roles_reseeded", verbs.Reseeded),
					slog.Int("roles_failed", verbs.Failed))
			}
		}
		// Перепись печатается ВСЕГДА, независимо от исхода: без неё «ноль
		// пересеянных» неотличимо от «ноль прочитанных».
		var queryCancel slog.Attr
		if verbs.FirstQueryCancel.Reason != "" {
			queryCancel = slog.Any("first_query_cancel", verbs.FirstQueryCancel)
		}
		logger.Info("перепись пересчёта проекции глаголов роли",
			slog.Int("roles_examined", verbs.Examined),
			slog.Int("roles_reseeded", verbs.Reseeded),
			slog.Int("roles_failed", verbs.Failed),
			slog.String("first_failure_stage", verbs.FirstFailureStage),
			slog.String("first_failure_class", verbs.FirstFailureClass),
			queryCancel,
			slog.Int("pairs", verbs.Pairs),
			slog.Bool("completed", verbs.Completed))
		structuralVerbsFailure := verbs.Structural()
		if structuralVerbsFailure && verbsSnapshot != nil {
			// Смена редакции во время обхода может закрыть все транзакции роли.
			// Структурный отказ подтверждается только действующей редакцией БД.
			if _, err := publication.rows.repo.ConfirmActivePublication(startupCtx, verbsSnapshot); err != nil {
				structuralVerbsFailure = false
				logger.Warn("редакция пересчёта проекции глаголов больше не подтверждена", slog.Any("err", err))
			}
		}
		if structuralVerbsFailure {
			return fmt.Errorf("пересчёт проекции глаголов роли: осмотрено %d системных ролей, "+
				"пересеяно 0 — повтор даст то же самое, и цепь вердикта собирает ответ "+
				"«разрешено ли действие» из строк, которых нет: %w",
				verbs.Examined, verr)
		}
		if !verbs.Completed {
			if err := startupCtx.Err(); err != nil {
				return err
			}
		}
		// Пересчёт проекции ОБЪЯВЛЕННЫХ СЕГМЕНТОВ правила — третья сторона того
		// же правила и СВОЯ полоса отказа (kacho#1821).
		//
		// Системная роль заводится сырым SQL миграции и путём пользовательской
		// роли не проходит никогда. Без этой полосы у роли, заведённой будущей
		// миграцией, строк `role_rule_ref` не появлялось бы вовсе — ключи
		// референта оказывались бы ни при чём, и молчаливый пропуск, ради
		// которого референт заводился, вернулся бы для системной половины.
		//
		// ПОЧЕМУ ЭТА ПОЛОСА НЕ РОНЯЕТ СТАРТ, в отличие от соседней. Проекция
		// глаголов есть то, из чего собирается ответ «разрешено ли действие»: её
		// отсутствие ОТНИМАЕТ доступ молча, и «повтори позже» на ней есть ложь.
		// Проекция сегментов — СТРАЖ ЦЕЛОСТНОСТИ правила: её отсутствие доступа
		// не отнимает, оно снимает проверку. Ронять службу целиком из-за
		// ненаписанного стража значило бы менять ограниченную потерю проверки на
		// полный отказ. Поэтому здесь `Error` плюс счётчик плюс перепись — и
		// структурная полоса НАЗВАНА в тексте, а не проглочена.
		if err := startupCtx.Err(); err != nil {
			return err
		}
		var refs seed.RuleRefReseedCensus
		var rerr error
		if publication == nil {
			refs, rerr = seed.ReseedSystemRoleRuleRefs(startupCtx, kanameRepo, pool, ruleRefReseed)
		} else {
			pinned, generation, err := publication.writers.resolve(startupCtx)
			if err != nil {
				rerr = err
			} else {
				refs, rerr = seed.ReseedSystemRoleRuleRefs(pinned, generation.repo, pool, ruleRefReseed)
			}
		}
		if rerr != nil && (refs.Completed || startupCtx.Err() == nil) {
			logger.Error("пересчёт проекции сегментов правила отказал",
				slog.Any("err", rerr),
				slog.Bool("structural", refs.Structural()),
				slog.Int("roles_examined", refs.Examined),
				slog.Int("roles_reseeded", refs.Reseeded),
				slog.Int("roles_failed", refs.Failed))
		}
		// Перепись печатается ВСЕГДА, независимо от исхода: без неё «ноль
		// пересеянных» неотличимо от «ноль прочитанных».
		logger.Info("перепись пересчёта проекции сегментов правила",
			slog.Int("roles_examined", refs.Examined),
			slog.Int("roles_reseeded", refs.Reseeded),
			slog.Int("roles_failed", refs.Failed),
			slog.Int("refs", refs.Refs),
			slog.Bool("completed", refs.Completed))
		if !refs.Completed {
			if err := startupCtx.Err(); err != nil {
				return err
			}
		}
		// Перепись встроенного доступа. Системные выдачи можно ОТОЗВАТЬ — это и есть
		// предмет kacho#893/#895, — поэтому их отсутствие обязано быть видно оператору, а
		// не выглядеть поломкой продукта.
		if err := startupCtx.Err(); err != nil {
			return err
		}
		seed.LogSystemGrantCensus(startupCtx, pool, logger.With(slog.String("component", "system_grants")))
		// Перепись прохода печатает сам проход, на любом исходе. Отказ старт не
		// роняет: отказавшие выдачи повторяет такт `RunEvery` (задача выше), без
		// перезапуска процесса.
		if err := startupCtx.Err(); err != nil {
			return err
		}
		res, berr := backfillRunner.RunOnce(startupCtx)
		if berr != nil {
			logger.Error("при стартовой сверке выдач зафиксирована ошибка",
				slog.Duration("interval", convergeWindows.Interval),
				slog.Any("err", berr))
		}
		if res.Executed && !res.PreviousOrigin {
			if err := startupCtx.Err(); err != nil {
				return err
			}
			report, verr := verifyGate.Verify(startupCtx)
			if verr != nil {
				logger.Warn("p8 verify-gate: verify failed", slog.Any("err", verr))
			} else {
				logger.Info("p8 verify-gate result (contract gated on no-access-loss)",
					slog.Bool("no_access_loss", report.NoAccessLoss),
					slog.Int("bindings_checked", report.BindingsChecked),
					slog.Int("failures", len(report.Failures)))
			}
			// ДЫМОВАЯ ПРОБА ПРЯМОГО ПУТИ НА СТАРТЕ СНЯТА (#119), и снята вместе с
			// предметом, а не ослаблена.
			//
			// Она заводила в БОЕВОМ зеркале поднятого кластера синтетический объект
			// ЧУЖОГО домена (`vpc.network`) внутри настоящего аккаунта. Две беды
			// сразу. Установка без модулей платформы такой живой строки каталога не
			// несёт — у пробы там нет предмета вовсе, при том что служба исправна.
			// И убирала она за собой половину: строка зеркала снималась, а строки
			// ведомости, которые проба вызвала своим сведением, оставались — и
			// следующий отчёт честно находил материализованное чтение на объекте,
			// которого больше нет. На чистой установке это печаталось отказом о
			// СОБСТВЕННОЙ синтетике, неотличимым для оператора от поломки.
			//
			// Свой тип вместо чужого не подошёл, и это ЗАМЕР, а не мнение: ни один
			// из семи собственных типов службы содержательного кортежа владельца не
			// материализует — материализуется зеркальный тип домена-потребителя.
			// Значит «проверять себя своим типом» этим механизмом невыразимо.
			//
			// Свойство, которое проба утверждала, покрыто интеграционно и без неё:
			// прямая материализация свежего объекта проверяется против настоящего
			// сведения (`Test224_OwnerWildcard_ForwardMaterializesContent`), и эта
			// проверка исполняется конвейером, тогда как отчёт на старте ничего не
			// гейтил.
			// Отчёт о том, РАЗРЕШАЮТСЯ ли материализованные чтения (F-12 / VBC-19):
			// настоящий Check по каждой тройке v_* активной выдачи. Именно отчёт:
			// вызывающий журналирует вердикт и ничего не переключает (#119).
			if err := startupCtx.Err(); err != nil {
				return err
			}
			relReport, rerr := verifyGate.VerifyRelationSatisfiesAction(startupCtx)
			if rerr != nil {
				logger.Warn("p8 verify-gate: relation-satisfies-action check failed", slog.Any("err", rerr))
			} else {
				logger.Info("p8 verify-gate: do materialized read tuples resolve",
					slog.Bool("no_access_loss", relReport.NoAccessLoss),
					slog.Int("bindings_checked", relReport.BindingsChecked),
					slog.Int("failures", len(relReport.Failures)),
					slog.Int("admission_refused", len(relReport.Refusals)))
			}
		}
		return nil
	}
	tasks = append(tasks, func() error {
		return superviseStartupTask(taskCtx, triggerShutdown, startupSeedTask)
	})
	// A dead scanner leaves no marker. A peer can take over outstanding
	// work and schedule the next census without waiting for a rollout.
	tasks = append(tasks, func() error {
		orphanScopeSweeper.RunPending(taskCtx)
		return nil
	}, func() error {
		select {
		case <-startupMaintenanceDone:
		case <-taskCtx.Done():
			return nil
		}
		tick := time.NewTicker(maintenancePollInterval(buildRevision))
		defer tick.Stop()
		return pollMaintenance(taskCtx, triggerShutdown, tick.C, func(ctx context.Context) error {
			return runMaintenance(ctx, false)
		})
	})

	// Пересчёт ОЧЕРЕДИ глаголов правил (kaname#878) — своя задача, а не шаг
	// досева: он идёт, пока жив процесс (очередь пополняется и после опустения —
	// перекатка, сорванный пересчёт на старте), и досев за ним не ждёт. Пока роль в очереди, её строки селекторов несут верхнюю границу
	// глаголов («по роли»), и окно миграции открыто — поэтому перепись КАЖДОГО
	// прохода печатается с длиной очереди, а отказ прохода — уровнем Error.
	// Старт он не роняет: отказ роли оставляет её в очереди до следующего
	// прохода, а не отнимает доступ. Снимается вместе с переходным стражем схемы
	// при пустой очереди на всех установках (шапка `seed/selector_verbs_queue.go`).
	tasks = append(tasks, func() error {
		report := func(c seed.SelectorVerbsCensus, perr error) {
			attrs := []any{
				slog.Int("roles_examined", c.Examined),
				slog.Int("roles_regrained", c.Regrained),
				slog.Int("roles_failed", c.Failed),
				slog.Int("queue_pending", c.Pending),
			}
			if perr != nil {
				logger.Error("пересчёт очереди глаголов правил отказал", append(attrs, slog.Any("err", perr))...)
				return
			}
			logger.Info("перепись пересчёта очереди глаголов правил", attrs...)
		}
		var derr error
		if publication != nil {
			derr = seed.DrainPublishedSelectorVerbsQueue(taskCtx, pool, publication.writers.selectRoleProjection, selectorVerbsQueueRetry, report)
		} else {
			derr = seed.DrainSelectorVerbsQueue(taskCtx, kanameRepo, pool, catalogSnapshot, selectorVerbsQueueRetry, report)
		}
		if derr != nil && taskCtx.Err() == nil {
			logger.Error("пересчёт очереди глаголов правил остановлен", slog.Any("err", derr))
		}
		return nil
	})

	// Уборки по сроку — ресурсного журнала подписки (своим уборщиком, довод в
	// `subscription_wiring.go`) и таблиц службы — запускаются ЗДЕСЬ: после
	// последнего отказа старта и на корневом контексте задач (#253, шапка
	// `startRetentionSweeps`).
	if err := startRetentionSweeps(taskCtx, retentionSweeper, pool, cfg, logger); err != nil {
		return startupFailureAt(err)
	}

	var group errgroup.Group
	for _, task := range tasks {
		group.Go(task)
	}
	err = group.Wait()
	cancel()
	return startupFailureAt(err)
}

// identityUnary / identityStream — цепочка извлечения личности вызывающего,
// ОДНА на оба листенера.
//
// Пара, а не одиночный извлекатель: сначала классифицируется транспорт и
// снимается личность клиентского сертификата (CertIdentityExtract), и только
// потом переданная в метаданных личность конечного пользователя принимается —
// и только от пира, чья личность сертификата перечислена оператором.
//
// Список отправителей приходит ТОЛЬКО из конфигурации и никогда не задаётся
// здесь литералом: пустой список для corelib означает не «никому», а «любому
// пиру с проверенным сертификатом» (pkg/grpcsrv principalIsTrusted сужает круг
// лишь на непустом списке), и переданная личность становится субъектом решения о
// правах. Боевой режим на пустом списке не стартует (config.Validate →
// validateProductionTrustedForwarders).
//
// Почему список ОБЩИЙ на оба листенера. Законные отправители ходят и туда, и
// туда: api-gateway держит адреса обоих портов (KACHO_API_GATEWAY_IAM_GRPC :9090
// и ..._IAM_INTERNAL_GRPC :9091), consumer-модули берут проект на :9090 и зовут
// Check / fga-proxy на :9091, оператор пространств имён читает аккаунты и проекты
// на :9090. Внутренний периметр от сужения не освобождён — «internal = trusted»
// у нас запрещённое допущение. НА КАКОМ RPC отправитель вправе появиться,
// решают пер-RPC политики вызывающего (authzguard.PublicCallerPolicy на :9090,
// authzguard.CallerPolicy на :9091) — это ортогональный, второй слой.
// Домен доверия приходит ОТТУДА ЖЕ — из конфигурации, и никогда не задаётся
// здесь литералом. Круг отправителей отвечает на вопрос «кому позволено
// говорить за пользователя», домен — на предыдущий: чьи предъявители вообще
// наши. Скомпилированный домен означал бы, что установка меняет его только
// пересборкой: сертификаты выпускаются под доменом из величины профиля, и
// правка величины оставила бы принимающую сторону прежней — молча.
func identityUnary(cfg config.Config) []grpc.UnaryServerInterceptor {
	return grpcsrv.PrincipalExtractUnary(cfg.AuthN.TrustDomain(), cfg.AuthN.TrustedForwarders())
}

func identityStream(cfg config.Config) []grpc.StreamServerInterceptor {
	return grpcsrv.PrincipalExtractStream(cfg.AuthN.TrustDomain(), cfg.AuthN.TrustedForwarders())
}

// publicListenerChain собирает обе цепочки публичного слушателя. Пробы
// используют тот же сборщик, меняя зависимости слушателя.
func publicListenerChain(
	cfg config.Config,
	logger *slog.Logger,
	latency *grpcsrv.ServerLatency,
	permRegistry authzguard.DenyActionLookup,
	presentedReader *presentedcred.Reader,
	publicCallerPolicy *authzguard.PublicCallerPolicy,
	addressGate *authzguard.AddressGate,
	publicObjectDoor *authzguard.OwnDoor,
	publicationPin grpc.UnaryServerInterceptor,
	publicOperations operations.Repo,
) ([]grpc.UnaryServerInterceptor, []grpc.StreamServerInterceptor, error) {
	publicIDFormLink, err := publicObjectDoor.FormUnary(publicIDForm{})
	if err != nil {
		return nil, nil, err
	}

	publicUnary := append([]grpc.UnaryServerInterceptor{
		// Измеритель задержки первым — он оборачивает цепочку целиком, поэтому
		// длительность и код накрывают ВЕСЬ вызов, включая вопрос о доступе.
		// Стоя внутри решения о доступе, он оставил бы неизмеренным каждый отказ
		// по правам — то есть исход, ради которого метрику и смотрят.
		latency.UnaryServerInterceptor(grpcsrv.ListenerPublic),
		// Перехват паники непосредственно внутри метрик: паника любого следующего
		// перехватчика или обработчика превращается в записанный codes.Internal для ОДНОГО
		// запроса вместо падения всего процесса PDP (метрики всё равно
		// учитывают код Internal, поскольку восстановление находится внутри них).
		grpcsrv.UnaryPanicRecovery(logger),
		// Внешний среди перехватчиков прав, чтобы видеть отказ
		// ЛЮБОГО из них и обработчика: добавляет машиночитаемую причину,
		// по которой действует клиент. Особенно нужен там, где IAM сам решает права
		// по данным (строки, отфильтрованные областью): край не делает проверки
		// для каждого RPC, поэтому больше ничто на пути не называет действие, и отказ
		// по области прежде побайтово совпадал с промахом каталога. См. deny_details.go.
		authzguard.DenyDetailUnary(permRegistry),
	}, publicIdentityUnary(cfg, presentedReader)...)
	publicUnary = append(publicUnary,
		publicCallerPolicy.Unary(),
		addressGate.Unary(),
		authzguard.AntiAnonymousUnary(logger),
	)
	if publicationPin != nil {
		publicUnary = append(publicUnary, publicationPin)
	}
	publicUnary = append(publicUnary,
		// Проверка формы идёт после установления личности и закрепления
		// публикации. При неверной форме вопрос модели не требуется.
		publicIDFormLink,
		shared.OperationReplyUnary(publicOperations),
		// Дверь — ПОСЛЕДНЕЙ: субъект к этому месту уже назван и уже отсечён,
		// если он аноним, поэтому вопрос к модели задаётся только о том, кого
		// есть о чём спрашивать. Обратный порядок тратил бы обращение к модели
		// на запрос, который всё равно отвергнут.
		publicObjectDoor.Unary(),
	)
	publicStream := append([]grpc.StreamServerInterceptor{
		// Срок жизни подписки — своя серия и своя сетка корзин: это другая
		// величина, и общая с задержкой вызова не разрешала бы ни ту, ни другую.
		latency.StreamServerInterceptor(grpcsrv.ListenerPublic),
		grpcsrv.StreamPanicRecovery(logger),
	}, publicIdentityStream(cfg, presentedReader)...)
	publicStream = append(publicStream,
		publicCallerPolicy.Stream(),
		addressGate.Stream(),
		authzguard.AntiAnonymousStream(logger),
		// Та же дверь на второй полосе. Стримовых RPC у iam сегодня НОЛЬ
		// (`git grep -c 'returns (stream' -- proto/kaname/cloud/iam/v1` → 0),
		// поэтому провязка ничего не решает СЕЙЧАС и стоит здесь ради того,
		// чтобы решать, когда предмет появится: полоса без двери при полосе с
		// дверью — это различие, которого никто не принимал, и обнаружилось бы
		// оно первым же стримовым RPC. Соседняя политика провязана на обе полосы
		// по той же причине.
		publicObjectDoor.Stream(),
	)
	return publicUnary, publicStream, nil
}

// publicIdentityUnary / publicIdentityStream — цепочка личности ПУБЛИЧНОГО
// слушателя: общая пара извлечения плюс читатель предъявленного удостоверения.
//
// # Почему у публичного слушателя свой сборщик
//
// Слушателей два, и вопрос «чем вызывающий назвался» у них РАЗНЫЙ. К внутреннему
// дозванивается соседний модуль по mTLS, и предъявленное удостоверение там —
// лишний способ назваться, которого никто не просил. К публичному приходит
// арендатор, у которого в чужом облаке нет ни нашего края, чтобы передать
// личность, ни модульного сертификата; предъявленное — единственное, чем он
// располагает.
//
// # Почему ДОБАВЛЕНИЕ, а не своя сборка
//
// Читатель ДОПОЛНЯЕТ общую пару, а не заменяет её: собранная с нуля публичная
// цепочка потеряла бы круг разрешённых отправителей, и прежний путь отвалился
// бы молча — пробы внутреннего слушателя остались бы зелёными.
//
// # Читатель стоит НАД парой, и это единственная работающая форма
//
// Пара извлечения на двух ветках из трёх снимает носитель личности ЯВНЫМ
// снятием, и снятие имеет приоритет над любым последующим назначением — так
// устроен носитель платформы, и устроен намеренно. Читатель, поставленный
// после пары, назначил бы вызывающего, и назначение молча не доехало бы до
// обработчика. Поэтому читатель прогоняет пару сам и решает по её вердикту:
// полосы взаимно исключают друг друга, и решение о том, КТО звонит,
// принимается в одном месте. Держится это исходом, а не комментарием:
// личность, назначенная читателем, обязана доживать до обработчика.
//
// # Последнее звено — чем звонит человек, переданный краем
//
// За решением «кто звонит» стоит читатель переданного краем удостоверения
// (`internal/edgecredential`, kaname#677): номер записи сессии и номер
// выпуска, которыми край называет текущую сессию человека. Он берёт вердикт
// пары о доверенном отправителе и своего не заводит, поэтому стоит ПОСЛЕ неё и
// внутри этого сборщика: цепочка, собранная мимо сборщика, потеряла бы его
// молча, а пробы размещения (`edge_credential_chain_test.go`) собирают её им.
// Во внутренней цепочке привязку сессии читает только обработчик
// InternalOperationsService.ListIamOperations.
func publicIdentityUnary(cfg config.Config, presented *presentedcred.Reader) []grpc.UnaryServerInterceptor {
	pair := identityUnary(cfg)
	if presented == nil {
		return append(pair, edgecredential.Unary())
	}
	return []grpc.UnaryServerInterceptor{presented.UnaryOver(pair), edgecredential.Unary()}
}

func publicIdentityStream(cfg config.Config, presented *presentedcred.Reader) []grpc.StreamServerInterceptor {
	pair := identityStream(cfg)
	if presented == nil {
		return append(pair, edgecredential.Stream())
	}
	return []grpc.StreamServerInterceptor{presented.StreamOver(pair), edgecredential.Stream()}
}

// requireGRPCListenerMTLS — оба gRPC-слушателя обязаны идти под TLS в боевом
// режиме.
//
// M1 — инвариант старта: боевой режим ОБЯЗАН запускать внутренний слушатель кластера
// (:9091) с mTLS RequireAndVerifyClientCert. Иначе политика вызывающего для каждого RPC
// не имеет проверенного SAN модуля и любой достигший :9091
// обходит проверки личности и прав. Молчаливого ослабления защиты в боевом режиме нет.
// Клиентский слушатель арендаторов :9090 несёт то же требование.
//
// # ПОЧЕМУ ИМЕНОВАННЫЙ СТРАЖ, А НЕ ВСТРОЕННАЯ ВЕТВЬ (задача kacho#2514)
//
// Условие жило встроенной ветвью в теле подъёма, и проба боевого профиля
// повторяла его СВОИМИ утверждениями — то есть два места об одном предмете,
// расходящиеся молча: подъём обзаводится новым условием, а проба о нём не знает
// и остаётся зелёной. Ровно этот класс закрыт для соседей тем, что проба зовёт
// САМИ стражи; безымянное условие позвать нельзя по построению, поэтому оно
// оставалось исключением, о котором никто не решал.
//
// Имя здесь — не косметика: гейт `TestEveryNamedStartupGuardIsJudgedByTheProductionProfile`
// требует, чтобы КАЖДЫЙ именованный страж судился пробой боевого профиля, и
// вынесение условия под имя вводит его в область этого гейта.
func requireGRPCListenerMTLS(productionMode bool, mtlsCfg config.MTLSConfig) error {
	if !productionMode {
		return nil
	}
	if !mtlsCfg.InternalServerMTLS.Enable {
		return fmt.Errorf("production mode requires internal listener mTLS " +
			"(RequireAndVerifyClientCert); refusing to start with insecure :9091")
	}
	if !mtlsCfg.PublicServerMTLS.Enable {
		return fmt.Errorf("production mode requires public listener mTLS (TLS); " +
			"refusing to start with insecure :9090")
	}
	return nil
}

// requireRegistryTokenTLS — слушатель docker-token (`/iam/token`, :9096) в
// production обязан нести TLS.
//
// По этому сокету едет HTTP Basic, чей пароль — ПРИВАТНЫЙ КЛЮЧ ключа служебной
// учётки: сервер его не хранит вовсе (выводит SPKI из предъявленного и сверяет с
// сохранённым публичным), поэтому этот хоп — единственное место в системе, где
// приватный ключ транзитит. Срок жизни ключа не ограничен и ротации нет: снятый с
// провода, он предъявляется напрямую, без окна TTL — то есть ущерб не ограничен
// ничем, в отличие от короткоживущего bearer'а на соседней ноге, которая гейт
// получила давно.
//
// Пустой адрес ⇒ слушатель не поднимается, гейтить нечего. В dev — no-op
// (тот же порядок, что у прочих HTTP-рёбер: default-off, стенд байт-идентичен).
func requireRegistryTokenTLS(productionMode bool, addr string, mtlsCfg config.MTLSConfig) error {
	if !productionMode || strings.TrimSpace(addr) == "" {
		return nil
	}
	if !mtlsCfg.RegistryTokenServerMTLS.Enable {
		return fmt.Errorf("production mode requires TLS on the docker-token listener %s "+
			"(set KANAME_REGISTRYTOKEN_SERVER_MTLS_ENABLE=true with its cert/key): the "+
			"HTTP Basic password on this hop is the service-account key's private key, which "+
			"this server never stores and which never expires; refusing to start with it in the clear",
			addr)
	}
	return nil
}

// registryTokenRuntime — входы сборки докерной полосы, которые даёт не
// настройка, а композиционный корень: журнал, подписант, счётчик исходов и
// предел обращения авторитета к базе.
type registryTokenRuntime struct {
	logger                 *slog.Logger
	signer                 *tokensigner.Signer
	credentialKindObserver registrytokenuc.CredentialKindObserver
	basicCredentialTimeout time.Duration
	// source — правило адреса источника поверхности выдачи (Р7): ключ темпа
	// анонимной выдачи (kaname#928). Одно на все точки поверхности.
	source *issuingsource.Rule
}

// registryTokenBuildConfig — ЕДИНСТВЕННОЕ переложение настройки докерной полосы
// в вход её сборки.
//
// Функция отдельна от runServe затем, чтобы проба переложения судила тот самый
// вход, который получает сборка на живой посадке: ручка, объявленная в
// настройке и не переложенная сюда, — ручка без читателя (контроль на вид
// есть, предмета у него нет), и увидеть это можно только исходом сборки,
// собранной из настройки.
func registryTokenBuildConfig(rt config.RegistryTokenConfig, run registryTokenRuntime) (registrytokenwire.BuildConfig, error) {
	// Мгновение окна перехода берётся у настройки РАЗОБРАННЫМ: сборка полосы
	// получает мгновение, а не строку, и своего разбора не заводит. Второй
	// разборщик того же значения разошёлся бы с первым молча — и разошёлся бы
	// именно там, где расхождение не видно, потому что на годном входе оба
	// отвечают одинаково.
	window, err := rt.KeyMaterialWindowUntil()
	if err != nil {
		return registrytokenwire.BuildConfig{}, err
	}
	// Публичный принципал анонимного чтения (kaname#495) — тоже разобранным
	// стражем формы. Пустое — анонимный поток выключен, и вход без
	// удостоверения получает 401-вызов (fail-closed).
	anonymous, err := rt.AnonymousPrincipal()
	if err != nil {
		return registrytokenwire.BuildConfig{}, err
	}
	var source func(*http.Request) string
	if run.source != nil {
		// Доверенный пересыльщик точки (kaname#930) переносится как есть: его
		// форму в домене доверия разобрал страж старта `RegistryTokenConfig.Validate`.
		source = run.source.RegistryTokenPoint(rt.AnonymousForwarderSAN)
	}
	return registrytokenwire.BuildConfig{
		AnonymousClientID:        anonymous,
		AnonymousPerSourcePerSec: rt.AnonymousPerSourcePerSec,
		Source:                   source,
		Realm:                    rt.TokenIssuer(),
		Service:                  rt.TokenService(),
		Logger:                   run.logger,
		Signer:                   run.signer,
		TokenTTL:                 rt.TokenTTL(),
		KeyMaterialWindowUntil:   window,
		CredentialKindObserver:   run.credentialKindObserver,
		BasicCredentialTimeout:   run.basicCredentialTimeout,
	}, nil
}

// startupFailureAt фиксирует место возврата из runServe и класс отказа.
// Вызывающий получает исходную ошибку, а в диагностическую запись попадают
// только координата в исходнике и класс отказа.
func startupFailureAt(err error) error {
	if err == nil {
		return err
	}
	_, file, line, ok := runtime.Caller(1)
	if !ok || !strings.HasSuffix(file, "/cmd/kaname/serve.go") {
		return err
	}
	class := "other"
	var networkError net.Error
	var pathError *os.PathError
	var databaseError interface{ SQLState() string }
	switch {
	case errors.Is(err, context.Canceled):
		class = "context-canceled"
	case errors.Is(err, context.DeadlineExceeded):
		class = "context-deadline"
	case errors.Is(err, syscall.EADDRINUSE):
		class = "address-in-use"
	case errors.Is(err, syscall.ECONNREFUSED):
		class = "connection-refused"
	case errors.Is(err, os.ErrPermission):
		class = "permission"
	case errors.Is(err, os.ErrNotExist):
		class = "not-exist"
	case errors.As(err, &pathError):
		class = "file"
	case errors.As(err, &databaseError):
		class = "database"
	case errors.As(err, &networkError):
		class = "network"
	}
	observability.NewSlogger(os.Stderr).Error("kaname startup error origin",
		slog.String("source", "cmd/kaname/serve.go"), slog.Int("line", line), slog.String("class", class))
	return err
}
