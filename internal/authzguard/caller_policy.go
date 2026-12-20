// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// caller_policy.go — the per-RPC CALLER policy for the cluster-internal listener
// (:9091). It does NOT re-ReBAC the end user — that is the api-gateway's job (the
// platform's single authZ front door validates the JWT and runs per-user ReBAC
// via iam.Check). iam's :9091 enforces only WHO MAY CALL each RPC:
//
//  1. Основание — каждый внутренний RPC требует ПРОВЕРЕННЫЙ mTLS-сертификат модуля (SPIRE SAN
//     spiffe://<домен>/ns/<ns>/sa/<declared-account>) in production. dev (no verified
//     сертификат) → без действия (небезопасная обратная совместимость, как RelationWriteGate).
//     Модулем признаётся ТОЛЬКО пара (пространство, учётка), объявленная
//     установкой (WithModuleRoster, kaname#984), и признанная личность зовёт
//     только методы СВОЕГО профиля (module_profiles.go) — в том числе среди
//     освобождённых от проверки отношений.
//     Пол удовлетворяет ТАКЖЕ хоп собственного REST-фронта службы — лист того же
//     внутреннего центра, чьё имя учётной записи приставки модулей не несёт. Он
//     объявляется корнем (WithOwnFrontHop) и допускается РОВНО к тому, к чему
//     допущен любой проверенный модуль: круга края ниже он не проходит никогда.
//  2. Gateway-only — the gateway-fronted privileged admin RPCs
//     (GatewayFrontedInternalRPCs) may ONLY be called by the api-gateway SA. A
//     direct call from any other module (e.g. a compromised vpc) → DENY in
//     prod (a data-plane module cannot escalate via :9091).
//     dev → no-op.
//  3. SAN-restricted — a small set of RPCs whose caller must appear on an
//     EXPLICIT, operator-supplied allow-list of client-certificate SPIFFE SANs
//     (WithSANAllowlist). Unlike arms 1-2 this arm is enforced in EVERY mode and
//     an empty/absent allow-list denies EVERYONE (fail-closed: these RPCs have no
//     default caller). Today: InternalBootstrapTokenService/MintBootstrapToken,
//     which hands out a cluster `system_admin` Bearer and therefore cannot be
//     gated by "any verified module cert" — a compromised data-plane module must
//     not be able to mint cluster-admin — nor by a ReBAC relation (it exists to
//     obtain the FIRST token, when no relation exists yet). The credential is the
//     caller's verified certificate identity; network position is NOT a
//     credential ("internal = trusted" is a forbidden premise).
//
// WHY this replaces the former cert-bound ReBAC interceptor: the api-gateway
// re-dials :9091 with ITS OWN client cert (declared gateway SAN) and
// forwards the end-user principal in RPC metadata. A cert-bound
// ReBAC Check on the gateway SA would DENY legitimate admin calls (system_admin@
// cluster is held by the user, not the gateway SA); ReBAC-ing the forwarded user
// would couple iam to the gateway's relation map. So iam does NO ReBAC and trusts
// NO metadata here — it only verifies the caller IS the gateway for admin RPCs.
//
// The fga-proxy write RPCs (RegisterResource / UnregisterResource) are NOT
// gateway-only — their callers are vpc/compute/nlb MODULE SAs — and stay gated
// IN-HANDLER by RelationWriteGate (fga_writer), unchanged. They satisfy the
// floor like any other module RPC.
package authzguard

import (
	"context"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/corelib/grpcsrv"

	"github.com/PRO-Robotech/kaname/internal/moduleidentity"
)

// gatewayServiceName — the module service short-name of the api-gateway SA
// (SPIRE declared gateway SAN → "api-gateway"). The single legitimate
// caller of the gateway-fronted privileged admin RPCs.
const gatewayServiceName = "api-gateway"

// GatewayServiceName — короткое имя службы края, каким его называет SAN
// проверенного клиентского сертификата. ОДНО объявление на дерево (Ф3 §8
// инв. 7): его читают ярус gateway-only внутреннего слушателя и слушатель
// полосы формы (`internal/handler/loginlanehttp`, Р16) — второго литерала имени
// края у второго читателя нет.
func GatewayServiceName() string { return gatewayServiceName }

// GatewayFrontedInternalRPCs returns the full-method set of internal RPCs that
// the api-gateway fronts on behalf of an end user (admin UI / admin tooling).
// These privileged RPCs may ONLY be called by the api-gateway SA — a direct call
// from any other module is a privilege-escalation attempt.
//
// NOT in this set (any verified module — floor only):
//   - InternalIAMService/{Check,LookupSubject,PollSubjectChanges} — hot-path
//     service→service RPCs.
//   - InternalSessionRevocationsService/IsRevoked — заведено под собственный
//     запрос края, идущий до того, как может пойти пер-пользовательская
//     проверка (курица и яйцо). ПРЕДМЕТ У ПОСЛАБЛЕНИЯ ЕСТЬ: клиент края
//     экспонирует `IsSessionRevoked`, и он провязан в слой аутентификации
//     (`middleware.NewLocalThenProviderRevocation`, kacho#1122) — то есть край
//     спрашивает эту полосу на каждом предъявлении удостоверения. Здесь стояло
//     «этого вызывающего в дереве СЕГОДНЯ НЕТ (kacho#797)»: утверждение пережило
//     свой предмет (kacho#1156). Исчезнет метод у края — снимать и эту строку.
//     Ответ метода покрывает и отзыв СЕМЕЙСТВА выпуска (kaname#319); послабление
//     под эту возможность выведено заново, а не унаследовано, — разбор у
//     `session_revocations.Handler.IsRevoked`.
//   - InternalUserService/Get — service→service lookup.
//   - identity-provider hook callbacks are not in this set: they were served over
//     HTTP, never as gRPC methods, and left together with the external provider
//     (kaname#363). The gRPC declaration that once mirrored them
//     (InternalIamHooksService) had no implementation and was retired — see
//     retiredRPCSurface in internal/repohygiene.
//   - the fga-proxy writes InternalIAMService/{RegisterResource,
//     UnregisterResource} — gated in-handler by RelationWriteGate (module SAs).
//     The third one, WriteCreatorTuple, was retired with zero callers (kacho#788).
func GatewayFrontedInternalRPCs() []string {
	return []string{
		// InternalClusterService — cluster admin RBAC (admin UI).
		"/kaname.cloud.iam.v1.InternalClusterService/GrantAdmin",
		"/kaname.cloud.iam.v1.InternalClusterService/RevokeAdmin",
		"/kaname.cloud.iam.v1.InternalClusterService/ListAdmins",
		"/kaname.cloud.iam.v1.InternalClusterService/Get",
		// InternalInteractiveClientService — lifecycle of the OAuth2 client a
		// HUMAN signs in through (admin UI / admin tooling). All five are
		// gateway-fronted: the operator acts through the edge, and no module has
		// business dialling them directly. The three mutations additionally carry
		// the catalog step-up floor acr=2 (a redirect target is where an
		// authorization code is delivered); the acr-floor interceptor reads that
		// from the catalog, so it is not restated here.
		"/kaname.cloud.iam.v1.InternalInteractiveClientService/Get",
		"/kaname.cloud.iam.v1.InternalInteractiveClientService/List",
		"/kaname.cloud.iam.v1.InternalInteractiveClientService/Create",
		"/kaname.cloud.iam.v1.InternalInteractiveClientService/Update",
		"/kaname.cloud.iam.v1.InternalInteractiveClientService/Delete",
		// Пяти глаголов администрирования величин здесь больше нет: модуль снят
		// целиком (стадия S4 kacho#2117, право читать пределы — kaname#59).
		// Запись политики для несуществующего метода ничего не гейтит и читается
		// как объявление живой поверхности — ровно тот класс, ради которого
		// снималось само отношение.
		// InternalModuleService — план и применение каталога прав модуля
		// (kacho#1991). Все четыре фронтируются краем: оператор действует через
		// него, а НИ ОДИН модуль эти глаголы не зовёт — замер, а не допущение:
		// `NewInternalModuleServiceClient` вне `pkg/api` встречается только в
		// пробах самого iam, прод-вызывающих ноль.
		//
		// ЗАПИСЬ ОЖИВЛЯЕТ СТУПЕНЬ ПОДТВЕРЖДЕНИЯ ЛИЧНОСТИ У `Apply`, и это её
		// главное следствие. Ступень объявлена контрактом (`required_acr_min =
		// "2"`: применение ОТЗЫВАЕТ права арендатора, то есть меняет посадку
		// безопасности, а не правит рутину), но `ACRFloor` применяет её ТОЛЬКО
		// к методам этого круга — значит до сих пор она была инертна.
		//
		// Инертность была РЕШЕНИЕМ, а не недосмотром, и у него был назван
		// предикат снятия: запись круга заодно объявляет, что звать метод
		// вправе только край, — а REST-маршрута у края не было, и запись
		// завела бы поверхность, недостижимую ни для кого. Маршрут заведён
		// (`/iam/v1/internal/modules`), предикат сработал, инертность снята
		// тем же изменением. Понижать объявление до "1" было бы ложью о
		// требовании: инертность есть свойство ПУТИ, а не цены применения.
		//
		// Величина ступени здесь НЕ повторяется — `ACRFloor` читает её из
		// каталога прав; второе объявление разошлось бы с первым молча.
		"/kaname.cloud.iam.v1.InternalModuleService/Plan",
		"/kaname.cloud.iam.v1.InternalModuleService/Apply",
		"/kaname.cloud.iam.v1.InternalModuleService/Get",
		"/kaname.cloud.iam.v1.InternalModuleService/List",
		// Четырёх методов администрирования хранилища отношений здесь больше нет:
		// служба снята вместе с внешним движком (стадия S6 эпика kacho#747). Запись
		// круга, называющая метод, которого не существует, — не безобидный
		// остаток: она переживает свой предмет и делает вид, что круг шире, чем
		// он есть.
		// InternalIAMService — cluster admin mutation (admin tooling). The
		// fga-proxy writes are NOT here (module SAs, in-handler gate).
		"/kaname.cloud.iam.v1.InternalIAMService/ForceLogout",
		// InternalOperationsService — cluster-wide admin operations feed
		// (admin UI). Gateway-fronted: only the api-gateway SA may
		// dial it, AND the acr-floor enforces the catalog acr_min for it. The
		// in-handler system_admin@cluster ReBAC Check is the additional per-user
		// gate (AuthN+AuthZ on every RPC — internal not exempt).
		"/kaname.cloud.iam.v1.InternalOperationsService/ListIamOperations",
		// InternalSessionRevocationsService — Revoke is driven by the
		// api-gateway logout handler on behalf of a user; ListByUser is the
		// admin-UI revocation history. Both are gateway-fronted. IsRevoked is
		// the hot-path lookup the gateway makes BEFORE authz can run
		// (chicken-and-egg) → floor-only, deliberately NOT in this set.
		"/kaname.cloud.iam.v1.InternalSessionRevocationsService/Revoke",
		"/kaname.cloud.iam.v1.InternalSessionRevocationsService/ListByUser",
		// NOT here: InternalBootstrapTokenService/MintBootstrapToken. It has no
		// REST route on the gateway at all (the mint would be credential-free
		// there — see the proto / restmux comments), so the api-gateway SA is not
		// one of its callers, and "is the gateway" must never be a licence to mint
		// cluster-admin. It is SAN-restricted instead — see BootstrapMintFullMethod.
	}
}

// BootstrapMintFullMethod — InternalBootstrapTokenService/MintBootstrapToken,
// the SAN-restricted cluster-admin token mint (arm 3). Exported so the
// composition root can key its allow-list without re-spelling the FQN.
const BootstrapMintFullMethod = "/kaname.cloud.iam.v1.InternalBootstrapTokenService/MintBootstrapToken"

// SANRestrictedInternalRPCs returns the full-method set gated by arm 3 — an
// explicit client-certificate SPIFFE SAN allow-list.
//
// The SET IS STATIC, deliberately independent of configuration: membership is a
// property of the RPC, not of what an operator happened to configure. A
// deployment that never supplies an allow-list must end up with the mint DENIED
// to everyone, not silently downgraded to the "any verified module cert" floor —
// a config omission must never open a cluster-admin mint.
func SANRestrictedInternalRPCs() []string {
	return []string{BootstrapMintFullMethod}
}

// CallerPolicy enforces the per-RPC caller policy on the internal listener.
// Construct via NewCallerPolicy.
type CallerPolicy struct {
	// prodMode = production AuthN mode (cfg.AuthN.Mode.IsProduction()). dev-mode
	// (false) is a no-op for the floor / gateway-only arms (insecure
	// back-compat); production is fail-closed. It does NOT relax the
	// SAN-restricted arm.
	prodMode bool
	// gatewayOnly — full-method set restricted to the api-gateway SA.
	gatewayOnly map[string]struct{}
	// sanRestricted — full-method set gated by arm 3. STATIC
	// (SANRestrictedInternalRPCs), so an unconfigured allow-list denies rather
	// than silently falling back to the floor.
	sanRestricted map[string]struct{}
	// sanAllow — full-method → the EXACT client-certificate SPIFFE SANs allowed
	// to call it. Only consulted for sanRestricted methods; a missing/empty entry
	// denies everyone.
	sanAllow map[string]map[string]struct{}
	// ownFrontHop — ТОЧНОЕ имя клиентского листа, которым СОБСТВЕННЫЙ REST-фронт
	// службы дозванивается до этого же слушателя. Пустое означает «фронта на
	// этой посадке нет», и тогда полоса ниже не существует вовсе.
	//
	// Величина СРАВНИВАЕТСЯ ЦЕЛИКОМ, как в третьем рукаве: пространство имён и
	// учётная запись — части личности, и «похожее» здесь не годится.
	ownFrontHop string
	// modules — личности модулей, объявленные установкой, и их профили
	// (kaname#984). Нулевое значение не признаёт никого.
	modules moduleidentity.Roster
	// profiles — закрытые перечни методов профилей ([ProfileMethods]),
	// собранные множествами один раз при сборке политики.
	profiles map[moduleidentity.Profile]map[string]struct{}
	// hopMethods — предел хопа собственного REST-фронта: методы, которые
	// позволены КАЖДОМУ профилю, то есть любой признанной личности модуля
	// ([hopMethodSet]).
	hopMethods map[string]struct{}
}

// hopMethodSet — пересечение перечней всех профилей словаря.
//
// Хоп фронта называет транспорт, а не вызывающего: личности предъявителя фронт
// внутрь не переносит. Значит по HTTP дотягивается любая личность, которую
// пустил фронт, — и предел хопа по МЕТОДАМ обязан быть тем, что позволено ЛЮБОЙ
// из них. Иначе полоса HTTP была бы шире полосы gRPC для личности самого узкого
// профиля.
//
// Предел по методам не видит сужения ДОВОДА по личности (внутренний Check
// плоскости данных, kaname#987): его держит допуск фронта ([HopAdmits]), который
// не пускает ни лист вне перечня, ни личность, чей довод на хопе сузить нечем
// (SEC-1017-1).
func hopMethodSet(profiles map[moduleidentity.Profile]map[string]struct{}) map[string]struct{} {
	out := map[string]struct{}{}
	first := true
	for _, p := range moduleidentity.Profiles() {
		// Выделенные читатели Iori не проходят через собственный REST-фронт.
		if p.IORIRead() || p == moduleidentity.ProfileRegistryCheck {
			continue
		}
		set := profiles[p]
		if first {
			for m := range set {
				out[m] = struct{}{}
			}
			first = false
			continue
		}
		for m := range out {
			if _, ok := set[m]; !ok {
				delete(out, m)
			}
		}
	}
	return out
}

// NewCallerPolicy builds the caller policy. gatewayOnlyRPCs is the set of
// full-method names restricted to the api-gateway SA (see
// GatewayFrontedInternalRPCs). prodMode comes from cfg.AuthN.Mode.IsProduction().
//
// The arm-3 METHOD set is static (SANRestrictedInternalRPCs); WithSANAllowlist
// only supplies WHICH certificate identities may call them. A policy built
// without WithSANAllowlist therefore denies every caller of those methods.
func NewCallerPolicy(prodMode bool, gatewayOnlyRPCs []string) *CallerPolicy {
	m := make(map[string]struct{}, len(gatewayOnlyRPCs))
	for _, rpc := range gatewayOnlyRPCs {
		m[rpc] = struct{}{}
	}
	restricted := make(map[string]struct{})
	for _, rpc := range SANRestrictedInternalRPCs() {
		restricted[rpc] = struct{}{}
	}
	profiles := profileMethodSets()
	return &CallerPolicy{prodMode: prodMode, gatewayOnly: m, sanRestricted: restricted,
		profiles: profiles, hopMethods: hopMethodSet(profiles)}
}

// WithSANAllowlist supplies the arm-3 allow-list: fullMethod → the exact
// client-certificate SPIFFE SAN URIs permitted to call it. Callers whose verified
// SAN is not listed are denied — in EVERY mode; a restricted method with no
// entry (or an empty one) is denied to everyone (fail-closed: the mint has no
// default caller). Exact URI match, not a service short-name — the ns AND the sa
// are part of the identity.
//
// Blank entries are dropped so an accidentally empty config value
// (`KANAME_AUTHN__BOOTSTRAP_MINT__ALLOWED_CLIENT_SANS=""` → [""]) can never
// match a caller whose SAN failed to parse.
func (p *CallerPolicy) WithSANAllowlist(perRPC map[string][]string) *CallerPolicy {
	if len(perRPC) == 0 {
		p.sanAllow = nil
		return p
	}
	out := make(map[string]map[string]struct{}, len(perRPC))
	for method, sans := range perRPC {
		set := make(map[string]struct{}, len(sans))
		for _, san := range sans {
			if s := strings.TrimSpace(san); s != "" {
				set[s] = struct{}{}
			}
		}
		out[method] = set
	}
	p.sanAllow = out
	return p
}

// WithModuleRoster подставляет перечень личностей модулей установки
// (kaname#984): модулем признаётся только объявленная пара (пространство,
// учётка), и звать она вправе только методы своего профиля ([ProfileMethods]).
//
// Политика, собранная без перечня, не признаёт модулем НИКОГО: пропущенная
// подстановка обязана дать отказ, а не прежнее «любой лист с приставкой».
func (p *CallerPolicy) WithModuleRoster(r moduleidentity.Roster) *CallerPolicy {
	p.modules = r
	return p
}

// WithOwnFrontHop объявляет имя клиентского листа, которым СОБСТВЕННЫЙ REST-фронт
// службы приходит к этому же слушателю, и тем самым признаёт его ХОПОМ, а не
// вызывающим.
//
// # Предмет: сертификат на этом хопе называет НЕ ЗВОНЯЩЕГО
//
// Фронт — обычный клиент своего же слушателя, и представляется он листом самой
// службы. Учётная запись у службы своя, приставки платформенных модулей она не
// несёт и в перечне личностей модулей не стоит, поэтому признание модуля
// ([moduleidentity.Roster]) на такой строке не срабатывает — и пол
// (рукав 1) отвергал КАЖДЫЙ запрос, пришедший через фронт, в боевой посадке. На
// стенде рукав вырождается целиком, поэтому расхождение было невидимо ровно
// там, где его ищут.
//
// # Что этот хоп получает — РОВНО ПОЛ, и ни одним методом больше
//
// Вопрос пола — «стоит ли за запросом проверенный лист нашего внутреннего
// центра». На хопе фронта ответ ДА, и он получен на хоп раньше: в боевой
// посадке фронт поднимается только с требованием проверенного клиентского
// сертификата, а страж посадки отказывает в старте, когда это не так
// (`requireInternalRESTMutualClientAuth`). Тот же класс удостоверения, тот же
// внутренний центр — просто предыдущее звено.
//
// Вопрос ВТОРОГО рукава — «этот вызывающий есть край» — на хопе НЕ ОТВЕЧАЕМ, и
// ответ его не сохраняет: фронт не переносит внутрь ни одного заголовка
// запроса, а внутренний слушатель предъявленного удостоверения не читает вовсе.
// Поэтому хоп краем не становится: короткое имя службы у него остаётся пустым,
// и круг края отвергает его ровно так же, как отверг бы соседний модуль. Иначе
// полоса HTTP оказалась бы ШИРЕ полосы gRPC — держатель любого листа
// внутреннего центра дотянулся бы через фронт до глаголов, которые ему на gRPC
// запрещены.
//
// Третий рукав хоп тоже не смягчает: он стоит выше и терминален, а чеканка
// маршрута HTTP не имеет вовсе.
//
// Итог одной фразой: хоп фронта допускается ТОЧНО К ТОМУ, к чему допущен любой
// проверенный модуль, — и это утверждается равенством множеств, а не
// комментарием.
//
// С перечнем личностей (kaname#984) «любой проверенный модуль» читается
// буквально: у личностей разные профили, и хопу позволено ПЕРЕСЕЧЕНИЕ их
// перечней ([hopMethodSet]) — то, что позволено каждой. Фронт личности внутрь
// не переносит, поэтому всё сверх пересечения было бы шире gRPC-полосы для
// личности самого узкого профиля.
//
// # Почему величина приходит извне, а не выводится разбором
//
// Разбор судил бы ФОРМУ имени, то есть допускал бы КЛАСС строк. Здесь допущена
// одна личность — наша собственная, — и предъявить её может только держатель
// нашего же ключа. Соседний модуль держит свой и этой строкой назваться не
// может. Корень собирает величину из того сертификата, который фронт
// ФАКТИЧЕСКИ предъявляет, поэтому разойтись с проводом ей нечем.
func (p *CallerPolicy) WithOwnFrontHop(san string) *CallerPolicy {
	p.ownFrontHop = strings.TrimSpace(san)
	return p
}

// isOwnFrontHop — предъявитель есть собственный REST-фронт службы.
//
// Пустое объявление не совпадает НИ С ЧЕМ: посадка без фронта не должна
// открывать полосу, которой на ней нет.
func (p *CallerPolicy) isOwnFrontHop(san string) bool {
	return p.ownFrontHop != "" && san == p.ownFrontHop
}

// allow returns nil iff the call may proceed past the policy for fullMethod:
//   - SAN-restricted RPC (arm 3): the caller must present a VERIFIED client cert
//     whose exact SPIFFE SAN is allow-listed → otherwise PermissionDenied, in
//     EVERY mode. An empty/absent allow-list denies everyone. Evaluated FIRST;
//     it grants no exception to the independently restricted Iori RPCs.
//   - no verified module cert: prod → PermissionDenied (floor fail-closed);
//     dev → nil (insecure back-compat). Хоп собственного REST-фронта пол
//     удовлетворяет — он есть проверенный лист того же внутреннего центра, и
//     право дотянуться до фронта решено на хоп раньше, рукопожатием
//     (см. WithOwnFrontHop).
//   - gateway-only RPC called by a non-gateway module: prod → PermissionDenied;
//     dev → nil.
//   - otherwise (any verified module for a non-gateway RPC, or the gateway for a
//     gateway-only RPC) → nil.
//
// Message text is the verbatim, non-leaking "permission denied".
func (p *CallerPolicy) allow(ctx context.Context, fullMethod string) error {
	san, verified := grpcsrv.CertIdentityFromContext(ctx)
	// An explicit per-RPC list is an additional ceiling for the Iori roles.
	_, restricted := p.sanRestricted[fullMethod]
	if restricted {
		_, listed := p.sanAllow[fullMethod][san]
		if !verified || san == "" || !listed {
			return status.Error(codes.PermissionDenied, "permission denied")
		}
	}

	module, recognized := p.modules.FromContext(ctx)
	if fullMethod == internalListRegistrationsMethod {
		_, gatewayOnly := p.gatewayOnly[fullMethod]
		if !recognized || module.Profile != moduleidentity.ProfileModuleWriter || module.Issuer == "" ||
			p.isOwnFrontHop(san) || gatewayOnly {
			return status.Error(codes.PermissionDenied, "permission denied")
		}
		return nil
	}
	if p.modules.DeclaredRegistryCheck(grpcsrv.CertIdentityDomainFromContext(ctx), san) {
		_, gatewayOnly := p.gatewayOnly[fullMethod]
		if !recognized || p.isOwnFrontHop(san) || gatewayOnly || fullMethod != internalCheckMethod {
			return status.Error(codes.PermissionDenied, "permission denied")
		}
		return nil
	}
	if fullMethod == internalCheckRegistrationMethod ||
		p.modules.DeclaredIORI(grpcsrv.CertIdentityDomainFromContext(ctx), san) {
		_, gatewayOnly := p.gatewayOnly[fullMethod]
		if !recognized || module.Service != "iori" || p.isOwnFrontHop(san) || gatewayOnly {
			return status.Error(codes.PermissionDenied, "permission denied")
		}
		if module.Profile.IORIRead() {
			if _, allowed := p.profiles[module.Profile][fullMethod]; allowed {
				return nil
			}
		}
		// The registration producer retains its existing write methods and
		// must use a separate identity for questions about arbitrary subjects.
		if module.Profile == moduleidentity.ProfileModuleWriter {
			switch fullMethod {
			case internalRegisterResourceMethod, internalUnregisterResourceMethod, internalCloseChildParentMethod:
				return nil
			}
		}
		return status.Error(codes.PermissionDenied, "permission denied")
	}
	if restricted {
		return nil
	}

	// Признание — объявленная пара перечня, тот же разбор, что у каждого
	// другого пути признания вызывающего (kaname#984).
	ok := recognized
	svc := module.Service
	// Хоп собственного REST-фронта удовлетворяет ПОЛ и на этом останавливается.
	// Короткое имя службы у него остаётся ПУСТЫМ намеренно: круг края ниже
	// сравнивает его с именем края и отвергает, поэтому полоса HTTP не может
	// оказаться шире полосы gRPC. Разбор при этом не трогается — величина
	// объявлена корнем и сравнивается целиком (см. WithOwnFrontHop).
	floorSatisfied := ok || (verified && p.isOwnFrontHop(san))
	if !floorSatisfied {
		// No verified module cert. Dev → no-op; prod → fail-closed.
		if !p.prodMode {
			return nil
		}
		return status.Error(codes.PermissionDenied, "permission denied")
	}
	// Перечень профиля (kaname#984): признанная личность зовёт ТОЛЬКО методы
	// своего профиля, в том числе освобождённые от проверки отношений —
	// освобождение означает «вопроса к модели здесь нет», а не «звать вправе
	// всякий». Хоп фронта личностью модуля не является: его предел — пересечение
	// перечней профилей ниже и круг края. Dev → no-op, как у соседних рукавов.
	if ok {
		if _, listed := p.profiles[module.Profile][fullMethod]; !listed {
			if !p.prodMode {
				return nil
			}
			return status.Error(codes.PermissionDenied, "permission denied")
		}
	} else if _, listed := p.hopMethods[fullMethod]; !listed {
		// Хоп фронта: предел — то, что позволено ЛЮБОЙ признанной личности
		// ([hopMethodSet]): личности предъявителя фронт внутрь не переносит, и
		// шире самого узкого профиля полоса HTTP быть не вправе. Кого фронт
		// пускает вообще, решает его допуск ([HopAdmits]).
		if !p.prodMode {
			return nil
		}
		return status.Error(codes.PermissionDenied, "permission denied")
	}
	if _, gw := p.gatewayOnly[fullMethod]; gw && svc != gatewayServiceName {
		// Gateway-only RPC from a non-gateway module. Dev → no-op; prod →
		// fail-closed (a data-plane module cannot escalate via :9091).
		if !p.prodMode {
			return nil
		}
		return status.Error(codes.PermissionDenied, "permission denied")
	}
	// Any verified module for a non-gateway RPC, or the gateway for a
	// gateway-only RPC → allow.
	return nil
}

// Unary returns the unary interceptor enforcing the caller policy.
func (p *CallerPolicy) Unary() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if err := p.allow(ctx, info.FullMethod); err != nil {
			return nil, err
		}
		return handler(context.WithValue(ctx, actorRosterKey{}, p.modules), req)
	}
}

// Stream returns the stream interceptor enforcing the caller policy.
func (p *CallerPolicy) Stream() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if err := p.allow(ss.Context(), info.FullMethod); err != nil {
			return err
		}
		return handler(srv, ss)
	}
}
