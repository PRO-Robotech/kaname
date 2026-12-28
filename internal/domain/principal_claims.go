// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: AGPL-3.0-or-later

// principal_claims.go — состав утверждений, называющий ПРИНЦИПАЛА, за которого
// говорит выпущенный нами токен.
//
// # Почему имена объявлены, а не выписываются по месту
//
// Читателей у этих имён больше одного: их СТАВИТ чеканка и их ЧИТАЕТ приёмная
// сторона. Пока имена живут литералами по своим пакетам, их различие не
// является ничьей находкой — оно не выражено и потому не может покраснеть.
// Разойтись же им есть чем, и разошлись бы они МОЛЧА: переименование на выпуске
// оставило бы читателя без принципала не отказом, а тишиной — токен проверился
// бы целиком, а за кого он говорит, читатель не узнал бы. Отличить такое
// состояние от «токен выдан системной личности» на стороне читателя нечем.
//
// # Что означает отсутствие каждого
//
// Вид и идентификатор ОБЯЗАТЕЛЬНЫ: «назвать некого» и «назван системный» —
// разные состояния, и смешивать их нельзя, потому что системная личность и есть
// та, которой принадлежат все служебные записи. Отображаемое имя косметическое:
// оно ни на одно решение не влияет и при отсутствии замещается идентификатором.
package domain

const (
	// ClaimPrincipalType — вид принципала: `user` либо `service_account`.
	ClaimPrincipalType = "kaname_principal_type"
	// ClaimPrincipalID — идентификатор принципала.
	ClaimPrincipalID = "kaname_principal_id"
	// ClaimPrincipalDisplay — отображаемое имя принципала. Косметическое.
	ClaimPrincipalDisplay = "kaname_principal_display_name"
	// ClaimSAKeyID — идентификатор строки удостоверения служебной учётки, по
	// которому выдан токен (kaname#947). Это КЛЮЧ ОТСЕЧКИ: снятие строки пишет
	// отсечку её идентификатором (триггер схемы
	// `sa_oauth_client_removal_cuts_minted_tokens`), и правило отзыва
	// (`tokenrevocation`) читает его из состава. Токен, выданный по
	// удостоверению и не несущий этого имени, отзыв удостоверения не снимает —
	// он действует до своего срока.
	ClaimSAKeyID = "kaname_sa_key_id"
	// ClaimUserOAuthClientID names the claim carrying the UserOAuthClient row ID.
	ClaimUserOAuthClientID = "kaname_user_token_id"
	// ClaimAccountID names the tenant AccountID owning the principal.
	ClaimAccountID = "kaname_account_id"
	// ClaimFederationMode marks a token minted by the R4 workload federation
	// PROVIDER_REF exchange (closed value: workloadfed.ModeR4ProviderRef).
	ClaimFederationMode = "kaname_fed_mode"
	// ClaimFederationProviderID carries the immutable external issuer ID.
	ClaimFederationProviderID = "kaname_fed_provider_id"
	// ClaimFederationPolicyVersion carries the agreed immutable policy version.
	ClaimFederationPolicyVersion = "kaname_fed_policy_version"
	// ClaimFederationSourceKeyID carries the internal ID of the verifying source key.
	ClaimFederationSourceKeyID = "kaname_fed_source_key_id"
)
