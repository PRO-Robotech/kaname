#!/usr/bin/env bash
# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: AGPL-3.0-or-later

# Newman fixtures for the Kind own profile installed by product.sh.
set -euo pipefail
umask 077

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd -- "$SCRIPT_DIR/../.." && pwd)
PRODUCT="$ROOT/operator/test/kind/product.sh"
FIXTURES="$ROOT/tests/authz-fixtures"
DOMAIN=kaname.example.test
RC_UNMET=75

unmet() { printf 'УСЛОВИЕ НЕ СОЗДАНО: %s\n' "$*" >&2; exit "$RC_UNMET"; }
fail() { printf 'НАХОДКА: %s\n' "$*" >&2; exit 1; }

kn() {
	kubectl --kubeconfig "$KUBECONFIG" --context "kind-$CLUSTER" -n kaname "$@"
}

product() {
	KANAME_KIND_WORKDIR="$WORK" KANAME_KIND_CLUSTER="$CLUSTER" "$PRODUCT" "$@"
}

# Compare the redirection too, in case the OS reused an exited kubectl's PID.
forward_alive() {
	local pid="$1" log="$2"
	[[ "$pid" =~ ^[1-9][0-9]*$ && "$log" -ef "/proc/$pid/fd/1" ]] &&
		kill -0 "$pid" 2>/dev/null
}

forward_port() {
	awk '/^Forwarding from 127\.0\.0\.1:[0-9]+ -> [0-9]+$/ {
		sub(/^.*:/, ""); print $1; exit
	}' "$1"
}

forward_current_port() {
	local pid log="$FORWARDS/$1.log" pidf="$FORWARDS/$1.pid"
	[[ -s "$pidf" ]] || return 1
	pid=$(cat "$pidf") || return
	forward_alive "$pid" "$log" || return 1
	forward_port "$log"
}

stop_forward() {
	local pidf="$1" pid log="${1%.pid}.log"
	[[ -f "$pidf" ]] || return 0
	pid=$(cat "$pidf")
	if forward_alive "$pid" "$log"; then kill "$pid" 2>/dev/null || true; fi
	rm -f -- "$pidf"
}

# Subsequent seeds must retain the endpoints already recorded in Newman.
forward() {
	local tag="$1" target="$2" remote="$3" mode="${4:-start}" local_port="${5:-}"
	local pid old_pid="" i=0 log="$FORWARDS/$tag.log" pidf="$FORWARDS/$tag.pid"
	FORWARD_PORT=""
	if [[ -z "$local_port" ]]; then
		FORWARD_PORT=$(forward_current_port "$tag") || FORWARD_PORT=""
		if [[ -n "$FORWARD_PORT" ]]; then return 0; fi
	elif [[ -s "$pidf" ]]; then
		old_pid=$(cat "$pidf")
	fi
	[[ "$mode" = start ]] || unmet "переадресация $tag остановилась, нужен повторный посев"
	stop_forward "$pidf"
	# A fixed port must be released by the previous process before rebinding.
	for ((; i<60; i++)); do
		forward_alive "$old_pid" "$log" || break
		sleep 0.5
	done
	((i < 60)) || unmet "переадресация $tag не освободила localhost:$local_port"
	: > "$log"
	# Bind IPv4 and IPv6 localhost where available. TLS uses the localhost DNS SAN.
	nohup kubectl --kubeconfig "$KUBECONFIG" --context "kind-$CLUSTER" -n kaname \
		port-forward --address localhost "$target" "$local_port:$remote" >> "$log" 2>&1 < /dev/null &
	pid=$!
	printf '%s\n' "$pid" > "$pidf"
	for ((; i<60; i++)); do
		FORWARD_PORT=$(forward_port "$log")
		if [[ -n "$FORWARD_PORT" && ( -z "$local_port" || "$FORWARD_PORT" = "$local_port" ) ]] &&
			forward_alive "$pid" "$log"; then
			printf 'Переадресация %s доступна на localhost:%s\n' "$tag" "$FORWARD_PORT"
			return 0
		fi
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.5
	done
	stop_forward "$pidf"
	unmet "переадресация $tag ($target:$remote) не запустилась"
}

service_forward() {
	local tag="$1" service="$2" port_name="$3" spec remote
	spec=$(kn get "service/$service" -o json) || unmet "не прочитана служба $service"
	remote=$(jq -er --arg port "$port_name" '.spec.ports[] | select(.name == $port) | .port' <<< "$spec") ||
		fail "у службы $service нет порта $port_name"
	[[ "$remote" =~ ^[0-9]+$ ]] || fail "ожидался один порт $port_name службы $service"
	forward "$tag" "service/$service" "$remote" "${4:-start}" "${5:-}"
}

lane_and_mailbox() {
	service_forward login-lane kaname-internal http-login-lane "$1"
	LANE_URL="https://localhost:$FORWARD_PORT"
	service_forward mailbox kaname-ci-mail http "$1"
	MAILBOX_URL="http://127.0.0.1:$FORWARD_PORT"
}

ceremony_urls() {
	service_forward registry-token kaname-api registry-token "$1"
	ISSUANCE_URL="https://localhost:$FORWARD_PORT"
	service_forward http-rest kaname-api http-rest "$1"
	OWN_URL="https://localhost:$FORWARD_PORT"
}

select_api_pod() {
	local uid revision
	uid=$(kn get kanameinstallation/kaname -o 'jsonpath={.metadata.uid}') ||
		unmet "не прочитана KanameInstallation"
	revision=$(kn get deploy/kaname-api -o json |
		jq -er '.spec.template.metadata.annotations["install.kaname.cloud/revision"]') ||
		unmet "не прочитана действующая ревизия выката Kaname"
	[[ -n "$uid" ]] || unmet "не прочитан UID KanameInstallation"
	API_JSON=$(kn get pods -l "install.kaname.cloud/instance=$uid,install.kaname.cloud/workload=api" -o json |
		jq -ce --arg revision "$revision" '
			[.items[] | select(.metadata.deletionTimestamp == null and
				.metadata.annotations["install.kaname.cloud/revision"] == $revision and
				any(.status.conditions[]?; .type == "Ready" and .status == "True") and
				any(.status.containerStatuses[]?; .name == "kaname" and .ready))]
			| select(length == 1) | .[0]') ||
		unmet "ожидался один готовый под текущей ревизии Kaname"
	API_POD=$(jq -er '.metadata.name' <<< "$API_JSON")
}

metrics_forward() {
	local remote
	remote=$(jq -er '.spec.containers[] | select(.name == "kaname") |
		.ports[] | select(.name == "metrics") | .containerPort' <<< "$API_JSON") ||
		fail "у контейнера Kaname нет порта metrics"
	[[ "$remote" =~ ^[0-9]+$ ]] || fail "ожидался один порт metrics"
	forward metrics "pod/$API_POD" "$remote" start "${1:-}"
	METRICS_URL="https://localhost:$FORWARD_PORT"
}

select_pg_primary() {
	PG_POD=$(kn get cluster.postgresql.cnpg.io/kaname-pg -o 'jsonpath={.status.currentPrimary}') ||
		unmet "не прочитан текущий primary CNPG"
	[[ "$PG_POD" =~ ^kaname-pg-[0-9]+$ ]] || unmet "primary CNPG недоступен"
}

export_bundle() {
	local path="$1"
	product bundle > "$path" || unmet "публичный пакет доверия недоступен"
	[[ -s "$path" ]] || unmet "публичный пакет доверия пуст"
}

export_leaf() {
	local secret="$1" prefix="$2" key
	for key in crt key; do
		kn get "secret/$secret" -o "jsonpath={.data.tls\\.$key}" |
			base64 -d > "$prefix.$key" || unmet "лист $secret недоступен"
		[[ -s "$prefix.$key" ]] || unmet "у листа $secret отсутствует tls.$key"
	done
}

read_human() {
	[[ -s "$WORK/human-credentials" ]] || unmet "сначала нужен seed-login-lane"
	mapfile -t credentials < "$WORK/human-credentials"
	[[ ${#credentials[@]} -eq 2 && -n "${credentials[0]}" && -n "${credentials[1]}" ]] ||
		unmet "учётные данные человека стенда не прочитаны"
}

seed_login_lane() {
	mkdir -p -- "$EDGE_DIR"
	export_bundle "$EDGE_DIR/ca.crt"
	export_leaf kaname-ci-edge-client "$EDGE_DIR/edge"
	if [[ ! -s "$WORK/human-credentials" ]]; then
		local pending id password
		id=$(openssl rand -hex 6)
		password=$(openssl rand -hex 32)
		pending=$(mktemp "$WORK/human-credentials.XXXXXX")
		printf 'login-lane-%s@%s\n%s\n' "$id" "$DOMAIN" "$password" > "$pending"
		mv -- "$pending" "$WORK/human-credentials"
	fi
	read_human
	lane_and_mailbox start
	KANAME_STAND_LANE_EMAIL="${credentials[0]}" KANAME_STAND_LANE_PASSWORD="${credentials[1]}" \
		python3 "$FIXTURES/seed_login_lane.py" \
		--base-url "$LANE_URL" --pki "$EDGE_DIR" --mailbox-url "$MAILBOX_URL"
}

require_edge_leaf() {
	local suffix
	for suffix in ca.crt edge.crt edge.key; do
		[[ -s "$EDGE_DIR/$suffix" ]] || unmet "сначала нужен seed-login-lane"
	done
}

prepare_binding_public() {
	[[ ${KANAME_BINDING_LOAD:-} = true && ${KANAME_BINDING_AUTHORITY_MODE:-} =~ ^(Gen1|FULL)$ &&
		"$CLUSTER" = "kaname-own-keys-${GITHUB_RUN_ID:?}-${GITHUB_RUN_ATTEMPT:?}" &&
		$KUBECONFIG = "$WORK/kubeconfig" ]] || unmet "нужен отдельный own/keys для П12"
	product assert
	local pki="$WORK/binding-pki"
	mkdir -m 700 -- "$pki"
	export_bundle "$pki/ca.crt"
	export_leaf kaname-ci-edge-client "$pki/edge"
	export_leaf kaname-ci-bootstrap-client "$pki/srv"
}

seed_ceremony() {
	local pki="$WORK/ceremony-pki"
	require_edge_leaf
	read_human
	mkdir -p -- "$pki"
	cp -- "$EDGE_DIR/"{ca.crt,edge.crt,edge.key} "$pki/"
	export_leaf kaname-ci-bootstrap-client "$pki/srv"
	lane_and_mailbox reuse
	ceremony_urls start
	service_forward grpc-internal kaname-internal grpc-internal
	KANAME_STAND_LANE_EMAIL="${credentials[0]}" KANAME_STAND_LANE_PASSWORD="${credentials[1]}" \
		python3 "$FIXTURES/seed_ceremony.py" --verify-grpc \
		--lane-url "$LANE_URL" --issuance-url "$ISSUANCE_URL" --own-url "$OWN_URL" \
		--grpc-addr "localhost:$FORWARD_PORT" --pki "$pki" --mailbox-url "$MAILBOX_URL" \
		--email-domain "$DOMAIN"
}

read_process_config() {
	kn exec "$API_POD" -c kaname -- cat /etc/kaname/config.yaml > "$PROCESS_CONFIG" ||
		unmet "не прочитан файл настроек действующего процесса"
	[[ -s "$PROCESS_CONFIG" ]] || unmet "файл настроек процесса пуст"
}

# Read WebAuthn settings from the same mounted file as the Kaname process.
access_keys_settings() {
	local source="$1" access_keys
	access_keys=$(awk '/^  access-keys:$/ {block=1; next} /^  [^ ]/ {block=0} block {print}' "$source")
	ACCESS_KEYS_RP=$(sed -nE 's/^    rp-id: ([a-z0-9.-]+)$/\1/p' <<< "$access_keys")
	ACCESS_KEYS_ORIGIN=$(sed -nE 's/^    - (https:\/\/[a-z0-9.:-]+)$/\1/p' <<< "$access_keys")
	ACCESS_KEYS_CEILING=$(sed -nE 's/^  access-keys-per-user: ([0-9]+)$/\1/p' "$source")
	[[ -n "$ACCESS_KEYS_RP" && -n "$ACCESS_KEYS_ORIGIN" &&
		"$ACCESS_KEYS_ORIGIN" != *$'\n'* && -n "$ACCESS_KEYS_CEILING" ]] ||
		unmet "настройки WebAuthn процесса неполны или неоднозначны"
}

seed_key_person_with() {
	local plan="$WORK/passwordless-fixtures.json"
	[[ -s "$plan" ]] || unmet "план подготовленных личностей Kind недоступен"
	lane_and_mailbox reuse
	ceremony_urls reuse
	access_keys_settings "$PROCESS_CONFIG"
	KANAME_STAND_ACCESS_KEYS_RP_ID="$ACCESS_KEYS_RP" \
		KANAME_STAND_ACCESS_KEYS_ORIGIN="$ACCESS_KEYS_ORIGIN" \
		KANAME_STAND_ACCESS_KEYS_CEILING="$ACCESS_KEYS_CEILING" \
		python3 "$FIXTURES/seed_key_person.py" "$@" \
		--base-url "$LANE_URL" --pki "$EDGE_DIR" --mailbox-url "$MAILBOX_URL" \
		--issuance-url "$ISSUANCE_URL" --own-url "$OWN_URL" --fixture-plan "$plan"
}

measure_binding_throughput() {
	local tag
	local -A ports=()
	for tag in login-lane registry-token http-rest grpc-internal metrics; do
		ports[$tag]=$(forward_current_port "$tag") && [[ -n "${ports[$tag]}" ]] ||
			unmet "не определён действующий локальный порт $tag"
	done
	if [[ ${GITHUB_ACTIONS:-} = true ]]; then
		# The measured control uses the same population as the original
		# and must finish before seeding any more users or restoring ports.
		python3 -B "$SCRIPT_DIR/binding-cpu-experiment.py" || exit 76
	else
		product binding-throughput || exit 76
	fi
	# Scaling can replace every API Pod behind the endpoints already written to Newman.
	select_api_pod
	read_process_config
	service_forward login-lane kaname-internal http-login-lane start "${ports[login-lane]}"
	service_forward registry-token kaname-api registry-token start "${ports[registry-token]}"
	service_forward http-rest kaname-api http-rest start "${ports[http-rest]}"
	service_forward grpc-internal kaname-internal grpc-internal start "${ports[grpc-internal]}"
	metrics_forward "${ports[metrics]}"
}

seed_stored_value() {
	local store_exec plan="$WORK/passwordless-fixtures.json"
	[[ -s "$plan" ]] || unmet "план подготовленных личностей Kind недоступен"
	require_edge_leaf
	lane_and_mailbox reuse
	ceremony_urls reuse
	select_pg_primary
	# PsqlStore supplies SQL on stdin. Use the fixture DB owner's privileges
	# over CNPG's local administrative socket without exporting a DB password.
	store_exec="kubectl --context kind-$CLUSTER -n kaname exec -i $PG_POD -c postgres -- env 'PGOPTIONS=-c role=kaname_migrator' psql -w -U postgres -d kaname -v VERBOSITY=terse"
	select_api_pod
	read_process_config
	metrics_forward
	python3 "$FIXTURES/seed_stored_value.py" \
		--base-url "$LANE_URL" --pki "$EDGE_DIR" --store-exec "$store_exec"
	# Four fresh users now own four projects. The mail fixture below
	# registers a fifth, changing the exact population of regression kaname#1262.
	if [[ ${KANAME_BINDING_LOAD:-false} = true ]]; then
		python3 -B "$ROOT/operator/test/kind/binding-baseline.py" || exit 76
		measure_binding_throughput
	fi
	python3 "$FIXTURES/seed_mail_pace.py" \
		--base-url "$LANE_URL" --pki "$EDGE_DIR" --mailbox-url "$MAILBOX_URL" --metrics-url "$METRICS_URL" \
		--config-file "$PROCESS_CONFIG" --store-exec "$store_exec"
	seed_key_person_with
	python3 "$FIXTURES/seed_wayless_person.py" \
		--base-url "$LANE_URL" --pki "$EDGE_DIR" --store-exec "$store_exec" --fixture-plan "$plan"
}

posture_matches() {
	jq -e '
		.auth_mode == "production-strict" and .db_sslmode == "verify-full" and
		.public_mtls == true and (.internal_mtls | tostring) == "true" and
		.authz_check == true and .trusted_forwarders == true and .identity_provider == "own"
	' >/dev/null <<< "$1"
}

assert_posture() {
	local pod_ip posture db runtime_tls writer_tls plain unexpected tables metrics_status curl_rc=0
	product assert || unmet "установка не подтвердила готовность и провенанс текущей ревизии"
	select_api_pod
	posture=$(kn logs "$API_POD" -c kaname | jq -Rsc '
		split("\n") | map(fromjson? | select(.msg == "boot security posture"))
		| last // empty') || unmet "не прочитан самоотчёт процесса"
	[[ -n "$posture" ]] || unmet "процесс не опубликовал самоотчёт о посадке"
	jq -c '{auth_mode,db_sslmode,public_mtls,internal_mtls,authz_check,trusted_forwarders,identity_provider}' <<< "$posture"
	posture_matches "$posture" || fail "самоотчёт процесса расходится с посадкой own"

	select_pg_primary
	pod_ip=$(jq -er '.status.podIP' <<< "$API_JSON") || unmet "адрес пода API недоступен"
	db=$(kn exec -i "$PG_POD" -c postgres -- psql -Xw -U postgres -d kaname -At -F ' ' \
		-v ON_ERROR_STOP=1 -v pod_ip="$pod_ip" <<'SQL'
SELECT count(*) FILTER (WHERE a.usename = 'kaname_runtime' AND s.ssl),
       count(*) FILTER (WHERE a.usename = 'kaname_role_writer' AND s.ssl),
       count(*) FILTER (WHERE NOT s.ssl),
       count(*) FILTER (WHERE a.usename NOT IN ('kaname_runtime', 'kaname_role_writer')),
       (SELECT count(*) FROM information_schema.tables WHERE table_schema = 'kaname')
FROM pg_stat_ssl s JOIN pg_stat_activity a USING (pid)
WHERE a.datname = current_database() AND a.backend_type = 'client backend' AND a.client_addr = :'pod_ip'::inet;
SQL
	) || unmet "primary CNPG не вернул перепись соединений"
	[[ "$db" =~ ^([0-9]+[[:space:]]){4}[0-9]+$ ]] || unmet "перепись соединений не прочитана"
	read -r runtime_tls writer_tls plain unexpected tables <<< "$db"
	printf 'CNPG для %s: TLS runtime=%s role_writer=%s plaintext=%s other=%s; tables=%s\n' \
		"$API_POD" "$runtime_tls" "$writer_tls" "$plain" "$unexpected" "$tables"
	((runtime_tls > 0 && writer_tls > 0 && plain == 0 && unexpected == 0 && tables > 0)) ||
		fail "CNPG не подтвердил два штатных LOGIN по TLS и применённую схему"

	jq -e '.metadata.annotations["prometheus.io/scheme"] == "https" and
        .metadata.annotations["prometheus.io/port"] == "9095"' <<< "$API_JSON" >/dev/null ||
		fail "в поде API не объявлен сбор метрик по HTTPS на 9095"
	jq -e '.spec.containers[] | select(.name == "kaname") |
		.readinessProbe.httpGet | .scheme == "HTTPS" and .port == "metrics"' <<< "$API_JSON" >/dev/null ||
		fail "в поде API не объявлен HTTPS для диагностики"
	export_bundle "$WORK/metrics-ca.crt"
	metrics_forward
	metrics_status=$(curl --silent --show-error --max-time 15 --cacert "$WORK/metrics-ca.crt" \
		--noproxy localhost -o /dev/null -w '%{http_code}' "$METRICS_URL/metrics") || curl_rc=$?
	case "$curl_rc" in
		0) [[ "$metrics_status" == 200 ]] || fail "HTTPS-метрики вернули HTTP $metrics_status" ;;
		7|28) unmet "слушатель метрик недостижим (curl $curl_rc)" ;;
		*) fail "не удалось получить метрики по HTTPS с проверкой имени и CA (curl $curl_rc)" ;;
	esac
	printf 'Подтверждены посадка own, соединения CNPG и HTTPS-метрики\n'
}

verify_binding_convergence() {
	select_api_pod
	select_pg_primary
	python3 "$SCRIPT_DIR/stand-binding-convergence.py" --context "kind-$CLUSTER" \
		--api-pod "$API_POD" --pg-pod "$PG_POD" "$@"
}

verify_binding_history() {
	local -a history=()
	if [[ ${KANAME_BINDING_LOAD:-false} = true ]]; then
		history=(--early-history-workdir "$WORK")
	fi
	verify_binding_convergence --history-only "${history[@]}"
}

self_test() (
	local posture axis tmp pid i
	posture='{"auth_mode":"production-strict","db_sslmode":"verify-full","public_mtls":true,"internal_mtls":"true","authz_check":true,"trusted_forwarders":true,"identity_provider":"own"}'
	posture_matches "$posture" || fail "самопроверка отклонила корректную посадку"
	for axis in auth_mode db_sslmode public_mtls internal_mtls authz_check trusted_forwarders identity_provider; do
		if posture_matches "$(jq --arg axis "$axis" '.[$axis] = false' <<< "$posture")"; then
			fail "самопроверка не обнаружила неверное значение $axis"
		fi
	done
	tmp=$(mktemp -d)
	trap 'stop_forward "$tmp/test.pid"; rm -rf -- "$tmp"' EXIT
	cat > "$tmp/config.yaml" <<'YAML'
authn:
  access-keys:
    algorithms:
    - -7
    origins:
    - https://kaname.example.test
    rp-id: kaname.example.test
own-ceilings:
  access-keys-per-user: 3
YAML
	access_keys_settings "$tmp/config.yaml"
	[[ "$ACCESS_KEYS_RP" = "$DOMAIN" && "$ACCESS_KEYS_ORIGIN" = "https://$DOMAIN" && "$ACCESS_KEYS_CEILING" = 3 ]]
	printf '%s\n' 'Forwarding from 127.0.0.1:31337 -> 9100' 'Forwarding from [::1]:31337 -> 9100' > "$tmp/forward.log"
	[[ $(forward_port "$tmp/forward.log") = 31337 ]]
	[[ -z $(forward_port "$tmp/config.yaml") ]]
	bash -c 'printf "ready\n"; exec sleep 45' > "$tmp/test.log" &
	pid=$!
	printf '%s\n' "$pid" > "$tmp/test.pid"
	for ((i=0; i<20; i++)); do
		if [[ -s "$tmp/test.log" ]]; then break; fi
		sleep 0.1
	done
	forward_alive "$pid" "$tmp/test.log" || fail "адаптер не распознал собственный PID"
	if forward_alive "$pid" "$tmp/forward.log"; then fail "распознан чужой PID"; fi
	stop_forward "$tmp/test.pid"
	[[ ! -e "$tmp/test.pid" ]]
	python3 -B "$ROOT/tests/newman/scripts/stand_binding_convergence_test.py"
	printf 'Самопроверка адаптера Kind own прошла\n'
)

down() {
	local pidf
	for pidf in "$FORWARDS"/*.pid; do stop_forward "$pidf"; done
}

case "${1:-}" in
	--self-test) self_test; exit ;;
	assert|prepare-binding-public|seed-login-lane|seed-ceremony|seed-stored-value|seed-key-person|verify-binding-convergence|verify-binding-history|down) ;;
	*) printf 'Использование: %s {assert|prepare-binding-public|seed-login-lane|seed-ceremony|seed-stored-value|seed-key-person|verify-binding-convergence|verify-binding-history|down|--self-test}\n' "$0" >&2; exit 2 ;;
esac

WORK="${KANAME_STAND_WORKDIR:-${KANAME_KIND_WORKDIR:-}}"
[[ "$WORK" = /* && -d "$WORK" && ! -L "$WORK" ]] || unmet "не указан существующий рабочий каталог Kind"
[[ "${KANAME_KIND_WORKDIR:-$WORK}" = "$WORK" ]] || unmet "рабочие каталоги адаптера и Kind разошлись"
FORWARDS="$WORK/own-forwards"
if [[ "$1" = down ]]; then down; exit; fi

CLUSTER="${KANAME_STAND_CLUSTER:-${KANAME_KIND_CLUSTER:-}}"
[[ "${KANAME_KIND_PROFILE:-}" = own && "$CLUSTER" =~ ^kaname-[a-z0-9]+(-[a-z0-9]+)*$ &&
	"${KANAME_KIND_CLUSTER:-$CLUSTER}" = "$CLUSTER" ]] || unmet "Kind ожидает согласованный профиль own и имя кластера"
[[ "${KUBECONFIG:-}" = /* && "$KUBECONFIG" != *:* && -s "$KUBECONFIG" && ! -L "$KUBECONFIG" ]] ||
	unmet "не указан отдельный kubeconfig Kind"
export KUBECONFIG
export no_proxy="localhost,127.0.0.1${no_proxy:+,$no_proxy}"
export PYTHONDONTWRITEBYTECODE=1
EDGE_DIR="$WORK/edge"
PROCESS_CONFIG="$WORK/process-config.yaml"
mkdir -p -- "$FORWARDS"

case "$1" in
	assert) assert_posture ;;
	prepare-binding-public) prepare_binding_public ;;
	verify-binding-convergence) verify_binding_convergence ;;
	verify-binding-history) verify_binding_history ;;
	seed-login-lane) seed_login_lane ;;
	seed-ceremony) seed_ceremony ;;
	seed-stored-value) seed_stored_value ;;
	seed-key-person)
		require_edge_leaf
		select_api_pod
		read_process_config
		seed_key_person_with --prefix f13Person
		;;
esac
