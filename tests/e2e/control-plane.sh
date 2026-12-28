#!/bin/sh
# End to end: shriked against the real control plane, shrike-cp (C10,
# issue #241 part A). Builds both, gives shrike-cp a certificate from a
# throwaway CA, creates an enrolment token and checks that shriked enrols,
# links (shriked's status says connected, `shrike-cp instance list` says
# online), links again after a restart without enrolling, gets a config
# set delivered (part B: origin control_plane, read-only locally, revision
# cause delivery) and reports an invalid one as rejected, and reports
# credential_rejected once the instance is revoked.
#
# Usage: tests/e2e/control-plane.sh   (or scripts/check control-plane)
# Needs: cargo, Go (controlplane/go.mod names the toolchain; Go downloads
# it), openssl, curl, jq, python3 (a free port). Linux or macOS; no root.
set -eu
root="$(cd "$(dirname "$0")/../.." && pwd)"
d="$(mktemp -d /tmp/shrike-cpe.XXXXXX)"
cp_pid=""
sd_pid=""
cleanup() {
    [ -n "$sd_pid" ] && kill "$sd_pid" 2>/dev/null || true
    [ -n "$cp_pid" ] && kill "$cp_pid" 2>/dev/null || true
    wait 2>/dev/null || true
    if [ "${keep:-}" != 1 ]; then rm -rf "$d"; fi
}
trap cleanup EXIT INT TERM
fail() {
    echo "control-plane e2e: FAIL: $*" >&2
    echo "--- shrike-cp log" >&2; tail -n 40 "$d/cp.log" >&2 || true
    echo "--- shriked log" >&2; tail -n 40 "$d/shriked.log" >&2 || true
    keep=1
    exit 1
}
free_port() {
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'
}

echo "building shriked and shrike-cp"
(cd "$root" && cargo build --quiet --locked -p shriked)
shriked="$root/target/debug/shriked"
(cd "$root/controlplane" && go build -o "$d/shrike-cp" ./cmd/shrike-cp)
cpbin="$d/shrike-cp"

# A throwaway CA, and the control plane's certificate for localhost.
mkdir -m 0700 "$d/cp"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -keyout "$d/ca.key" -out "$d/ca.pem" -subj /CN=shrike-e2e-ca \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$d/cp/key.pem" -out "$d/srv.csr" -subj /CN=localhost 2>/dev/null
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' >"$d/ext"
openssl x509 -req -in "$d/srv.csr" -CA "$d/ca.pem" -CAkey "$d/ca.key" -CAcreateserial \
    -days 1 -extfile "$d/ext" -out "$d/cp/cert.pem" 2>/dev/null

cp_port="$(free_port)"
cat >"$d/cp/cp.yaml" <<EOF
listen: 127.0.0.1:$cp_port
tls: {cert_file: $d/cp/cert.pem, key_file: $d/cp/key.pem}
database_file: $d/cp/db/cp.db
EOF
cpc() { "$cpbin" "$@" --config "$d/cp/cp.yaml"; }
token="$(cpc token create --output json | jq -r .token)"
case "$token" in shrk_enrol_*) ;; *) fail "token create gave no token" ;; esac
"$cpbin" serve --config "$d/cp/cp.yaml" >"$d/cp.log" 2>&1 &
cp_pid=$!

# shriked with a control_plane block, as the snippet writes it plus
# ca_file for the throwaway CA.
api_port="$(free_port)"
mkdir -p "$d/sd/resources"
(umask 077 && printf '%s\n' "$token" >"$d/sd/enrolment-token")
cat >"$d/sd/shriked.yaml" <<EOF
instance: {name: e2e-01, labels: {env: e2e}}
connector: {socket: $d/sd/s.sock}
resources_dir: $d/sd/resources
state_dir: $d/sd/state
api: {listen: '127.0.0.1:$api_port', token_file: $d/sd/api-token}
control_plane:
  url: https://localhost:$cp_port
  enrolment_token_file: $d/sd/enrolment-token
  ca_file: $d/ca.pem
EOF
"$shriked" --check --config "$d/sd/shriked.yaml" >/dev/null || fail "shriked --check"

start_shriked() {
    "$shriked" --config "$d/sd/shriked.yaml" >>"$d/shriked.log" 2>&1 &
    sd_pid=$!
}
stop_shriked() {
    kill "$sd_pid"
    wait "$sd_pid" 2>/dev/null || true
    sd_pid=""
}
status() {
    curl -sf -H "Authorization: Bearer $(cat "$d/sd/api-token" 2>/dev/null)" \
        "http://127.0.0.1:$api_port/v1/status" 2>/dev/null || echo '{}'
}
# wait_for SECONDS JQ-EXPRESSION COMMAND...: until the command's JSON
# output satisfies the expression.
wait_for() {
    secs="$1"; expr="$2"; shift 2
    i=0
    while [ "$i" -lt $((secs * 5)) ]; do
        if "$@" | jq -e "$expr" >/dev/null 2>&1; then return 0; fi
        sleep 0.2
        i=$((i + 1))
    done
    return 1
}
instances() { cpc instance list --output json; }

start_shriked
wait_for 30 '.control_plane.state == "connected"' status ||
    fail "shriked did not connect: $(status | jq -c .control_plane)"
id="$(status | jq -r .control_plane.instance_id)"
echo "enrolled and linked as $id"
wait_for 15 ".[] | select(.id == \"$id\") | .online" instances ||
    fail "instance list does not show $id online: $(instances)"
# The control plane stored a status message (it writes them in batches).
wait_for 30 ".[] | select(.id == \"$id\") | .last_status_at != null" instances ||
    fail "the control plane has no status from $id: $(instances)"
[ "$(instances | jq length)" = 1 ] || fail "expected one instance: $(instances)"
# The C8 metrics.
curl -sf "http://127.0.0.1:$api_port/metrics" | grep -q '^shrike_control_plane_connected 1' ||
    fail "shrike_control_plane_connected is not 1"
cred="$d/sd/state/control-plane/credential.json"
[ "$(jq -r .instance_id "$cred")" = "$id" ] || fail "credential.json does not hold $id"
grep -q "$token" "$d/shriked.log" && fail "the token reached the log"

echo "restart: links with the stored credential"
stop_shriked
start_shriked
wait_for 30 '.control_plane.state == "connected"' status || fail "no link after a restart"
[ "$(instances | jq length)" = 1 ] || fail "a restart enrolled again: $(instances)"

echo "delivery: a config set for env=e2e"
api() {
    curl -s -H "Authorization: Bearer $(cat "$d/sd/api-token")" "$@"
}
show() { cpc instance show "$id" --output json; }
cat >"$d/set.yaml" <<EOF
kind: EngineConfig
name: e2e-block
engine: noop
spec: {verdict: block}
---
kind: Policy
name: e2e-strict
engines:
  - {config: e2e-block, mode: block}
---
kind: Site
name: e2e-shop
policy: e2e-strict
EOF
cpc configset put e2e -f "$d/set.yaml" --selector env=e2e >/dev/null || fail "configset put"
wait_for 60 '.control_plane.delivery.digest != null' status ||
    fail "no delivery: $(status | jq -c .control_plane) $(show | jq -c .delivery)"
digest="$(status | jq -r .control_plane.delivery.digest)"
rev="$(status | jq -r .revision)"
api "http://127.0.0.1:$api_port/v1/revisions/$rev" | jq -e '.cause == "delivery"' >/dev/null ||
    fail "revision $rev is not a delivery"
site="$(api "http://127.0.0.1:$api_port/v1/sites/e2e-shop")"
echo "$site" | jq -e '.origin == "control_plane" and .control_plane.config_set == "e2e"' >/dev/null ||
    fail "the delivered Site is not origin control_plane: $site"
code="$(api -o "$d/put.json" -w '%{http_code}' -X PUT -H 'Content-Type: application/json' \
    -d '{"kind":"Site","name":"e2e-shop","policy":"default"}' "http://127.0.0.1:$api_port/v1/sites/e2e-shop")"
[ "$code" = 409 ] &&
    jq -e '.type == "urn:shrike:problem:read-only" and .control_plane.config_set == "e2e"' "$d/put.json" >/dev/null ||
    fail "a local write to a delivered Site gave $code: $(cat "$d/put.json")"
wait_for 30 ".delivery.delivered.digest == \"$digest\" and .delivery.last_result.outcome == \"activated\"" show ||
    fail "the control plane does not show the delivery: $(show | jq -c .delivery)"
curl -sf "http://127.0.0.1:$api_port/metrics" |
    grep -q '^shrike_control_plane_deliveries_total{outcome="activated"} 1' ||
    fail "shrike_control_plane_deliveries_total{outcome=activated} is not 1"

echo "delivery: an invalid config set is rejected"
sed 's/config: e2e-block/config: e2e-missing/' "$d/set.yaml" >"$d/bad.yaml"
cpc configset put e2e -f "$d/bad.yaml" --selector env=e2e >/dev/null || fail "configset put (invalid)"
wait_for 60 '.delivery.last_result.outcome == "rejected"' show ||
    fail "no rejected result: $(show | jq -c .delivery)"
show | jq -e '.delivery.last_result.errors[0].path | startswith("/resources/")' >/dev/null ||
    fail "the rejection has no path into the bundle: $(show | jq -c .delivery.last_result)"
[ "$(status | jq -r .control_plane.delivery.digest)" = "$digest" ] || fail "a rejected bundle changed the delivery"
[ "$(status | jq -r .revision)" = "$rev" ] || fail "a rejected bundle changed the revision"

echo "revoke: credential_rejected"
cpc instance revoke "$id" >/dev/null
wait_for 30 '.control_plane.state == "credential_rejected"' status ||
    fail "revocation not seen: $(status | jq -c .control_plane)"
echo "control-plane e2e: ok ($(status | jq -r .control_plane.last_error.code))"
