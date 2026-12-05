#!/bin/bash
#
# End-to-end test of the rbw cli against a throwaway Vaultwarden.
#
#   tests/vw/e2e.sh
#
# Starts a pinned vaultwarden/server on a docker-picked port of 127.0.0.1,
# registers an account and seeds the vault with tests/vw/register.py and
# tests/vw/bwtool.py (independent of rbw, run only inside a helper container),
# then drives the debug build of rbw under RBW_PROFILE=e2e with HOME, XDG_* and
# TMPDIR in a temp dir. The real profile and agent are never touched.
# DOCKER=podman works too.

set -euo pipefail

readonly VW_IMAGE='vaultwarden/server:1.37.4@sha256:efb3cde962015fcc036b2ea625242248611943b27212ebf4392841fb30fad055'
readonly PY_IMAGE='rbw-e2e-py'
readonly EMAIL='test@rbw.local'
readonly PW='test-password-123'
readonly TOTP_SEED='JBSWY3DPEHPK3PXP'
DOCKER="${DOCKER:-docker}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
readonly DOCKER ROOT
readonly RBW="${ROOT}/target/debug/rbw"
readonly NAME="rbw-e2e-$$"

work=''
pinlog=''
url=''
clip_saved=''
clip_taken=0
passed=0
failed=0

err() {
  echo "[$(date +'%Y-%m-%dT%H:%M:%S%z')]: $*" >&2
}

cleanup() {
  if [[ -n "${work}" ]]; then
    rbw stop-agent >/dev/null 2>&1 || true
    rm -rf "${work}"
  fi
  if (( clip_taken )); then
    printf '%s' "${clip_saved}" | pbcopy || true
  fi
  "${DOCKER}" rm -fv "${NAME}" >/dev/null 2>&1 || true
  "${DOCKER}" network rm "${NAME}" >/dev/null 2>&1 || true
}

# rbw, isolated from the user's profile and agent
rbw() {
  env HOME="${work}/home" TMPDIR="${work}" \
    XDG_CONFIG_HOME="${work}/config" XDG_CACHE_HOME="${work}/cache" \
    XDG_DATA_HOME="${work}/data" XDG_RUNTIME_DIR="${work}/run" \
    RBW_PROFILE=e2e RBW_AGENT="${ROOT}/target/debug/rbw-agent" \
    RBW_TEST_PIN="${PW}" RBW_TEST_PINLOG="${pinlog}" \
    "${RBW}" "$@"
}

# python in the helper container, on the vaultwarden network
py() {
  "${DOCKER}" run --rm -i --network "${NAME}" --read-only --cap-drop=ALL \
    -v "${ROOT}/tests/vw:/w:ro" "${PY_IMAGE}" python -I "$@"
}

bw() {
  py /w/bwtool.py "http://${NAME}" "${EMAIL}" "${PW}" "$@"
}

prompts() {
  wc -l <"${pinlog}" | tr -d ' '
}

#######################################
# Compare a result with the expected value and count it.
# Arguments:
#   Description, expected value, actual value.
#######################################
check() {
  if [[ "$2" == "$3" ]]; then
    passed=$(( passed + 1 ))
    echo "ok   $1"
  else
    failed=$(( failed + 1 ))
    echo "FAIL $1"
    echo "     expected: $2"
    echo "     actual:   $3"
  fi
}

# the vault cache: XDG_CACHE_HOME on linux, ~/Library/Caches on macos
db_file() {
  find "${work}/home" "${work}/cache" -path '*/[Cc]ache*/rbw-e2e/*' \
    -name "*:${EMAIL}.json" -print -quit
}

start_server() {
  local port
  "${DOCKER}" build -q -t "${PY_IMAGE}" - <"${ROOT}/tests/vw/Dockerfile.py" \
    >/dev/null
  "${DOCKER}" network create "${NAME}" >/dev/null
  "${DOCKER}" run -d --name "${NAME}" --network "${NAME}" \
    -p 127.0.0.1::80 \
    -e SIGNUPS_ALLOWED=true -e I_REALLY_WANT_VOLATILE_STORAGE=true \
    -e LOGIN_RATELIMIT_MAX_BURST=1000 -e LOGIN_RATELIMIT_SECONDS=1 \
    "${VW_IMAGE}" >/dev/null
  port="$("${DOCKER}" port "${NAME}" 80/tcp | head -1)"
  url="http://127.0.0.1:${port##*:}"
  until curl -sf "${url}/alive" >/dev/null; do sleep 0.5; done
  py /w/register.py "http://${NAME}" "${EMAIL}" "${PW}" >/dev/null
}

seed() {
  bw mkitem >/dev/null <<EOF
{"name": "plain", "username": "alice", "password": "pw-plain",
 "notes": "plain zebra", "totp": "${TOTP_SEED}", "uri": "https://plain.example",
 "fields": {"pin": "1234"}, "favorite": true}
EOF
  bw mkitem >/dev/null <<'EOF'
{"name": "guarded", "username": "bob", "password": "pw-guarded",
 "notes": "secret giraffe", "fields": {"token": "okapi"}, "reprompt": true}
EOF
  bw mkitem >/dev/null <<'EOF'
{"name": "guarded2", "password": "pw-guarded2", "reprompt": true}
EOF
  bw mkitem >/dev/null <<'EOF'
{"name": "shelved", "username": "carol", "password": "pw-shelved",
 "notes": "archived walrus", "archived": true}
EOF
}

# current totp codes of the seed, one window either side
totp_codes() {
  py -c 'import base64,hmac,struct,sys,time
k = base64.b32decode(sys.argv[1])
for w in (-1, 0, 1):
    h = hmac.digest(k, struct.pack(">Q", int(time.time()) // 30 + w), "sha1")
    o = h[-1] & 15
    print("%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 10**6))
' "${TOTP_SEED}"
}

check_list_search() {
  echo "== list, search"
  : >"${pinlog}"
  check "list hides archived" "guarded guarded2 plain" \
    "$(rbw list | paste -sd' ' -)"
  check "list --fields" "$(printf 'plain\talice')" \
    "$(rbw list --fields name,user | grep '^plain')"
  check "list --archived" "shelved" "$(rbw list --archived)"
  check "search matches notes" "plain" "$(rbw search zebra)"
  check "search skips protected notes" "" "$(rbw search giraffe)"
  check "search skips protected fields" "" "$(rbw search okapi)"
  check "search hides archived" "" "$(rbw search walrus)"
  check "  without a prompt" 0 "$(prompts)"
}

check_get() {
  echo "== get"
  check "get" "pw-plain" "$(rbw get plain)"
  check "  without a prompt" 0 "$(prompts)"
  check "get a protected entry" "pw-guarded" "$(rbw get guarded)"
  check "  prompts" 1 "$(prompts)"
  check "  again within the grace" "okapi" "$(rbw get guarded --field token)"
  check "  without a prompt" 1 "$(prompts)"
  check "another protected entry" "pw-guarded2" "$(rbw get guarded2)"
  check "  prompts for itself" 2 "$(prompts)"
  check "get hides archived" 1 "$(rbw get shelved >/dev/null 2>&1; echo $?)"
  check "get --archived" "pw-shelved" "$(rbw get --archived shelved)"
}

check_code() {
  local codes code out
  echo "== code"
  codes="$(totp_codes)"
  code="$(rbw code plain)" || true
  check "code" 1 "$(grep -cx "${code}" <<<"${codes}")"
  if ! command -v pbpaste >/dev/null; then
    echo "skip code --clipboard (no pbpaste)"
    return
  fi
  clip_saved="$(pbpaste)"
  clip_taken=1
  if ! out="$(rbw code --clipboard plain 2>&1)"; then
    if [[ "${out}" == *clipboard* ]]; then
      echo "skip code --clipboard (${out})"
      return
    fi
  fi
  check "code --clipboard" "" "${out}"
  check "  copies the code" 1 "$(grep -cx "$(pbpaste)" <<<"${codes}")"
}

check_favorites() {
  local db id
  echo "== favorites"
  db="$(db_file)"
  id="$(rbw get --raw plain | jq -r .id)"
  check "sync marks favorites synced" true "$(jq .favorites_synced "${db}")"
  check "  stores the favorite" true \
    "$(jq --arg id "${id}" '.entries[] | select(.id == $id) | .favorite' \
      "${db}")"
  check "  and only it" 1 "$(jq '[.entries[] | select(.favorite)] | length' \
    "${db}")"
}

main() {
  if ! (cd "${ROOT}" && cargo build -q); then
    err "cargo build failed"
    exit 1
  fi
  trap cleanup EXIT
  work="$(mktemp -d /tmp/rbwe2e.XXXX)"
  pinlog="${work}/pinentry.log"
  mkdir -p "${work}"/{home,config,cache,data,run}
  chmod 700 "${work}/run"
  : >"${pinlog}"

  start_server
  seed
  check "seeded" \
    '[false,false,false,true]' "$(bw dump | jq -c '[.[].archived]')"

  echo "== login, unlock, sync"
  rbw config set email "${EMAIL}"
  rbw config set base_url "${url}"
  rbw config set pinentry "${ROOT}/tests/vw/pinentry-test"
  rbw login
  rbw unlock
  rbw sync
  check "unlocked" 0 "$(rbw unlocked >/dev/null 2>&1; echo $?)"

  check_list_search
  check_get
  check_code
  check_favorites

  echo "${passed} passed, ${failed} failed"
  (( failed == 0 ))
}

main "$@"
