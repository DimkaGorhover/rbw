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
# DOCKER=podman works too. Needs curl and jq on the host.
# E2E_CLIPBOARD=1 also checks `rbw code --clipboard`: it overwrites the real
# clipboard (text is saved and restored, anything else is lost).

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
# the password and totp seed go in the environment, never in argv
py() {
  E2E_PASSWORD="${PW}" E2E_TOTP_SEED="${TOTP_SEED}" \
    "${DOCKER}" run --rm -i --network "${NAME}" --read-only --cap-drop=ALL \
    -e E2E_PASSWORD -e E2E_TOTP_SEED \
    -v "${ROOT}/tests/vw:/w:ro" "${PY_IMAGE}" python -I "$@"
}

bw() {
  py /w/bwtool.py "http://${NAME}" "${EMAIL}" "$@"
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
  local port i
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
  for (( i = 0; i < 120; i += 1 )); do
    if curl -sf "${url}/alive" >/dev/null; then
      break
    fi
    sleep 0.5
  done
  if (( i == 120 )); then
    err "vaultwarden did not come up in 60 s"
    "${DOCKER}" logs "${NAME}" >&2
    exit 1
  fi
  py /w/register.py "http://${NAME}" "${EMAIL}" >/dev/null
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
import os
k = base64.b32decode(os.environ["E2E_TOTP_SEED"])
for w in (-1, 0, 1):
    h = hmac.digest(k, struct.pack(">Q", int(time.time()) // 30 + w), "sha1")
    o = h[-1] & 15
    print("%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 10**6))
'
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
  # no output and a zero exit: the search ran and matched nothing
  check "search skips protected notes" "rc=0" \
    "$(rbw search giraffe; echo "rc=$?")"
  check "search skips protected fields" "rc=0" \
    "$(rbw search okapi; echo "rc=$?")"
  check "search hides archived" "rc=0" "$(rbw search walrus; echo "rc=$?")"
  check "  without a prompt" 0 "$(prompts)"
}

check_get() {
  local out rc=0
  echo "== get"
  check "get" "pw-plain" "$(rbw get plain)"
  check "  without a prompt" 0 "$(prompts)"
  check "get a protected entry" "pw-guarded" "$(rbw get guarded)"
  check "  prompts" 1 "$(prompts)"
  check "  again within the grace" "okapi" "$(rbw get guarded --field token)"
  check "  without a prompt" 1 "$(prompts)"
  check "another protected entry" "pw-guarded2" "$(rbw get guarded2)"
  check "  prompts for itself" 2 "$(prompts)"
  out="$(rbw get shelved 2>&1 >/dev/null)" || rc=$?
  [[ "${out}" == *"couldn't find entry for 'shelved'"* ]] && out='not found'
  check "get hides archived" "1 not found" "${rc} ${out}"
  check "get --archived" "pw-shelved" "$(rbw get --archived shelved)"
}

check_code() {
  local codes code out
  echo "== code"
  codes="$(totp_codes)"
  code="$(rbw code plain)" || true
  check "code" 1 "$(grep -cx "${code}" <<<"${codes}")"
  if [[ "${E2E_CLIPBOARD:-}" != 1 ]]; then
    echo "skip: clipboard (set E2E_CLIPBOARD=1)"
    return
  fi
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

check_create() {
  local id fid codes code out
  echo "== create"
  printf 'seedpw\n' | rbw add folder-seed --folder Work
  id="$(rbw get --raw folder-seed | jq -r .id)"
  fid="$(jq -r --arg id "${id}" \
    '.entries[] | select(.id == $id) | .folder_id' "$(db_file)")"
  rbw debug-create >/dev/null <<EOF
{"kind": "login", "name": "made-login", "username": "u1", "password": "p1",
 "totp": "${TOTP_SEED}",
 "uris": [{"uri": "https://made.example", "match": 3}],
 "fields": [{"type": 0, "name": "t", "value": "tv"},
            {"type": 1, "name": "h", "value": "hv"},
            {"type": 2, "name": "b", "value": "true"}],
 "folder_id": "${fid}"}
EOF
  rbw debug-create >/dev/null <<EOF
{"kind": "note", "name": "made-note", "notes": "line1",
 "fields": [{"type": 0, "name": "t", "value": "tv"}],
 "folder_id": "${fid}"}
EOF
  rbw sync
  check "created login" "p1" "$(rbw get made-login)"
  check "  username" "u1" "$(rbw get made-login --field username)"
  check "  text field" "tv" "$(rbw get made-login --field t)"
  check "  hidden field" "hv" "$(rbw get made-login --field h)"
  check "  boolean field" "true" "$(rbw get made-login --field b)"
  codes="$(totp_codes)"
  code="$(rbw code made-login)" || true
  check "  code" 1 "$(grep -cx "${code}" <<<"${codes}")"
  check "  uri match and field types" '[3,["text","hidden","boolean"]]' \
    "$(rbw get --raw made-login \
      | jq -c '[.data.uris[0].match_type, [.fields[].type]]')"
  check "  in the folder" "$(printf 'made-login\tWork')" \
    "$(rbw list --fields name,folder | grep '^made-login')"
  check "created note" "line1" "$(rbw get made-note --field notes)"
  check "  text field" "tv" "$(rbw get made-note --field t)"
  check "  in the folder" "$(printf 'made-note\tWork')" \
    "$(rbw list --fields name,folder | grep '^made-note')"
  printf 'pw1\n' | rbw add 'spaced '
  check "add trims the name" spaced "$(rbw get --raw spaced | jq -r .name)"
  code=0
  err="$(printf 'pw1\n' | rbw add '  ' 2>&1)" || code=$?
  check "add refuses a blank name" 1 "$(( code != 0 ))"
  check "  with the name error" 1 "$(( $(grep -c 'name is required' <<<"$err") > 0 ))"
  code=0
  out="$(rbw generate 20 '' 2>/dev/null)" || code=$?
  check "generate refuses a blank name" 1 "$(( code != 0 ))"
  check "  and prints no password" "" "${out}"
  # last: later checks count prompts from a fresh agent
  rbw stop-agent
  code=0
  out="$(rbw generate 20)" || code=$?
  check "generate without a name" 0 "${code}"
  check "  prints the password" 20 "${#out}"
  code=0
  rbw unlocked 2>/dev/null || code=$?
  check "  and does not unlock" 1 "$(( code != 0 ))"
}

check_cli_edit() {
  local before out cmd code
  echo "== cli edit"
  before="$(rbw get --raw made-login | jq -c '[(.data.uris | length), (.fields | length)]')"
  printf 'newpw\nnew notes\n' | rbw edit made-login
  check "cli edit password" "newpw" "$(rbw get made-login)"
  check "  notes, uris and fields kept, history" \
    "$(jq -nc --argjson b "${before}" '["new notes", $b, "p1"]')" \
    "$(rbw get --raw made-login | jq -c \
      '[.notes, [(.data.uris | length), (.fields | length)], .history[0].password]')"
  printf 'newpw2\n' | rbw edit made-login
  check "piped password-only edit keeps notes" '["newpw2","new notes"]' \
    "$(jq -nc --arg p "$(rbw get made-login)" \
      --arg n "$(rbw get --raw made-login | jq -r .notes)" '[$p, $n]')"
  for cmd in rm edit; do
    code=0
    out="$(rbw "${cmd}" https://made.example 2>&1 </dev/null)" || code=$?
    check "${cmd} refuses a url" "1 1" \
      "$(( code != 0 )) $([[ "${out}" == *UUID* ]] && echo 1 || echo 0)"
  done
}

check_edit() {
  local id fid gid before out rc=0 edit2
  echo "== edit"
  bw mkitem >/dev/null <<'EOF2'
{"name": "edit-me", "username": "u", "password": "p1", "notes": "n",
 "uri": "https://e.example", "fields": {"t": "tv"}, "favorite": true}
EOF2
  rbw sync
  id="$(rbw get --raw edit-me | jq -r .id)"
  fid="$(jq -r --arg id "$(rbw list --fields id,name \
    | awk -F'\t' '$2 == "folder-seed" {print $1}')" \
    '.entries[] | select(.id == $id) | .folder_id' "$(db_file)")"
  out="$(rbw debug-edit "${id}" <<EOF2
{"kind": "login", "name": "edit-me", "username": "u", "password": "p1",
 "notes": "n", "uris": [{"uri": "https://e.example", "origin": 0}],
 "fields": [{"type": 0, "name": "t", "value": "tv", "origin": 0},
            {"type": 1, "name": "h", "value": "hv"},
            {"type": 2, "name": "b", "value": "true"}],
 "folder_id": "${fid}"}
EOF2
)"
  check "edit sets up" "saved" "${out}"
  rbw sync
  check "  hidden field" "hv" "$(rbw get edit-me --field h)"
  check "  in the folder" "$(printf 'edit-me\tWork')" \
    "$(rbw list --fields name,folder | grep '^edit-me')"
  edit2='{"kind": "login", "name": "edit-me", "username": "u",
 "password": "p2", "notes": "n",
 "uris": [{"uri": "https://e2.example", "origin": 0}],
 "fields": [{"type": 0, "name": "t", "value": "tv", "origin": 0},
            {"type": 1, "name": "h", "value": "hv2", "origin": 1}]}'
  check "edit" "saved" "$(rbw debug-edit "${id}" <<<"${edit2}")"
  rbw sync
  check "  password" "p2" "$(rbw get edit-me)"
  check "  history keeps the old ones" "$(printf 'h: hv\np1')" \
    "$(rbw history edit-me | sed 's/^[^ ]* //')"
  check "  hidden field" "hv2" "$(rbw get edit-me --field h)"
  check "  removed field" '["t","h"]' \
    "$(rbw get --raw edit-me | jq -c '[.fields[].name]')"
  check "  uri" "https://e2.example" \
    "$(rbw get --raw edit-me | jq -r '.data.uris[0].uri')"
  check "  folder cleared, favorite kept" "null true" \
    "$(jq -r --arg id "${id}" '.entries[] | select(.id == $id)
      | "\(.folder_id) \(.favorite)"' "$(db_file)")"
  check "  notes" "n" "$(rbw get edit-me --field notes)"

  gid="$(rbw list --fields id,name | awk -F'\t' '$2 == "guarded" {print $1}')"
  rbw sync
  before="$(prompts)"
  out="$(rbw debug-edit "${gid}" <<<"${edit2}" 2>&1)" || rc=$?
  [[ "${out}" == *"master password required"* ]] && out='reprompt'
  check "edit a protected entry" "1 reprompt" "${rc} ${out}"
  check "  without a prompt" "${before}" "$(prompts)"

  check "edit again" "no changes" "$(rbw debug-edit "${id}" <<<"${edit2}")"
  check "  history unchanged" 2 "$(rbw history edit-me | wc -l | tr -d ' ')"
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
  check_create
  check_cli_edit
  check_edit

  echo "${passed} passed, ${failed} failed"
  (( failed == 0 ))
}

main "$@"
