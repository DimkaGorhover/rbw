#!/bin/bash
# Tests for the scripts in bin/, run against stub secret-tool, pinentry, rbw and pass; never the real ones.
# Runs on macOS's bash 3.2: no mapfile, associative arrays or ${var,,}.
# shellcheck disable=SC2046 # the list is words
unset $(git rev-parse --local-env-vars) # a git hook exports GIT_DIR
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"
export T
trap 'rm -rf "$T"' EXIT
mkdir "$T/bin"
PATH="$T/bin:$PATH"
unset RBW_PROFILE

failed=0
# check NAME EXPECTED ACTUAL
check() {
    if [[ "$2" != "$3" ]]; then
        printf 'FAIL %s\n  expected: %s\n  actual:   %s\n' "$1" "$2" "$3"
        failed=1
    fi
}

cat >"$T/bin/secret-tool" <<'EOS'
#!/bin/bash
case "$1" in
    lookup) [[ -n "${LOOKUP_RC:-}" ]] && exit "$LOOKUP_RC"; if [[ -e "$T/secret" ]]; then cat "$T/secret"; else exit 1; fi ;;
    store) [[ -n "${STORE_RC:-}" ]] && exit "$STORE_RC"; cat >"$T/secret" ;;
esac
EOS
cat >"$T/bin/pinentry" <<'EOS'
#!/bin/bash
printf '%s\n' "$*" >"$T/pinentry.args"
cat >>"$T/pinentry.log"
[[ -e "$T/reply" ]] && cat "$T/reply"
exit "${PINENTRY_RC:-0}"
EOS
chmod +x "$T/bin/secret-tool" "$T/bin/pinentry"

lines() { printf '%s\n' "$@"; }
secret() { if [[ -e "$T/secret" ]]; then printf '%s' "$(cat "$T/secret")"; else printf none; fi; }
pinentry_called() { if [[ -e "$T/pinentry.log" ]]; then printf yes; else printf no; fi; }

# keyring_run INPUT SECRET|- REPLY... ; sets $out and $rc (not run in a pipe: the variables must survive)
keyring_run() {
    rm -f "$T/secret" "$T/reply" "$T/pinentry.log" "$T/pinentry.args"
    local input="$1"
    [[ "$2" != - ]] && printf '%s' "$2" >"$T/secret"
    shift 2
    [[ $# -gt 0 ]] && lines "$@" >"$T/reply"
    out="$("$ROOT/bin/rbw-pinentry-keyring" --timeout 120 <<<"$input")"
    rc=$?
}

MASTER="SETPROMPT Master Password"
CANCEL="ERR 83886179 Operation cancelled"

keyring_run "$(lines "$MASTER" GETPIN BYE)" 'a\b%25c'
check keyring_stored_value_unchanged "$(lines OK OK 'D a\b%25c' OK)|no" "$out|$(pinentry_called)"

keyring_run "$(lines "$MASTER" GETPIN BYE)" - OK 'D pw' OK
check keyring_first_use_stores "$(lines OK OK 'D pw' OK)|pw" "$out|$(secret)"

keyring_run "$(lines "$MASTER" 'SETERROR Password is incorrect' GETPIN GETPIN BYE)" typo 'D good'
check keyring_seterror_asks_again "$(lines OK OK OK 'D good' OK 'D good' OK)|good" "$out|$(secret)"
check keyring_seterror_passed_on 'SETERROR Password is incorrect' "$(grep -F SETERROR "$T/pinentry.log")"
check keyring_error_cleared 1 "$(grep -c '^GETPIN$' "$T/pinentry.log")"

keyring_run "$(lines "$MASTER" 'SETERROR a\nb' GETPIN BYE)" - 'D x'
check keyring_error_text_literal 'SETERROR a\nb' "$(grep -F SETERROR "$T/pinentry.log")"

keyring_run "$(lines "$MASTER" GETPIN BYE)" - "$CANCEL"
check keyring_cancel_master "$(lines OK OK "$CANCEL")|none|0" "$out|$(secret)|$rc"

keyring_run "$(lines 'SETPROMPT PIN' 'SETERROR wrong pin' GETPIN BYE)" - "$CANCEL"
check keyring_cancel_pin "$(lines OK OK OK "$CANCEL")|none|0|SETERROR wrong pin" \
    "$out|$(secret)|$rc|$(grep -F SETERROR "$T/pinentry.log")"

keyring_run "$(lines "$MASTER" GETPIN BYE)" - 'D a*b\c[d] e'
check keyring_glob_backslash_password "$(lines OK OK 'D a*b\c[d] e' OK)|a*b\c[d] e" "$out|$(secret)"
# bash before 5.1 writes a here-string to a temp file, which would hold the typed password
check keyring_no_here_string 0 "$(grep -c '<<<' "$ROOT/bin/rbw-pinentry-keyring")"

keyring_run "$(lines "$MASTER" GETPIN BYE)" - OK OK
check keyring_empty_entry "$(lines OK OK 'D ' OK)|none" "$out|$(secret)"

keyring_run "$(lines "$MASTER" GETPIN BYE)" - 'ERR 536871187 Unknown IPC command' 'D pw' OK
check keyring_d_after_err "$(lines OK OK 'D pw' OK)|pw" "$out|$(secret)"

keyring_run "$(lines "$MASTER" GETPIN BYE)" - 'D -n'
check keyring_dash_n_stored "-n" "$(secret)"
check keyring_timeout_forwarded "--timeout 120" "$(cat "$T/pinentry.args")"

export PINENTRY_RC=1
keyring_run "$(lines "$MASTER" GETPIN BYE)" -
unset PINENTRY_RC
check keyring_pinentry_dies "$(lines OK OK 'ERR 1 no answer from pinentry')" "$out"

export STORE_RC=1
keyring_run "$(lines "$MASTER" GETPIN BYE)" - 'D pw' OK 2>"$T/stderr"
unset STORE_RC
check keyring_store_fails_still_answers "$(lines OK OK 'D pw' OK)|none|0" "$out|$(secret)|$rc"
check keyring_store_fails_says_so 1 "$(grep -c 'could not save the password' "$T/stderr")"

export LOOKUP_RC=127 STORE_RC=127
keyring_run "$(lines "$MASTER" GETPIN BYE)" - 'D pw' OK 2>"$T/stderr"
unset LOOKUP_RC STORE_RC
check keyring_no_secret_tool "$(lines OK OK 'D pw' OK)|yes|0|1" \
    "$out|$(pinentry_called)|$rc|$(grep -c 'could not save the password' "$T/stderr")"

help_out="$(env -u XDG_CONFIG_HOME HOME=/h "$ROOT/bin/rbw-pinentry-keyring" --help)"
help_rc=$?
check keyring_help "0|1" "$help_rc|$(printf '%s\n' "$help_out" | grep -c '/h/\.config/rbw/config\.json')"

NO_ANSWER="ERR 1 no answer from pinentry"
CONFIRM_IN="$(lines 'SETDESC d' CONFIRM BYE)"
export PINENTRY_RC=1
keyring_run "$CONFIRM_IN" - OK OK OK
unset PINENTRY_RC
check keyring_confirm_crash "$(lines OK OK "$NO_ANSWER")" "$out"

keyring_run "$CONFIRM_IN" -
check keyring_confirm_silent "$(lines OK OK "$NO_ANSWER")" "$out"

keyring_run "$CONFIRM_IN" - OK OK OK OK OK
check keyring_confirm_ok "$(lines OK OK OK)" "$out"

keyring_run "$CONFIRM_IN" - OK OK OK OK "$CANCEL"
check keyring_confirm_cancel "$(lines OK OK "$CANCEL")" "$out"

keyring_run "$(lines 'SETDESC a\nb' CONFIRM BYE)" - OK
check keyring_confirm_literal 'SETDESC a\nb' "$(grep -F SETDESC "$T/pinentry.log")"

check keyring_help_profile "/c/rbw-work/config.json|/c/rbw/config.json" \
    "$(XDG_CONFIG_HOME=/c RBW_PROFILE=work "$ROOT/bin/rbw-pinentry-keyring" --help | grep -o '/c/[^)]*')|$(XDG_CONFIG_HOME=/c "$ROOT/bin/rbw-pinentry-keyring" --help | grep -o '/c/[^)]*')"

# Stub rbw: logs each call's arguments, one per line, ending with "==", then answers from
# $T/rbw.map (lines "ARGS|RC|OUTPUT", ARGS without any "--", OUTPUT with \n and \t expanded);
# an unlisted call exits 1.
cat >"$T/bin/rbw" <<'EOS'
#!/bin/bash
printf '%s\n' "$@" "==" >>"$T/rbw.log"
[[ "$1" == add ]] && cat >/dev/null && exit 0 # an add always works; its password is on stdin
[[ "$1" == unlock ]] && exit "${UNLOCK_RC:-0}"
args=()
for a in "$@"; do [[ "$a" == -- ]] || args+=("$a"); done
while IFS='|' read -r want rc reply; do
    if [[ "$want" == "${args[*]}" ]]; then
        [[ -n "$reply" ]] && printf '%b\n' "$reply"
        exit "$rc"
    fi
done <"$T/rbw.map"
exit 1
EOS
chmod +x "$T/bin/rbw"

# git_run ASKED_USER|- MAP_LINE... ; sets $out
git_run() {
    rm -f "$T/rbw.log" "$T/rbw.map"
    touch "$T/rbw.map"
    local asked="$1"
    shift
    [[ $# -gt 0 ]] && lines "$@" >"$T/rbw.map"
    local input=(protocol=https host=h.example)
    [[ "$asked" != - ]] && input+=("username=$asked")
    out="$(lines "${input[@]}" | "$ROOT/bin/git-credential-rbw" get)"
}
U=https://h.example

git_run bob "get $U bob|0|bobby-pw" "get -f username $U bob|0|bobby" "get $U|0|bobby-pw" \
    "get --list-fields $U|0|password\\nusername"
check git_other_user_refused "" "$out"

git_run bob "get $U|0|pw" "get --list-fields $U|0|password\\nUsername"
check git_custom_username_refused "" "$out"

git_run bob "get $U bob|0|pw" "get -f username $U bob|0|bob"
check git_exact_user "password=pw" "$out"

git_run bob "get $U|0|pw" "get --list-fields $U|0|password"
check git_no_username_item "password=pw" "$out"

# an ambiguous lookup and a locked agent look the same to the script: rbw exits 1
git_run bob
check git_ambiguous_url "" "$out"

git_run bob "get $U|0|pw" "get --list-fields $U|1|"
check git_field_lookup_fails "" "$out"

git_run --clipboard "get $U|0|pw" "get --list-fields $U|0|password"
check git_user_is_positional ok "$(awk '$0 == "==" { dd = 0 } $0 == "--" { dd = 1 }
    $0 == "--clipboard" && !dd { bad = 1 } END { print bad ? "bad" : "ok" }' "$T/rbw.log")"

USER=evil user=evil git_run - "get $U|0|pw" "get -f username $U|0|alice"
check git_env_user_ignored "$(lines password=pw username=alice)|0" "$out|$(grep -c evil "$T/rbw.log")"

git_run - "get $U|0|pw" "get -f username $U|0|alice"
check git_no_user_asked "$(lines password=pw username=alice)" "$out"

export UNLOCK_RC=1
git_run bob "get $U|0|pw" "get --list-fields $U|0|password"
rc=$?
unset UNLOCK_RC
check git_cancelled_unlock_asks_once "1||1" "$rc|$out|$(grep -cx '==' "$T/rbw.log")"

cat >"$T/bin/pass" <<'EOS'
#!/bin/bash
case "$1" in
    git) shift; git -C "$T/store" "$@" ;;
    show)
        if [[ "$2" == -- ]]; then shift; elif [[ "$2" == -* ]]; then exit 1; fi # as the real pass does
        case "$2" in
            web/empty) ;;
            web/notes) printf '\nonly notes\n' ;;
            *) printf 'pw-%s\n' "$2" ;;
        esac
        ;;
esac
EOS
chmod +x "$T/bin/pass"

# pass_run FILE... ; imports a fresh store tracking FILEs; sets $rc and $log (the rbw calls, one line)
pass_run() {
    rm -rf "$T/store" "$T/rbw.log"
    git init -q "$T/store"
    local f
    for f in "$@"; do
        mkdir -p "$T/store/$(dirname -- "$f")"
        : >"$T/store/$f"
    done
    git -C "$T/store" add -A
    "$ROOT/bin/pass-import" >/dev/null 2>&1
    rc=$?
    log="$(cat "$T/rbw.log" 2>/dev/null | tr '\n' ' ')"
}

# the name as the index keeps it: macOS may store the accent decomposed
cafe="$(printf 'web/caf\303\251.gpg')"
pass_run "$cafe" 'web/a"b.gpg' email.gpg Work/site.com/me.gpg
stored="$(git -C "$T/store" ls-files -z 'web/caf*' | tr -d '\0')"
stored="${stored#web/}"
check pass_nonascii 1 "$(grep -cxF "${stored%.gpg}" "$T/rbw.log")"
check pass_quote 1 "$(grep -cxF 'a"b' "$T/rbw.log")"
check pass_top_level_no_user "add -- email == " "$(grep -o 'add -- email == ' <<<"$log")"
check pass_folder_and_uri "add --uri=site.com --folder=Work -- site.com me == " \
    "$(grep -o 'add --uri=site.com --folder=Work -- site.com me == ' <<<"$log")"

pass_run web/a.gpg web/empty.gpg web/notes.gpg web/z.gpg
check pass_empty_entry_skipped "0|3" "$rc|$(grep -c '^add$' "$T/rbw.log")"
check pass_notes_only_entry_kept 1 "$(grep -cx notes "$T/rbw.log")"

pass_run web/ok.gpg $'a\nb.gpg'
check pass_newline_name_stops "1|" "$([[ $rc -ne 0 ]] && echo 1)|$log"

pass_run site.com/-bob.gpg -x.gpg
check pass_leading_dash 0 "$rc"
check pass_leading_dash_user 1 "$(grep -o 'add --uri=site.com -- site.com -bob == ' <<<"$log" | wc -l | tr -d ' ')"
check pass_leading_dash_name 1 "$(grep -o 'add -- -x == ' <<<"$log" | wc -l | tr -d ' ')"

# a store without .git must be refused, not imported as empty
rm -rf "$T/store" "$T/rbw.log"
mkdir "$T/store"
: >"$T/store/a.gpg"
GIT_CEILING_DIRECTORIES="$T" "$ROOT/bin/pass-import" >/dev/null 2>&1
rc=$?
log="$(cat "$T/rbw.log" 2>/dev/null | tr '\n' ' ')"
check pass_no_git "1|" "$rc|$log"

# Completion: call the function directly with the words as typed. Needs the stub rbw above.
rm -f "$T/rbw.log" "$T/rbw.map"
printf '%s\n' 'list --fields folder|0|My Money\nMy Money' \
    'list --fields name,folder|0|My Bank 1\tMy Money\nMy Bank 2\tMy Money' >"$T/rbw.map"
COMPL="$ROOT/src/bin/rbw/completion"

# bash_complete WORD... ; the last word is the one being completed; prints COMPREPLY, leaves the shell's i in $T/i
bash_complete() {
    # shellcheck disable=SC2034,SC2329 # the stubs are called by the sourced file
    (
        set +u
        # shellcheck source=/dev/null
        source "$COMPL/rbw.bash"
        _rbw() { echo _rbw; }
        COMP_WORDS=("$@")
        COMP_CWORD=$(($# - 1))
        i=mine
        _rbw_wrapper
        printf '%s\n' "$i" >"$T/i"
        printf '%s\n' "${COMPREPLY[@]}"
    )
}

# ptof PREFIX ; COMP_POINT for a cursor after PREFIX: bytes before bash 4.3, characters since
ptof() {
    if ((BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] < 403)); then printf '%s' "$1" | wc -c | tr -d ' '; else echo "${#1}"; fi
}

# bash_complete_line LINE WORD... ; like bash_complete, with the typed line, the cursor ($PT, else the end) and COMP_WORDBREAKS ($WB, else bash's default $d) set
bash_complete_line() {
    # shellcheck disable=SC2034,SC2329 # the stubs are called by the sourced file
    (
        set +u
        # shellcheck source=/dev/null
        source "$COMPL/rbw.bash"
        _rbw() { echo _rbw; }
        COMP_LINE="$1"
        COMP_POINT=${PT-$(ptof "$1")}
        COMP_WORDBREAKS="${WB-$d}"
        shift
        COMP_WORDS=("$@")
        COMP_CWORD=$(($# - 1))
        i=mine
        _rbw_wrapper
        printf '%s\n' "$i" >"$T/i"
        printf '%s\n' "${COMPREPLY[@]}"
    )
}

check bash_folder_space 'My\ Money' "$(bash_complete rbw get --folder '' | sort -u)"
check bash_name_space "$(lines 'My\ Bank\ 1' 'My\ Bank\ 2')" "$(bash_complete rbw get 'My\ Bank\ ')"
check bash_name_in_quoted_folder "$(lines 'My\ Bank\ 1' 'My\ Bank\ 2')" \
    "$(bash_complete rbw get --folder "'My Money'" '')"
check bash_open_quote "" "$(bash_complete rbw get '"My Ba')"
check bash_dash_f _rbw "$(bash_complete rbw get -f '')"

if command -v zsh >/dev/null; then
    # zsh_complete WORD... ; the last word is the one being completed; prints what compadd gets, leaves i in $T/i
    zsh_complete() {
        zsh -f -c 'compdef() { :; }; compadd() { shift; printf "%s\n" "$@"; }; _rbw() { echo _rbw; }
            source "$1"; shift; words=("$@"); CURRENT=$#; i=mine; _rbw_wrapper; print -r -- "$i" >"$T/i"' zsh "$COMPL/rbw.zsh" "$@"
    }
    check zsh_folder_space 'My Money' "$(zsh_complete rbw get --folder '' | sort -u)"
    check zsh_dash_f _rbw "$(zsh_complete rbw get -f '')"
else
    echo "skipped zsh completion cases: zsh is not installed"
fi

# special characters: the stub's %b turns the second reply into the item CORP\new with user bob
# the second item's name would create $T/marker if a shell ever ran it
EVIL="x\$(touch $T/marker)\`touch $T/marker\`"
printf '%s\n' 'list --fields folder|0|Work (old)' \
    "list --fields name,folder|0|$EVIL\\t" \
    "list --fields name,folder,user|0|CORP\\\\new\\t\\tbob" >"$T/rbw.map"
check bash_folder_parens 'Work\ \(old\)' "$(bash_complete rbw get --folder 'Work\ \(')"
check bash_backslash_name bob "$(bash_complete rbw get 'CORP\\new' '')"
check bash_keeps_i mine "$(cat "$T/i")"
check bash_name_not_run "$(printf '%q' "$EVIL")" "$(bash_complete rbw get 'x' | tail -n 1)"
check bash_marker_absent no "$([ -e "$T/marker" ] && echo yes || echo no)"
if command -v zsh >/dev/null; then
    check zsh_folder_parens 'Work (old)' "$(zsh_complete rbw get --folder 'Work\ \(')"
    check zsh_backslash_name bob "$(zsh_complete rbw get 'CORP\\new' '')"
    check zsh_keeps_i mine "$(cat "$T/i")"
    check zsh_name_not_run "$EVIL" "$(zsh_complete rbw get 'x' | tail -n 1)"
    check zsh_marker_absent no "$([ -e "$T/marker" ] && echo yes || echo no)"
fi

: >"$T/rbw.map"
check bash_no_items "" "$(bash_complete rbw get '' 2>&1)"

d=$' \t\n"\'@><=;|&(:'
printf '%s\n' \
    'list --fields name,folder|0|github\t\nme@example.com\t\na:b\t\nMy Bank:1\t\né:b\t' \
    'list --fields name,folder,user|0|github\t\talice@corp.com\ngithub\t\talice@home.org' \
    >"$T/rbw.map"
check bash_at_user "$(lines alice@corp.com alice@home.org)" "$(bash_complete_line 'rbw get github al' rbw get github al)"
check bash_at_split @corp.com "$(bash_complete_line 'rbw get github alice@c' rbw get github alice @ c)"
check bash_at_joined @corp.com "$(bash_complete_line 'rbw get github alice@c' rbw get github alice@c)"
check bash_at_name_split @example.com "$(bash_complete_line 'rbw get me@e' rbw get me @ e)"
check bash_at_name_bare @example.com "$(bash_complete_line 'rbw get me@' rbw get me @)"
check bash_colon_split b "$(bash_complete_line 'rbw get a:' rbw get a :)"
check bash_colon_joined b "$(bash_complete_line 'rbw get a:' rbw get a:)"
check bash_colon_not_break a:b "$(WB="${d%:}" bash_complete_line 'rbw get a:' rbw get a:)"
check bash_colon_space_name 1 "$(bash_complete_line 'rbw get My\ Bank:' rbw get 'My\ Bank' :)"
check bash_get_archived --archived "$(bash_complete_line 'rbw get --arch' rbw get --arch)"
check bash_cursor_before_at 'me@example.com' "$(PT=10 bash_complete_line 'rbw get me@e' rbw get me @ e)"
check bash_cursor_before_colon 'a:b' "$(PT=9 bash_complete_line 'rbw get a:b' rbw get a : b)"
check bash_cursor_in_user "$(lines alice@corp.com alice@home.org)" "$(PT=17 bash_complete_line 'rbw get github alice@corp.com' rbw get github alice @ corp.com)"
check bash_cursor_utf8 b "$(bash_complete_line 'rbw get é:' rbw get é :)"
check bash_cursor_utf8_before_at 'me@example.com' "$(PT=$(ptof 'rbw get -é me') bash_complete_line 'rbw get -é me@e' rbw get -é me @ e)"
check bash_line_keeps_i mine "$(cat "$T/i")"

printf '%s\n' 'list --fields folder|0|Home\nWork' \
    'list --fields name,folder|0|home1\tHome\nwork1\tWork' >"$T/rbw.map"
check bash_folder_eq_split home1 "$(bash_complete rbw get --folder = Home '')"
check bash_folder_eq_joined home1 "$(bash_complete rbw get --folder=Home '')"
check bash_folder_eq_split_value Home "$(bash_complete rbw get --folder = Ho)"
check bash_folder_eq_joined_value Home "$(bash_complete_line 'rbw get --folder=Ho' rbw get --folder=Ho)"
check bash_folder_eq_joined_empty "$(lines Home Work)" "$(bash_complete_line 'rbw get --folder=' rbw get --folder=)"
check bash_folder_eq_not_break --folder=Home "$(WB="${d/=/}" bash_complete_line 'rbw get --folder=Ho' rbw get --folder=Ho)"
check bash_field_eq _rbw "$(bash_complete rbw get --field = x)"

printf '%s\n' 'list --fields folder|0|a:b' >"$T/rbw.map"
check bash_folder_eq_not_break_colon b "$(WB="${d/=/}" bash_complete_line 'rbw get --folder=a:' rbw get --folder=a :)"

printf '%s\n' 'list --fields name,folder|0|7\t\n007\t\n0\t\nten\t0' \
    'list --fields name,folder,user|0|7\t\tseven\n007\t\tbond\nten\t0\ttim\n7\t0\tzoe' >"$T/rbw.map"
check bash_number_names "$(lines 7 007 0 ten)" "$(bash_complete rbw get '')"
check bash_number_user "$(lines seven zoe)" "$(bash_complete rbw get 7 '')"
check bash_number_folder ten "$(bash_complete rbw get --folder 0 '')"
check bash_number_folder_user zoe "$(bash_complete rbw get --folder 0 7 '')"
if command -v zsh >/dev/null; then
    check zsh_number_names "$(lines 7 007 0 ten)" "$(zsh_complete rbw get '')"
    check zsh_number_user "$(lines seven zoe)" "$(zsh_complete rbw get 7 '')"
    check zsh_number_folder ten "$(zsh_complete rbw get --folder 0 '')"
    check zsh_number_folder_user zoe "$(zsh_complete rbw get --folder 0 7 '')"
fi

printf '%s\n' 'list --archived --fields folder|0|Attic' \
    'list --archived --fields name,folder|0|old\tAttic' \
    'list --archived --fields name,folder,user|0|old\tAttic\tann' \
    'list --fields folder|0|Work' 'list --fields name,folder|0|new\tWork' >"$T/rbw.map"
check bash_archived_name old "$(bash_complete rbw get --archived '')"
check bash_archived_user ann "$(bash_complete rbw get --archived old '')"
check bash_archived_after_name ann "$(bash_complete rbw get old --archived '')"
check bash_archived_folder Attic "$(bash_complete rbw get --archived --folder '')"
check bash_not_archived_name new "$(bash_complete rbw get '')"
if command -v zsh >/dev/null; then
    check zsh_archived_name old "$(zsh_complete rbw get --archived '')"
    check zsh_archived_user ann "$(zsh_complete rbw get --archived old '')"
    check zsh_archived_after_name ann "$(zsh_complete rbw get old --archived '')"
    check zsh_archived_folder Attic "$(zsh_complete rbw get --archived --folder '')"
    check zsh_not_archived_name new "$(zsh_complete rbw get '')"
    mkdir "$T/fpath"
    { printf '%s\n' '#compdef rbw' '_rbw() { echo generic; }'; cat "$COMPL/rbw.zsh"; } >"$T/fpath/_rbw"
    # shellcheck disable=SC2016 # zsh expands these
    check zsh_autoload_two_tabs "$(lines new new)" "$(zsh -f -c 'comp=_rbw; compdef() { comp=$1; }
        compadd() { shift; printf "%s\n" "$@"; }; fpath=("$T/fpath" $fpath); autoload -Uz _rbw
        words=(rbw get ""); CURRENT=3; $comp; $comp')"
    # shellcheck disable=SC2016 # zsh expands these
    check zsh_source_is_quiet "|0" "$(zsh -f -c 'compdef() { :; }; set -e; source "$T/fpath/_rbw"' 2>&1)|$?"
fi

exit "$failed"
