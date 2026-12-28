# Remove shell quoting from a completion word (backslashes and quotes only).
_rbw_unquote() {
  local s=$1 out="" c q="" i
  for (( i=0; i < ${#s}; i++ )); do
    c=${s:i:1}
    if [[ -n $q ]]; then
      if [[ $c == "$q" ]]; then
        q=""
      elif [[ $q == '"' && $c == \\ ]]; then
        (( i++ )); out+=${s:i:1}
      else
        out+=$c
      fi
    elif [[ $c == \\ ]]; then
      (( i++ )); out+=${s:i:1}
    elif [[ $c == \' || $c == '"' ]]; then
      q=$c
    else
      out+=$c
    fi
  done
  printf '%s' "$out"
}

_rbw_wrapper() {
  local cur prev folder archived res name user i o q w c eq="" pre="" typed="" line=$COMP_LINE n=-1 cw=0
  local -a words=()
  COMPREPLY=()

  if [[ "${COMP_WORDS[1]}" == "get" && -n $COMP_LINE ]]; then
    # bash splits words at @ and :, so join the pieces that touch in the typed line
    for (( i=0; i < ${#COMP_WORDS[@]}; i++ )); do
      w=${COMP_WORDS[i]}
      c=""
      [[ $n -ge 0 ]] && c=${words[n]: -1}
      if [[ $n -ge 0 && -n $w && $line != [[:space:]]* \
        && ( ( $w == [@:]* && $COMP_WORDBREAKS == *"${w:0:1}"* ) || ( $c == [@:] && $COMP_WORDBREAKS == *"$c"* ) ) ]]; then
        words[n]+=$w
      else
        words[++n]=$w
        line=${line#"${line%%[![:space:]]*}"}
      fi
      line=${line#"$w"}
      if [[ $i -eq $COMP_CWORD ]]; then
        cw=$n typed=${words[n]}
        # COMP_POINT counts bytes before bash 4.3 (pcomplete.c "Post bash-4.2"), characters since
        c=${COMP_LINE:0:COMP_POINT}
        (( BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] < 403 )) && c=$(LC_ALL=C; printf '%s' "${COMP_LINE:0:COMP_POINT}")
        o=$(( ${#COMP_LINE} - ${#line} - ${#c} ))
        [[ $o -gt 0 && $o -le ${#typed} ]] && typed=${typed:0:${#typed}-o}
      fi
    done
    words[cw]=$typed
    local -a COMP_WORDS=("${words[@]}")
    local COMP_CWORD=$cw
  fi

  if [[ "${COMP_WORDS[1]}" == "get" ]] && [[ $COMP_CWORD -gt 1 ]]; then
    for (( i=2; i < COMP_CWORD; i++ )); do
      case "${COMP_WORDS[i]}" in
        --folder|-f|--field)
          (( i++ ))
          if [ "${COMP_WORDS[i]}" == "=" ]; then
            (( i++ ))
          fi
          ;;
        -*)
          ;;
        *)
          if [ -z "$name" ]; then
            name="${COMP_WORDS[i]}"
          else
            user="${COMP_WORDS[i]}"
            break
          fi
          ;;
      esac
    done

    name=$(_rbw_unquote "$name")
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    for (( i=2; i < ${#COMP_WORDS[@]}; i++ )); do
      [[ "${COMP_WORDS[i]}" == "--archived" ]] && archived=1
      if [[ "${COMP_WORDS[i-2]}" == "--folder" ]] && [[ "${COMP_WORDS[i-1]}" == "=" ]]; then
        folder="${COMP_WORDS[i]}"
        if [[ $i -eq $COMP_CWORD ]]; then
          prev="--folder"
        fi
      elif [[ "${COMP_WORDS[i-1]}" == "--folder" ]] && [[ "${COMP_WORDS[i]}" == "=" ]]; then
        folder=""
        if [[ $i -eq $COMP_CWORD ]]; then
          prev="--folder"
          cur=""
        fi
      elif [[ "${COMP_WORDS[i-1]}" == "--folder" ]]; then
        folder="${COMP_WORDS[i]}"
      elif [[ "${COMP_WORDS[i]}" == --folder=* ]]; then
        folder="${COMP_WORDS[i]#--folder=}"
        if [[ $i -eq $COMP_CWORD ]]; then
          prev="--folder"
          cur=$folder
          # without = as a word break, readline replaces the whole word
          [[ $COMP_WORDBREAKS == *=* ]] || eq=--folder=
        fi
      fi
    done
    [[ $prev == = && $COMP_CWORD -gt 2 ]] && prev=${COMP_WORDS[COMP_CWORD-2]}
    # a word with an open quote has no unquoted form to match; bash falls back to its default
    [[ $cur == [\"\']* ]] || cur=$(_rbw_unquote "$cur")
    folder=$(_rbw_unquote "$folder")

    if [[ "$prev" == --folder ]]; then
      # rbw get --folder $cur
      res=$(
        rbw list ${archived:+--archived} --fields folder 2>/dev/null \
          | awk -F'\t' 'NF && !a[$1]++ {print $1}' 2>/dev/null
      )
    elif [[ "$prev" != --field && "$prev" != -f ]]; then
      if [ -z "$name" ]; then
        # rbw get ... $cur
        res=$(
          rbw list ${archived:+--archived} --fields name,folder 2>/dev/null \
            | folder="$folder" awk -F'\t' '$1 != "" && (ENVIRON["folder"] == "" || ($2 "") == ENVIRON["folder"]) {print $1}' 2>/dev/null
        )
      elif [ -z "$user" ]; then
        # rbw get ... name $cur
        res=$(
          rbw list ${archived:+--archived} --fields name,folder,user 2>/dev/null \
            | folder="$folder" name="$name" awk -F'\t' '($1 "") == ENVIRON["name"] && (ENVIRON["folder"] == "" || ($2 "") == ENVIRON["folder"]) {print $3}' 2>/dev/null
        )
      fi
    else
      _rbw "$@"
      return
    fi

    if [[ "$cur" == -* ]]; then
      res=$(printf '%s\n' -f --field --full --raw --clipboard -c -l --list-fields --archived -i --ignorecase -h --help)$'\n'"$res"
      if [ -z "$folder" ]; then
        res="--folder"$'\n'"$res"
      fi
    fi

    # readline replaces only the text after the last word break; it keeps an @ in that text
    [[ $COMP_WORDBREAKS == *:* && $cur == *:* ]] && pre=${cur%"${cur##*:}"}
    [[ $COMP_WORDBREAKS == *@* && ${cur#"$pre"} == *@* ]] && pre=${cur%@*}
    [[ -n $pre ]] && eq="" && printf -v pre '%q' "$pre"

    # Match on the raw name and quote it: compgen -W would expand $(...) in entry names.
    while IFS= read -r o; do [[ -n $o && $o == "$cur"* ]] || continue; printf -v q '%q' "$o"; COMPREPLY+=("$eq${q#"$pre"}"); done <<< "$res"
    return 0
  else
    _rbw "$@"
  fi
}

if [[ "${BASH_VERSINFO[0]}" -eq 4 && "${BASH_VERSINFO[1]}" -ge 4 || "${BASH_VERSINFO[0]}" -gt 4 ]]; then
    complete -F _rbw_wrapper -o nosort -o bashdefault -o default rbw
else
    complete -F _rbw_wrapper -o bashdefault -o default rbw
fi
