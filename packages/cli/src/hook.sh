# The first look at a Claude Code hook call, in front of Node:
#
#   sh hook.sh <node> <index.js> pretool-hook|claude-hook
#
# Claude Code runs the hooks on every edit and shell command, and starting Node
# alone takes longer than this whole script. It ends silently only when it is
# sure hook-filter.ts would turn the call away. Whatever it does not recognise
# goes to Node with the same stdin: an escaped or non-ASCII path, a relative
# one, unusual JSON. `cat` is the only process it starts.

hook=$3
payload=$(cat) || exec "$@"

# Match bytes: in a UTF-8 locale a letter that only looks like a K is printable
# and slips past the patterns below. Node gets the user's own locale back.
locale=${LC_ALL-unset}
LC_ALL=C
start=$PWD
full() {
  # A relative CLAUDE_CONFIG_DIR is read from here.
  cd "$start" 2>/dev/null
  if [ "$locale" = unset ]; then unset LC_ALL; else LC_ALL=$locale; fi
  printf '%s' "$payload" | "$@"
  exit
}

# The words every guarded path contains. Pretool: a skills folder or a hook
# config (BASH_HINTS). Edit hook: AGENT_FILE_PATTERNS, more loosely.
named() {
  case $1 in *[![:print:]]*|*\\*) return 0 ;; esac
  case $1 in
    *[Ss][Kk][Ii][Ll][Ll]*|*[Hh][Oo][Oo][Kk][Ss].[Jj][Ss][Oo][Nn]*|*[Ss][Ee][Tt][Tt][Ii][Nn][Gg][Ss]*|*[Cc][Oo][Nn][Ff][Ii][Gg].[Tt][Oo][Mm][Ll]*) return 0 ;;
  esac
  [ "$hook" = claude-hook ] || return 1
  case $1 in
    *[Cc][Ll][Aa][Uu][Dd][Ee]*|*[Aa][Gg][Ee][Nn][Tt][Ss]*|*[Cc][Uu][Rr][Ss][Oo][Rr]*|*[Cc][Oo][Dd][Ee][Xx]*|*[Gg][Ee][Mm][Ii][Nn][Ii]*|*[Ww][Ii][Nn][Dd][Ss][Uu][Rr][Ff]*|*[Mm][Cc][Pp]*) return 0 ;;
  esac
  return 1
}

[ $# -eq 3 ] && [ ${#payload} -lt 1000000 ] || full "$@"

# A quote inside a JSON string is escaped, so these keys cannot come from text
# the call carries, such as the content of a file being written.
case $payload in
  *'"tool_name":"Bash"'*)
    [ "$hook" = pretool-hook ] || full "$@"
    # The whole payload, so a session path that names a skill goes to Node too.
    case $payload in
      *[Ss][Kk][Ii][Ll][Ll][Ss]*|*[Ss][Ee][Tt][Tt][Ii][Nn][Gg][Ss]*|*[Hh][Oo][Oo][Kk][Ss].[Jj][Ss][Oo][Nn]*|*[Cc][Oo][Nn][Ff][Ii][Gg].[Tt][Oo][Mm][Ll]*|*'\u'*) full "$@" ;;
      # U+212A, the Kelvin sign: a K to toLowerCase().
      *'K'*) full "$@" ;;
    esac
    exit 0 ;;
  *'"tool_name":"Write"'*|*'"tool_name":"Edit"'*|*'"tool_name":"MultiEdit"'*) ;;
  *) full "$@" ;;
esac

case $payload in *'"file_path":"'*) ;; *) full "$@" ;; esac
rest=${payload#*'"file_path":"'}
case $rest in *'"file_path":'*|*'"path":'*) full "$@" ;; esac
file=${rest%%\"*}
case $file in /*) ;; *) full "$@" ;; esac
named "$file" && full "$@"
[ "$hook" = claude-hook ] && exit 0

# The gate also follows symlinks: resolve the deepest folder that exists.
[ -L "$file" ] && full "$@"
dir=${file%/*}
until CDPATH= cd -P "${dir:-/}" 2>/dev/null; do
  # There but closed to us, or a dangling link: Node decides.
  if [ -e "$dir" ] || [ -L "$dir" ]; then full "$@"; fi
  dir=${dir%/*}
done
named "$PWD" && full "$@"
exit 0
