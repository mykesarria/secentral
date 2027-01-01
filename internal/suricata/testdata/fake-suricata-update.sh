#!/bin/sh
set -eu
case "${1:-}" in
  update-sources)
    echo 'Failed to download index; will use bundled index' >&2
    exit 1
    ;;
  list-sources)
    cat <<'CATALOG'
Name: et/open
Name: oisf/trafficid
CATALOG
    exit 0
    ;;
  enable-source|disable-source)
    case "${2:-}" in
      et/open|oisf/trafficid) exit 0 ;;
      *) echo "Unknown source: ${2:-}" >&2; exit 1 ;;
    esac
    ;;
esac
output=''
while [ "$#" -gt 0 ]; do
  if [ "$1" = '--output' ]; then
    shift
    output="$1"
    break
  fi
  shift
done
[ -n "$output" ] || exit 2
mkdir -p "$output"
cat > "$output/suricata.rules" <<'RULES'
alert tcp any any -> any 443 (msg:"test"; sid:9001001; rev:1;)
RULES
printf '%s\n' '# classification' > "$output/classification.config"
printf '%s\n' '# reference' > "$output/reference.config"
echo 'Done. 1 rules written.'
