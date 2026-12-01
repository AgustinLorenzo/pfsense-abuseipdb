#!/bin/sh
# Rebuild the local URL Table feed and pfSense's persistent alias table from
# the protection engine's IP + expiry state file.
set -eu

ALIAS_NAME="abuseipdb_block"
STATE_FILE="/var/db/pfsense_abuseipdb_blocks.list"
FEED_FILE="/var/db/pfsense_abuseipdb_blocklist.txt"
ALIAS_DIR="/var/db/aliastables"
ALIAS_FILE="${ALIAS_DIR}/${ALIAS_NAME}.txt"
NOW=$(date +%s)

mkdir -p "${ALIAS_DIR}"
TMP_FILE="${FEED_FILE}.new.$$"
TMP_ALIAS_FILE="${ALIAS_FILE}.new.$$"
trap 'rm -f "${TMP_FILE}" "${TMP_ALIAS_FILE}"' EXIT HUP INT TERM

if [ -f "${STATE_FILE}" ]; then
  while read -r ip expiry; do
    [ -n "${ip:-}" ] || continue
    case "${expiry:-}" in *[!0-9]*|'') continue ;; esac
    [ "${expiry}" -gt "${NOW}" ] || continue
    if ! printf '%s\n' "${ip}" | awk -F. 'NF != 4 { exit 1 } { for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]+$/ || $i > 255) exit 1 }'; then
      continue
    fi
    echo "${ip}" >> "${TMP_FILE}"
  done < "${STATE_FILE}"
fi

# Keep the file-based alias and its blocking rule loadable when there are no
# active bans. Loopback is never a valid protection target in the engine.
if [ ! -s "${TMP_FILE}" ]; then
  echo "127.0.0.1" > "${TMP_FILE}"
fi

chmod 0644 "${TMP_FILE}"
mv -f "${TMP_FILE}" "${FEED_FILE}"
cp -f "${FEED_FILE}" "${TMP_ALIAS_FILE}"
chmod 0644 "${TMP_ALIAS_FILE}"
mv -f "${TMP_ALIAS_FILE}" "${ALIAS_FILE}"

/sbin/pfctl -t "${ALIAS_NAME}" -T replace -f "${ALIAS_FILE}" >/dev/null
