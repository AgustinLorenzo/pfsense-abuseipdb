#!/usr/bin/env bash
#
# pfsense_abuseipdb_protect.sh - native DDoS protection engine.
# Counts blocked packets (pf filter.log) or Suricata alerts per source IP
# within a sliding window and adds offenders to the pf table
# "abuseipdb_block" (referenced by a pfSense floating block rule) with an
# automatic expiry. Runs as a separate daemon next to the watcher.

set -o errexit
set -o pipefail
set -o nounset

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
config_file="${SCRIPT_DIR}/../etc/pfsense_abuseipdb.ini"
if [[ ! -f "$config_file" ]]; then
  config_file="${SCRIPT_DIR}/pfsense_abuseipdb.ini"
fi

config_grep() {
  sed -n "s/^$1=//p" "$config_file"
}

config_secret() {
  local value file
  value=$(config_grep "$1")
  if [ -z "${value}" ]; then
    file=$(config_grep "$2")
    if [ -n "${file}" ] && [ -r "${file}" ]; then
      value=$(< "${file}")
    fi
  fi
  printf '%s' "${value}"
}

PFSENSE_TOKEN=$(config_secret pfsense_token pfsense_token_file)
# shellcheck disable=SC2034
PFSENSE_URL=$(config_grep pfsense_url)
block_log_file=$(config_grep block_log_file)
wan=$(config_grep wan)
protection=$(config_grep protection)
protection_mode=$(config_grep protection_mode)
detection_source=$(config_grep detection_source)
protection_threshold=$(config_grep protection_threshold)
protection_window=$(config_grep protection_window)
ioc_confidence_threshold=$(config_grep ioc_confidence_threshold)
ioc_cache_hours=$(config_grep ioc_cache_hours)
ioc_daily_check_limit=$(config_grep ioc_daily_check_limit)
ioc_ports=$(config_grep ioc_ports)
ban_time=$(config_grep ban_time)
max_table_entries=$(config_grep max_table_entries)
protection_report=$(config_grep protection_report)
send_abuseipdb_report=$(config_grep send_abuseipdb_report)

if [ "${protection}" != "yes" ]; then
  echo "Protection is disabled in the ini. Exiting."
  exit 0
fi

detection_source=${detection_source:-pf}
protection_mode=${protection_mode:-burst}
protection_threshold=${protection_threshold:-50}
protection_window=${protection_window:-60}
ioc_confidence_threshold=${ioc_confidence_threshold:-75}
ioc_cache_hours=${ioc_cache_hours:-24}
ioc_daily_check_limit=${ioc_daily_check_limit:-500}
ioc_ports=${ioc_ports:-25,80,443,465,587}
ban_time=${ban_time:-86400}
max_table_entries=${max_table_entries:-2000}
protection_report=${protection_report:-yes}
send_abuseipdb_report=${send_abuseipdb_report:-yes}
protection_report_category=${protection_report_category:-14}
abuseipdb_token=$(config_secret abuseipdb_token abuseipdb_token_file)
reports_log="/var/log/abuseipdb_reports.log"

declare -A reported_at

wan_ip=$(ifconfig "${wan}" 2>/dev/null | grep 'inet ' | awk '{print $2}') || true

declare -A hits blocked_until

log_operation() {
  local message=$1
  echo "$(date '+%Y-%m-%d %H:%M:%S') - [protect] $message" >> "${block_log_file}"
}

state_file="/var/db/pfsense_abuseipdb_blocks.list"
sync_blocklist_script="/usr/local/pfsense_abuseipdb/bin/pfsense_abuseipdb_sync_blocklist.sh"
ioc_cache_file="/var/db/pfsense_abuseipdb_ioc.cache"
ioc_quota_file="/var/db/pfsense_abuseipdb_ioc_quota"
declare -A ioc_checked_at ioc_scores ioc_processed
ioc_quota_day=""
ioc_quota_count=0
ioc_quota_warned_day=""

load_ioc_quota() {
  local today
  if [ -f "${ioc_quota_file}" ]; then
    read -r ioc_quota_day ioc_quota_count < "${ioc_quota_file}" || true
  fi
  [[ "${ioc_quota_day}" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || ioc_quota_day=""
  [[ "${ioc_quota_count}" =~ ^[0-9]+$ ]] || ioc_quota_count=0
  today=$(date -u '+%Y-%m-%d')
  if [ "${ioc_quota_day}" != "${today}" ]; then
    ioc_quota_day=${today}
    ioc_quota_count=0
  fi
}

reserve_ioc_check() {
  local today
  today=$(date -u '+%Y-%m-%d')
  if [ "${ioc_quota_day}" != "${today}" ]; then
    ioc_quota_day=${today}
    ioc_quota_count=0
    ioc_quota_warned_day=""
  fi
  if [ "${ioc_quota_count}" -ge "${ioc_daily_check_limit}" ]; then
    if [ "${ioc_quota_warned_day}" != "${today}" ]; then
      log_operation "IoC: daily AbuseIPDB check limit reached (${ioc_daily_check_limit}); checks resume at the next UTC day"
      ioc_quota_warned_day=${today}
    fi
    return 1
  fi
  ioc_quota_count=$((ioc_quota_count + 1))
  printf '%s %s\n' "${ioc_quota_day}" "${ioc_quota_count}" > "${ioc_quota_file}.new"
  chmod 600 "${ioc_quota_file}.new"
  mv "${ioc_quota_file}.new" "${ioc_quota_file}"
  return 0
}

load_ioc_cache() {
  [ -f "${ioc_cache_file}" ] || return 0
  while read -r ip checked score; do
    [ -n "${ip}" ] && [ -n "${checked}" ] && [ -n "${score}" ] || continue
    ioc_checked_at[${ip}]=${checked}
    ioc_scores[${ip}]=${score}
  done < "${ioc_cache_file}"
}

save_ioc_cache() {
  local now ip checked score ttl
  now=$(date +%s)
  : > "${ioc_cache_file}.new"
  for ip in "${!ioc_scores[@]}"; do
    checked=${ioc_checked_at[${ip}]:-0}
    score=${ioc_scores[${ip}]:-ERR}
    ttl=$((ioc_cache_hours * 3600))
    [ "${score}" != "ERR" ] || ttl=300
    if [ $((now - checked)) -lt "${ttl}" ]; then
      printf '%s %s %s\n' "${ip}" "${checked}" "${score}" >> "${ioc_cache_file}.new"
    fi
  done
  chmod 600 "${ioc_cache_file}.new"
  mv "${ioc_cache_file}.new" "${ioc_cache_file}"
}

table_count() {
  pfctl -t abuseipdb_block -T show 2>/dev/null | grep -vc '^127\.0\.0\.1$' || true
}

sync_blocklist() {
  if ! "${sync_blocklist_script}"; then
    log_operation "ERROR: failed to synchronize URL Table blocklist"
    return 1
  fi
}

prune_expired() {
  local now_epoch=$1
  local changed=no
  [ -f "${state_file}" ] || return 0
  : > "${state_file}.new"
  while read -r ip expiry; do
    [ -n "${ip}" ] || continue
    if [ "${expiry}" -gt "${now_epoch}" ]; then
      echo "${ip} ${expiry}" >> "${state_file}.new"
    else
      changed=yes
      pfctl -t abuseipdb_block -T delete "${ip}" >/dev/null 2>&1 || true
    fi
  done < "${state_file}"
  mv "${state_file}.new" "${state_file}"
  [ "${changed}" == "no" ] || sync_blocklist || true
}

table_add() {
  local ip=$1 reason=$2
  local count
  count=$(table_count)
  if [ "${count}" -ge "${max_table_entries}" ]; then
    log_operation "Block table is full (${count}/${max_table_entries}) - refusing to add ${ip}"
    return 1
  fi
  if ! pfctl -t abuseipdb_block -T add "${ip}" >/dev/null 2>&1; then
    log_operation "Failed to add ${ip} to abuseipdb_block"
    return 1
  fi
  echo "${ip} $(( $(date +%s) + ban_time ))" >> "${state_file}"
  sync_blocklist || true
  # Existing PF states bypass rule evaluation, so terminate this host's
  # sessions after adding it to the block table. Its next packet will then
  # be evaluated against the new floating block rule.
  pfctl -k "${ip}" >/dev/null 2>&1 || true
  log_operation "PROTECTED: banned ${ip} for ${ban_time}s (${reason})"
}

is_private() {
  local ip=$1
  [[ "${ip}" =~ ^0\. ]] && return 0
  [[ "${ip}" =~ ^10\. ]] && return 0
  [[ "${ip}" =~ ^192\.168\. ]] && return 0
  [[ "${ip}" =~ ^192\.0\.0\. ]] && return 0
  [[ "${ip}" =~ ^192\.0\.2\. ]] && return 0
  [[ "${ip}" =~ ^192\.88\.99\. ]] && return 0
  [[ "${ip}" =~ ^127\. ]] && return 0
  [[ "${ip}" =~ ^169\.254\. ]] && return 0
  [[ "${ip}" =~ ^172\.(1[6-9]|2[0-9]|3[01])\. ]] && return 0
  [[ "${ip}" =~ ^100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\. ]] && return 0
  [[ "${ip}" =~ ^198\.(18|19)\. ]] && return 0
  [[ "${ip}" =~ ^198\.51\.100\. ]] && return 0
  [[ "${ip}" =~ ^203\.0\.113\. ]] && return 0
  [[ "${ip}" =~ ^(22[4-9]|23[0-9])\. ]] && return 0
  [[ "${ip}" =~ ^(24[0-9]|25[0-5])\. ]] && return 0
  return 1
}

is_whitelisted() {
  local ip=$1 table
  IFS="," read -ra whitelists <<< "$(config_grep suricata_whitelists)"
  for table in "${whitelists[@]}"; do
    if pfctl -t "${table}" -T test "${ip}" >/dev/null 2>&1; then
      return 0
    fi
  done
  return 1
}

ioc_port_allowed() {
  local target_port=$1 port port_number target_number
  [[ "${ioc_ports,,}" == "any" ]] && return 0
  [[ "${target_port}" =~ ^[0-9]{1,5}$ ]] || return 1
  target_number=$((10#${target_port}))
  [ "${target_number}" -ge 1 ] && [ "${target_number}" -le 65535 ] || return 1
  IFS="," read -ra configured_ioc_ports <<< "${ioc_ports}"
  for port in "${configured_ioc_ports[@]}"; do
    port=${port//[[:space:]]/}
    [[ "${port}" =~ ^[0-9]{1,5}$ ]] || continue
    port_number=$((10#${port}))
    if [ "${port_number}" -eq "${target_number}" ]; then
      return 0
    fi
  done
  return 1
}

ioc_check_ip() {
  local ip=$1 now score response detail age reason
  now=$(date +%s)
  [ -n "${ip}" ] || return 0
  if is_private "${ip}"; then
    return 0
  fi
  if [ -n "${wan_ip}" ] && [ "${ip}" == "${wan_ip}" ]; then
    return 0
  fi
  if [ -n "${ioc_processed[${ip}]:-}" ]; then
    return 0
  fi
  if is_whitelisted "${ip}"; then
    ioc_processed[${ip}]=1
    log_operation "IoC: skipped whitelisted IP ${ip}"
    return 0
  fi
  if [ -n "${blocked_until[${ip}]:-}" ] && [ "${now}" -lt "${blocked_until[${ip}]}" ]; then
    return 0
  fi
  if [ -n "${ioc_checked_at[${ip}]:-}" ]; then
    age=$((now - ioc_checked_at[${ip}]))
    if [ "${ioc_scores[${ip}]:-ERR}" == "ERR" ]; then
      [ "${age}" -lt 300 ] && return 0
    elif [ "${age}" -lt $((ioc_cache_hours * 3600)) ]; then
      score=${ioc_scores[${ip}]}
      log_operation "IoC: cached AbuseIPDB confidence score ${score} for ${ip}"
      if [ "${score}" -ge "${ioc_confidence_threshold}" ]; then
        reason="AbuseIPDB IoC confidence ${score} >= ${ioc_confidence_threshold}"
        if table_add "${ip}" "${reason}"; then
          blocked_until[${ip}]=$((now + ban_time))
        fi
      fi
      return 0
    fi
  fi
  if [ -z "${abuseipdb_token}" ]; then
    log_operation "IoC: cannot check ${ip}; AbuseIPDB API token is missing"
    return 0
  fi
  reserve_ioc_check || return 0
  response=$(curl -sS --max-time 15 -G https://api.abuseipdb.com/api/v2/check \
      --data-urlencode "ipAddress=${ip}" \
      -d maxAgeInDays=90 \
      -H "Key: ${abuseipdb_token}" \
      -H "Accept: application/json") || true
  score=$(jq -r '.data.abuseConfidenceScore // empty' <<< "${response}" 2>/dev/null) || true
  ioc_checked_at[${ip}]=${now}
  if [[ ! "${score}" =~ ^[0-9]{1,3}$ ]] || [ "${score}" -gt 100 ]; then
    detail=$(jq -r '.errors[0].detail // "invalid or empty response"' <<< "${response}" 2>/dev/null) || true
    ioc_scores[${ip}]=ERR
    log_operation "IoC: AbuseIPDB check failed for ${ip}: ${detail}"
    save_ioc_cache
    return 0
  fi
  ioc_scores[${ip}]=${score}
  save_ioc_cache
  log_operation "IoC: AbuseIPDB confidence score ${score} for ${ip}"
  if [ "${score}" -ge "${ioc_confidence_threshold}" ]; then
    reason="AbuseIPDB IoC confidence ${score} >= ${ioc_confidence_threshold}"
    if table_add "${ip}" "${reason}"; then
      blocked_until[${ip}]=$((now + ban_time))
    fi
  fi
}

report_banned() {
  # Report the banned IP to AbuseIPDB (per-IP cooldown 15 minutes to respect
  # the API limit). Recorded in the reports log for the web UI.
  local ip=$1 blocks=$2
  [ "${send_abuseipdb_report}" == "yes" ] || return 0
  [ "${protection_report}" == "yes" ] || return 0
  [ -n "${abuseipdb_token}" ] || return 0
  local now_epoch last
  now_epoch=$(date +%s)
  last=${reported_at[${ip}]:-0}
  if [ $((now_epoch - last)) -lt 900 ]; then
    return 0
  fi
  # Skip if the reporting watcher already reported this IP recently - it would
  # just collide with the 15-minute API limit.
  local watch_ts
  watch_ts=$(grep "Reporting IP: ${ip} " "${block_log_file}" 2>/dev/null | tail -n 1 | awk '{print $1, $2}') || true
  if [ -n "${watch_ts}" ]; then
    local watch_epoch
    watch_epoch=$(date -j -f "%Y-%m-%d %H:%M:%S" "${watch_ts}" +%s 2>/dev/null || date -d "${watch_ts}" +%s 2>/dev/null || echo 0)
    if [ "${watch_epoch:-0}" -gt 0 ] && [ $((now_epoch - watch_epoch)) -lt 900 ]; then
      return 0
    fi
  fi
  reported_at[${ip}]=${now_epoch}
  local label="pf Firewall Detected"
  [ "${detection_source}" == "suricata" ] && label="Suricata Detected"
  local comment="${label} ${blocks} blocked packets from ${ip} within ${protection_window}s (burst threshold ${protection_threshold}); banned for ${ban_time}s. Reported by pfsense-abuseipdb: https://github.com/tmiland/pfsense-abuseipdb"
  local response
  response=$(curl -s --max-time 20 https://api.abuseipdb.com/api/v2/report \
      --data-urlencode "ip=${ip}" \
      -d categories="${protection_report_category:-14}" \
      --data-urlencode "comment=${comment}" \
      -H "Key: ${abuseipdb_token}" \
    -H "Accept: application/json") || true
  jq -nc --arg time "$(date '+%Y-%m-%d %H:%M:%S')" --arg ip "${ip}" \
    --arg categories "${protection_report_category:-14}" --arg comment "${comment}" \
    --arg abuse "${response}" \
    '{time: $time, ip: $ip, categories: $categories, comment: $comment, abuseipdb: (try ($abuse | fromjson) catch null), xarf: null, source: "protection"}' >> "${reports_log}" 2>/dev/null || true
  log_operation "AbuseIPDB report sent for banned ${ip} (category ${protection_report_category:-14})"
}

count_hit() {
  local ip=$1 now_epoch
  now_epoch=$(date +%s)
  if [ -n "${wan_ip}" ] && [ "${ip}" == "${wan_ip}" ]; then
    return 0
  fi
  if is_private "${ip}"; then
    return 0
  fi
  if [ -n "${blocked_until[${ip}]:-}" ] && [ "${now_epoch}" -lt "${blocked_until[${ip}]}" ]; then
    return 0
  fi
  local start_epoch count
  count=${hits[${ip}]:-0}
  count=${count%%|*}
  count=${count:-0}
  start_epoch=${hits[${ip}]:-0}
  start_epoch=${start_epoch#*|}
  start_epoch=${start_epoch:-0}
  if [ -z "${count}" ] || [ $((now_epoch - start_epoch)) -ge ${protection_window} ]; then
    hits[${ip}]="1|${now_epoch}"
    return 0
  fi
  count=$((count + 1))
  hits[${ip}]="$(printf '%s|%s' "${count}" "${start_epoch}")"
  if [ "${count}" -ge "${protection_threshold}" ]; then
    if is_whitelisted "${ip}"; then
      log_operation "PROTECTED: ${ip} hit the burst threshold but is whitelisted - not banning"
      hits[${ip}]="0|${now_epoch}"
      return 0
    fi
    if table_add "${ip}" "burst >= ${protection_threshold} in ${protection_window}s"; then
      blocked_until[${ip}]=$((now_epoch + ban_time))
      report_banned "${ip}" "${count}"
    fi
    hits[${ip}]="0|${now_epoch}"
  fi
}

# Re-add active bans from the state file (they would be lost after a filter
# reload or reboot otherwise) and prune expired entries.
if [ -f "${state_file}" ]; then
  now_epoch=$(date +%s)
  : > "${state_file}.new"
  while read -r ip expiry; do
    [ -n "${ip}" ] || continue
    if [ "${expiry}" -gt "${now_epoch}" ]; then
      pfctl -t abuseipdb_block -T add "${ip}" >/dev/null 2>&1 || true
      blocked_until[${ip}]=${expiry}
      echo "${ip} ${expiry}" >> "${state_file}.new"
    fi
  done < "${state_file}"
  mv "${state_file}.new" "${state_file}"
  sync_blocklist || true
fi

IFS="," read -ra suricata_whitelists <<< "$(config_grep suricata_whitelists)"

process_ioc_event() {
  local line=$1 data direction ipver protocol src_ip dst_ip src_port dst_port
  [[ "${line}" == *filterlog* ]] || return 0
  data=${line#*filterlog*: }
  IFS="," read -r _f1 _f2 _f3 _f4 _f5 _f6 _action direction ipver _f10 _f11 _f12 _f13 _f14 _f15 _proto_id protocol _f18 src_ip dst_ip src_port dst_port _rest <<< "${data}"
  [ "${direction}" == "in" ] && [ "${ipver}" == "4" ] || return 0
  case "${protocol}" in
    tcp|udp) ;;
    *) return 0 ;;
  esac
  ioc_port_allowed "${dst_port}" || return 0
  ioc_check_ip "${src_ip}" || true
  return 0
}

start_ioc_engine() {
  load_ioc_quota
  load_ioc_cache
  log_operation "Protection engine started (mode: AbuseIPDB IoC, ports ${ioc_ports}, confidence >= ${ioc_confidence_threshold}, cache ${ioc_cache_hours}h, daily check limit ${ioc_daily_check_limit}, already used ${ioc_quota_count})"
}

if [ "${protection_mode}" == "ioc" ]; then
  start_ioc_engine
  tail -n0 -F /var/log/filter.log 2>/dev/null | while read -r line; do
    process_ioc_event "${line}"
  done
elif [ "${protection_mode}" == "both" ] && [ "${detection_source}" == "pf" ]; then
  start_ioc_engine
  log_operation "Protection engine started (combined mode: pf burst, ${protection_threshold} blocks/${protection_window}s, plus IoC ports ${ioc_ports})"
  last_prune=$(date +%s)
  tail -n0 -F /var/log/filter.log 2>/dev/null | while read -r line; do
    [[ "${line}" == *filterlog* ]] || continue
    now_epoch=$(date +%s)
    if [ $((now_epoch - last_prune)) -ge 60 ]; then
      last_prune=${now_epoch}
      prune_expired "${now_epoch}"
    fi
    data=${line#*filterlog*: }
    IFS="," read -r _f1 _f2 _f3 _f4 _f5 _f6 action direction ipver _f10 _f11 _f12 _f13 _f14 _f15 _f16 _f17 _f18 src_ip _rest <<< "${data}"
    if [ "${action}" == "block" ] && [ "${direction}" == "in" ] && [ "${ipver}" == "4" ]; then
      count_hit "${src_ip}"
    fi
    process_ioc_event "${line}"
  done
elif [ "${protection_mode}" == "both" ] && [ "${detection_source}" == "suricata" ]; then
  start_ioc_engine
  ALERTS_FILE=$(config_grep alerts_file)
  log_operation "Protection engine started (combined mode: IoC ports ${ioc_ports}, plus Suricata burst ${protection_threshold} alerts/${protection_window}s)"
  tail -q -n0 -F /var/log/filter.log "${ALERTS_FILE}" 2>/dev/null | while read -r line; do
    if [[ "${line}" == *filterlog* ]]; then
      process_ioc_event "${line}"
    else
      src_ip=$(jq -r '.src_ip // empty' <<< "${line}" 2>/dev/null) || true
      [ -n "${src_ip}" ] && count_hit "${src_ip}"
    fi
  done
elif [ "${detection_source}" == "suricata" ]; then
  ALERTS_FILE=$(config_grep alerts_file)
  log_operation "Protection engine started (source: suricata, ${protection_threshold} alerts/${protection_window}s, ban ${ban_time}s)"
  tail -n0 -F "${ALERTS_FILE}" 2>/dev/null | while read -r line; do
    src_ip=$(jq -r '.src_ip // empty' <<< "${line}" 2>/dev/null) || true
    [ -n "${src_ip}" ] && count_hit "${src_ip}"
  done
else
  log_operation "Protection engine started (source: pf, ${protection_threshold} blocks/${protection_window}s, ban ${ban_time}s)"
  last_prune=$(date +%s)
  tail -n0 -F /var/log/filter.log 2>/dev/null | while read -r line; do
    [[ "${line}" == *filterlog* ]] || continue
    now_epoch=$(date +%s)
    if [ $((now_epoch - last_prune)) -ge 60 ]; then
      last_prune=${now_epoch}
      prune_expired "${now_epoch}"
    fi
    data=${line#*filterlog*: }
    IFS="," read -r _f1 _f2 _f3 _f4 _f5 _f6 action direction ipver _f10 _f11 _f12 _f13 _f14 _f15 _f16 _f17 _f18 src_ip _rest <<< "${data}"
    [ "${action}" == "block" ] || continue
    [ "${direction}" == "in" ] || continue
    [ "${ipver}" == "4" ] || continue
    count_hit "${src_ip}"
  done
fi
