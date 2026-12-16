#!/bin/sh
# Validate the isolated Compose bridge settings. POSIX sh only.

ipv4_to_int() {
  ip="$1"
  oldifs=$IFS
  IFS=.
  # shellcheck disable=SC2086
  set -- $ip
  IFS=$oldifs
  [ "$#" -eq 4 ] || return 1
  for octet in "$@"; do
    case "$octet" in
      ''|*[!0-9]*) return 1 ;;
    esac
    [ "$octet" -ge 0 ] && [ "$octet" -le 255 ] || return 1
    [ "$octet" = "0" ] || [ "${octet#0}" = "$octet" ] || return 1
  done
  echo $(( ($1 << 24) + ($2 << 16) + ($3 << 8) + $4 ))
}

is_rfc1918() {
  ip_int="$1"
  # 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
  [ "$ip_int" -ge $((10 << 24)) ] && [ "$ip_int" -le $(( (10 << 24) + 16777215 )) ] && return 0
  [ "$ip_int" -ge $(( (172 << 24) + (16 << 16) )) ] && [ "$ip_int" -le $(( (172 << 24) + (31 << 16) + 65535 )) ] && return 0
  [ "$ip_int" -ge $(( (192 << 24) + (168 << 16) )) ] && [ "$ip_int" -le $(( (192 << 24) + (168 << 16) + 65535 )) ] && return 0
  return 1
}

validate_bridge() {
  subnet="${DNS_WORKER_BRIDGE_SUBNET:-}"
  gateway="${DNS_WORKER_BRIDGE_GATEWAY:-}"
  guard_ip="${DNS_WORKER_GUARD_IP:-}"

  case "$subnet" in
    */29) ;;
    *) echo "[egress-guard] bridge subnet must be a /29" >&2; return 1 ;;
  esac

  net="${subnet%/*}"
  net_int=$(ipv4_to_int "$net") || { echo "[egress-guard] invalid bridge network" >&2; return 1; }
  gw_int=$(ipv4_to_int "$gateway") || { echo "[egress-guard] invalid bridge gateway" >&2; return 1; }
  guard_int=$(ipv4_to_int "$guard_ip") || { echo "[egress-guard] invalid guard address" >&2; return 1; }

  mask=$(( 0xFFFFFFFF ^ 7 ))
  [ $(( net_int & mask )) -eq "$net_int" ] || { echo "[egress-guard] bridge network is not aligned to /29" >&2; return 1; }
  is_rfc1918 "$net_int" || { echo "[egress-guard] bridge subnet must be RFC1918" >&2; return 1; }

  broadcast=$(( net_int + 7 ))
  [ "$gw_int" -gt "$net_int" ] && [ "$gw_int" -lt "$broadcast" ] || { echo "[egress-guard] gateway is outside the usable /29" >&2; return 1; }
  [ "$guard_int" -gt "$net_int" ] && [ "$guard_int" -lt "$broadcast" ] || { echo "[egress-guard] guard address is outside the usable /29" >&2; return 1; }
  [ "$gw_int" -ne "$guard_int" ] || { echo "[egress-guard] gateway and guard address must differ" >&2; return 1; }
  is_rfc1918 "$gw_int" && is_rfc1918 "$guard_int" || { echo "[egress-guard] gateway and guard must be RFC1918" >&2; return 1; }
  return 0
}
