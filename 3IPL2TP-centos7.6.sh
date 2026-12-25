#!/bin/bash
# ==============================================================================
# 阿里云 CentOS 7 多IP（3-IP）IPsec/L2TP + XAuth VPN 安全加固一键安装脚本
#
# 多 IP L2TP/IPsec 与 XAuth，支持多网卡和单网卡多地址。
# 无 BBR 版。未提供环境变量时，从交互终端读取 VPN 凭据，密码和 PSK 不回显。
# 保留系统安全服务，独立使用 HTTPS 软件源，核对公钥并强制验签。
# 仅在本机安装多 IP 路由、防火墙、定时检查及服务恢复脚本。
# 公网出口验证会向外部 HTTPS 回显服务查询本机出口 IP。
# ==============================================================================

set +x +v
set -u
umask 022
export -n VPN_IPSEC_PSK VPN_USER VPN_PASSWORD META_TOKEN

# ===================== 用户可修改配置区 =====================
# 凭据由 VPN_USER、VPN_PASSWORD、VPN_IPSEC_PSK 或终端提供。请勿把密码和 PSK 写进公开文件。

# 推送给客户端的 DNS（海外机默认 8.8.8.8 / 1.1.1.1，国内机可改为 223.5.5.5 / 119.29.29.29）
VPN_DNS_SRV1='8.8.8.8'
VPN_DNS_SRV2='1.1.1.1'

# 是否放行纯 L2TP（不带 IPsec）：0=仅允许加密的 L2TP/IPsec（强烈推荐）；1=兼容纯 L2TP（请务必配合云安全组限制源IP）
ALLOW_PLAIN_L2TP='0'

# 出口防滥用模式：
#   balanced = 均衡通用（拦截内网/元数据/SMTP/高危爆破与反射端口 + 扫描/UDP限速，常规网页/App/视频全兼容）
#   web_only = 严格纯网页白名单（仅放行 TCP 80/443 + 指定DNS UDP 53 + 可选UDP 443，最抗云厂 Abuse）
ABUSE_MODE='balanced'

# 是否封禁 VPN 客户端出站 SSH(22) 端口（1=封禁防 SSH 爆破滥用通知，0=放行但受扫描速率限制）
BLOCK_EGRESS_SSH='1'

# 是否启用宿主机严格 INPUT 白名单（0=不拦截同机共存的其他服务，配合云安全组；1=仅放行 SSH/VPN/指定端口）
STRICT_HOST_INPUT='0'
EXTRA_ALLOW_TCP_PORTS=''

# 可选：内核 tc 物理出口网卡带宽上限（单位 Mbps，0=关闭；建议设为云主机带宽的 80% 防止异常打满触发告警）
EGRESS_RATE_LIMIT_MBIT='0'

# 是否在末尾自动核验端口监听（1=开启）
VERIFY_EGRESS='1'
# ============================================================

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
SYS_DT=$(date +%F-%T | tr ':' '_')

TOPO_DIR="/etc/vpn-multiip"
TOPO_FILE="${TOPO_DIR}/topology.conf"
ENV_FILE="${TOPO_DIR}/vpn.env"
APPLY_SCRIPT="/usr/local/sbin/vpn-multiip-apply.sh"
CHECK_SCRIPT="/usr/local/sbin/vpn-multiip-check.sh"
STATUS_SCRIPT="/usr/local/sbin/vpn-multiip-status.sh"
ADDUSER_SCRIPT="/usr/local/sbin/vpn-add-user.sh"
DELUSER_SCRIPT="/usr/local/sbin/vpn-del-user.sh"

# 运行时全局数组（兼容 CentOS 7 Bash 4.2）
META_TOKEN=""
META_AVAILABLE=0
DEF_IFACE=""
DEF_GW=""


IP_COUNT=0
ARR_IFACE=()
ARR_PRIV_IP=()
ARR_PREFIX=()
ARR_NETMASK=()
ARR_SUBNET=()
ARR_GW=()
ARR_PUB_IP=()
ARR_L2TP_NET=()
ARR_L2TP_LOCAL=()
ARR_L2TP_POOL=()
ARR_XAUTH_NET=()
ARR_XAUTH_POOL=()
ARR_RT_TABLE=()
ARR_IS_PRIM_IFACE=()
ARR_IS_PRIM_IP=()

bigecho() { echo ""; echo "## $1"; }
warn()    { echo "警告: $1" >&2; }
exiterr() { echo "Error: $1" >&2; exit 1; }
conf_bk() { [ -f "$1" ] && /bin/cp -f "$1" "$1.old-$SYS_DT" 2>/dev/null || true; }

check_ip() {
  local ip_regex='^(([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){3}([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])$'
  [[ $1 =~ $ip_regex ]]
}

is_private_ip() {
  printf '%s' "$1" | grep -Eq '^(10|127|172\.(1[6-9]|2[0-9]|3[0-1])|192\.168|169\.254|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7]))\.'
}

mask2cidr() {
  local mask="$1"
  local bits=0
  local IFS=.
  local octet
  for octet in $mask; do
    case "$octet" in
      255) bits=$((bits + 8)) ;;
      254) bits=$((bits + 7)) ;;
      252) bits=$((bits + 6)) ;;
      248) bits=$((bits + 5)) ;;
      240) bits=$((bits + 4)) ;;
      224) bits=$((bits + 3)) ;;
      192) bits=$((bits + 2)) ;;
      128) bits=$((bits + 1)) ;;
      0)   bits=$((bits + 0)) ;;
      *)   return 1 ;;
    esac
  done
  printf '%s' "$bits"
}

cidr2mask() {
  local cidr="$1"
  local i octet out=""
  for i in 1 2 3 4; do
    if [ "$cidr" -ge 8 ]; then
      octet=255
      cidr=$((cidr - 8))
    elif [ "$cidr" -gt 0 ]; then
      octet=$((256 - (1 << (8 - cidr))))
      cidr=0
    else
      octet=0
    fi
    [ -n "$out" ] && out="${out}."
    out="${out}${octet}"
  done
  printf '%s' "$out"
}

calc_network() {
  local ip="$1"
  local mask="$2"
  local i1 i2 i3 i4 m1 m2 m3 m4
  IFS=. read -r i1 i2 i3 i4 <<< "$ip"
  IFS=. read -r m1 m2 m3 m4 <<< "$mask"
  printf '%d.%d.%d.%d' $((i1 & m1)) $((i2 & m2)) $((i3 & m3)) $((i4 & m4))
}

hash_xauth_password() {
  local hashed
  # 密码只走标准输入。旧版 OpenSSL 缺少 -6 时使用 CentOS 7 自带的 libcrypt。
  hashed=$(printf '%s\n' "$1" | openssl passwd -6 -stdin 2>/dev/null) || hashed=""
  if [[ "$hashed" != '$6$'* ]]; then
    hashed=$(printf '%s\n' "$1" | (cd / && /usr/bin/python -E -S -B -c '
import binascii, crypt, os, sys
salt = "$6$" + binascii.hexlify(os.urandom(8)).decode("ascii") + "$"
password = sys.stdin.readline().rstrip("\n")
sys.stdout.write(crypt.crypt(password, str(salt)) or "")
')) || return 1
  fi
  [[ $hashed =~ ^\$6\$[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{86}$ ]] || return 1
  printf '%s' "$hashed"
}

# 在目标目录完成写入后再替换，避免半写入和沿用宽松的旧权限。
write_private() (
  set -e
  umask 077
  dest="$1"
  [[ ! -L "$dest" && ( ! -e "$dest" || -f "$dest" ) ]] || exit 1
  tmp=$(mktemp -- "${dest}.new.XXXXXXXX") || exit 1
  trap 'rm -f -- "$tmp"' EXIT
  cat > "$tmp" || exit 1
  [ -s "$tmp" ] || exit 1
  if [ -f "$dest" ]; then
    chmod 600 "$dest" || exit 1
    backup=$(mktemp -- "${dest}.old-${SYS_DT}.XXXXXXXX") || exit 1
    cat -- "$dest" > "$backup" || exit 1
  fi
  mv -fT -- "$tmp" "$dest" || exit 1
  if command -v restorecon >/dev/null 2>&1; then
    restorecon "$dest" || exit 1
  fi
)

# ==============================================================================
# 1. 基础环境与凭据检查
# ==============================================================================
check_root() {
  if [ "$(id -u)" != "0" ]; then
    exiterr "请使用 root 权限运行本脚本（例如: bash $0）"
  fi
}

check_vz() {
  if [ -f /proc/user_beancounters ]; then
    exiterr "不支持 OpenVZ 架构，请在 KVM/阿里云 ECS 上运行。"
  fi
}

check_os() {
  if [ ! -f /etc/redhat-release ] && [ ! -f /etc/centos-release ]; then
    exiterr "本脚本专用于 CentOS 7（检测到非 RHEL/CentOS 系统）。"
  fi
  local os_id="" os_ver_id=""
  if [ -f /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    os_id="${ID:-}"
    os_ver_id="${VERSION_ID:-}"
  fi
  local major_ver
  major_ver=$(printf '%s' "$os_ver_id" | cut -d. -f1)
  if [ -z "$major_ver" ] && [ -f /etc/redhat-release ]; then
    major_ver=$(grep -Eo '[0-9]+' /etc/redhat-release | head -n 1)
  fi
  if [ "$major_ver" != "7" ]; then
    exiterr "检测到系统主版本为 '${major_ver:-unknown}'（ID=${os_id:-unknown}），本脚本仅适用于 CentOS 7 / RHEL 7。"
  fi
  bigecho "系统检查通过: $(cat /etc/redhat-release 2>/dev/null || echo "CentOS $major_ver") ($(uname -r))"
}

check_creds() {
  local LC_ALL=C
  VPN_USER="${VPN_USER:-}"
  VPN_PASSWORD="${VPN_PASSWORD:-}"
  VPN_IPSEC_PSK="${VPN_IPSEC_PSK:-}"
  if [[ -z "$VPN_USER" || -z "$VPN_PASSWORD" || -z "$VPN_IPSEC_PSK" ]]; then
    [[ -t 0 ]] || exiterr "非交互运行需预先提供 VPN_USER、VPN_PASSWORD 和 VPN_IPSEC_PSK，未修改系统。"
    if [[ -z "$VPN_USER" ]]; then
      IFS= read -r -p 'VPN 用户名> ' VPN_USER || exiterr "未读取到 VPN 用户名"
    fi
    if [[ -z "$VPN_PASSWORD" ]]; then
      IFS= read -r -s -p '新 VPN 密码（至少 10 位）> ' VPN_PASSWORD || exiterr "未读取到 VPN 密码"
      printf '\n' >&2
    fi
    if [[ -z "$VPN_IPSEC_PSK" ]]; then
      IFS= read -r -s -p '新 IPsec 预共享密钥（至少 12 位）> ' VPN_IPSEC_PSK || exiterr "未读取到预共享密钥"
      printf '\n' >&2
    fi
  fi
  [[ -n "$VPN_USER" && -n "$VPN_PASSWORD" && -n "$VPN_IPSEC_PSK" ]] || exiterr "VPN 凭据不能为空"
  if [ "${#VPN_IPSEC_PSK}" -lt 12 ] || [ "${#VPN_PASSWORD}" -lt 10 ]; then
    exiterr "出于防滥用安全要求，PSK 长度不得少于 12 位，密码不得少于 10 位！"
  fi
  [[ $VPN_USER =~ ^[A-Za-z0-9_.@+-]+$ ]] || exiterr "VPN 用户名格式错误"
  [[ $VPN_PASSWORD != *[![:print:]]* && $VPN_IPSEC_PSK != *[![:print:]]* ]] ||
    exiterr "密码或 PSK 包含非打印字符"
  [[ $EXTRA_ALLOW_TCP_PORTS =~ ^[0-9,:]*$ ]] || exiterr "额外 TCP 端口格式错误"
  [[ $ALLOW_PLAIN_L2TP$BLOCK_EGRESS_SSH$STRICT_HOST_INPUT =~ ^[01]{3}$ ]] || exiterr "VPN 安全开关只能是 0 或 1"
  case "$VPN_IPSEC_PSK $VPN_USER $VPN_PASSWORD" in
    *[\\\"\']*)
      exiterr "账号、密码或 PSK 不能包含反斜杠或引号字符（\\ \" '）。"
      ;;
  esac
  if ! check_ip "$VPN_DNS_SRV1"; then
    exiterr "VPN_DNS_SRV1 无效: $VPN_DNS_SRV1"
  fi
  if [ -n "$VPN_DNS_SRV2" ] && ! check_ip "$VPN_DNS_SRV2"; then
    exiterr "VPN_DNS_SRV2 无效: $VPN_DNS_SRV2"
  fi
  case "$ABUSE_MODE" in
    balanced|web_only) ;;
    *) exiterr "ABUSE_MODE 仅支持 balanced 或 web_only，当前值: $ABUSE_MODE" ;;
  esac
  case "$EGRESS_RATE_LIMIT_MBIT" in
    ''|*[!0-9]*) exiterr "EGRESS_RATE_LIMIT_MBIT 必须为非负整数" ;;
  esac
}

# 2. 保留系统防护和原来的 yum 配置
check_host_protection() {
  local svc
  if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce)" = "Enforcing" ]; then
    warn "保留 SELinux 强制模式。如服务无法启动，请检查审计日志和文件标签。"
  fi
  for svc in firewalld iptables ip6tables ufw; do
    if systemctl is-active --quiet "$svc"; then
      warn "保留现有 $svc 服务。防火墙重载后请检查 VPN 专用规则是否仍生效。"
    fi
  done
}

# 3. 只在本次安装使用独立的 HTTPS 归档源和已核对的公钥
probe_url() {
  curl -q --proto '=https' --proto-redir '=https' -4 -fsSL --connect-timeout 5 \
    --max-time 15 --max-filesize 1048576 "$1" -o /dev/null 2>/dev/null
}

# 公开 RPM 签名公钥。安装过程无需向外部站点请求公钥。
prepare_signing_keys() {
  cat > "$repo_dir/centos.asc" <<'PUBLIC_CENTOS_7_END' || exiterr "无法写入 centos 公钥"
-----BEGIN PGP PUBLIC KEY BLOCK-----
Version: GnuPG v1.4.5 (GNU/Linux)

mQINBFOn/0sBEADLDyZ+DQHkcTHDQSE0a0B2iYAEXwpPvs67cJ4tmhe/iMOyVMh9
Yw/vBIF8scm6T/vPN5fopsKiW9UsAhGKg0epC6y5ed+NAUHTEa6pSOdo7CyFDwtn
4HF61Esyb4gzPT6QiSr0zvdTtgYBRZjAEPFVu3Dio0oZ5UQZ7fzdZfeixMQ8VMTQ
4y4x5vik9B+cqmGiq9AW71ixlDYVWasgR093fXiD9NLT4DTtK+KLGYNjJ8eMRqfZ
Ws7g7C+9aEGHfsGZ/SxLOumx/GfiTloal0dnq8TC7XQ/JuNdB9qjoXzRF+faDUsj
WuvNSQEqUXW1dzJjBvroEvgTdfCJfRpIgOrc256qvDMp1SxchMFltPlo5mbSMKu1
x1p4UkAzx543meMlRXOgx2/hnBm6H6L0FsSyDS6P224yF+30eeODD4Ju4BCyQ0jO
IpUxmUnApo/m0eRelI6TRl7jK6aGqSYUNhFBuFxSPKgKYBpFhVzRM63Jsvib82rY
438q3sIOUdxZY6pvMOWRkdUVoz7WBExTdx5NtGX4kdW5QtcQHM+2kht6sBnJsvcB
JYcYIwAUeA5vdRfwLKuZn6SgAUKdgeOtuf+cPR3/E68LZr784SlokiHLtQkfk98j
NXm6fJjXwJvwiM2IiFyg8aUwEEDX5U+QOCA0wYrgUQ/h8iathvBJKSc9jQARAQAB
tEJDZW50T1MtNyBLZXkgKENlbnRPUyA3IE9mZmljaWFsIFNpZ25pbmcgS2V5KSA8
c2VjdXJpdHlAY2VudG9zLm9yZz6JAjUEEwECAB8FAlOn/0sCGwMGCwkIBwMCBBUC
CAMDFgIBAh4BAheAAAoJECTGqKf0qA61TN0P/2730Th8cM+d1pEON7n0F1YiyxqG
QzwpC2Fhr2UIsXpi/lWTXIG6AlRvrajjFhw9HktYjlF4oMG032SnI0XPdmrN29lL
F+ee1ANdyvtkw4mMu2yQweVxU7Ku4oATPBvWRv+6pCQPTOMe5xPG0ZPjPGNiJ0xw
4Ns+f5Q6Gqm927oHXpylUQEmuHKsCp3dK/kZaxJOXsmq6syY1gbrLj2Anq0iWWP4
Tq8WMktUrTcc+zQ2pFR7ovEihK0Rvhmk6/N4+4JwAGijfhejxwNX8T6PCuYs5Jiv
hQvsI9FdIIlTP4XhFZ4N9ndnEwA4AH7tNBsmB3HEbLqUSmu2Rr8hGiT2Plc4Y9AO
aliW1kOMsZFYrX39krfRk2n2NXvieQJ/lw318gSGR67uckkz2ZekbCEpj/0mnHWD
3R6V7m95R6UYqjcw++Q5CtZ2tzmxomZTf42IGIKBbSVmIS75WY+cBULUx3PcZYHD
ZqAbB0Dl4MbdEH61kOI8EbN/TLl1i077r+9LXR1mOnlC3GLD03+XfY8eEBQf7137
YSMiW5r/5xwQk7xEcKlbZdmUJp3ZDTQBXT06vavvp3jlkqqH9QOE8ViZZ6aKQLqv
pL+4bs52jzuGwTMT7gOR5MzD+vT0fVS7Xm8MjOxvZgbHsAgzyFGlI1ggUQmU7lu3
uPNL0eRx4S1G4Jn5
=OGYX
-----END PGP PUBLIC KEY BLOCK-----
PUBLIC_CENTOS_7_END
  printf '%s  %s\n' '8b48b04b336bd725b9e611c441c65456a4168083c4febc28e88828d8ec14827f' "$repo_dir/centos.asc" | sha256sum --check --status ||
    exiterr "centos 公钥摘要不匹配，停止安装。"
  cat > "$repo_dir/epel.asc" <<'PUBLIC_EPEL_7_END' || exiterr "无法写入 epel 公钥"
-----BEGIN PGP PUBLIC KEY BLOCK-----
Version: GnuPG v1.4.11 (GNU/Linux)

mQINBFKuaIQBEAC1UphXwMqCAarPUH/ZsOFslabeTVO2pDk5YnO96f+rgZB7xArB
OSeQk7B90iqSJ85/c72OAn4OXYvT63gfCeXpJs5M7emXkPsNQWWSju99lW+AqSNm
jYWhmRlLRGl0OO7gIwj776dIXvcMNFlzSPj00N2xAqjMbjlnV2n2abAE5gq6VpqP
vFXVyfrVa/ualogDVmf6h2t4Rdpifq8qTHsHFU3xpCz+T6/dGWKGQ42ZQfTaLnDM
jToAsmY0AyevkIbX6iZVtzGvanYpPcWW4X0RDPcpqfFNZk643xI4lsZ+Y2Er9Yu5
S/8x0ly+tmmIokaE0wwbdUu740YTZjCesroYWiRg5zuQ2xfKxJoV5E+Eh+tYwGDJ
n6HfWhRgnudRRwvuJ45ztYVtKulKw8QQpd2STWrcQQDJaRWmnMooX/PATTjCBExB
9dkz38Druvk7IkHMtsIqlkAOQMdsX1d3Tov6BE2XDjIG0zFxLduJGbVwc/6rIc95
T055j36Ez0HrjxdpTGOOHxRqMK5m9flFbaxxtDnS7w77WqzW7HjFrD0VeTx2vnjj
GqchHEQpfDpFOzb8LTFhgYidyRNUflQY35WLOzLNV+pV3eQ3Jg11UFwelSNLqfQf
uFRGc+zcwkNjHh5yPvm9odR1BIfqJ6sKGPGbtPNXo7ERMRypWyRz0zi0twARAQAB
tChGZWRvcmEgRVBFTCAoNykgPGVwZWxAZmVkb3JhcHJvamVjdC5vcmc+iQI4BBMB
AgAiBQJSrmiEAhsPBgsJCAcDAgYVCAIJCgsEFgIDAQIeAQIXgAAKCRBqL66iNSxk
5cfGD/4spqpsTjtDM7qpytKLHKruZtvuWiqt5RfvT9ww9GUUFMZ4ZZGX4nUXg49q
ixDLayWR8ddG/s5kyOi3C0uX/6inzaYyRg+Bh70brqKUK14F1BrrPi29eaKfG+Gu
MFtXdBG2a7OtPmw3yuKmq9Epv6B0mP6E5KSdvSRSqJWtGcA6wRS/wDzXJENHp5re
9Ism3CYydpy0GLRA5wo4fPB5uLdUhLEUDvh2KK//fMjja3o0L+SNz8N0aDZyn5Ax
CU9RB3EHcTecFgoy5umRj99BZrebR1NO+4gBrivIfdvD4fJNfNBHXwhSH9ACGCNv
HnXVjHQF9iHWApKkRIeh8Fr2n5dtfJEF7SEX8GbX7FbsWo29kXMrVgNqHNyDnfAB
VoPubgQdtJZJkVZAkaHrMu8AytwT62Q4eNqmJI1aWbZQNI5jWYqc6RKuCK6/F99q
thFT9gJO17+yRuL6Uv2/vgzVR1RGdwVLKwlUjGPAjYflpCQwWMAASxiv9uPyYPHc
ErSrbRG0wjIfAR3vus1OSOx3xZHZpXFfmQTsDP7zVROLzV98R3JwFAxJ4/xqeON4
vCPFU6OsT3lWQ8w7il5ohY95wmujfr6lk89kEzJdOTzcn7DBbUru33CQMGKZ3Evt
RjsC7FDbL017qxS+ZVA/HGkyfiu4cpgV8VUnbql5eAZ+1Ll6Dw==
=hdPa
-----END PGP PUBLIC KEY BLOCK-----
PUBLIC_EPEL_7_END
  printf '%s  %s\n' '028b9accc59bab1d21f2f3f544df5469910581e728a64fd8c411a725a82300c2' "$repo_dir/epel.asc" | sha256sum --check --status ||
    exiterr "epel 公钥摘要不匹配，停止安装。"
}

fix_centos7_repos() {
  local arch cand base_mirror="" epel_mirror="" repo
  arch=$(uname -m)
  bigecho "核验 CentOS 7 和 EPEL 7 归档源及签名公钥..."
  for cand in https://mirrors.aliyun.com/centos-vault/7.9.2009 https://vault.centos.org/7.9.2009; do
    if probe_url "$cand/os/$arch/repodata/repomd.xml" &&
       probe_url "$cand/updates/$arch/repodata/repomd.xml" &&
       probe_url "$cand/extras/$arch/repodata/repomd.xml"; then
      base_mirror="$cand"
      break
    fi
  done
  for cand in https://mirrors.aliyun.com/epel-archive/7 https://archives.fedoraproject.org/pub/archive/epel/7; do
    if probe_url "$cand/$arch/repodata/repomd.xml"; then
      epel_mirror="$cand"
      break
    fi
  done
  [ -n "$base_mirror" ] && [ -n "$epel_mirror" ] || exiterr "HTTPS 归档源不可用，请检查网络、系统时间及 CA 证书。"
  prepare_signing_keys
  rpm --import "$repo_dir/centos.asc" "$repo_dir/epel.asc" || exiterr "RPM 公钥导入失败"
  cat > "$repo_dir/yum.conf" <<EOF || exiterr "无法创建 yum 配置"
[main]
reposdir=$repo_dir
cachedir=/var/cache/yum/vpn-multiip-\$basearch
keepcache=0
gpgcheck=1
sslverify=1
plugins=0
exactarch=1
obsoletes=1
EOF
  for repo in os updates extras; do
    cat >> "$repo_dir/yum.conf" <<EOF || exiterr "无法写入 CentOS 仓库配置"

[vpn-centos7-$repo]
name=CentOS 7 Vault $repo
baseurl=$base_mirror/$repo/\$basearch/
gpgcheck=1
sslverify=1
gpgkey=file://$repo_dir/centos.asc
enabled=1
EOF
  done
  cat >> "$repo_dir/yum.conf" <<EOF || exiterr "无法写入 EPEL 仓库配置"

[vpn-epel7]
name=EPEL 7 Archive
baseurl=$epel_mirror/\$basearch/
gpgcheck=1
sslverify=1
gpgkey=file://$repo_dir/epel.asc
enabled=1
EOF
}

install_packages() (
  repo_dir=$(mktemp -d /run/vpn-multiip-yum.XXXXXXXX) || exiterr "无法创建临时软件源目录"
  trap 'rm -f -- "$repo_dir/yum.conf" "$repo_dir/centos.asc" "$repo_dir/epel.asc"; rmdir -- "$repo_dir"' EXIT
  fix_centos7_repos
  bigecho "安装 VPN、网络与防护依赖包..."
  yum -c "$repo_dir/yum.conf" --noplugins install -y \
    ca-certificates curl wget iproute net-tools bind-utils iptables openssl gawk \
    ppp xl2tpd libreswan || exiterr "安装核心软件失败，未跳过签名验证。"
  if yum -c "$repo_dir/yum.conf" --noplugins install -y fail2ban; then
    mkdir -p /etc/fail2ban/jail.d || exiterr "无法创建 Fail2Ban 配置目录"
    if [ ! -e /etc/fail2ban/jail.d/sshd-local.conf ]; then
      cat > /etc/fail2ban/jail.d/sshd-local.conf <<'EOF' || exiterr "无法写入 Fail2Ban 配置"
[sshd]
enabled = true
maxretry = 5
findtime = 600
bantime = 3600
EOF
    fi
    systemctl enable fail2ban && systemctl start fail2ban || warn "Fail2Ban 未成功启用，请检查服务日志。"
  else
    warn "Fail2Ban 安装未成功。"
  fi
)

# ==============================================================================
# 4. 阿里云元数据探测 + 本地网卡映射 + 3-IP 自动发现与补配
# ==============================================================================
meta_with_token() {
  printf 'header = "X-aliyun-ecs-metadata-token: %s"\n' "$META_TOKEN" |
    curl -q --noproxy '*' -4 -fsS --connect-timeout 2 --max-time "$1" \
      --config - "http://100.100.100.200/latest/meta-data/$2" 2>/dev/null
}

init_aliyun_metadata() {
  META_TOKEN=$(curl -q --noproxy '*' -4 -fsS --connect-timeout 2 --max-time 3 \
    -X PUT "http://100.100.100.200/latest/api/token" \
    -H "X-aliyun-ecs-metadata-token-ttl-seconds: 300" 2>/dev/null || true)

  if [[ $META_TOKEN =~ ^[A-Za-z0-9._~+/=-]+$ ]]; then
    if meta_with_token 3 "instance-id" >/dev/null 2>&1; then
      META_AVAILABLE=1
      echo "阿里云元数据服务可用（IMDSv2 Token 模式）"
      return 0
    fi
  fi

  META_TOKEN=""
  if curl -q --noproxy '*' -4 -fsS --connect-timeout 2 --max-time 3 \
    "http://100.100.100.200/latest/meta-data/instance-id" >/dev/null 2>&1; then
    META_AVAILABLE=1
    echo "阿里云元数据服务可用（IMDSv1 模式）"
    return 0
  fi

  META_AVAILABLE=0
  warn "未检测到阿里云元数据服务（100.100.100.200 不可达），将从系统当前已配置网卡自动读取 IP。"
}

meta_get() {
  local path="$1"
  [ "$META_AVAILABLE" = "1" ] || return 1
  if [[ $META_TOKEN =~ ^[A-Za-z0-9._~+/=-]+$ ]]; then
    meta_with_token 5 "$path"
  else
    curl -q --noproxy '*' -4 -fsS --connect-timeout 2 --max-time 5 \
      "http://100.100.100.200/latest/meta-data/${path}" 2>/dev/null
  fi
}

is_physical_iface() {
  local dev="$1"
  case "$dev" in
    lo|ppp*|docker*|br-*|virbr*|veth*|tun*|tap*|sit*|ip_vti*|xfrm*|gre*|ip6tnl*|dummy*)
      return 1
      ;;
  esac
  [ -d "/sys/class/net/$dev" ] && [ -f "/sys/class/net/$dev/address" ]
}

find_iface_by_mac() {
  local target_mac
  target_mac=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -d ' \r\n/')
  local path dev mac
  for path in /sys/class/net/*; do
    dev=$(basename "$path")
    is_physical_iface "$dev" || continue
    mac=$(cat "/sys/class/net/$dev/address" 2>/dev/null | tr '[:upper:]' '[:lower:]' | tr -d ' \r\n')
    if [ "$mac" = "$target_mac" ]; then
      printf '%s' "$dev"
      return 0
    fi
  done
  return 1
}

ip_already_added() {
  local check="$1"
  local existing
  [ "${#ARR_PRIV_IP[@]}" -gt 0 ] || return 1
  for existing in "${ARR_PRIV_IP[@]}"; do
    [ "$existing" = "$check" ] && return 0
  done
  return 1
}

add_ip_entry() {
  local iface="$1" priv_ip="$2" prefix="$3" netmask="$4" gw="$5" pub_ip="$6" is_prim_iface="$7" is_prim_ip="$8"

  [[ $iface =~ ^[A-Za-z0-9_.-]+$ && $iface != -* ]] || exiterr "网卡名称格式异常"
  check_ip "$priv_ip" || return 0
  [ -z "$pub_ip" ] || check_ip "$pub_ip" || pub_ip=""
  [ -z "$netmask" ] || check_ip "$netmask" || exiterr "网卡掩码无效"
  [[ -z $prefix || $prefix =~ ^([0-9]|[12][0-9]|3[0-2])$ ]] || exiterr "网卡前缀长度无效"
  ip_already_added "$priv_ip" && return 0

  if [ -z "$netmask" ] && [ -n "$prefix" ]; then
    netmask=$(cidr2mask "$prefix")
  elif [ -n "$netmask" ] && [ -z "$prefix" ]; then
    prefix=$(mask2cidr "$netmask") || exiterr "无法识别网卡掩码"
  fi
  [ -z "$prefix" ] && prefix="24"
  [ -z "$netmask" ] && netmask=$(cidr2mask "$prefix")

  local net_addr subnet
  net_addr=$(calc_network "$priv_ip" "$netmask")
  subnet="${net_addr}/${prefix}"

  if ! check_ip "$gw"; then
    gw=$(ip -4 route show dev "$iface" 2>/dev/null | awk '/default/{print $3; exit}')
    if ! check_ip "$gw" && check_ip "$DEF_GW"; then
      local gw_net
      gw_net=$(calc_network "$DEF_GW" "$netmask")
      [ "$gw_net" = "$net_addr" ] && gw="$DEF_GW"
    fi
  fi
  check_ip "$gw" || exiterr "无法确定网卡 $iface ($priv_ip/$prefix) 的网关地址，请检查网卡或阿里云元数据配置。"

  ARR_IFACE+=("$iface")
  ARR_PRIV_IP+=("$priv_ip")
  ARR_PREFIX+=("$prefix")
  ARR_NETMASK+=("$netmask")
  ARR_SUBNET+=("$subnet")
  ARR_GW+=("$gw")
  ARR_PUB_IP+=("$pub_ip")
  ARR_IS_PRIM_IFACE+=("$is_prim_iface")
  ARR_IS_PRIM_IP+=("$is_prim_ip")
  IP_COUNT=$((IP_COUNT + 1))
}

discover_ips_from_metadata() {
  local raw_macs
  raw_macs=$(meta_get "network/interfaces/macs/" | tr -d '\r') || return 1
  [ -z "$raw_macs" ] && return 1

  local top_eip top_pub
  top_eip=$(meta_get "eipv4" | tr -d ' \r\n' || true)
  top_pub=$(meta_get "public-ipv4" | tr -d ' \r\n' || true)

  local iface_mac_pairs=() raw_mac mac dev
  while IFS= read -r raw_mac; do
    mac=$(printf '%s' "$raw_mac" | tr -d ' \r\n/' | tr '[:upper:]' '[:lower:]')
    [ -z "$mac" ] && continue
    dev=$(find_iface_by_mac "$mac" || true)
    if [ -z "$dev" ]; then
      warn "元数据中存在 MAC=$mac，但系统 /sys/class/net 中未找到对应网卡，已跳过。"
      continue
    fi
    if [ "$dev" = "$DEF_IFACE" ]; then
      iface_mac_pairs+=("0:${dev}:${mac}")
    else
      iface_mac_pairs+=("1:${dev}:${mac}")
    fi
  done <<< "$raw_macs"

  local sorted_pairs=""
  if [ "${#iface_mac_pairs[@]}" -gt 0 ]; then
    sorted_pairs=$(printf '%s\n' "${iface_mac_pairs[@]}" | sort -V)
  fi

  local pair
  while IFS= read -r pair; do
    [ -z "$pair" ] && continue
    dev=$(printf '%s' "$pair" | cut -d: -f2)
    mac=$(printf '%s' "$pair" | cut -d: -f3-)

    local prim_ip netmask prefix gw raw_privs
    prim_ip=$(meta_get "network/interfaces/macs/${mac}/primary-ip-address" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1 || true)
    netmask=$(meta_get "network/interfaces/macs/${mac}/netmask" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1 || true)
    gw=$(meta_get "network/interfaces/macs/${mac}/gateway" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1 || true)
    raw_privs=$(meta_get "network/interfaces/macs/${mac}/private-ipv4s" || true)

    local priv_list=""
    [ -n "$prim_ip" ] && priv_list="$prim_ip"
    if [ -n "$raw_privs" ]; then
      local extracted
      extracted=$(printf '%s\n' "$raw_privs" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' || true)
      [ -n "$extracted" ] && priv_list=$(printf '%s\n%s\n' "$priv_list" "$extracted")
    fi

    local assoc_map="" raw_eips eip_item mapped_priv
    raw_eips=$(meta_get "network/interfaces/macs/${mac}/ipv4-associations/" 2>/dev/null | tr -d '\r' || true)
    if [ -n "$raw_eips" ]; then
      while IFS= read -r eip_item; do
        eip_item=$(printf '%s' "$eip_item" | tr -d ' \r\n/')
        check_ip "$eip_item" || continue
        mapped_priv=$(meta_get "network/interfaces/macs/${mac}/ipv4-associations/${eip_item}" 2>/dev/null | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1 || true)
        check_ip "$mapped_priv" && assoc_map="${assoc_map}${mapped_priv}=${eip_item}"$'\n'
      done <<< "$raw_eips"
    fi

    prefix=""
    check_ip "$netmask" && prefix=$(mask2cidr "$netmask" || true)

    local is_prim_iface=0
    [ "$dev" = "$DEF_IFACE" ] && is_prim_iface=1

    local pip is_prim_ip pub_guess
    while IFS= read -r pip; do
      check_ip "$pip" || continue
      is_prim_ip=0
      [ "$pip" = "$prim_ip" ] && is_prim_ip=1
      pub_guess=$(printf '%s' "$assoc_map" | awk -F= -v p="$pip" '$1==p{print $2; exit}')
      if [ -z "$pub_guess" ] && [ "$is_prim_iface" = "1" ] && [ "$is_prim_ip" = "1" ]; then
        if check_ip "$top_eip"; then
          pub_guess="$top_eip"
        elif check_ip "$top_pub"; then
          pub_guess="$top_pub"
        fi
      fi
      add_ip_entry "$dev" "$pip" "$prefix" "$netmask" "$gw" "$pub_guess" "$is_prim_iface" "$is_prim_ip"
    done <<< "$priv_list"
  done <<< "$sorted_pairs"
}

discover_ips_from_system() {
  local devs=() path dev
  [ -n "$DEF_IFACE" ] && devs+=("$DEF_IFACE")
  for path in /sys/class/net/*; do
    dev=$(basename "$path")
    is_physical_iface "$dev" || continue
    [ "$dev" = "$DEF_IFACE" ] && continue
    devs+=("$dev")
  done

  local line ip_cidr pip prefix netmask is_prim_iface first_on_dev
  for dev in "${devs[@]}"; do
    is_prim_iface=0
    [ "$dev" = "$DEF_IFACE" ] && is_prim_iface=1
    first_on_dev=1
    while IFS= read -r line; do
      ip_cidr=$(printf '%s' "$line" | awk '{print $4}')
      pip=${ip_cidr%/*}
      prefix=${ip_cidr#*/}
      check_ip "$pip" || continue
      netmask=$(cidr2mask "$prefix")
      local pub_guess=""
      is_private_ip "$pip" || pub_guess="$pip"
      add_ip_entry "$dev" "$pip" "$prefix" "$netmask" "" "$pub_guess" "$is_prim_iface" "$first_on_dev"
      first_on_dev=0
    done < <(ip -4 -o addr show dev "$dev" scope global 2>/dev/null)
  done
}

discover_all_ips() {
  bigecho "扫描网卡与 IP 拓扑（兼容 3网卡 与 单网卡多私网IP）..."
  DEF_IFACE=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
  DEF_GW=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1); exit}}')
  [ -n "$DEF_IFACE" ] || exiterr "未能检测到默认出口网卡，请先确认主机网络正常。"
  echo "主默认出口网卡: $DEF_IFACE（网关: ${DEF_GW:-unknown}）"

  init_aliyun_metadata
  if [ "$META_AVAILABLE" = "1" ]; then
    discover_ips_from_metadata || true
  fi
  discover_ips_from_system

  [ "$IP_COUNT" -ge 1 ] || exiterr "未能发现任何可用 IPv4 地址！"
  [ "$IP_COUNT" -le 20 ] || exiterr "网卡地址数超过路由优先级范围，停止以避免规则冲突。"

  echo "共发现 $IP_COUNT 个私网/公网 IP 条目："
  local i
  for ((i=0; i<IP_COUNT; i++)); do
    echo "  [$((i+1))] 网卡=${ARR_IFACE[$i]}  IP=${ARR_PRIV_IP[$i]}/${ARR_PREFIX[$i]}  网关=${ARR_GW[$i]}  元数据EIP=${ARR_PUB_IP[$i]:-待实测}"
  done

  if [ "$IP_COUNT" -eq 1 ]; then
    warn "当前只检测到 1 个 IP。如果是 3-IP 服务器，请确认已在阿里云控制台挂载辅助弹性网卡或分配辅助私网 IP！"
  fi
}

# ==============================================================================
# 5. 分配无冲突的 VPN 内网段（自动避开阿里云 VPC 网段冲突）
# ==============================================================================
allocate_vpn_subnets() {
  bigecho "分配每个 IP 独立的 VPN 内网地址池（自动避开 VPC 网段冲突）..."

  local use_prefix="192.168" has_192=0 has_10_168=0 i
  for ((i=0; i<IP_COUNT; i++)); do
    case "${ARR_PRIV_IP[$i]}" in
      192.168.*) has_192=1 ;;
      10.168.*)  has_10_168=1 ;;
    esac
  done
  if [ "$has_192" = "1" ]; then
    if [ "$has_10_168" = "0" ]; then
      use_prefix="10.168"
    else
      use_prefix="172.31"
    fi
    echo "检测到 VPC 使用 192.168.x.x，VPN 地址池自动切换至 ${use_prefix}.x.0/24 以避免路由冲突。"
  fi

  local idx l2tp_third xauth_third
  for ((i=0; i<IP_COUNT; i++)); do
    idx=$((i + 1))
    l2tp_third=$((idx * 10 + 8))
    xauth_third=$((idx * 10 + 9))
    [ "$xauth_third" -le 250 ] || exiterr "检测到的 IP 数量过多（$IP_COUNT），超出自动子网分配范围。"
    ARR_L2TP_NET+=("${use_prefix}.${l2tp_third}.0/24")
    ARR_L2TP_LOCAL+=("${use_prefix}.${l2tp_third}.1")
    ARR_L2TP_POOL+=("${use_prefix}.${l2tp_third}.2-${use_prefix}.${l2tp_third}.250")
    ARR_XAUTH_NET+=("${use_prefix}.${xauth_third}.0/24")
    ARR_XAUTH_POOL+=("${use_prefix}.${xauth_third}.2-${use_prefix}.${xauth_third}.250")
    ARR_RT_TABLE+=("$((2100 + idx))")
  done
}

# ==============================================================================
# 6. 写入辅助网卡安全持久化（绝不破坏主网卡 ifcfg-eth0）
# ==============================================================================
persist_secondary_ifcfg() {
  local script_dir="/etc/sysconfig/network-scripts"
  [ -d "$script_dir" ] || return 0

  local i dev cfg_file
  for ((i=0; i<IP_COUNT; i++)); do
    [ "${ARR_IS_PRIM_IFACE[$i]}" = "1" ] && continue
    [ "${ARR_IS_PRIM_IP[$i]}" = "1" ] || continue
    dev="${ARR_IFACE[$i]}"
    cfg_file="${script_dir}/ifcfg-${dev}"
    if [ ! -f "$cfg_file" ]; then
      echo "为辅助网卡 $dev 创建静态持久化配置 $cfg_file（DEFROUTE=no, PEERDNS=no）..."
      cat > "$cfg_file" <<EOF
# Created by CentOS7.6-3IP VPN script
DEVICE=${dev}
TYPE=Ethernet
BOOTPROTO=static
ONBOOT=yes
IPADDR=${ARR_PRIV_IP[$i]}
PREFIX=${ARR_PREFIX[$i]}
DEFROUTE=no
PEERDNS=no
NM_CONTROLLED=no
EOF
    fi
  done
}

# ==============================================================================
# 7. 写入 Sysctl（多网卡 rp_filter=2 宽松模式 + ARP 隔离 + 转发）
# ==============================================================================
write_sysctl_config() {
  bigecho "写入内核网络参数 /etc/sysctl.d/99-vpn-multiip.conf..."
  mkdir -p /etc/sysctl.d
  cat > /etc/sysctl.d/99-vpn-multiip.conf <<EOF
# Managed by CentOS7.6-3IP VPN script
kernel.msgmnb = 65536
kernel.msgmax = 65536

net.ipv4.ip_forward = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0

# 多网卡/多IP 兼容且保留反伪造校验：使用宽松模式 rp_filter = 2
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2

# 多网卡同网段 ARP 隔离：避免 eth0 抢答 eth1/eth2 的 ARP 导致阿里云 VPC 丢包
net.ipv4.conf.all.arp_ignore = 1
net.ipv4.conf.default.arp_ignore = 1
net.ipv4.conf.all.arp_announce = 2
net.ipv4.conf.default.arp_announce = 2

net.core.wmem_max = 16777216
net.core.rmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 87380 16777216
EOF

  local seen_ifaces="" i dev
  for ((i=0; i<IP_COUNT; i++)); do
    dev="${ARR_IFACE[$i]}"
    case " $seen_ifaces " in
      *" $dev "*) continue ;;
    esac
    seen_ifaces="$seen_ifaces $dev"
    cat >> /etc/sysctl.d/99-vpn-multiip.conf <<EOF
net.ipv4.conf.${dev}.accept_redirects = 0
net.ipv4.conf.${dev}.send_redirects = 0
net.ipv4.conf.${dev}.rp_filter = 2
net.ipv4.conf.${dev}.arp_ignore = 1
net.ipv4.conf.${dev}.arp_announce = 2
EOF
  done

  sysctl -e -q -p /etc/sysctl.d/99-vpn-multiip.conf || warn "部分 VPN 网络参数未生效"
}

# ==============================================================================
# 8. 生成拓扑清单与核心网络/防滥用应用脚本
# ==============================================================================
write_topology_and_env() {
  [[ ! -L "$TOPO_DIR" && ! -L "$ENV_FILE" && ! -L "$TOPO_FILE" ]] || exiterr "拒绝向符号链接写入配置"
  install -d -o root -g root -m 0700 "$TOPO_DIR" || exiterr "无法保护配置目录"
  (
    umask 077
    cat > "$ENV_FILE" <<EOF
ALLOW_PLAIN_L2TP='${ALLOW_PLAIN_L2TP}'
VPN_DNS_SRV1='${VPN_DNS_SRV1}'
VPN_DNS_SRV2='${VPN_DNS_SRV2}'
ABUSE_MODE='${ABUSE_MODE}'
BLOCK_EGRESS_SSH='${BLOCK_EGRESS_SSH}'
STRICT_HOST_INPUT='${STRICT_HOST_INPUT}'
EXTRA_ALLOW_TCP_PORTS='${EXTRA_ALLOW_TCP_PORTS}'
EGRESS_RATE_LIMIT_MBIT='${EGRESS_RATE_LIMIT_MBIT}'
EOF
  ) || exiterr "写入 VPN 参数失败"
  chmod 600 "$ENV_FILE" || exiterr "无法保护 VPN 参数"

  cat > "$TOPO_FILE" <<'EOF' || exiterr "无法写入拓扑文件"
# IDX|IFACE|PRIV_IP|PREFIX|NETMASK|SUBNET|GATEWAY|PUB_IP|L2TP_NET|L2TP_LOCAL|L2TP_POOL|XAUTH_NET|XAUTH_POOL|RT_TABLE
EOF
  local i idx
  for ((i=0; i<IP_COUNT; i++)); do
    idx=$((i + 1))
    printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' \
      "$idx" \
      "${ARR_IFACE[$i]}" \
      "${ARR_PRIV_IP[$i]}" \
      "${ARR_PREFIX[$i]}" \
      "${ARR_NETMASK[$i]}" \
      "${ARR_SUBNET[$i]}" \
      "${ARR_GW[$i]}" \
      "${ARR_PUB_IP[$i]}" \
      "${ARR_L2TP_NET[$i]}" \
      "${ARR_L2TP_LOCAL[$i]}" \
      "${ARR_L2TP_POOL[$i]}" \
      "${ARR_XAUTH_NET[$i]}" \
      "${ARR_XAUTH_POOL[$i]}" \
      "${ARR_RT_TABLE[$i]}" >> "$TOPO_FILE" || exiterr "无法写入 IP 配置"
  done
  chmod 600 "$TOPO_FILE" || exiterr "无法保护网络拓扑"
}

write_apply_script() {
  bigecho "生成多IP网络、策略路由与防滥用防火墙应用脚本 $APPLY_SCRIPT..."
  cat > "$APPLY_SCRIPT" <<'APPLYSCRIPT' || exiterr "无法生成本机辅助脚本"
#!/bin/bash
# 幂等应用多IP绑定、内核参数、策略路由、防滥用硬防护栈与精准 SNAT
set -eu
export LC_ALL=C
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

TOPO_FILE="/etc/vpn-multiip/topology.conf"
ENV_FILE="/etc/vpn-multiip/vpn.env"

[ -f "$TOPO_FILE" ] || { echo "Error: missing $TOPO_FILE" >&2; exit 1; }
ALLOW_PLAIN_L2TP='0'
VPN_DNS_SRV1='8.8.8.8'
VPN_DNS_SRV2='1.1.1.1'
ABUSE_MODE='balanced'
BLOCK_EGRESS_SSH='1'
STRICT_HOST_INPUT='0'
EXTRA_ALLOW_TCP_PORTS=''
EGRESS_RATE_LIMIT_MBIT='0'
# shellcheck disable=SC1090
# 配置只按固定格式读入，禁止当成 root 脚本执行。
for config in "$ENV_FILE" "$TOPO_FILE"; do
  [[ -f "$config" && ! -L "$config" && $(stat -c '%u:%a' -- "$config") == 0:600 ]] ||
    { echo "拒绝加载权限或类型异常的配置 $config" >&2; exit 1; }
done
while IFS= read -r line || [[ -n $line ]]; do
  [[ -z $line || $line == '#'* ]] && continue
  [[ $line =~ ^([A-Z0-9_]+)=\'([a-z0-9_.,:-]*)\'$ ]] || { echo "vpn.env 配置格式错误" >&2; exit 1; }
  key=${BASH_REMATCH[1]}
  value=${BASH_REMATCH[2]}
  case "$key" in
    ALLOW_PLAIN_L2TP|BLOCK_EGRESS_SSH|STRICT_HOST_INPUT) [[ $value =~ ^[01]$ ]] || exit 1 ;;
    ABUSE_MODE) [[ $value == balanced || $value == web_only ]] || exit 1 ;;
    VPN_DNS_SRV1|VPN_DNS_SRV2) [[ -z $value || $value =~ ^[0-9.]+$ ]] || exit 1 ;;
    EXTRA_ALLOW_TCP_PORTS) [[ $value =~ ^[0-9,:]*$ ]] || exit 1 ;;
    EGRESS_RATE_LIMIT_MBIT) [[ $value =~ ^[0-9]+$ ]] || exit 1 ;;
    *) echo "vpn.env 包含未知配置项" >&2; exit 1 ;;
  esac
  printf -v "$key" '%s' "$value"
done < "$ENV_FILE"
# 先检查整张表，避免把不可信的索引传给 Bash 算术表达式。
awk -F'|' '
/^#/ || !NF {next}
NF != 14 || $1 !~ /^[1-9][0-9]*$/ || $1 != ++n || n > 20 {exit 1}
$2 !~ /^[a-zA-Z0-9_.-]+$/ || $2 ~ /^-/ || $14 != 2100+n {exit 1}
{for (i=3; i<=14; i++) if ($i !~ /^[0-9.\/-]*$/ || (i!=8 && $i=="")) exit 1}
END {if (!n) exit 1}' "$TOPO_FILE" || { echo "网络拓扑文件无效" >&2; exit 1; }

if iptables -w -L -n >/dev/null 2>&1; then
  IPT="iptables -w"
else
  IPT="iptables"
fi

# 1. 确保 PPP 与 IPsec 内核模块及 /dev/ppp 设备节点就绪
modprobe ppp_generic 2>/dev/null || modprobe ppp 2>/dev/null || true
modprobe af_key 2>/dev/null || true
modprobe esp4 2>/dev/null || true
modprobe xfrm_user 2>/dev/null || true
if [ ! -c /dev/ppp ]; then
  mknod /dev/ppp c 108 0 2>/dev/null || true
  chmod 0660 /dev/ppp 2>/dev/null || true
fi

# 2. 启用所有物理网卡并补配缺失的辅助私网 IP（绝不删除主网卡原有 IP）
SEEN_IFACES=""
PRIM_RT_TABLE=""
while IFS='|' read -r IDX IFACE PRIV_IP PREFIX NETMASK SUBNET GATEWAY PUB_IP L2TP_NET L2TP_LOCAL L2TP_POOL XAUTH_NET XAUTH_POOL RT_TABLE; do
  case "$IDX" in ''|'#'*) continue ;; esac
  [ -z "$PRIM_RT_TABLE" ] && PRIM_RT_TABLE="$RT_TABLE"
  ip link set dev "$IFACE" up 2>/dev/null || true
  if ! ip -4 addr show dev "$IFACE" | grep -Fq "inet ${PRIV_IP}/"; then
    ip addr add "${PRIV_IP}/${PREFIX}" dev "$IFACE" 2>/dev/null || true
  fi
  case " $SEEN_IFACES " in
    *" $IFACE "*) ;;
    *) SEEN_IFACES="$SEEN_IFACES $IFACE" ;;
  esac
done < "$TOPO_FILE"

for dev in $SEEN_IFACES; do
  for w in 1 2 3 4 5 6; do
    state=$(cat "/sys/class/net/${dev}/operstate" 2>/dev/null || echo "up")
    carrier=$(cat "/sys/class/net/${dev}/carrier" 2>/dev/null || echo "1")
    if [ "$state" != "down" ] && [ "$carrier" != "0" ]; then
      break
    fi
    sleep 0.5
  done
done

# 3. 确保转发、rp_filter=2、arp_ignore/arp_announce 在所有已启用网卡上生效
[ -f /etc/sysctl.d/99-vpn-multiip.conf ] && sysctl -e -q -p /etc/sysctl.d/99-vpn-multiip.conf >/dev/null 2>&1 || true
echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || true
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do
  [ -w "$f" ] && echo 2 > "$f" 2>/dev/null || true
done
for f in /proc/sys/net/ipv4/conf/*/send_redirects; do
  [ -w "$f" ] && echo 0 > "$f" 2>/dev/null || true
done
for f in /proc/sys/net/ipv4/conf/*/accept_redirects; do
  [ -w "$f" ] && echo 0 > "$f" 2>/dev/null || true
done
for dev in all default $SEEN_IFACES; do
  [ -w "/proc/sys/net/ipv4/conf/${dev}/arp_ignore" ] && echo 1 > "/proc/sys/net/ipv4/conf/${dev}/arp_ignore" 2>/dev/null || true
  [ -w "/proc/sys/net/ipv4/conf/${dev}/arp_announce" ] && echo 2 > "/proc/sys/net/ipv4/conf/${dev}/arp_announce" 2>/dev/null || true
done

# 4. 重建独立路由表与策略路由
clear_prio() {
  local p="$1"
  while ip rule del pref "$p" 2>/dev/null; do :; done
}

while IFS='|' read -r IDX IFACE PRIV_IP PREFIX NETMASK SUBNET GATEWAY PUB_IP L2TP_NET L2TP_LOCAL L2TP_POOL XAUTH_NET XAUTH_POOL RT_TABLE; do
  case "$IDX" in ''|'#'*) continue ;; esac

  ip route replace "$SUBNET" dev "$IFACE" proto kernel scope link src "$PRIV_IP" table "$RT_TABLE" 2>/dev/null || \
    ip route replace "$SUBNET" dev "$IFACE" scope link src "$PRIV_IP" table "$RT_TABLE" 2>/dev/null || true
  ip route replace default via "$GATEWAY" dev "$IFACE" src "$PRIV_IP" table "$RT_TABLE" 2>/dev/null || \
    ip route replace default via "$GATEWAY" dev "$IFACE" onlink src "$PRIV_IP" table "$RT_TABLE"

  p_ret_l2tp=$((9 + IDX))
  p_ret_xauth=$((29 + IDX))
  p_src_host=$((100 + IDX))
  p_src_l2tp=$((200 + IDX))
  p_src_xauth=$((220 + IDX))

  clear_prio "$p_ret_l2tp"
  clear_prio "$p_ret_xauth"
  clear_prio "$p_src_host"
  clear_prio "$p_src_l2tp"
  clear_prio "$p_src_xauth"

  ip rule add to "$L2TP_NET" lookup main pref "$p_ret_l2tp"
  ip rule add to "$XAUTH_NET" lookup main pref "$p_ret_xauth"
  ip rule add from "${PRIV_IP}/32" lookup "$RT_TABLE" pref "$p_src_host"
  ip rule add from "$L2TP_NET" lookup "$RT_TABLE" pref "$p_src_l2tp"
  ip rule add from "$XAUTH_NET" lookup "$RT_TABLE" pref "$p_src_xauth"
done < "$TOPO_FILE"

# 宿主机本机访问阿里云元数据始终走主网卡路由表（VPN 客户端转发访问已在 FORWARD 中彻底拦截）
clear_prio 95
if [ -n "$PRIM_RT_TABLE" ]; then
  ip rule add to 100.100.100.200/32 lookup "$PRIM_RT_TABLE" pref 95 2>/dev/null || true
else
  ip rule add to 100.100.100.200/32 lookup main pref 95 2>/dev/null || true
fi

ip route flush cache 2>/dev/null || true

# 5. 挂载独立自定义链（按精确顺序置于顶部，绝不破坏 SSH 与同机共存服务）
ensure_chain_top() {
  local table="$1" parent="$2" chain="$3"
  $IPT -t "$table" -N "$chain" 2>/dev/null || true
  $IPT -t "$table" -F "$chain"
  while $IPT -t "$table" -C "$parent" -j "$chain" 2>/dev/null; do
    $IPT -t "$table" -D "$parent" -j "$chain" 2>/dev/null || break
  done
  $IPT -t "$table" -I "$parent" 1 -j "$chain"
}

detect_ssh_ports() {
  local ports=""
  ports=$(ss -tlpn 2>/dev/null | awk '/"sshd"/{print $4}' | awk -F: '{print $NF}' | grep -E '^[0-9]+$' | sort -un | tr '\n' ' ')
  if [ -z "$ports" ] && [ -f /etc/ssh/sshd_config ]; then
    ports=$(awk '/^[[:space:]]*Port[[:space:]]+[0-9]+/{print $2}' /etc/ssh/sshd_config | sort -un | tr '\n' ' ')
  fi
  [ -z "$ports" ] && ports="22"
  printf '%s' "$ports"
}

ensure_chain_top filter INPUT VPN_INPUT
ensure_chain_top filter FORWARD VPN_FORWARD
# 出口防滥用硬防护链（独立封装，供 VPN_FORWARD 优先跳转）
$IPT -t filter -N VPN_EGRESS_GUARD 2>/dev/null || true
$IPT -t filter -F VPN_EGRESS_GUARD
ensure_chain_top nat POSTROUTING VPN_POSTROUTING
ensure_chain_top mangle FORWARD VPN_MANGLE_FWD

# 5a. VPN_INPUT（放行 SSH/IKE/ESP/L2TP，同时禁止 VPN 客户端直连宿主机管理口）
$IPT -t filter -A VPN_INPUT -i lo -j ACCEPT
$IPT -t filter -A VPN_INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
$IPT -t filter -A VPN_INPUT -m conntrack --ctstate INVALID -j DROP

# 禁止 VPN 客户端主动新建连接访问宿主机本机服务（如 SSH/数据库/本地管理口）
$IPT -t filter -A VPN_INPUT -i ppp+ -m conntrack --ctstate NEW -j DROP
while IFS='|' read -r IDX IFACE PRIV_IP PREFIX NETMASK SUBNET GATEWAY PUB_IP L2TP_NET L2TP_LOCAL L2TP_POOL XAUTH_NET XAUTH_POOL RT_TABLE; do
  case "$IDX" in ''|'#'*) continue ;; esac
  $IPT -t filter -A VPN_INPUT -s "$XAUTH_NET" -m conntrack --ctstate NEW -j DROP
done < "$TOPO_FILE"

# 默认让宿主机现有规则处理 SSH。严格模式也保留原有来源限制。
if [ "$STRICT_HOST_INPUT" = "1" ]; then
  for ssh_p in $(detect_ssh_ports); do
    $IPT -t filter -A VPN_INPUT -p tcp --dport "$ssh_p" -j RETURN
  done
fi
$IPT -t filter -A VPN_INPUT -p udp -m multiport --dports 500,4500 -j ACCEPT
$IPT -t filter -A VPN_INPUT -p esp -j ACCEPT
if [ "$ALLOW_PLAIN_L2TP" = "1" ]; then
  $IPT -t filter -A VPN_INPUT -p udp --dport 1701 -j ACCEPT
else
  $IPT -t filter -A VPN_INPUT -p udp --dport 1701 -m policy --dir in --pol ipsec -j ACCEPT
  $IPT -t filter -A VPN_INPUT -p udp --dport 1701 -m policy --dir in --pol none -j DROP
fi

if [ "$STRICT_HOST_INPUT" = "1" ]; then
  $IPT -t filter -A VPN_INPUT -p icmp --icmp-type echo-request -m hashlimit --hashlimit-name host_icmp --hashlimit-mode srcip --hashlimit-above 5/sec --hashlimit-burst 10 -j DROP 2>/dev/null || true
  $IPT -t filter -A VPN_INPUT -p icmp --icmp-type echo-request -j ACCEPT
  if [ -n "$EXTRA_ALLOW_TCP_PORTS" ]; then
    $IPT -t filter -A VPN_INPUT -p tcp -m multiport --dports "$EXTRA_ALLOW_TCP_PORTS" -j ACCEPT
  fi
  $IPT -t filter -A VPN_INPUT -j DROP
fi

# 5b. 组装 VPN_EGRESS_GUARD（出口防滥用硬防护栈：在包离开宿主机前全部拦截）
# (1) 丢弃 INVALID 与畸形端口扫描探针包（Null/Xmas/SYN+FIN/SYN+RST）
$IPT -t filter -A VPN_EGRESS_GUARD -m conntrack --ctstate INVALID -j DROP
$IPT -t filter -A VPN_EGRESS_GUARD -p tcp --tcp-flags ALL NONE -j DROP
$IPT -t filter -A VPN_EGRESS_GUARD -p tcp --tcp-flags ALL ALL -j DROP
$IPT -t filter -A VPN_EGRESS_GUARD -p tcp --tcp-flags SYN,FIN SYN,FIN -j DROP
$IPT -t filter -A VPN_EGRESS_GUARD -p tcp --tcp-flags SYN,RST SYN,RST -j DROP

# (2) 100% 阻断云元数据服务、私有/VPC 内网与保留地址（彻底杜绝内网横向探测与凭证窃取）
for blocked_net in \
  100.100.100.200/32 \
  169.254.0.0/16 \
  10.0.0.0/8 \
  172.16.0.0/12 \
  192.168.0.0/16 \
  100.64.0.0/10 \
  127.0.0.0/8 \
  0.0.0.0/8 \
  224.0.0.0/4 \
  240.0.0.0/4; do
  $IPT -t filter -A VPN_EGRESS_GUARD -d "$blocked_net" -j DROP
done

# (3) 禁止 VPN 客户端之间互访
$IPT -t filter -A VPN_EGRESS_GUARD -o ppp+ -j DROP
while IFS='|' read -r IDX IFACE PRIV_IP PREFIX NETMASK SUBNET GATEWAY PUB_IP L2TP_NET L2TP_LOCAL L2TP_POOL XAUTH_NET XAUTH_POOL RT_TABLE; do
  case "$IDX" in ''|'#'*) continue ;; esac
  $IPT -t filter -A VPN_EGRESS_GUARD -d "$L2TP_NET" -j DROP
  $IPT -t filter -A VPN_EGRESS_GUARD -d "$XAUTH_NET" -j DROP
done < "$TOPO_FILE"

# (4) 已建立合法连接快速放行（保证高吞吐、低 CPU）
$IPT -t filter -A VPN_EGRESS_GUARD -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN

# (5) 100% 封禁 SMTP 垃圾邮件端口（防 Spamhaus / 云厂发信滥用封机）
$IPT -t filter -A VPN_EGRESS_GUARD -p tcp -m multiport --dports 25,465,587,2525 -j REJECT --reject-with tcp-reset
$IPT -t filter -A VPN_EGRESS_GUARD -p udp -m multiport --dports 25,465,587,2525 -j DROP

# (6) 抗端口扫描、SYN Flood、高并发 CC 与 ICMP 扫段（按单客户端源 IP 统计）
$IPT -t filter -A VPN_EGRESS_GUARD -p icmp --icmp-type echo-request \
  -m hashlimit --hashlimit-name l2tp_icmp --hashlimit-mode srcip --hashlimit-above 2/sec --hashlimit-burst 5 -j DROP 2>/dev/null || true
$IPT -t filter -A VPN_EGRESS_GUARD -p tcp --syn -m conntrack --ctstate NEW \
  -m hashlimit --hashlimit-name l2tp_syn --hashlimit-mode srcip --hashlimit-above 25/sec --hashlimit-burst 50 -j DROP 2>/dev/null || true
$IPT -t filter -A VPN_EGRESS_GUARD -p tcp --syn \
  -m connlimit --connlimit-above 250 --connlimit-mask 32 -j REJECT --reject-with tcp-reset 2>/dev/null || true

# (7) 按防滥用挡位执行端口与 UDP 管控
if [ "$ABUSE_MODE" = "web_only" ]; then
  # 严格纯 Web 白名单模式：仅放行 TCP 80/443 + 指定 DNS UDP 53 + 限速 UDP 443 + 限速 ICMP
  $IPT -t filter -A VPN_EGRESS_GUARD -p tcp -m multiport --dports 80,443 -j RETURN
  $IPT -t filter -A VPN_EGRESS_GUARD -p udp --dport 53 -d "${VPN_DNS_SRV1}/32" \
    -m hashlimit --hashlimit-name l2tp_dns --hashlimit-mode srcip --hashlimit-upto 30/sec --hashlimit-burst 60 -j RETURN 2>/dev/null || \
    $IPT -t filter -A VPN_EGRESS_GUARD -p udp --dport 53 -d "${VPN_DNS_SRV1}/32" -j RETURN
  if [ -n "$VPN_DNS_SRV2" ]; then
    $IPT -t filter -A VPN_EGRESS_GUARD -p udp --dport 53 -d "${VPN_DNS_SRV2}/32" \
      -m hashlimit --hashlimit-name l2tp_dns2 --hashlimit-mode srcip --hashlimit-upto 30/sec --hashlimit-burst 60 -j RETURN 2>/dev/null || \
      $IPT -t filter -A VPN_EGRESS_GUARD -p udp --dport 53 -d "${VPN_DNS_SRV2}/32" -j RETURN
  fi
  $IPT -t filter -A VPN_EGRESS_GUARD -p udp --dport 443 \
    -m hashlimit --hashlimit-name l2tp_quic --hashlimit-mode srcip --hashlimit-upto 20/sec --hashlimit-burst 40 -j RETURN 2>/dev/null || true
  $IPT -t filter -A VPN_EGRESS_GUARD -p icmp --icmp-type echo-request -j RETURN
  $IPT -t filter -A VPN_EGRESS_GUARD -p tcp -j REJECT --reject-with tcp-reset
  $IPT -t filter -A VPN_EGRESS_GUARD -j DROP
else
  # 均衡通用防滥用模式（balanced）：封禁高危爆破/蠕虫/数据库/反射端口 + UDP Flood/BT 限速
  $IPT -t filter -A VPN_EGRESS_GUARD -p tcp -m multiport --dports 23,135,137:139,445,3389 -j REJECT --reject-with tcp-reset
  $IPT -t filter -A VPN_EGRESS_GUARD -p udp -m multiport --dports 23,135,137:139,445,3389 -j DROP
  if [ "$BLOCK_EGRESS_SSH" = "1" ]; then
    $IPT -t filter -A VPN_EGRESS_GUARD -p tcp --dport 22 -j REJECT --reject-with tcp-reset
  fi
  $IPT -t filter -A VPN_EGRESS_GUARD -p tcp -m multiport --dports 1433,1521,3306,5432,6379,9200,9300,11211,27017 -j REJECT --reject-with tcp-reset
  $IPT -t filter -A VPN_EGRESS_GUARD -p udp -m multiport --dports 19,111,161,162,389,1900,11211 -j DROP

  # DNS UDP 53 仅允许发往配置的公共 DNS 并限速，杜绝全网 DNS 放大/隧道滥用
  $IPT -t filter -A VPN_EGRESS_GUARD -p udp --dport 53 -d "${VPN_DNS_SRV1}/32" \
    -m hashlimit --hashlimit-name l2tp_dns --hashlimit-mode srcip --hashlimit-upto 30/sec --hashlimit-burst 60 -j RETURN 2>/dev/null || \
    $IPT -t filter -A VPN_EGRESS_GUARD -p udp --dport 53 -d "${VPN_DNS_SRV1}/32" -j RETURN
  if [ -n "$VPN_DNS_SRV2" ]; then
    $IPT -t filter -A VPN_EGRESS_GUARD -p udp --dport 53 -d "${VPN_DNS_SRV2}/32" \
      -m hashlimit --hashlimit-name l2tp_dns2 --hashlimit-mode srcip --hashlimit-upto 30/sec --hashlimit-burst 60 -j RETURN 2>/dev/null || \
      $IPT -t filter -A VPN_EGRESS_GUARD -p udp --dport 53 -d "${VPN_DNS_SRV2}/32" -j RETURN
  fi
  $IPT -t filter -A VPN_EGRESS_GUARD -p udp --dport 53 -j DROP

  # 非 DNS 的其余 UDP 新建流按源 IP 限速，掐死 UDP Flood 与 BT DHT/uTP 洪泛
  $IPT -t filter -A VPN_EGRESS_GUARD -p udp -m conntrack --ctstate NEW \
    -m hashlimit --hashlimit-name l2tp_udp --hashlimit-mode srcip --hashlimit-above 15/sec --hashlimit-burst 30 -j DROP 2>/dev/null || true
  $IPT -t filter -A VPN_EGRESS_GUARD -j RETURN
fi

# 5c. VPN_FORWARD（先过防滥用硬防护栈，再按物理网卡放行并精准 SNAT）
$IPT -t filter -A VPN_FORWARD -m conntrack --ctstate INVALID -j DROP
$IPT -t filter -A VPN_FORWARD -i ppp+ -j VPN_EGRESS_GUARD
for dev in $SEEN_IFACES; do
  $IPT -t filter -A VPN_FORWARD -i "$dev" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  $IPT -t filter -A VPN_FORWARD -i ppp+ -o "$dev" -j ACCEPT
done

while IFS='|' read -r IDX IFACE PRIV_IP PREFIX NETMASK SUBNET GATEWAY PUB_IP L2TP_NET L2TP_LOCAL L2TP_POOL XAUTH_NET XAUTH_POOL RT_TABLE; do
  case "$IDX" in ''|'#'*) continue ;; esac
  $IPT -t filter -A VPN_FORWARD -s "$XAUTH_NET" -j VPN_EGRESS_GUARD
  $IPT -t filter -A VPN_FORWARD -i "$IFACE" -d "$XAUTH_NET" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  $IPT -t filter -A VPN_FORWARD -s "$XAUTH_NET" -o "$IFACE" -j ACCEPT

  # L2TP 与 XAuth 分别精准 SNAT 到各自私网 IP
  $IPT -t nat -A VPN_POSTROUTING -s "$L2TP_NET" -o "$IFACE" -j SNAT --to-source "$PRIV_IP"
  $IPT -t nat -A VPN_POSTROUTING -s "$XAUTH_NET" -o "$IFACE" -m policy --dir out --pol none -j SNAT --to-source "$PRIV_IP"
done < "$TOPO_FILE"

# 5d. VPN_MANGLE_FWD（TCP MSS 自动钳制，解决能 ping 通但网页/HTTPS 打不开）
$IPT -t mangle -A VPN_MANGLE_FWD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

# 6. 可选：物理出口网卡 tc 带宽上限保护（防止大流量打满网卡）
if [ "${EGRESS_RATE_LIMIT_MBIT:-0}" -gt 0 ] 2>/dev/null && command -v tc >/dev/null 2>&1; then
  for dev in $SEEN_IFACES; do
    tc qdisc replace dev "$dev" root tbf rate "${EGRESS_RATE_LIMIT_MBIT}mbit" burst 256kbit latency 50ms 2>/dev/null || true
  done
fi
APPLYSCRIPT

  chmod 755 "$APPLY_SCRIPT" || exiterr "无法设置网络脚本权限"
}

# ==============================================================================
# 9. 应用多IP网络并实测每个 IP 的真实公网出口（仅使用可信 HTTPS 公共接口）
# ==============================================================================
detect_public_egress_ip() {
  local priv_ip="$1"
  local detected="" url
  for url in \
    "https://api.ipify.org" \
    "https://icanhazip.com" \
    "https://ifconfig.me/ip" \
    "https://checkip.amazonaws.com"; do
    detected=$(curl -q --proto '=https' --noproxy '*' -4 -fsS --connect-timeout 4 --max-time 7 --interface "$priv_ip" "$url" 2>/dev/null | head -c 80 | tr -d ' \r\n' || true)
    if check_ip "$detected" && ! is_private_ip "$detected"; then
      printf '%s' "$detected"
      return 0
    fi
  done
  return 1
}

activate_network_and_resolve_eips() {
  bigecho "立即启用多IP绑定、策略路由与防滥用防火墙，并实测每个 IP 的公网出口..."
  "$APPLY_SCRIPT" || exiterr "网络与策略路由应用失败！"

  local i real_pub
  for ((i=0; i<IP_COUNT; i++)); do
    real_pub=$(detect_public_egress_ip "${ARR_PRIV_IP[$i]}" || true)
    if check_ip "${ARR_PUB_IP[$i]}" && ! is_private_ip "${ARR_PUB_IP[$i]}" && check_ip "$real_pub" && [ "$real_pub" != "${ARR_PUB_IP[$i]}" ]; then
      warn "  [IP $((i+1))] 公网实测与云元数据不一致，保留云端 EIP。"
    elif check_ip "$real_pub"; then
      ARR_PUB_IP[$i]="$real_pub"
      echo "  [IP $((i+1))] ${ARR_IFACE[$i]} (${ARR_PRIV_IP[$i]}) -> 出口公网 IP 实测正常: ${real_pub}"
    elif check_ip "${ARR_PUB_IP[$i]}"; then
      warn "  [IP $((i+1))] ${ARR_IFACE[$i]} (${ARR_PRIV_IP[$i]}) 实测公网出口超时，回退使用元数据 EIP: ${ARR_PUB_IP[$i]}"
    else
      ARR_PUB_IP[$i]="${ARR_PRIV_IP[$i]}"
      warn "  [IP $((i+1))] ${ARR_IFACE[$i]} (${ARR_PRIV_IP[$i]}) 未检测到公网 EIP（请检查阿里云控制台 EIP 绑定与安全组），暂用私网 IP 作为 leftid。"
    fi
  done

  write_topology_and_env
}

# ==============================================================================
# 10. 生成 Libreswan（多IP IPsec）、多实例 xl2tpd、PPP 配置（已剔除弱 DH2）
# ==============================================================================
create_ipsec_config() {
  bigecho "生成多IP Libreswan 配置 (/etc/ipsec.conf, /etc/ipsec.secrets, /etc/ipsec.d/passwd)..."

  local swan_ver_raw swan_ver swan_major swan_minor
  swan_ver_raw=$(ipsec --version 2>/dev/null || true)
  swan_ver=$(printf '%s' "$swan_ver_raw" | grep -Eo '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1)
  swan_major=$(printf '%s' "${swan_ver:-3.25}" | cut -d. -f1)
  swan_minor=$(printf '%s' "${swan_ver:-3.25}" | cut -d. -f2)
  echo "检测到 Libreswan 版本: ${swan_ver:-unknown}"

  local vpriv="%v4:10.0.0.0/8,%v4:192.168.0.0/16,%v4:172.16.0.0/12"
  local i
  for ((i=0; i<IP_COUNT; i++)); do
    vpriv="${vpriv},%v4:!${ARR_L2TP_NET[$i]},%v4:!${ARR_XAUTH_NET[$i]}"
  done

  local dns_srvs="\"${VPN_DNS_SRV1} ${VPN_DNS_SRV2}\""
  [ -z "$VPN_DNS_SRV2" ] && dns_srvs="${VPN_DNS_SRV1}"

  conf_bk /etc/ipsec.conf
  {
    echo "version 2.0"
    echo ""
    echo "config setup"
    if [ "${swan_major:-3}" -lt 4 ]; then
      echo "  protostack=netkey"
    elif [ "${swan_major:-3}" -gt 4 ] || [ "${swan_minor:-0}" -ge 3 ]; then
      echo "  ikev1-policy=accept"
    fi
    echo "  virtual-private=${vpriv}"
    echo "  uniqueids=no"
    echo ""
    cat <<'EOF'
conn shared
  right=%any
  encapsulation=yes
  authby=secret
  pfs=no
  rekey=no
  keyingtries=5
  dpddelay=30
  dpdtimeout=300
  dpdaction=clear
  ikev2=never
  ike=aes256-sha2;modp2048,aes256-sha2;modp3072,aes256-sha2;modp4096,aes128-sha2;modp2048,aes128-sha2;modp3072,aes256-sha1;modp2048,aes128-sha1;modp2048
  phase2alg=aes_gcm-null,aes256-sha2,aes128-sha2,aes256-sha2_512,aes256-sha1,aes128-sha1
  ikelifetime=24h
  salifetime=24h
  sha2-truncbug=no
EOF

    local idx
    for ((i=0; i<IP_COUNT; i++)); do
      idx=$((i + 1))
      cat <<EOF

conn l2tp-psk-${idx}
  auto=add
  left=${ARR_PRIV_IP[$i]}
  leftid=${ARR_PUB_IP[$i]}
  leftprotoport=17/1701
  rightprotoport=17/%any
  type=transport
  also=shared

conn xauth-psk-${idx}
  auto=add
  left=${ARR_PRIV_IP[$i]}
  leftid=${ARR_PUB_IP[$i]}
  leftsubnet=0.0.0.0/0
  rightaddresspool=${ARR_XAUTH_POOL[$i]}
  modecfgdns=${dns_srvs}
  leftxauthserver=yes
  rightxauthclient=yes
  leftmodecfgserver=yes
  rightmodecfgclient=yes
  modecfgpull=yes
  cisco-unity=yes
  xauthby=file
  also=shared
EOF
    done

    echo ""
    echo "include /etc/ipsec.d/*.conf"
  } > /etc/ipsec.conf

  ipsec addconn --checkconfig || exiterr "/etc/ipsec.conf 校验失败，请检查上方输出！"

  # 使用 umask 077 写入全部凭据文件并收紧历史备份权限
  local enc_pw idx records=""
  enc_pw=$(hash_xauth_password "$VPN_PASSWORD") || exiterr "XAuth 密码哈希生成失败，停止写入"
  mkdir -p /etc/ipsec.d || exiterr "无法创建 IPsec 配置目录"
  for ((i=0; i<IP_COUNT; i++)); do
    idx=$((i + 1))
    records+="${VPN_USER}:${enc_pw}:xauth-psk-${idx}"$'\n'
  done
  printf '%%any  %%any  : PSK "%s"\n' "$VPN_IPSEC_PSK" | write_private /etc/ipsec.secrets ||
    exiterr "IPsec 预共享密钥写入失败"
  printf '%s' "$records" | write_private /etc/ipsec.d/passwd || exiterr "XAuth 配置写入失败"

  if [ ! -f /etc/ipsec.d/cert9.db ] && [ ! -f /etc/ipsec.d/cert8.db ]; then
    ipsec initnss >/dev/null 2>&1 || true
  fi
}

create_xl2tpd_and_ppp_config() {
  bigecho "生成 PPP 与多实例 xl2tpd 配置（每个 IP 独立绑定 listen-addr:1701）..."

  systemctl stop xl2tpd >/dev/null 2>&1 || true
  systemctl disable xl2tpd >/dev/null 2>&1 || true
  systemctl mask xl2tpd >/dev/null 2>&1 || true

  mkdir -p /etc/ppp
  conf_bk /etc/ppp/options.xl2tpd
  {
    cat <<EOF
+mschap-v2
ipcp-accept-local
ipcp-accept-remote
noccp
auth
mtu 1280
mru 1280
noproxyarp
lcp-echo-failure 4
lcp-echo-interval 30
connect-delay 5000
ms-dns ${VPN_DNS_SRV1}
EOF
    [ -n "$VPN_DNS_SRV2" ] && echo "ms-dns ${VPN_DNS_SRV2}"
  } > /etc/ppp/options.xl2tpd

  printf '"%s" l2tpd "%s" *\n' "$VPN_USER" "$VPN_PASSWORD" | write_private /etc/ppp/chap-secrets ||
    exiterr "PPP 凭据写入失败"

  mkdir -p /etc/xl2tpd /var/run/xl2tpd
  # 只处理本脚本管理的数字编号实例，保留其他配置文件。
  local stale
  for stale in /etc/xl2tpd/xl2tpd-*.conf; do
    [[ $stale =~ /xl2tpd-([1-9][0-9]*)\.conf$ ]] || continue
    if (( BASH_REMATCH[1] > IP_COUNT )); then
      conf_bk "$stale"
      [ -f "$stale.old-$SYS_DT" ] && rm -f -- "$stale"
    fi
  done
  local i idx
  for ((i=0; i<IP_COUNT; i++)); do
    idx=$((i + 1))
    cat > "/etc/xl2tpd/xl2tpd-${idx}.conf" <<EOF
[global]
listen-addr = ${ARR_PRIV_IP[$i]}
port = 1701
access control = no

[lns default]
ip range = ${ARR_L2TP_POOL[$i]}
local ip = ${ARR_L2TP_LOCAL[$i]}
require chap = yes
refuse pap = yes
require authentication = yes
name = l2tpd
pppoptfile = /etc/ppp/options.xl2tpd
length bit = yes
EOF
  done

  cat > /etc/tmpfiles.d/xl2tpd-multi.conf <<'EOF'
d /var/run/xl2tpd 0755 root root -
EOF
  systemd-tmpfiles --create /etc/tmpfiles.d/xl2tpd-multi.conf >/dev/null 2>&1 || true

  cat > /etc/systemd/system/xl2tpd-multi@.service <<'EOF'
[Unit]
Description=xl2tpd Multi-IP Instance %i
After=network.target network-online.target vpn-multiip-net.service ipsec.service
Wants=network-online.target vpn-multiip-net.service

[Service]
Type=simple
ExecStartPre=/bin/mkdir -p /var/run/xl2tpd
ExecStart=/usr/sbin/xl2tpd -D -c /etc/xl2tpd/xl2tpd-%i.conf -p /var/run/xl2tpd/xl2tpd-%i.pid -C /var/run/xl2tpd/l2tp-control-%i
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
}

# ==============================================================================
# 11. 配置 systemd 开机持久化、DHCP 钩子与定时自检自愈
# ==============================================================================
setup_persistence_and_helpers() {
  bigecho "配置 systemd 开机启动、DHCP 防丢规则钩子与定时自检..."

  cat > /etc/systemd/system/vpn-multiip-net.service <<EOF
[Unit]
Description=Alibaba Cloud Multi-IP VPN Network, Policy Routing & Anti-Abuse Firewall
After=network.target network-online.target firewalld.service iptables.service
Wants=network-online.target
Before=ipsec.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${APPLY_SCRIPT}

[Install]
WantedBy=multi-user.target
EOF

  mkdir -p /etc/systemd/system/ipsec.service.d
  cat > /etc/systemd/system/ipsec.service.d/10-multiip.conf <<'EOF'
[Unit]
After=network.target network-online.target vpn-multiip-net.service
Wants=network-online.target vpn-multiip-net.service
EOF

  cat > "$CHECK_SCRIPT" <<'CHECKSCRIPT' || exiterr "无法生成本机辅助脚本"
#!/bin/bash
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
TOPO_FILE="/etc/vpn-multiip/topology.conf"
APPLY_SCRIPT="/usr/local/sbin/vpn-multiip-apply.sh"
[ -f "$TOPO_FILE" ] || exit 0
[[ ! -L $TOPO_FILE && $(stat -c '%u:%a' -- "$TOPO_FILE") == 0:600 ]] || exit 1

if iptables -w -L -n >/dev/null 2>&1; then
  IPT="iptables -w"
else
  IPT="iptables"
fi

need_fix=0
[ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ] || need_fix=1
rp_val="$(cat /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null)"
[ "$rp_val" = "2" ] || [ "$rp_val" = "0" ] || need_fix=1

$IPT -t nat -C POSTROUTING -j VPN_POSTROUTING 2>/dev/null || need_fix=1
$IPT -t filter -C FORWARD -j VPN_FORWARD 2>/dev/null || need_fix=1
$IPT -t filter -C INPUT -j VPN_INPUT 2>/dev/null || need_fix=1
$IPT -t mangle -C FORWARD -j VPN_MANGLE_FWD 2>/dev/null || need_fix=1
$IPT -t filter -S VPN_EGRESS_GUARD 2>/dev/null | grep -Fq "100.100.100.200/32" || need_fix=1

while IFS='|' read -r IDX IFACE PRIV_IP PREFIX NETMASK SUBNET GATEWAY PUB_IP L2TP_NET L2TP_LOCAL L2TP_POOL XAUTH_NET XAUTH_POOL RT_TABLE; do
  case "$IDX" in ''|'#'*) continue ;; esac
  [[ $IDX =~ ^[1-9][0-9]?$ ]] || exit 1
  ip -4 addr show dev "$IFACE" 2>/dev/null | grep -Fq "inet ${PRIV_IP}/" || need_fix=1
  ip route show table "$RT_TABLE" 2>/dev/null | grep -q "^default " || need_fix=1
  ip rule show 2>/dev/null | grep -Eq "^$((100 + IDX)):[[:space:]]+from ${PRIV_IP}(/32)? " || need_fix=1
  $IPT -t nat -S VPN_POSTROUTING 2>/dev/null | grep -Eq -- "-s ${L2TP_NET} .*--to-source ${PRIV_IP}(\b|$)" || need_fix=1
done < "$TOPO_FILE"

if [ "$need_fix" = "1" ]; then
  logger -t vpn-multiip "Detected missing IP/routing/anti-abuse rules, re-applying..."
  "$APPLY_SCRIPT" || exit 1
  ipsec listen >/dev/null 2>&1 || true
fi
CHECKSCRIPT
  chmod 755 "$CHECK_SCRIPT"

  cat > /etc/systemd/system/vpn-multiip-check.service <<EOF
[Unit]
Description=Check and Heal Multi-IP VPN Rules

[Service]
Type=oneshot
ExecStart=${CHECK_SCRIPT}
EOF

  cat > /etc/systemd/system/vpn-multiip-check.timer <<'EOF'
[Unit]
Description=Periodic Self-Healing Check for Multi-IP VPN Rules

[Timer]
OnBootSec=60s
OnUnitActiveSec=120s
Unit=vpn-multiip-check.service

[Install]
WantedBy=timers.target
EOF

  mkdir -p /etc/dhcp/dhclient-exit-hooks.d
  cat > /etc/dhcp/dhclient-exit-hooks.d/99-vpn-multiip.sh <<EOF
#!/bin/sh
if [ -x "${CHECK_SCRIPT}" ]; then
  "${CHECK_SCRIPT}" >/dev/null 2>&1 &
fi
EOF
  chmod 755 /etc/dhcp/dhclient-exit-hooks.d/99-vpn-multiip.sh

  if [ ! -f /etc/dhcp/dhclient-exit-hooks ]; then
    cat > /etc/dhcp/dhclient-exit-hooks <<EOF
#!/bin/sh
if [ -x "${CHECK_SCRIPT}" ]; then
  "${CHECK_SCRIPT}" >/dev/null 2>&1 &
fi
EOF
    chmod 755 /etc/dhcp/dhclient-exit-hooks
  elif ! grep -q "vpn-multiip-check" /etc/dhcp/dhclient-exit-hooks; then
    echo "[ -x \"${CHECK_SCRIPT}\" ] && \"${CHECK_SCRIPT}\" >/dev/null 2>&1 &" >> /etc/dhcp/dhclient-exit-hooks
  fi

  cat > "$STATUS_SCRIPT" <<'STATUSSCRIPT' || exiterr "无法生成本机辅助脚本"
#!/bin/bash
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
TOPO_FILE="/etc/vpn-multiip/topology.conf"
echo "================ 阿里云多IP VPN 运行状态 ================"
echo "内核转发 ip_forward: $(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)"
echo "全局 rp_filter:      $(cat /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null)"
echo "ipsec 服务状态:      $(systemctl is-active ipsec 2>/dev/null)"
echo "fail2ban 状态:       $(systemctl is-active fail2ban 2>/dev/null || echo "not-installed")"
echo ""
echo "--- 多IP 列表与 xl2tpd 实例 ---"
printf '%-4s %-8s %-16s %-16s %-16s %-10s %-16s\n' "IDX" "IFACE" "PRIV_IP" "CONFIG_EIP" "L2TP_NET" "XL2TPD" "LIVE_EGRESS"
while IFS='|' read -r IDX IFACE PRIV_IP PREFIX NETMASK SUBNET GATEWAY PUB_IP L2TP_NET L2TP_LOCAL L2TP_POOL XAUTH_NET XAUTH_POOL RT_TABLE; do
  case "$IDX" in ''|'#'*) continue ;; esac
  st=$(systemctl is-active "xl2tpd-multi@${IDX}" 2>/dev/null || echo "inactive")
  live=$(curl -q --proto '=https' --noproxy '*' -4 -fsS --connect-timeout 3 --max-time 5 --interface "$PRIV_IP" https://api.ipify.org 2>/dev/null | head -c 80 | tr -d ' \r\n')
  [ -z "$live" ] && live=$(curl -q --proto '=https' --noproxy '*' -4 -fsS --connect-timeout 3 --max-time 5 --interface "$PRIV_IP" https://icanhazip.com 2>/dev/null | head -c 80 | tr -d ' \r\n')
  [[ $live =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || live="TIMEOUT"
  printf '%-4s %-8s %-16s %-16s %-16s %-10s %-16s\n' "$IDX" "$IFACE" "$PRIV_IP" "${PUB_IP:-N/A}" "$L2TP_NET" "$st" "$live"
done < "$TOPO_FILE"
echo ""
echo "--- UDP 500/4500/1701 监听端口 ---"
ss -ulpn 2>/dev/null | grep -E ':(500|4500|1701)\b' || netstat -ulpn 2>/dev/null | grep -E ':(500|4500|1701)\b'
echo ""
echo "--- 出口防滥用命中计数 (VPN_EGRESS_GUARD) ---"
iptables -nvL VPN_EGRESS_GUARD 2>/dev/null | head -n 30
echo ""
echo "--- NAT SNAT 规则 ---"
iptables -t nat -nvL VPN_POSTROUTING 2>/dev/null
echo ""
echo "--- 当前在线 PPP 连接 ---"
ip -4 -o addr show 2>/dev/null | grep ' ppp' || echo "(当前无在线 L2TP 客户端)"
echo "========================================================="
STATUSSCRIPT
  chmod 755 "$STATUS_SCRIPT"

  cat > "$ADDUSER_SCRIPT" <<'ADDUSERSCRIPT' || exiterr "无法生成本机辅助脚本"
#!/bin/bash
set +x +v
set -eu
umask 077
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"
export LC_ALL=C
TOPO_FILE="/etc/vpn-multiip/topology.conf"
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "用法: $0 <用户名>，然后输入密码" >&2
  exit 1
fi
USER="$1"
[[ $USER =~ ^[A-Za-z0-9_.@+-]+$ ]] || { echo "无效的 VPN 用户名" >&2; exit 1; }
if [ "$#" = 1 ]; then
  IFS= read -r -s -p "VPN 密码: " PASS
  printf '\n' >&2
else
  echo "提示：命令行参数可能被记录。建议下次仅传入用户名，按提示输入密码。" >&2
  PASS="$2"
  set --
fi
export -n PASS
[[ $PASS != *[![:print:]]* ]] || { echo "密码包含非打印字符" >&2; exit 1; }
hash_xauth_password() {
  local hashed
  # 密码只走标准输入。旧版 OpenSSL 缺少 -6 时使用 CentOS 7 自带的 libcrypt。
  hashed=$(printf '%s\n' "$1" | openssl passwd -6 -stdin 2>/dev/null) || hashed=""
  if [[ "$hashed" != '$6$'* ]]; then
    hashed=$(printf '%s\n' "$1" | (cd / && /usr/bin/python -E -S -B -c '
import binascii, crypt, os, sys
salt = "$6$" + binascii.hexlify(os.urandom(8)).decode("ascii") + "$"
password = sys.stdin.readline().rstrip("\n")
sys.stdout.write(crypt.crypt(password, str(salt)) or "")
')) || return 1
  fi
  [[ $hashed =~ ^\$6\$[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{86}$ ]] || return 1
  printf '%s' "$hashed"
}
if [ "${#PASS}" -lt 10 ]; then
  echo "Error: 密码长度不得少于 10 位" >&2
  exit 1
fi
case "$USER $PASS" in
  *[\\\"\']*)
    echo "Error: 用户名和密码不能包含引号或反斜杠" >&2
    exit 1
    ;;
esac
[ -s "$TOPO_FILE" ] || exit 1
ENC=$(hash_xauth_password "$PASS") || { echo "XAuth 密码哈希生成失败" >&2; exit 1; }
if [ -f /etc/ppp/chap-secrets ]; then
  awk -v u="\"${USER}\"" '$1 != u {print}' /etc/ppp/chap-secrets > /etc/ppp/chap-secrets.tmp
  mv -f /etc/ppp/chap-secrets.tmp /etc/ppp/chap-secrets
fi
echo "\"${USER}\" l2tpd \"${PASS}\" *" >> /etc/ppp/chap-secrets
chmod 600 /etc/ppp/chap-secrets


if [ -f /etc/ipsec.d/passwd ]; then
  awk -F: -v u="$USER" '$1 != u {print}' /etc/ipsec.d/passwd > /etc/ipsec.d/passwd.tmp
  mv -f /etc/ipsec.d/passwd.tmp /etc/ipsec.d/passwd
fi
while IFS='|' read -r IDX REST; do
  case "$IDX" in ''|'#'*) continue ;; esac
  echo "${USER}:${ENC}:xauth-psk-${IDX}" >> /etc/ipsec.d/passwd
done < "$TOPO_FILE"
chmod 600 /etc/ipsec.d/passwd
echo "已添加/更新 VPN 用户: $USER（对全部 IP 生效）"
ADDUSERSCRIPT
  chmod 755 "$ADDUSER_SCRIPT"

  cat > "$DELUSER_SCRIPT" <<'DELUSERSCRIPT' || exiterr "无法生成本机辅助脚本"
#!/bin/bash
set -e
umask 077
if [ $# -ne 1 ]; then
  echo "用法: $0 <用户名>"
  exit 1
fi
USER="$1"
[[ $USER =~ ^[A-Za-z0-9_.@+-]+$ ]] || { echo "无效的 VPN 用户名" >&2; exit 1; }
if [ -f /etc/ppp/chap-secrets ]; then
  awk -v u="\"${USER}\"" '$1 != u {print}' /etc/ppp/chap-secrets > /etc/ppp/chap-secrets.tmp
  mv -f /etc/ppp/chap-secrets.tmp /etc/ppp/chap-secrets
  chmod 600 /etc/ppp/chap-secrets
fi
if [ -f /etc/ipsec.d/passwd ]; then
  awk -F: -v u="$USER" '$1 != u {print}' /etc/ipsec.d/passwd > /etc/ipsec.d/passwd.tmp
  mv -f /etc/ipsec.d/passwd.tmp /etc/ipsec.d/passwd
  chmod 600 /etc/ipsec.d/passwd
fi
echo "已删除 VPN 用户: $USER"
DELUSERSCRIPT
  chmod 755 "$DELUSER_SCRIPT"

  systemctl daemon-reload
}

# ==============================================================================
# 12. 启动全部服务并执行端到端自检
# ==============================================================================
start_and_verify_services() {
  bigecho "启动并设为开机自启：vpn-multiip-net、ipsec、xl2tpd-multi@1..${IP_COUNT}..."

  local old_svc
  for old_svc in $(systemctl list-units --type=service --all --no-legend 'xl2tpd-multi@*' 2>/dev/null | awk '{print $1}'); do
    systemctl stop "$old_svc" >/dev/null 2>&1 || true
    systemctl disable "$old_svc" >/dev/null 2>&1 || true
  done

  systemctl enable vpn-multiip-net.service >/dev/null 2>&1 || exiterr "无法设置 vpn-multiip-net.service 开机自启"
  systemctl restart vpn-multiip-net.service || exiterr "vpn-multiip-net.service 启动失败！"

  systemctl enable ipsec.service >/dev/null 2>&1 || exiterr "无法设置 ipsec.service 开机自启"
  systemctl restart ipsec.service || exiterr "ipsec.service 启动失败！请查看 journalctl -u ipsec -n 50"

  local i idx
  for ((i=0; i<IP_COUNT; i++)); do
    idx=$((i + 1))
    systemctl enable "xl2tpd-multi@${idx}.service" >/dev/null 2>&1 || exiterr "无法设置 xl2tpd-multi@${idx}.service 开机自启"
    systemctl restart "xl2tpd-multi@${idx}.service" || exiterr "xl2tpd-multi@${idx}.service 启动失败！请查看 journalctl -u xl2tpd-multi@${idx} -n 50"
  done

  systemctl enable vpn-multiip-check.timer || exiterr "网络自检定时器未能启用"
  systemctl start vpn-multiip-check.timer || exiterr "网络自检定时器未能启动"
  sleep 2
  systemctl is-active --quiet ipsec.service || exiterr "IPsec 未能保持运行"
  for ((idx=1; idx<=IP_COUNT; idx++)); do
    systemctl is-active --quiet "xl2tpd-multi@${idx}.service" || exiterr "L2TP 实例 $idx 未能保持运行"
  done
}

show_summary() {
  echo ""
  echo "========================================================================"
  echo " 多 IP VPN 配置完成。各服务已启动，未测试客户端拨号。"
  echo "========================================================================"
  echo " VPN 登录凭据与 IPsec 预共享密钥已写入，日志中不显示。"
  echo " 推送 DNS   : ${VPN_DNS_SRV1}${VPN_DNS_SRV2:+ / $VPN_DNS_SRV2}"
  echo " 协议模式   : $([ "$ALLOW_PLAIN_L2TP" = "1" ] && echo "L2TP/IPsec + 纯 L2TP + XAuth" || echo "仅加密 L2TP/IPsec + XAuth（已拦截纯L2TP）")"
  echo " 防滥用模式 : ${ABUSE_MODE}（出站SSH封禁=${BLOCK_EGRESS_SSH}, tc限速=${EGRESS_RATE_LIMIT_MBIT}Mbps）"
  echo "------------------------------------------------------------------------"
  printf ' %-4s %-7s %-16s %-16s %-16s %-10s\n' "编号" "网卡" "私网IP" "公网连接IP" "L2TP网段" "xl2tpd状态"
  local i idx st
  for ((i=0; i<IP_COUNT; i++)); do
    idx=$((i + 1))
    st=$(systemctl is-active "xl2tpd-multi@${idx}" 2>/dev/null || echo "failed")
    printf ' %-4s %-7s %-16s %-16s %-16s %-10s\n' \
      "$idx" "${ARR_IFACE[$i]}" "${ARR_PRIV_IP[$i]}" "${ARR_PUB_IP[$i]}" "${ARR_L2TP_NET[$i]}" "$st"
  done
  echo "------------------------------------------------------------------------"

  if [ "$VERIFY_EGRESS" = "1" ]; then
    echo " 端口监听核验（UDP 500 / 4500 / 1701）："
    ss -ulpn 2>/dev/null | grep -E ':(500|4500|1701)\b' | sed 's/^/   /'
    echo "------------------------------------------------------------------------"
  fi

  echo " 重要提醒："
  echo " 1. 阿里云安全组仅需放行入方向：UDP 500、4500（ESP 协议号 50；若启用纯L2TP才需放行 UDP 1701 并限制源IP）"
  echo " 2. 已启用出口防滥用硬防护栈：云元数据、VPC 内网、SMTP 25/465/587、客户端互访与端口扫描均在宿主机拦截"
  echo " 3. 随时检查状态与防滥用计数:   vpn-multiip-status.sh"
  echo " 4. 新增/删除多IP通用用户:      vpn-add-user.sh <用户>（按提示输入密码）  |  vpn-del-user.sh <用户>"
  echo "========================================================================"
}

# Local VPN service recovery: no external endpoint or client traffic required.
install_local_vpn_health() {
  local tool
  for tool in systemctl timeout install stat; do
    command -v "$tool" >/dev/null 2>&1 || { echo "缺少健康检查工具 $tool" >&2; return 1; }
  done
  command -v xl2tpd-control >/dev/null 2>&1 || echo "警告：未找到 xl2tpd-control，L2TP 响应检查受限。" >&2
  [[ $IP_COUNT =~ ^[1-9][0-9]{0,3}$ ]] || return 1
  mkdir -p /usr/local/sbin || return 1
  mkdir -p /etc/systemd/system/xl2tpd-multi@.service.d || return 1
  cat > /etc/systemd/system/xl2tpd-multi@.service.d/80-local-vpn-recovery.conf <<'VPN_HEALTH_0' || return 1
[Service]
StartLimitInterval=90s
StartLimitBurst=5
TimeoutStopSec=30s
VPN_HEALTH_0
  chmod 0644 /etc/systemd/system/xl2tpd-multi@.service.d/80-local-vpn-recovery.conf || return 1
  mkdir -p /etc/systemd/system/ipsec.service.d || return 1
  cat > /etc/systemd/system/ipsec.service.d/80-local-vpn-recovery.conf <<'VPN_HEALTH_1' || return 1
[Service]
StartLimitInterval=90s
StartLimitBurst=5
Restart=on-failure
RestartSec=5s
TimeoutStopSec=45s
VPN_HEALTH_1
  chmod 0644 /etc/systemd/system/ipsec.service.d/80-local-vpn-recovery.conf || return 1
  cat > /usr/local/sbin/vpn-multiip-health.sh <<'VPN_HEALTH_2' || return 1
#!/bin/bash
# Local-only service checks. systemd serializes this oneshot. No client data is logged.
set -u
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
state=/run/vpn-multiip-health
install -d -m 0700 "$state" || exit 1
read -r uptime_s _ < /proc/uptime || exit 1
now=${uptime_s%%.*}
[[ $now =~ ^[0-9]+$ ]] || exit 1
ctl() { timeout -k 2s 6s systemctl "$@"; }
snapshot() {
    ctl show -p LoadState -p ActiveState -p MainPID -p StateChangeTimestampMonotonic "$1"
}

# Both commands query local control channels; an empty client list is healthy.
probe() {
    local rc
    if [[ $1 == ipsec.service ]]; then
        reason=ipsec-command-unavailable
        command -v ipsec >/dev/null || return 2
        reason=pluto-not-responding
        timeout -k 2s 6s ipsec whack --status >/dev/null 2>&1
        rc=$?
    else
        reason=l2tp-control-missing
        [[ -p $2 ]] || return 1
        reason=xl2tpd-control-unavailable
        command -v xl2tpd-control >/dev/null || return 2
        reason=l2tp-not-responding
        timeout -k 2s 5s xl2tpd-control -c "$2" available >/dev/null 2>&1
        rc=$?
    fi
    case "$rc" in
        0) return 0 ;;
        124|137|253) return 1 ;;
        125|126|127) reason=probe-unavailable; return 2 ;;
        *) if (( proven == 1 )); then return 1; fi
           reason=unverified-control-error; return 2 ;;
    esac
}

check_unit() {
    local unit=$1 channel=$2 file="$state/$1" snap key value
    local load='' active='' pid=0 generation=0 reason='' result=0
    local last=0 failures=0 previous=0 proven=0 notice=0 action
    snap=$(snapshot "$unit") || return 0
    while IFS='=' read -r key value; do
        case $key in
            LoadState) load=$value ;;
            ActiveState) active=$value ;;
            MainPID) pid=$value ;;
            StateChangeTimestampMonotonic) generation=$value ;;
        esac
    done <<< "$snap"
    [[ $load == loaded && $pid =~ ^[0-9]+$ ]] || return 0
    [[ $generation =~ ^[0-9]+$ && $generation != 0 ]] || generation=$pid
    if [[ -s $file ]]; then
        read -r last failures previous proven notice < "$file" || return 1
        [[ "$last $failures $previous $proven $notice" =~ ^[0-9]+\ [0-3]\ [0-9]+\ [01]\ [01]$ ]] || return 1
        if [[ $previous != "$generation" ]]; then
            failures=0; proven=0; notice=0
        fi
    fi
    case "$active" in
        active)
            action=try-restart
            if (( pid > 0 )) && [[ ! -d /proc/$pid ]]; then
                reason=process-missing; result=1
            elif (( pid > 0 )) && grep -Eq '^State:[[:space:]]+[TZ]' "/proc/$pid/status" 2>/dev/null; then
                reason=process-stopped-or-zombie; result=1
            else
                probe "$unit" "$channel" || result=$?
            fi ;;
        failed)
            # Retry a failed, enabled unit after systemd has exhausted its short retries.
            ctl is-enabled "$unit" >/dev/null 2>&1 || return 0
            action=start; result=1; reason='unit-failed' ;;
        *) # Includes explicit administrator stops and unit transitions.
            printf '%s 0 0 0 0\n' "$last" > "$file"
            return 0 ;;
    esac
    case $result in
        0)
            if (( failures || notice )); then echo "$unit healthy again"; fi
            failures=0; notice=0; proven=1 ;;
        2)
            if (( ! notice )); then echo "$unit check unavailable ($reason); no blind restart" >&2; fi
            notice=1; failures=0 ;;
        *)
            notice=0
            if (( failures < 3 )); then
                failures=$((failures + 1))
                echo "$unit $reason ($failures/3)" >&2
            fi ;;
    esac
    if (( failures >= 3 && (last == 0 || now - last >= 300) )); then
        # Never apply a stale decision to a new process or replace another queued job.
        [[ $(snapshot "$unit") == "$snap" ]] || return 0
        printf '%s 0 %s %s 0\n' "$now" "$generation" "$proven" > "$file" || return 1
        echo "$unit $reason; requesting $action" >&2
        ctl --job-mode=fail --no-block "$action" "$unit" || { echo "$unit request failed" >&2; return 1; }
    else
        printf '%s %s %s %s %s\n' "$last" "$failures" "$generation" "$proven" "$notice" > "$file" || return 1
    fi
}
rc=0
check_unit ipsec.service - || rc=1
count=${1:-}
[[ $count =~ ^[1-9][0-9]{0,3}$ ]] || exit 1
for ((idx=1; idx<=count; idx++)); do
    check_unit "xl2tpd-multi@$idx.service" "/run/xl2tpd/l2tp-control-$idx" || rc=1
done
exit "$rc"
VPN_HEALTH_2
  chmod 0750 /usr/local/sbin/vpn-multiip-health.sh || return 1
  cat > /etc/systemd/system/vpn-multiip-health.service <<VPN_HEALTH_3 || return 1
[Unit]
Description=Local liveness checks for xl2tpd-multi@.service
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/vpn-multiip-health.sh ${IP_COUNT}
TimeoutStartSec=120s
UMask=0077
StandardOutput=journal
StandardError=journal
VPN_HEALTH_3
  chmod 0644 /etc/systemd/system/vpn-multiip-health.service || return 1
  cat > /etc/systemd/system/vpn-multiip-health.timer <<'VPN_HEALTH_4' || return 1
[Unit]
Description=Periodic liveness checks for xl2tpd-multi@.service

[Timer]
OnActiveSec=90s
OnUnitInactiveSec=30s
AccuracySec=3s
Unit=vpn-multiip-health.service

[Install]
WantedBy=timers.target
VPN_HEALTH_4
  chmod 0644 /etc/systemd/system/vpn-multiip-health.timer || return 1
  systemctl daemon-reload || return 1
}

enable_local_vpn_health() {
  systemctl enable vpn-multiip-health.timer >/dev/null || return 1
  systemctl restart vpn-multiip-health.timer || return 1
  systemctl is-active --quiet vpn-multiip-health.timer || return 1
  echo "已启用本机服务健康检查 vpn-multiip-health.timer"
}

main() {
  check_root
  check_vz
  check_os
  check_creds
  check_host_protection
  install_packages || exiterr "安装依赖失败，停止配置"
  discover_all_ips
  allocate_vpn_subnets
  persist_secondary_ifcfg
  write_sysctl_config
  write_topology_and_env
  write_apply_script
  activate_network_and_resolve_eips
  create_ipsec_config
  create_xl2tpd_and_ppp_config
  install_local_vpn_health || exiterr "安装本机服务健康检查失败"
  setup_persistence_and_helpers
  start_and_verify_services
  enable_local_vpn_health || exiterr "启用本机服务健康检查失败"
  show_summary
}

main "$@"
