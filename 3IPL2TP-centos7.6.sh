#!/bin/bash
# ==============================================================================
# 阿里云 CentOS 7 多IP（3-IP）IPsec/L2TP + 纯L2TP + XAuth VPN 一键安装脚本
#
# 核心特性：
# 1. 自动修复 CentOS 7 EOL（Vault 归档源 + EPEL Archive 归档源，优先阿里云内网源）
# 2. 自动兼容 阿里云 3张弹性网卡(eth0/eth1/eth2) 与 单网卡多辅助私网IP(eth0多IP)
# 3. 通过阿里云元数据服务（兼容 IMDSv2/IMDSv1）自动识别并补配未启用的辅助网卡/私网IP
# 4. 独立路由表 + 策略路由(ip rule) + 多实例 xl2tpd + 精准 SNAT，保证“连哪个IP出哪个IP”
# 5. 关闭所有网卡 rp_filter + 开启 arp_ignore/arp_announce + TCP MSS 钳制，杜绝连上没网/打不开网页
# 6. 原生 systemd 持久化（开机自动恢复 IP/路由/iptables/IPsec/多实例xl2tpd）+ 定时自检自愈
# 7. 默认保留纯 L2TP + L2TP/IPsec 双兼容，海外机默认 8.8.8.8 / 1.1.1.1 DNS
# ==============================================================================

# ===================== 用户可修改配置区 =====================
YOUR_IPSEC_PSK='1'
YOUR_USERNAME='1'
YOUR_PASSWORD='1'

# 海外机默认 DNS（如需国内机可改为 223.5.5.5 / 119.29.29.29）
VPN_DNS_SRV1='8.8.8.8'
VPN_DNS_SRV2='1.1.1.1'

# 是否放行纯 L2TP（不带 IPsec）：1=同时兼容纯L2TP与L2TP/IPsec；0=仅允许L2TP/IPsec
ALLOW_PLAIN_L2TP='1'


# 是否在末尾自动测试并打印每个 IP 的真实公网出口（1=开启）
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
IPT="iptables"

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
  printf '%s' "$1" | tr -d '\r\n' | grep -Eq "$ip_regex"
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
  VPN_IPSEC_PSK="${VPN_IPSEC_PSK:-$YOUR_IPSEC_PSK}"
  VPN_USER="${VPN_USER:-$YOUR_USERNAME}"
  VPN_PASSWORD="${VPN_PASSWORD:-$YOUR_PASSWORD}"

  if [ -z "$VPN_IPSEC_PSK" ] || [ -z "$VPN_USER" ] || [ -z "$VPN_PASSWORD" ]; then
    exiterr "请设置 YOUR_IPSEC_PSK / YOUR_USERNAME / YOUR_PASSWORD。"
  fi
  if printf '%s' "$VPN_IPSEC_PSK $VPN_USER $VPN_PASSWORD" | LC_ALL=C grep -q '[^ -~]\+'; then
    exiterr "账号、密码或 PSK 不能包含非 ASCII 字符。"
  fi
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
}

# ==============================================================================
# 2. SELinux 与防火墙清理（不中断现有 SSH）
# ==============================================================================
configure_selinux() {
  if command -v getenforce >/dev/null 2>&1; then
    local se_mode
    se_mode=$(getenforce 2>/dev/null || true)
    if [ "$se_mode" = "Enforcing" ]; then
      bigecho "检测到 SELinux 为 Enforcing，切换为 Permissive 以防止拦截多实例 xl2tpd/IPsec..."
      setenforce 0 2>/dev/null || true
    fi
  fi
  if [ -f /etc/selinux/config ] && grep -Eq '^SELINUX=enforcing' /etc/selinux/config; then
    conf_bk /etc/selinux/config
    sed -i 's/^SELINUX=enforcing/SELINUX=permissive/' /etc/selinux/config
  fi
}

disable_conflicting_firewalls() {
  bigecho "停用可能冲突的 firewalld / 旧版 iptables 服务（保持现有 SSH 不断开）..."
  if systemctl list-unit-files 2>/dev/null | grep -q '^firewalld\.service'; then
    systemctl stop firewalld >/dev/null 2>&1 || true
    systemctl disable firewalld >/dev/null 2>&1 || true
    systemctl mask firewalld >/dev/null 2>&1 || true
  fi
  if systemctl list-unit-files 2>/dev/null | grep -q '^iptables\.service'; then
    systemctl disable iptables >/dev/null 2>&1 || true
  fi
  if systemctl list-unit-files 2>/dev/null | grep -q '^ip6tables\.service'; then
    systemctl disable ip6tables >/dev/null 2>&1 || true
  fi
  if command -v ufw >/dev/null 2>&1; then
    ufw disable >/dev/null 2>&1 || true
    systemctl stop ufw >/dev/null 2>&1 || true
    systemctl disable ufw >/dev/null 2>&1 || true
  fi
}

# ==============================================================================
# 3. 修复 CentOS 7 EOL YUM 归档源 + EPEL 归档源并安装依赖
# ==============================================================================
# 公钥随脚本提供，核对完整文件摘要后再导入。此处没有联网取公钥的步骤。
install_vpn_signing_keys() (
  umask 077
  key_dir=/etc/pki/rpm-gpg
  mkdir -p "$key_dir" || exit 1
  stage=$(mktemp -d "$key_dir/.multiip.XXXXXXXX") || exit 1
  trap 'rm -f -- "$stage/centos.asc" "$stage/epel.asc"; rmdir -- "$stage"' EXIT
  cat > "$stage/centos.asc" <<'PUBLIC_CENTOS_7_END' || exit 1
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
  printf '%s  %s\n' '8b48b04b336bd725b9e611c441c65456a4168083c4febc28e88828d8ec14827f' "$stage/centos.asc" | sha256sum --check --status || exit 1
  cat > "$stage/epel.asc" <<'PUBLIC_EPEL_7_END' || exit 1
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
  printf '%s  %s\n' '028b9accc59bab1d21f2f3f544df5469910581e728a64fd8c411a725a82300c2' "$stage/epel.asc" | sha256sum --check --status || exit 1
  rpm --import "$stage/centos.asc" "$stage/epel.asc" || exit 1
  chmod 0644 "$stage/centos.asc" "$stage/epel.asc" || exit 1
  mv -fT -- "$stage/centos.asc" "$key_dir/RPM-GPG-KEY-vpn-CentOS-7" || exit 1
  mv -fT -- "$stage/epel.asc" "$key_dir/RPM-GPG-KEY-vpn-EPEL-7" || exit 1
)

probe_url() {
  local xml
  xml=$(curl -q --proto '=https' --proto-redir '=https' -4 -fsSL \
    --connect-timeout 5 --max-time 12 --max-filesize 1048576 "$1" 2>/dev/null) || return 1
  [[ "$xml" == *"<repomd"* ]]
}

# 只从本次核验的四个仓库安装，沿用原来的依赖包列表。
vpn_signed_yum() {
  yum --noplugins --disablerepo='*' --enablerepo=base,updates,extras,epel \
    --setopt=gpgcheck=1 --setopt=localpkg_gpgcheck=1 "$@"
}

# 在同一 baseurl 中列出可用的 HTTPS 归档源，优先使用阿里云内网。
repo_urls() {
  local path="$1" url gap=""
  shift
  for url in "$@"; do
    printf '%s%s/%s/' "$gap" "$url" "$path"
    gap=$'\n        '
  done
}

fix_centos7_repos() {
  bigecho "检测并配置 CentOS 7 Vault 与 EPEL 归档源..."
  local arch
  arch=$(uname -m)
  local -a base_mirrors=() epel_mirrors=()

  # 优先阿里云内网源（免公网流量、最快），其次阿里云公网源，最后官方归档源
  local cand
  for cand in \
    "https://mirrors.cloud.aliyuncs.com/centos-vault/7.9.2009" \
    "https://mirrors.aliyun.com/centos-vault/7.9.2009" \
    "https://vault.centos.org/7.9.2009"; do
    if probe_url "$cand/os/$arch/repodata/repomd.xml" &&
       probe_url "$cand/updates/$arch/repodata/repomd.xml" &&
       probe_url "$cand/extras/$arch/repodata/repomd.xml"; then
      base_mirrors+=("$cand")
    fi
  done

  for cand in \
    "https://mirrors.cloud.aliyuncs.com/epel-archive/7" \
    "https://mirrors.aliyun.com/epel-archive/7" \
    "https://archives.fedoraproject.org/pub/archive/epel/7"; do
    if probe_url "${cand}/${arch}/repodata/repomd.xml"; then
      epel_mirrors+=("$cand")
    fi
  done

  if [[ -n "${base_mirrors[0]:-}" && -n "${epel_mirrors[0]:-}" ]]; then
    echo "使用 CentOS 7 基础归档源: ${base_mirrors[*]}"
    echo "使用 EPEL 7 归档源:      ${epel_mirrors[*]}"
    install_vpn_signing_keys || exiterr "公钥摘要核验、导入或保存失败，已终止安装。"
    local backup_dir="/etc/yum.repos.d/backup-$SYS_DT" file
    mkdir -p "$backup_dir" || exiterr "无法创建软件源备份目录"
    for file in /etc/yum.repos.d/*.repo; do
      [[ -e "$file" || -L "$file" ]] || continue
      mv -f -- "$file" "$backup_dir/" || exiterr "原软件源备份失败"
    done

    cat > /etc/yum.repos.d/CentOS-Base.repo <<EOF || exiterr "写入 CentOS 仓库失败"
[base]
name=CentOS-7.9.2009 - Base (Vault)
baseurl=$(repo_urls 'os/$basearch' "${base_mirrors[@]}")
failovermethod=priority
sslverify=1
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-vpn-CentOS-7
enabled=1

[updates]
name=CentOS-7.9.2009 - Updates (Vault)
baseurl=$(repo_urls 'updates/$basearch' "${base_mirrors[@]}")
failovermethod=priority
sslverify=1
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-vpn-CentOS-7
enabled=1

[extras]
name=CentOS-7.9.2009 - Extras (Vault)
baseurl=$(repo_urls 'extras/$basearch' "${base_mirrors[@]}")
failovermethod=priority
sslverify=1
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-vpn-CentOS-7
enabled=1
EOF

    cat > /etc/yum.repos.d/epel.repo <<EOF || exiterr "写入 EPEL 仓库失败"
[epel]
name=Extra Packages for Enterprise Linux 7 - \$basearch (Archive)
baseurl=$(repo_urls '$basearch' "${epel_mirrors[@]}")
failovermethod=priority
sslverify=1
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-vpn-EPEL-7
enabled=1
EOF

    vpn_signed_yum clean all >/dev/null 2>&1 || true
    vpn_signed_yum makecache fast >/dev/null 2>&1 || vpn_signed_yum makecache >/dev/null 2>&1 || exiterr "yum makecache 失败，请检查服务器网络与 DNS。"
  else
    exiterr "没有可用的 CentOS 或 EPEL HTTPS 归档源，未回退到未核验的软件源。请检查网络、DNS、系统时间和 CA 证书。"
  fi
}

install_packages() {
  bigecho "安装 VPN 与网络依赖包（ca-certificates、libreswan、xl2tpd、ppp、iptables、iproute 等）..."
  vpn_signed_yum install -y \
    ca-certificates curl wget iproute net-tools bind-utils iptables openssl gawk \
    ppp xl2tpd libreswan || exiterr "yum 安装核心软件失败，请检查 yum 源配置。"

  if iptables -w -L -n >/dev/null 2>&1; then
    IPT="iptables -w"
  else
    IPT="iptables"
  fi
}


# ==============================================================================
# 4. 阿里云元数据探测 + 本地网卡映射 + 3-IP 自动发现与补配
# ==============================================================================
init_aliyun_metadata() {
  META_TOKEN=$(curl -4 -s --connect-timeout 2 --max-time 3 \
    -X PUT "http://100.100.100.200/latest/api/token" \
    -H "X-aliyun-ecs-metadata-token-ttl-seconds: 21600" 2>/dev/null || true)

  if [ -n "$META_TOKEN" ]; then
    if curl -4 -fsS --connect-timeout 2 --max-time 3 \
      -H "X-aliyun-ecs-metadata-token: $META_TOKEN" \
      "http://100.100.100.200/latest/meta-data/instance-id" >/dev/null 2>&1; then
      META_AVAILABLE=1
      echo "阿里云元数据服务可用（IMDSv2 Token 模式）"
      return 0
    fi
  fi

  META_TOKEN=""
  if curl -4 -fsS --connect-timeout 2 --max-time 3 \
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
  if [ "$META_AVAILABLE" != "1" ]; then
    return 1
  fi
  if [ -n "$META_TOKEN" ]; then
    curl -4 -fsS --connect-timeout 2 --max-time 5 \
      -H "X-aliyun-ecs-metadata-token: $META_TOKEN" \
      "http://100.100.100.200/latest/meta-data/${path}" 2>/dev/null
  else
    curl -4 -fsS --connect-timeout 2 --max-time 5 \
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
  [ -d "/sys/class/net/$dev" ] || return 1
  # 排除无硬件 MAC 的纯虚拟设备
  [ -f "/sys/class/net/$dev/address" ] || return 1
  return 0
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
  for existing in "${ARR_PRIV_IP[@]}"; do
    [ "$existing" = "$check" ] && return 0
  done
  return 1
}

add_ip_entry() {
  local iface="$1"
  local priv_ip="$2"
  local prefix="$3"
  local netmask="$4"
  local gw="$5"
  local pub_ip="$6"
  local is_prim_iface="$7"
  local is_prim_ip="$8"

  check_ip "$priv_ip" || return 0
  ip_already_added "$priv_ip" && return 0

  if [ -z "$netmask" ] && [ -n "$prefix" ]; then
    netmask=$(cidr2mask "$prefix")
  elif [ -n "$netmask" ] && [ -z "$prefix" ]; then
    prefix=$(mask2cidr "$netmask")
  fi
  [ -z "$prefix" ] && prefix="24"
  [ -z "$netmask" ] && netmask=$(cidr2mask "$prefix")

  local net_addr subnet
  net_addr=$(calc_network "$priv_ip" "$netmask")
  subnet="${net_addr}/${prefix}"

  if ! check_ip "$gw"; then
    # 尝试从该接口路由或默认网关获取
    gw=$(ip -4 route show dev "$iface" 2>/dev/null | awk '/default/{print $3; exit}')
    if ! check_ip "$gw" && check_ip "$DEF_GW"; then
      # 若与主网卡同网段则复用主网关
      local gw_net
      gw_net=$(calc_network "$DEF_GW" "$netmask")
      [ "$gw_net" = "$net_addr" ] && gw="$DEF_GW"
    fi
  fi
  if ! check_ip "$gw"; then
    exiterr "无法确定网卡 $iface ($priv_ip/$prefix) 的网关地址，请检查网卡或阿里云元数据配置。"
  fi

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

  # 读取实例顶层主 EIP/公网 IP 作为备选
  local top_eip top_pub
  top_eip=$(meta_get "eipv4" | tr -d ' \r\n' || true)
  top_pub=$(meta_get "public-ipv4" | tr -d ' \r\n' || true)

  # 先按网卡排序：确保默认路由主网卡（通常是 eth0）排第一位，其余网卡按名称排序
  local iface_mac_pairs=()
  local raw_mac mac dev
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

  local sorted_pairs
  sorted_pairs=$(printf '%s\n' "${iface_mac_pairs[@]}" | sort -V)

  local pair prio
  while IFS= read -r pair; do
    [ -z "$pair" ] && continue
    prio=$(printf '%s' "$pair" | cut -d: -f1)
    dev=$(printf '%s' "$pair" | cut -d: -f2)
    mac=$(printf '%s' "$pair" | cut -d: -f3-)

    local prim_ip netmask prefix gw raw_privs
    prim_ip=$(meta_get "network/interfaces/macs/${mac}/primary-ip-address" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1 || true)
    netmask=$(meta_get "network/interfaces/macs/${mac}/netmask" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1 || true)
    gw=$(meta_get "network/interfaces/macs/${mac}/gateway" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1 || true)
    raw_privs=$(meta_get "network/interfaces/macs/${mac}/private-ipv4s" || true)

    # 兼容 JSON 数组 ["172.16.0.1","172.16.0.2"] 或换行文本
    local priv_list=""
    if [ -n "$prim_ip" ]; then
      priv_list="$prim_ip"
    fi
    if [ -n "$raw_privs" ]; then
      local extracted
      extracted=$(printf '%s\n' "$raw_privs" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' || true)
      if [ -n "$extracted" ]; then
        priv_list=$(printf '%s\n%s\n' "$priv_list" "$extracted")
      fi
    fi

    # 解析该网卡的 EIP -> 私网IP 映射关系（如果元数据提供）
    local assoc_map=""
    local raw_eips eip_item mapped_priv
    raw_eips=$(meta_get "network/interfaces/macs/${mac}/ipv4-associations/" 2>/dev/null | tr -d '\r' || true)
    if [ -n "$raw_eips" ]; then
      while IFS= read -r eip_item; do
        eip_item=$(printf '%s' "$eip_item" | tr -d ' \r\n/')
        check_ip "$eip_item" || continue
        mapped_priv=$(meta_get "network/interfaces/macs/${mac}/ipv4-associations/${eip_item}" 2>/dev/null | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1 || true)
        if check_ip "$mapped_priv"; then
          assoc_map="${assoc_map}${mapped_priv}=${eip_item}"$'\n'
        fi
      done <<< "$raw_eips"
    fi

    prefix=""
    if check_ip "$netmask"; then
      prefix=$(mask2cidr "$netmask" || true)
    fi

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
  # 兜底：从系统当前已配置的网卡和 IP 中读取（主网卡优先）
  local devs=()
  local path dev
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
      if ! is_private_ip "$pip"; then
        pub_guess="$pip"
      fi
      add_ip_entry "$dev" "$pip" "$prefix" "$netmask" "" "$pub_guess" "$is_prim_iface" "$first_on_dev"
      first_on_dev=0
    done < <(ip -4 -o addr show dev "$dev" scope global 2>/dev/null)
  done
}

discover_all_ips() {
  bigecho "扫描网卡与 IP 拓扑（兼容 3网卡 与 单网卡多私网IP）..."
  DEF_IFACE=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
  DEF_GW=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1); exit}}')
  if [ -z "$DEF_IFACE" ]; then
    exiterr "未能检测到默认出口网卡，请先确认主机网络正常。"
  fi
  echo "主默认出口网卡: $DEF_IFACE（网关: ${DEF_GW:-unknown}）"

  init_aliyun_metadata
  if [ "$META_AVAILABLE" = "1" ]; then
    discover_ips_from_metadata || true
  fi

  # 补充任何系统已配但元数据未列出的全局 IP（防遗漏）
  discover_ips_from_system

  if [ "$IP_COUNT" -lt 1 ]; then
    exiterr "未能发现任何可用 IPv4 地址！"
  fi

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
  bigecho "分配每个 IP 独立的 VPN 内网地址池（自动检测避免与 VPC 网段冲突）..."

  # 检查所有物理 IP 是否落在 192.168.x.x 或 10.168.x.x
  local use_prefix="192.168"
  local has_192=0 has_10_168=0
  local i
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
    # IP1: .18/.19, IP2: .28/.29, IP3: .38/.39 ...（支持最多 20 个 IP）
    l2tp_third=$((idx * 10 + 8))
    xauth_third=$((idx * 10 + 9))
    if [ "$xauth_third" -gt 250 ]; then
      exiterr "检测到的 IP 数量过多（$IP_COUNT），超出内置自动子网分配范围。"
    fi
    ARR_L2TP_NET+=("${use_prefix}.${l2tp_third}.0/24")
    ARR_L2TP_LOCAL+=("${use_prefix}.${l2tp_third}.1")
    ARR_L2TP_POOL+=("${use_prefix}.${l2tp_third}.2-${use_prefix}.${l2tp_third}.250")
    ARR_XAUTH_NET+=("${use_prefix}.${xauth_third}.0/24")
    ARR_XAUTH_POOL+=("${use_prefix}.${xauth_third}.2-${use_prefix}.${xauth_third}.250")
    # 使用 2101+ 独立路由表编号，避免与 /etc/iproute2/rt_tables 或阿里云 ecs-util-ipv4 冲突
    ARR_RT_TABLE+=("$((2100 + idx))")
  done
}

# ==============================================================================
# 6. 写入辅助网卡安全持久化（绝不破坏主网卡 ifcfg-eth0）
# ==============================================================================
persist_secondary_ifcfg() {
  local script_dir="/etc/sysconfig/network-scripts"
  [ -d "$script_dir" ] || return 0

  # 仅对“非主网卡”且尚无 ifcfg 文件的网卡创建静态配置（DEFROUTE=no, PEERDNS=no, NM_CONTROLLED=no）
  local i dev cfg_file
  for ((i=0; i<IP_COUNT; i++)); do
    [ "${ARR_IS_PRIM_IFACE[$i]}" = "1" ] && continue
    [ "${ARR_IS_PRIM_IP[$i]}" = "1" ] || continue
    dev="${ARR_IFACE[$i]}"
    cfg_file="${script_dir}/ifcfg-${dev}"
    if [ ! -f "$cfg_file" ]; then
      echo "为辅助网卡 $dev 创建静态持久化配置 $cfg_file（DEFROUTE=no, PEERDNS=no）..."
      cat > "$cfg_file" <<EOF
# Created by DBAL-CentOS7-3IP VPN script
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
# 7. 写入 Sysctl（彻底关闭所有网卡 rp_filter + 开启多网卡 ARP 隔离 + 转发）
# ==============================================================================
write_sysctl_config() {
  bigecho "写入内核网络参数 /etc/sysctl.d/99-vpn-multiip.conf..."
  mkdir -p /etc/sysctl.d
  cat > /etc/sysctl.d/99-vpn-multiip.conf <<EOF
# Managed by DBAL-CentOS7-3IP VPN script
kernel.msgmnb = 65536
kernel.msgmax = 65536

net.ipv4.ip_forward = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# 多网卡/多IP 核心防丢包：必须同时关闭 all、default 和全部物理网卡的 rp_filter
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.default.rp_filter = 0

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

  # 为每张物理网卡显式写入参数（去重）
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
net.ipv4.conf.${dev}.rp_filter = 0
net.ipv4.conf.${dev}.arp_ignore = 1
net.ipv4.conf.${dev}.arp_announce = 2
EOF
  done

  if modprobe -q tcp_bbr 2>/dev/null && [ -f /proc/sys/net/ipv4/tcp_congestion_control ]; then
    cat >> /etc/sysctl.d/99-vpn-multiip.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
  fi

  sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-vpn-multiip.conf >/dev/null 2>&1 || true
}

# ==============================================================================
# 8. 生成拓扑清单与核心网络恢复脚本（IP补配 + 策略路由 + iptables）
# ==============================================================================
write_topology_and_env() {
  mkdir -p "$TOPO_DIR"
  cat > "$ENV_FILE" <<EOF
ALLOW_PLAIN_L2TP='${ALLOW_PLAIN_L2TP}'
VPN_DNS_SRV1='${VPN_DNS_SRV1}'
VPN_DNS_SRV2='${VPN_DNS_SRV2}'
EOF
  chmod 600 "$ENV_FILE"

  cat > "$TOPO_FILE" <<'EOF'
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
      "${ARR_RT_TABLE[$i]}" >> "$TOPO_FILE"
  done
}

write_apply_script() {
  bigecho "生成多IP网络、策略路由与防火墙应用脚本 $APPLY_SCRIPT..."
  cat > "$APPLY_SCRIPT" <<'APPLYSCRIPT'
#!/bin/bash
# 幂等应用多IP绑定、内核参数、策略路由与 iptables 规则
set -u
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

TOPO_FILE="/etc/vpn-multiip/topology.conf"
ENV_FILE="/etc/vpn-multiip/vpn.env"

[ -f "$TOPO_FILE" ] || { echo "Error: missing $TOPO_FILE" >&2; exit 1; }
ALLOW_PLAIN_L2TP='1'
# shellcheck disable=SC1090
[ -f "$ENV_FILE" ] && . "$ENV_FILE"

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

# 等待刚拉起的辅助弹性网卡链路就绪（最多 3 秒），避免写入路由时偶发 Network is down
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

# 3. 强制确保转发、rp_filter=0、arp_ignore/arp_announce 在所有已启用网卡上生效
[ -f /etc/sysctl.d/99-vpn-multiip.conf ] && sysctl -e -q -p /etc/sysctl.d/99-vpn-multiip.conf >/dev/null 2>&1 || true
echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || true
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do
  [ -w "$f" ] && echo 0 > "$f" 2>/dev/null || true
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

# 4. 重建独立路由表与策略路由（先按精确优先级清理，再写入，绝不重复）
clear_prio() {
  local p="$1"
  while ip rule del pref "$p" 2>/dev/null; do :; done
}

while IFS='|' read -r IDX IFACE PRIV_IP PREFIX NETMASK SUBNET GATEWAY PUB_IP L2TP_NET L2TP_LOCAL L2TP_POOL XAUTH_NET XAUTH_POOL RT_TABLE; do
  case "$IDX" in ''|'#'*) continue ;; esac

  # 写入独立路由表：先写直连子网路由，再写默认网关路由（附带 onlink 兜底）
  ip route replace "$SUBNET" dev "$IFACE" proto kernel scope link src "$PRIV_IP" table "$RT_TABLE" 2>/dev/null || \
    ip route replace "$SUBNET" dev "$IFACE" scope link src "$PRIV_IP" table "$RT_TABLE" 2>/dev/null || true
  ip route replace default via "$GATEWAY" dev "$IFACE" src "$PRIV_IP" table "$RT_TABLE" 2>/dev/null || \
    ip route replace default via "$GATEWAY" dev "$IFACE" onlink src "$PRIV_IP" table "$RT_TABLE"

  # 清理并写入该 IP 对应的策略路由规则：
  # - pref 9+IDX / 29+IDX: 发往 VPN 内网客户端的回包最高优先级查 main 表（确保找到 ppp+ 与 XFRM 路由）
  # - pref 100+IDX: 服务器本机以 PRIV_IP 为源的回包（SSH/IKE/L2TP握手）走对应网卡路由表
  # - pref 200+IDX / 220+IDX: 对应 VPN 网段出网流量走对应网卡路由表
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

# 确保访问阿里云元数据服务始终从主网卡路由表走
clear_prio 95
if [ -n "$PRIM_RT_TABLE" ]; then
  ip rule add to 100.100.100.200/32 lookup "$PRIM_RT_TABLE" pref 95 2>/dev/null || true
else
  ip rule add to 100.100.100.200/32 lookup main pref 95 2>/dev/null || true
fi

ip route flush cache 2>/dev/null || true

# 5. 使用独立自定义链应用 iptables（放在顶部，优先于 CentOS 默认 REJECT，且绝不破坏 SSH）
ensure_chain_top() {
  local table="$1" parent="$2" chain="$3"
  $IPT -t "$table" -N "$chain" 2>/dev/null || true
  $IPT -t "$table" -F "$chain"
  while $IPT -t "$table" -C "$parent" -j "$chain" 2>/dev/null; do
    $IPT -t "$table" -D "$parent" -j "$chain" 2>/dev/null || break
  done
  $IPT -t "$table" -I "$parent" 1 -j "$chain"
}

ensure_chain_top filter INPUT VPN_INPUT
ensure_chain_top filter FORWARD VPN_FORWARD
ensure_chain_top nat POSTROUTING VPN_POSTROUTING
ensure_chain_top mangle FORWARD VPN_MANGLE_FWD

# 5a. VPN_INPUT（放行 IKE/NAT-T/ESP/L2TP）
$IPT -t filter -A VPN_INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
$IPT -t filter -A VPN_INPUT -p udp -m multiport --dports 500,4500 -j ACCEPT
$IPT -t filter -A VPN_INPUT -p esp -j ACCEPT
if [ "$ALLOW_PLAIN_L2TP" = "1" ]; then
  $IPT -t filter -A VPN_INPUT -p udp --dport 1701 -j ACCEPT
else
  $IPT -t filter -A VPN_INPUT -p udp --dport 1701 -m policy --dir in --pol ipsec -j ACCEPT
  $IPT -t filter -A VPN_INPUT -p udp --dport 1701 -m policy --dir in --pol none -j DROP
fi

# 5b. VPN_FORWARD（放行全部物理网卡 <-> ppp+ 与 XAuth 网段转发）
$IPT -t filter -A VPN_FORWARD -m conntrack --ctstate INVALID -j DROP
$IPT -t filter -A VPN_FORWARD -i ppp+ -o ppp+ -j ACCEPT
for dev in $SEEN_IFACES; do
  $IPT -t filter -A VPN_FORWARD -i "$dev" -o ppp+ -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  $IPT -t filter -A VPN_FORWARD -i ppp+ -o "$dev" -j ACCEPT
done

# 5c. VPN_POSTROUTING（按各 VPN 网段精准 SNAT 到对应私网 IP，杜绝全走主 IP 出口）
while IFS='|' read -r IDX IFACE PRIV_IP PREFIX NETMASK SUBNET GATEWAY PUB_IP L2TP_NET L2TP_LOCAL L2TP_POOL XAUTH_NET XAUTH_POOL RT_TABLE; do
  case "$IDX" in ''|'#'*) continue ;; esac
  # XAuth 转发规则
  $IPT -t filter -A VPN_FORWARD -i "$IFACE" -d "$XAUTH_NET" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  $IPT -t filter -A VPN_FORWARD -s "$XAUTH_NET" -o "$IFACE" -j ACCEPT
  $IPT -t filter -A VPN_FORWARD -s "$XAUTH_NET" -o ppp+ -j ACCEPT
  $IPT -t filter -A VPN_FORWARD -i ppp+ -d "$XAUTH_NET" -j ACCEPT

  # L2TP 与 XAuth 分别 SNAT 到各自私网 IP
  $IPT -t nat -A VPN_POSTROUTING -s "$L2TP_NET" -o "$IFACE" -j SNAT --to-source "$PRIV_IP"
  $IPT -t nat -A VPN_POSTROUTING -s "$XAUTH_NET" -o "$IFACE" -m policy --dir out --pol none -j SNAT --to-source "$PRIV_IP"
done < "$TOPO_FILE"

# 5d. VPN_MANGLE_FWD（TCP MSS 自动钳制，解决能 ping 通但网页/HTTPS 打不开）
$IPT -t mangle -A VPN_MANGLE_FWD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
APPLYSCRIPT

  chmod +x "$APPLY_SCRIPT"
}

# ==============================================================================
# 9. 应用多IP网络并实测每个 IP 的真实公网出口（用于填充精准的 leftid）
# ==============================================================================
detect_public_egress_ip() {
  local priv_ip="$1"
  local detected=""
  local url
  for url in \
    "https://ipv4.icanhazip.com" \
    "https://api.ipify.org" \
    "https://checkip.amazonaws.com"; do
    detected=$(curl -q --proto '=https' -4 -fsS --connect-timeout 4 --max-time 7 --interface "$priv_ip" "$url" 2>/dev/null | tr -d ' \r\n' || true)
    if check_ip "$detected"; then
      printf '%s' "$detected"
      return 0
    fi
  done
  return 1
}

activate_network_and_resolve_eips() {
  bigecho "立即启用多IP绑定、策略路由与防火墙，并实测每个 IP 的公网出口..."
  "$APPLY_SCRIPT" || exiterr "网络与策略路由应用失败！"

  local i real_pub
  for ((i=0; i<IP_COUNT; i++)); do
    real_pub=$(detect_public_egress_ip "${ARR_PRIV_IP[$i]}" || true)
    if check_ip "$real_pub"; then
      ARR_PUB_IP[$i]="$real_pub"
      echo "  [IP $((i+1))] ${ARR_IFACE[$i]} (${ARR_PRIV_IP[$i]}) -> 出口公网 IP 实测正常: ${real_pub}"
    elif check_ip "${ARR_PUB_IP[$i]}"; then
      warn "  [IP $((i+1))] ${ARR_IFACE[$i]} (${ARR_PRIV_IP[$i]}) 实测公网出口超时，回退使用元数据 EIP: ${ARR_PUB_IP[$i]}"
    else
      ARR_PUB_IP[$i]="${ARR_PRIV_IP[$i]}"
      warn "  [IP $((i+1))] ${ARR_IFACE[$i]} (${ARR_PRIV_IP[$i]}) 未检测到公网 EIP（请检查阿里云控制台 EIP 绑定与安全组），暂用私网 IP 作为 leftid。"
    fi
  done

  # 回写包含实测公网 IP 的最终拓扑文件
  write_topology_and_env
}

# ==============================================================================
# 10. 生成 Libreswan（多IP IPsec）、多实例 xl2tpd、PPP 配置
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
    # Libreswan 3.x 需要 protostack=netkey 且不支持 ikev1-policy；4.3+ 需要 ikev1-policy=accept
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
  ike=aes256-sha2;modp2048,aes256-sha2;modp3072,aes256-sha2;modp4096,aes128-sha2;modp2048,aes128-sha2;modp3072,aes256-sha1;modp2048,aes128-sha1;modp2048,aes256-sha1;modp1024,aes128-sha1;modp1024
  phase2alg=aes_gcm-null,aes128-sha1,aes256-sha1,aes256-sha2_512,aes128-sha2,aes256-sha2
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

  # 语法预检：若当前 Libreswan 不支持 modp1024（DH2），自动剔除后复检
  if ! ipsec addconn --checkconfig >/dev/null 2>&1; then
    warn "ipsec.conf 首次校验未通过，尝试移除 modp1024 后重试..."
    sed -i 's/,aes256-sha1;modp1024,aes128-sha1;modp1024//' /etc/ipsec.conf
    if ! ipsec addconn --checkconfig; then
      exiterr "/etc/ipsec.conf 校验失败，请检查上方输出！"
    fi
  fi

  # 写入 PSK
  conf_bk /etc/ipsec.secrets
  cat > /etc/ipsec.secrets <<EOF
%any  %any  : PSK "${VPN_IPSEC_PSK}"
EOF
  chmod 600 /etc/ipsec.secrets

  # 写入 XAuth 密码文件（覆盖所有 xauth-psk-1..N）
  mkdir -p /etc/ipsec.d
  conf_bk /etc/ipsec.d/passwd
  local enc_pw
  enc_pw=$(openssl passwd -1 "$VPN_PASSWORD")
  : > /etc/ipsec.d/passwd
  local idx
  for ((i=0; i<IP_COUNT; i++)); do
    idx=$((i + 1))
    echo "${VPN_USER}:${enc_pw}:xauth-psk-${idx}" >> /etc/ipsec.d/passwd
  done
  chmod 600 /etc/ipsec.d/passwd

  # 初始化 NSS 数据库（若尚未初始化）
  if [ ! -f /etc/ipsec.d/cert9.db ] && [ ! -f /etc/ipsec.d/cert8.db ]; then
    ipsec initnss >/dev/null 2>&1 || true
  fi
}

create_xl2tpd_and_ppp_config() {
  bigecho "生成 PPP 与多实例 xl2tpd 配置（每个 IP 独立绑定 listen-addr:1701）..."

  # 1. 停用默认单实例 xl2tpd（避免占住 0.0.0.0:1701 与多实例冲突）
  systemctl stop xl2tpd >/dev/null 2>&1 || true
  systemctl disable xl2tpd >/dev/null 2>&1 || true
  systemctl mask xl2tpd >/dev/null 2>&1 || true

  # 2. PPP 配置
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

  conf_bk /etc/ppp/chap-secrets
  cat > /etc/ppp/chap-secrets <<EOF
"${VPN_USER}" l2tpd "${VPN_PASSWORD}" *
EOF
  chmod 600 /etc/ppp/chap-secrets

  # 3. 为每个 IP 生成独立 xl2tpd 配置文件
  mkdir -p /etc/xl2tpd /var/run/xl2tpd
  rm -f /etc/xl2tpd/xl2tpd-*.conf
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

  # 4. 确保 /var/run/xl2tpd 重启后自动创建（不放 RuntimeDirectory 防止 CentOS 7 systemd 219 互相删除目录）
  cat > /etc/tmpfiles.d/xl2tpd-multi.conf <<'EOF'
d /var/run/xl2tpd 0755 root root -
EOF
  systemd-tmpfiles --create /etc/tmpfiles.d/xl2tpd-multi.conf >/dev/null 2>&1 || true

  # 5. 创建多实例 xl2tpd systemd 模板服务（绕开 CentOS 7 原版 ExecStartPre modprobe l2tp_ppp 失败坑）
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

  # 1. 开机网络/路由/iptables 恢复服务（严格在 ipsec 与 xl2tpd-multi@ 之前执行）
  cat > /etc/systemd/system/vpn-multiip-net.service <<EOF
[Unit]
Description=Alibaba Cloud Multi-IP VPN Network, Policy Routing & IPTables
After=network.target network-online.target
Wants=network-online.target
Before=ipsec.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${APPLY_SCRIPT}

[Install]
WantedBy=multi-user.target
EOF

  # 2. ipsec.service 顺序覆盖：确保在所有辅助 IP 与策略路由就绪后再启动 pluto
  mkdir -p /etc/systemd/system/ipsec.service.d
  cat > /etc/systemd/system/ipsec.service.d/10-multiip.conf <<'EOF'
[Unit]
After=network.target network-online.target vpn-multiip-net.service
Wants=network-online.target vpn-multiip-net.service
EOF

  # 3. 定时自检自愈脚本（防止 dhclient 续约或其他脚本冲掉辅助 IP / SNAT / 策略路由）
  cat > "$CHECK_SCRIPT" <<'CHECKSCRIPT'
#!/bin/bash
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
TOPO_FILE="/etc/vpn-multiip/topology.conf"
APPLY_SCRIPT="/usr/local/sbin/vpn-multiip-apply.sh"
[ -f "$TOPO_FILE" ] || exit 0

if iptables -w -L -n >/dev/null 2>&1; then
  IPT="iptables -w"
else
  IPT="iptables"
fi

need_fix=0
[ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ] || need_fix=1
[ "$(cat /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null)" = "0" ] || need_fix=1

# 检查自定义链是否挂载
$IPT -t nat -C POSTROUTING -j VPN_POSTROUTING 2>/dev/null || need_fix=1
$IPT -t filter -C FORWARD -j VPN_FORWARD 2>/dev/null || need_fix=1
$IPT -t filter -C INPUT -j VPN_INPUT 2>/dev/null || need_fix=1
$IPT -t mangle -C FORWARD -j VPN_MANGLE_FWD 2>/dev/null || need_fix=1

# 检查每个私网 IP、策略路由和 SNAT 规则是否存在
while IFS='|' read -r IDX IFACE PRIV_IP PREFIX NETMASK SUBNET GATEWAY PUB_IP L2TP_NET L2TP_LOCAL L2TP_POOL XAUTH_NET XAUTH_POOL RT_TABLE; do
  case "$IDX" in ''|'#'*) continue ;; esac
  ip -4 addr show dev "$IFACE" 2>/dev/null | grep -Fq "inet ${PRIV_IP}/" || need_fix=1
  ip route show table "$RT_TABLE" 2>/dev/null | grep -q "^default " || need_fix=1
  ip rule show 2>/dev/null | grep -Eq "^$((100 + IDX)):[[:space:]]+from ${PRIV_IP}(/32)? " || need_fix=1
  $IPT -t nat -S VPN_POSTROUTING 2>/dev/null | grep -Eq -- "-s ${L2TP_NET} .*--to-source ${PRIV_IP}(\b|$)" || need_fix=1
done < "$TOPO_FILE"

if [ "$need_fix" = "1" ]; then
  logger -t vpn-multiip "Detected missing IP/routing/iptables rules, re-applying..."
  "$APPLY_SCRIPT"
  ipsec listen >/dev/null 2>&1 || true
fi
CHECKSCRIPT
  chmod +x "$CHECK_SCRIPT"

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

  # 4. dhclient 退出钩子：若 eth0 发生 DHCP BOUND/RENEW，自动自检并补回辅助 IP/路由
  mkdir -p /etc/dhcp/dhclient-exit-hooks.d
  cat > /etc/dhcp/dhclient-exit-hooks.d/99-vpn-multiip.sh <<EOF
#!/bin/sh
if [ -x "${CHECK_SCRIPT}" ]; then
  "${CHECK_SCRIPT}" >/dev/null 2>&1 &
fi
EOF
  chmod +x /etc/dhcp/dhclient-exit-hooks.d/99-vpn-multiip.sh

  # CentOS 7 部分 dhclient 版本读取单一文件 /etc/dhcp/dhclient-exit-hooks
  if [ ! -f /etc/dhcp/dhclient-exit-hooks ]; then
    cat > /etc/dhcp/dhclient-exit-hooks <<EOF
#!/bin/sh
if [ -x "${CHECK_SCRIPT}" ]; then
  "${CHECK_SCRIPT}" >/dev/null 2>&1 &
fi
EOF
    chmod +x /etc/dhcp/dhclient-exit-hooks
  elif ! grep -q "vpn-multiip-check" /etc/dhcp/dhclient-exit-hooks; then
    echo "[ -x \"${CHECK_SCRIPT}\" ] && \"${CHECK_SCRIPT}\" >/dev/null 2>&1 &" >> /etc/dhcp/dhclient-exit-hooks
  fi

  # 5. 状态自检工具 vpn-multiip-status.sh
  cat > "$STATUS_SCRIPT" <<'STATUSSCRIPT'
#!/bin/bash
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
TOPO_FILE="/etc/vpn-multiip/topology.conf"
echo "================ 阿里云多IP VPN 运行状态 ================"
echo "内核转发 ip_forward: $(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)"
echo "全局 rp_filter:      $(cat /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null)"
echo "ipsec 服务状态:      $(systemctl is-active ipsec 2>/dev/null)"
echo ""
echo "--- 多IP 列表与 xl2tpd 实例 ---"
printf '%-4s %-8s %-16s %-16s %-16s %-10s %-16s\n' "IDX" "IFACE" "PRIV_IP" "CONFIG_EIP" "L2TP_NET" "XL2TPD" "LIVE_EGRESS"
while IFS='|' read -r IDX IFACE PRIV_IP PREFIX NETMASK SUBNET GATEWAY PUB_IP L2TP_NET L2TP_LOCAL L2TP_POOL XAUTH_NET XAUTH_POOL RT_TABLE; do
  case "$IDX" in ''|'#'*) continue ;; esac
  st=$(systemctl is-active "xl2tpd-multi@${IDX}" 2>/dev/null || echo "inactive")
  live=""
  for url in "https://ipv4.icanhazip.com" "https://api.ipify.org" "https://checkip.amazonaws.com"; do
    live=$(curl -q --proto '=https' -4 -fsS --connect-timeout 3 --max-time 5 --interface "$PRIV_IP" "$url" 2>/dev/null | tr -d ' \r\n')
    [[ $live =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] && break
    live=""
  done
  [ -z "$live" ] && live="TIMEOUT"
  printf '%-4s %-8s %-16s %-16s %-16s %-10s %-16s\n' "$IDX" "$IFACE" "$PRIV_IP" "${PUB_IP:-N/A}" "$L2TP_NET" "$st" "$live"
done < "$TOPO_FILE"
echo ""
echo "--- UDP 500/4500/1701 监听端口 ---"
ss -ulpn 2>/dev/null | grep -E ':(500|4500|1701)\b' || netstat -ulpn 2>/dev/null | grep -E ':(500|4500|1701)\b'
echo ""
echo "--- 策略路由 (ip rule) ---"
ip rule show
echo ""
echo "--- NAT SNAT 规则 ---"
iptables -t nat -nvL VPN_POSTROUTING 2>/dev/null
echo ""
echo "--- 当前在线 PPP 连接 ---"
ip -4 -o addr show 2>/dev/null | grep ' ppp' || echo "(当前无在线 L2TP 客户端)"
echo "========================================================="
STATUSSCRIPT
  chmod +x "$STATUS_SCRIPT"

  # 6. 多IP 通用增删用户工具（同步更新 L2TP chap-secrets 与所有 XAuth 连接）
  cat > "$ADDUSER_SCRIPT" <<'ADDUSERSCRIPT'
#!/bin/bash
set -e
TOPO_FILE="/etc/vpn-multiip/topology.conf"
if [ $# -ne 2 ]; then
  echo "用法: $0 <用户名> <密码>"
  exit 1
fi
USER="$1"
PASS="$2"
case "$USER $PASS" in
  *[\\\"\']*)
    echo "Error: 用户名和密码不能包含引号或反斜杠" >&2
    exit 1
    ;;
esac

if [ -f /etc/ppp/chap-secrets ]; then
  awk -v u="\"${USER}\"" '$1 != u {print}' /etc/ppp/chap-secrets > /etc/ppp/chap-secrets.tmp
  mv -f /etc/ppp/chap-secrets.tmp /etc/ppp/chap-secrets
fi
echo "\"${USER}\" l2tpd \"${PASS}\" *" >> /etc/ppp/chap-secrets
chmod 600 /etc/ppp/chap-secrets

ENC=$(openssl passwd -1 "$PASS")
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
  chmod +x "$ADDUSER_SCRIPT"

  cat > "$DELUSER_SCRIPT" <<'DELUSERSCRIPT'
#!/bin/bash
set -e
if [ $# -ne 1 ]; then
  echo "用法: $0 <用户名>"
  exit 1
fi
USER="$1"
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
  chmod +x "$DELUSER_SCRIPT"

  # 加载 systemd 配置
  systemctl daemon-reload
}

# ==============================================================================
# 12. 启动全部服务并执行端到端自检
# ==============================================================================
start_and_verify_services() {
  bigecho "启动并设为开机自启：vpn-multiip-net、ipsec、xl2tpd-multi@1..${IP_COUNT}..."

  # 清理可能残留的多余旧实例
  local old_svc
  for old_svc in $(systemctl list-units --type=service --all --no-legend 'xl2tpd-multi@*' 2>/dev/null | awk '{print $1}'); do
    systemctl stop "$old_svc" >/dev/null 2>&1 || true
    systemctl disable "$old_svc" >/dev/null 2>&1 || true
  done

  systemctl enable vpn-multiip-net.service >/dev/null 2>&1
  systemctl restart vpn-multiip-net.service || exiterr "vpn-multiip-net.service 启动失败！"

  systemctl enable ipsec.service >/dev/null 2>&1
  systemctl restart ipsec.service || exiterr "ipsec.service 启动失败！请查看 journalctl -u ipsec -n 50"

  local i idx
  for ((i=0; i<IP_COUNT; i++)); do
    idx=$((i + 1))
    systemctl enable "xl2tpd-multi@${idx}.service" >/dev/null 2>&1
    systemctl restart "xl2tpd-multi@${idx}.service" || exiterr "xl2tpd-multi@${idx}.service 启动失败！请查看 journalctl -u xl2tpd-multi@${idx} -n 50"
  done

  systemctl enable --now vpn-multiip-check.timer >/dev/null 2>&1 || {
    systemctl enable vpn-multiip-check.timer >/dev/null 2>&1 || true
    systemctl start vpn-multiip-check.timer >/dev/null 2>&1 || true
  }

  # 等待服务完全监听
  sleep 2
}

show_summary() {
  echo ""
  echo "========================================================================"
  echo " 阿里云 CentOS 7 多IP VPN 安装完成！（无需强制重启，已立即生效）"
  echo "========================================================================"
  echo " IPsec PSK : ${VPN_IPSEC_PSK}"
  echo " 用户名    : ${VPN_USER}"
  echo " 密码      : ${VPN_PASSWORD}"
  echo " 推送 DNS  : ${VPN_DNS_SRV1}${VPN_DNS_SRV2:+ / $VPN_DNS_SRV2}"
  echo " 协议模式  : $([ "$ALLOW_PLAIN_L2TP" = "1" ] && echo "L2TP/IPsec + 纯 L2TP + XAuth（全兼容）" || echo "仅 L2TP/IPsec + XAuth")"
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
  echo " 1. 阿里云安全组必须对【所有网卡所属安全组】放行入方向：UDP 500、4500、1701（建议同时放行 ESP 协议号 50）"
  echo " 2. 每个公网连接 IP 对应独立出口：连 IP1 走 IP1 出口，连 IP2 走 IP2 出口，连 IP3 走 IP3 出口"
  echo " 3. 随时检查状态/实测3个出口:   vpn-multiip-status.sh"
  echo " 4. 新增/删除多IP通用用户:      vpn-add-user.sh <用户> <密码>  |  vpn-del-user.sh <用户>"
  echo " 5. 开机持久化已由 systemd 接管，测试拨号正常后可按需 reboot 验证重启自启。"
  echo "========================================================================"
}

main() {
  check_root
  check_vz
  check_os
  check_creds
  configure_selinux
  disable_conflicting_firewalls
  fix_centos7_repos
  install_packages
  discover_all_ips
  allocate_vpn_subnets
  persist_secondary_ifcfg
  write_sysctl_config
  write_topology_and_env
  write_apply_script
  activate_network_and_resolve_eips
  create_ipsec_config
  create_xl2tpd_and_ppp_config
  setup_persistence_and_helpers
  start_and_verify_services
  show_summary
}

main "$@"
