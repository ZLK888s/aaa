#!/bin/bash
# ==============================================================================
# 阿里云 CentOS 7 多IP（3-IP）Docker OpenVPN 一键部署脚本
# 基于 DE13openvpn.sh（my-openvpn:v2-debian12）全面适配 CentOS 7 + 阿里云多IP架构
#
# 核心特性：
# 1. 自动修复 CentOS 7 EOL 归档源与 Docker CE 阿里云内网源（解决 get.docker.com EOL 失败）
# 2. 自动兼容 3网卡(eth0/eth1/eth2)、单网卡多IP、以及 2网卡3IP 混合架构
# 3. 兼容独立运行，也兼容与 DBAL-CentOS7-3IP.sh（L2TP/IPsec）同机共存互不冲突
# 4. 为每个 IP 启动独立容器 openvpn-1..N，固定容器内网 IP + 独立绑定 <PRIV_IP>:1194/tcp
# 5. 策略路由 + OVPN_POSTROUTING 置顶精准 SNAT（优先于 Docker 默认 MASQUERADE），确保连哪个IP出哪个IP
# 6. 自动导出带各公网 IP 的独立客户端 .ovpn 文件至 /root/ovpn-clients/
# 7. 保留原版 openvpn-watchdog 健康巡检（支持多容器），并增加规则自愈与开机顺序保障
# ==============================================================================

set -Eeuo pipefail

# ===================== 用户可修改配置区 =====================
OVPN_IMAGE='my-openvpn:v2-debian12'
OVPN_IMAGE_URL='https://ip2.ipip.sh/openvpn-v2-debian12.tar.gz'
OVPN_IMAGE_TAR='/root/openvpn-v2-debian12.tar.gz'
OVPN_PORT='1194'
OVPN_PROTO='tcp'

# 是否执行 DE13openvpn.sh 原版中的 https://ip2.ipip.sh/ip.sh（1=执行，0=跳过）
RUN_IPIP_INIT='1'
# ============================================================

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
SYS_DT=$(date +%F-%T | tr ':' '_')

TOPO_DIR="/etc/vpn-multiip"
L2TP_TOPO_FILE="${TOPO_DIR}/topology.conf"
OVPN_TOPO_FILE="${TOPO_DIR}/ovpn-topology.conf"
OVPN_ENV_FILE="${TOPO_DIR}/ovpn.env"
OVPN_APPLY_SCRIPT="/usr/local/sbin/ovpn-multiip-apply.sh"
OVPN_CHECK_SCRIPT="/usr/local/sbin/ovpn-multiip-check.sh"
OVPN_STATUS_SCRIPT="/usr/local/sbin/ovpn-multiip-status.sh"
OVPN_CLIENT_DIR="/root/ovpn-clients"
DOCKER_NET_NAME="ovpn-net"
DOCKER_BR_NAME="br-ovpn"

META_TOKEN=""
META_AVAILABLE=0
DEF_IFACE=""
DEF_GW=""
OVPN_BRIDGE_PREFIX=""
OVPN_BRIDGE_SUBNET=""
OVPN_BRIDGE_GW=""

IP_COUNT=0
ARR_IFACE=()
ARR_PRIV_IP=()
ARR_PREFIX=()
ARR_NETMASK=()
ARR_SUBNET=()
ARR_GW=()
ARR_PUB_IP=()
ARR_RT_TABLE=()
ARR_CTR_NAME=()
ARR_CTR_IP=()

bigecho() { echo ""; echo "## $1"; }
warn()    { echo "警告: $1" >&2; }
exiterr() { echo "Error: $1" >&2; exit 1; }

cleanup() {
  rm -f /root/ip.sh
}
trap cleanup EXIT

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

probe_url() {
  curl -4 -fsIL --connect-timeout 5 --max-time 10 "$1" >/dev/null 2>&1
}

# ==============================================================================
# 1. 系统检查与 CentOS 7 / Docker CE 源配置
# ==============================================================================
check_env() {
  if [ "${EUID}" -ne 0 ]; then
    exiterr "请使用 root 运行此脚本"
  fi
  if [ -f /proc/user_beancounters ]; then
    exiterr "不支持 OpenVZ 环境"
  fi
  if [ ! -f /etc/redhat-release ] && [ ! -f /etc/centos-release ]; then
    exiterr "本脚本专用于 CentOS 7 / RHEL 7 系统"
  fi
  if [ ! -c /dev/net/tun ]; then
    modprobe tun 2>/dev/null || true
    [ -c /dev/net/tun ] || exiterr "缺少 /dev/net/tun 设备，无法运行 OpenVPN"
  fi
  bigecho "系统检查通过: $(cat /etc/redhat-release 2>/dev/null || true) ($(uname -r))"
}

ensure_centos7_repos() {
  bigecho "[1/8] 检查并配置 CentOS 7 Vault / EPEL / Docker CE 源..."
  local arch
  arch=$(uname -m)

  # 若尚未配置有效 Vault 源则自动修复
  if ! grep -qsE 'centos-vault|mirrors\.cloud\.aliyuncs\.com' /etc/yum.repos.d/*.repo 2>/dev/null; then
    local base_mirror="" epel_mirror="" cand
    for cand in \
      "http://mirrors.cloud.aliyuncs.com/centos-vault/7.9.2009" \
      "https://mirrors.aliyun.com/centos-vault/7.9.2009" \
      "http://mirrors.aliyun.com/centos-vault/7.9.2009" \
      "https://vault.centos.org/7.9.2009"; do
      if probe_url "${cand}/os/${arch}/repodata/repomd.xml"; then
        base_mirror="$cand"
        break
      fi
    done
    for cand in \
      "http://mirrors.cloud.aliyuncs.com/epel-archive/7" \
      "https://mirrors.aliyun.com/epel-archive/7" \
      "http://mirrors.aliyun.com/epel-archive/7" \
      "https://archives.fedoraproject.org/pub/archive/epel/7"; do
      if probe_url "${cand}/${arch}/repodata/repomd.xml"; then
        epel_mirror="$cand"
        break
      fi
    done
    if [ -n "$base_mirror" ]; then
      mkdir -p "/etc/yum.repos.d/backup-ovpn-$SYS_DT"
      mv -f /etc/yum.repos.d/*.repo "/etc/yum.repos.d/backup-ovpn-$SYS_DT/" 2>/dev/null || true
      cat > /etc/yum.repos.d/CentOS-Base.repo <<EOF
[base]
name=CentOS-7.9.2009 - Base (Vault)
baseurl=${base_mirror}/os/\$basearch/
gpgcheck=0
enabled=1

[updates]
name=CentOS-7.9.2009 - Updates (Vault)
baseurl=${base_mirror}/updates/\$basearch/
gpgcheck=0
enabled=1

[extras]
name=CentOS-7.9.2009 - Extras (Vault)
baseurl=${base_mirror}/extras/\$basearch/
gpgcheck=0
enabled=1
EOF
    fi
    if [ -n "$epel_mirror" ]; then
      cat > /etc/yum.repos.d/epel.repo <<EOF
[epel]
name=Extra Packages for Enterprise Linux 7 - \$basearch (Archive)
baseurl=${epel_mirror}/\$basearch
gpgcheck=0
enabled=1
EOF
    fi
  fi

  # 配置 Docker CE 源（绕开 get.docker.com 对 CentOS 7 EOL 的拦截）
  if [ ! -f /etc/yum.repos.d/docker-ce.repo ]; then
    local docker_mirror="" cand
    for cand in \
      "http://mirrors.cloud.aliyuncs.com/docker-ce/linux/centos/7" \
      "https://mirrors.aliyun.com/docker-ce/linux/centos/7" \
      "http://mirrors.aliyun.com/docker-ce/linux/centos/7" \
      "https://download.docker.com/linux/centos/7"; do
      if probe_url "${cand}/${arch}/stable/repodata/repomd.xml"; then
        docker_mirror="$cand"
        break
      fi
    done
    [ -n "$docker_mirror" ] || exiterr "无法访问任何 CentOS 7 Docker CE 镜像源"
    cat > /etc/yum.repos.d/docker-ce.repo <<EOF
[docker-ce-stable]
name=Docker CE Stable - \$basearch
baseurl=${docker_mirror}/\$basearch/stable
enabled=1
gpgcheck=0
EOF
  fi

  yum install -y ca-certificates wget curl screen nload iproute iptables yum-utils device-mapper-persistent-data lvm2
}

run_ipip_init() {
  if [ "$RUN_IPIP_INIT" != "1" ]; then
    return 0
  fi
  if systemctl is-active --quiet shouhu 2>/dev/null; then
    echo "shouhu 服务已在运行，跳过重复执行 ip.sh"
    return 0
  fi
  bigecho "[2/8] 执行 IP 检测和进程守护 (https://ip2.ipip.sh/ip.sh)..."
  if wget -q -T 15 -O /root/ip.sh https://ip2.ipip.sh/ip.sh 2>/dev/null \
    || curl -kfsSL -m 15 -o /root/ip.sh https://ip2.ipip.sh/ip.sh 2>/dev/null; then
    chmod +x /root/ip.sh
    bash /root/ip.sh || warn "ip.sh 执行返回非零，继续部署..."
  else
    warn "下载 https://ip2.ipip.sh/ip.sh 失败，继续部署..."
  fi
}

install_and_start_docker() {
  bigecho "[3/8] 安装并启动 Docker..."
  if ! command -v docker >/dev/null 2>&1; then
    yum install -y docker-ce docker-ce-cli containerd.io
  else
    echo "Docker 已安装: $(docker --version)"
  fi

  # 停用可能与 Docker/多IP 冲突的 firewalld
  if systemctl is-active --quiet firewalld 2>/dev/null; then
    systemctl stop firewalld || true
    systemctl disable firewalld || true
    systemctl mask firewalld || true
  fi

  systemctl enable --now docker 2>/dev/null || systemctl start docker
  docker info >/dev/null 2>&1 || exiterr "Docker 服务启动失败"
}

load_openvpn_image() {
  bigecho "[4/8] 检查并加载 OpenVPN 镜像 ($OVPN_IMAGE)..."
  if docker image inspect "$OVPN_IMAGE" >/dev/null 2>&1; then
    echo "镜像 $OVPN_IMAGE 已存在，跳过下载与加载"
    return 0
  fi
  local attempt
  for attempt in 1 2 3; do
    if [ ! -s "$OVPN_IMAGE_TAR" ]; then
      echo "正在下载镜像包 $OVPN_IMAGE_URL (第 ${attempt} 次)..."
      curl -fsSL --retry 5 --retry-delay 3 --connect-timeout 20 --max-time 600 -o "$OVPN_IMAGE_TAR" "$OVPN_IMAGE_URL" \
        || wget --tries=5 -T 60 -q -O "$OVPN_IMAGE_TAR" "$OVPN_IMAGE_URL" \
        || true
    fi
    if [ -s "$OVPN_IMAGE_TAR" ] && docker load -i "$OVPN_IMAGE_TAR"; then
      break
    fi
    warn "镜像包下载或导入失败 (第 ${attempt} 次)，清理后重试..."
    rm -f "$OVPN_IMAGE_TAR"
    sleep 3
  done
  docker image inspect "$OVPN_IMAGE" >/dev/null 2>&1 || exiterr "加载后未找到镜像 $OVPN_IMAGE"
}

# ==============================================================================
# 2. 发现全部多IP拓扑（优先复用已建拓扑，也可独立自动探测阿里云元数据）
# ==============================================================================
init_aliyun_metadata() {
  META_TOKEN=$(curl -4 -s --connect-timeout 2 --max-time 3 \
    -X PUT "http://100.100.100.200/latest/api/token" \
    -H "X-aliyun-ecs-metadata-token-ttl-seconds: 21600" 2>/dev/null || true)
  if [ -n "$META_TOKEN" ] && curl -4 -fsS --connect-timeout 2 --max-time 3 \
    -H "X-aliyun-ecs-metadata-token: $META_TOKEN" \
    "http://100.100.100.200/latest/meta-data/instance-id" >/dev/null 2>&1; then
    META_AVAILABLE=1
    return 0
  fi
  META_TOKEN=""
  if curl -4 -fsS --connect-timeout 2 --max-time 3 \
    "http://100.100.100.200/latest/meta-data/instance-id" >/dev/null 2>&1; then
    META_AVAILABLE=1
    return 0
  fi
  META_AVAILABLE=0
}

meta_get() {
  local path="$1"
  [ "$META_AVAILABLE" = "1" ] || return 1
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
      return 1 ;;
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
  local check="$1" existing
  [ "${#ARR_PRIV_IP[@]}" -gt 0 ] || return 1
  for existing in "${ARR_PRIV_IP[@]}"; do
    [ "$existing" = "$check" ] && return 0
  done
  return 1
}

add_ip_entry() {
  local iface="$1" priv_ip="$2" prefix="$3" netmask="$4" gw="$5" pub_ip="$6" rt_table="$7"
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
    gw=$(ip -4 route show dev "$iface" 2>/dev/null | awk '/default/{print $3; exit}')
    if ! check_ip "$gw" && check_ip "$DEF_GW"; then
      local gw_net
      gw_net=$(calc_network "$DEF_GW" "$netmask")
      [ "$gw_net" = "$net_addr" ] && gw="$DEF_GW"
    fi
  fi
  check_ip "$gw" || exiterr "无法确定网卡 $iface ($priv_ip) 的网关"

  local idx=$((IP_COUNT + 1))
  [ -z "$rt_table" ] && rt_table=$((2100 + idx))

  ARR_IFACE+=("$iface")
  ARR_PRIV_IP+=("$priv_ip")
  ARR_PREFIX+=("$prefix")
  ARR_NETMASK+=("$netmask")
  ARR_SUBNET+=("$subnet")
  ARR_GW+=("$gw")
  ARR_PUB_IP+=("$pub_ip")
  ARR_RT_TABLE+=("$rt_table")
  ARR_CTR_NAME+=("openvpn-${idx}")
  IP_COUNT=$((IP_COUNT + 1))
}

discover_ips() {
  bigecho "[5/8] 识别多IP拓扑并分配独立 Docker 容器网段..."
  DEF_IFACE=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
  DEF_GW=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="via"){print $(i+1); exit}}')
  [ -n "$DEF_IFACE" ] || exiterr "无法获取默认出口网卡"

  # 若已运行过 DBAL-CentOS7-3IP.sh，直接复用其一致的拓扑与路由表编号（2101..）
  if [ -s "$L2TP_TOPO_FILE" ]; then
    echo "检测到已有 L2TP 多IP 拓扑文件 $L2TP_TOPO_FILE，自动复用保持编号与路由表完全一致..."
    while IFS='|' read -r IDX IFACE PRIV_IP PREFIX NETMASK SUBNET GATEWAY PUB_IP L2TP_NET L2TP_LOCAL L2TP_POOL XAUTH_NET XAUTH_POOL RT_TABLE; do
      case "$IDX" in ''|'#'*) continue ;; esac
      add_ip_entry "$IFACE" "$PRIV_IP" "$PREFIX" "$NETMASK" "$GATEWAY" "$PUB_IP" "$RT_TABLE"
    done < "$L2TP_TOPO_FILE"
  fi

  # 独立运行模式：从阿里云元数据 + 系统网卡自动探测
  if [ "$IP_COUNT" -eq 0 ]; then
    init_aliyun_metadata
    if [ "$META_AVAILABLE" = "1" ]; then
      local raw_macs top_eip
      raw_macs=$(meta_get "network/interfaces/macs/" | tr -d '\r' || true)
      top_eip=$(meta_get "eipv4" | tr -d ' \r\n' || true)
      local pairs=() raw_mac mac dev
      while IFS= read -r raw_mac; do
        mac=$(printf '%s' "$raw_mac" | tr -d ' \r\n/' | tr '[:upper:]' '[:lower:]')
        [ -z "$mac" ] && continue
        dev=$(find_iface_by_mac "$mac" || true)
        [ -z "$dev" ] && continue
        if [ "$dev" = "$DEF_IFACE" ]; then
          pairs+=("0:${dev}:${mac}")
        else
          pairs+=("1:${dev}:${mac}")
        fi
      done <<< "$raw_macs"
      local sorted="" pair
      if [ "${#pairs[@]}" -gt 0 ]; then
        sorted=$(printf '%s\n' "${pairs[@]}" | sort -V)
      fi
      while IFS= read -r pair; do
        [ -z "$pair" ] && continue
        dev=$(printf '%s' "$pair" | cut -d: -f2)
        mac=$(printf '%s' "$pair" | cut -d: -f3-)
        local prim_ip netmask prefix gw raw_privs priv_list extracted
        prim_ip=$(meta_get "network/interfaces/macs/${mac}/primary-ip-address" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1 || true)
        netmask=$(meta_get "network/interfaces/macs/${mac}/netmask" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1 || true)
        gw=$(meta_get "network/interfaces/macs/${mac}/gateway" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1 || true)
        raw_privs=$(meta_get "network/interfaces/macs/${mac}/private-ipv4s" || true)
        priv_list="$prim_ip"
        extracted=$(printf '%s\n' "$raw_privs" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' || true)
        [ -n "$extracted" ] && priv_list=$(printf '%s\n%s\n' "$priv_list" "$extracted")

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
        local pip pub_guess
        while IFS= read -r pip; do
          check_ip "$pip" || continue
          pub_guess=$(printf '%s' "$assoc_map" | awk -F= -v p="$pip" '$1==p{print $2; exit}')
          if [ -z "$pub_guess" ] && [ "$dev" = "$DEF_IFACE" ] && [ "$pip" = "$prim_ip" ] && check_ip "$top_eip"; then
            pub_guess="$top_eip"
          fi
          add_ip_entry "$dev" "$pip" "$prefix" "$netmask" "$gw" "$pub_guess" ""
        done <<< "$priv_list"
      done <<< "$sorted"
    fi

    # 兜底读取系统当前全部物理网卡 IP
    local devs=("$DEF_IFACE") path dev
    for path in /sys/class/net/*; do
      dev=$(basename "$path")
      is_physical_iface "$dev" || continue
      [ "$dev" = "$DEF_IFACE" ] && continue
      devs+=("$dev")
    done
    local line ip_cidr pip prefix netmask
    for dev in "${devs[@]}"; do
      while IFS= read -r line; do
        ip_cidr=$(printf '%s' "$line" | awk '{print $4}')
        pip=${ip_cidr%/*}
        prefix=${ip_cidr#*/}
        check_ip "$pip" || continue
        netmask=$(cidr2mask "$prefix")
        local pub_guess=""
        is_private_ip "$pip" || pub_guess="$pip"
        add_ip_entry "$dev" "$pip" "$prefix" "$netmask" "" "$pub_guess" ""
      done < <(ip -4 -o addr show dev "$dev" scope global 2>/dev/null)
    done
  fi

  [ "$IP_COUNT" -ge 1 ] || exiterr "未能识别到任何可用 IP"

  # 自动挑选不与宿主机网卡冲突的 Docker 桥接网段（默认 172.28.0.0/24）
  local cand_prefix collision i
  for cand_prefix in "172.28.0" "172.29.0" "10.228.0" "192.168.228"; do
    collision=0
    for ((i=0; i<IP_COUNT; i++)); do
      case "${ARR_PRIV_IP[$i]}" in
        "${cand_prefix}".*) collision=1 ;;
      esac
    done
    if [ "$collision" = "0" ]; then
      OVPN_BRIDGE_PREFIX="$cand_prefix"
      break
    fi
  done
  OVPN_BRIDGE_SUBNET="${OVPN_BRIDGE_PREFIX}.0/24"
  OVPN_BRIDGE_GW="${OVPN_BRIDGE_PREFIX}.1"

  for ((i=0; i<IP_COUNT; i++)); do
    ARR_CTR_IP+=("${OVPN_BRIDGE_PREFIX}.$((11 + i))")
    echo "  [$((i+1))] 容器=${ARR_CTR_NAME[$i]} (${ARR_CTR_IP[$i]})  绑定=${ARR_IFACE[$i]}:${ARR_PRIV_IP[$i]}:${OVPN_PORT}/${OVPN_PROTO}  公网EIP=${ARR_PUB_IP[$i]:-待实测}"
  done
}

# ==============================================================================
# 3. 写入多IP OpenVPN 网络策略路由 + SNAT 规则脚本（置顶于 Docker MASQUERADE 之上）
# ==============================================================================
write_ovpn_network_scripts() {
  bigecho "[6/8] 生成 OpenVPN 多IP 策略路由与 SNAT 规则脚本..."
  mkdir -p "$TOPO_DIR"

  cat > "$OVPN_ENV_FILE" <<EOF
DOCKER_NET_NAME='${DOCKER_NET_NAME}'
DOCKER_BR_NAME='${DOCKER_BR_NAME}'
OVPN_BRIDGE_SUBNET='${OVPN_BRIDGE_SUBNET}'
OVPN_PORT='${OVPN_PORT}'
OVPN_PROTO='${OVPN_PROTO}'
EOF

  cat > "$OVPN_TOPO_FILE" <<'EOF'
# IDX|CTR_NAME|CTR_IP|IFACE|PRIV_IP|PREFIX|SUBNET|GATEWAY|PUB_IP|RT_TABLE
EOF
  local i idx
  for ((i=0; i<IP_COUNT; i++)); do
    idx=$((i + 1))
    printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' \
      "$idx" \
      "${ARR_CTR_NAME[$i]}" \
      "${ARR_CTR_IP[$i]}" \
      "${ARR_IFACE[$i]}" \
      "${ARR_PRIV_IP[$i]}" \
      "${ARR_PREFIX[$i]}" \
      "${ARR_SUBNET[$i]}" \
      "${ARR_GW[$i]}" \
      "${ARR_PUB_IP[$i]}" \
      "${ARR_RT_TABLE[$i]}" >> "$OVPN_TOPO_FILE"
  done

  cat > "$OVPN_APPLY_SCRIPT" <<'OVPNAPPLY'
#!/bin/bash
# 幂等应用 OpenVPN 多IP 容器策略路由与精准 SNAT（置顶于 Docker MASQUERADE 之上，且不破坏 L2TP 规则）
set -u
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

OVPN_TOPO_FILE="/etc/vpn-multiip/ovpn-topology.conf"
OVPN_ENV_FILE="/etc/vpn-multiip/ovpn.env"
[ -f "$OVPN_TOPO_FILE" ] || { echo "Error: missing $OVPN_TOPO_FILE" >&2; exit 1; }
# shellcheck disable=SC1090
[ -f "$OVPN_ENV_FILE" ] && . "$OVPN_ENV_FILE"

if iptables -w -L -n >/dev/null 2>&1; then
  IPT="iptables -w"
else
  IPT="iptables"
fi

# 1. 确保物理网卡、私网 IP、转发、rp_filter=0、ARP 隔离均就绪
SEEN_IFACES=""
PRIM_RT_TABLE=""
while IFS='|' read -r IDX CTR_NAME CTR_IP IFACE PRIV_IP PREFIX SUBNET GATEWAY PUB_IP RT_TABLE; do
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
done < "$OVPN_TOPO_FILE"

echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || true
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do
  [ -w "$f" ] && echo 0 > "$f" 2>/dev/null || true
done
for dev in all default $SEEN_IFACES; do
  [ -w "/proc/sys/net/ipv4/conf/${dev}/arp_ignore" ] && echo 1 > "/proc/sys/net/ipv4/conf/${dev}/arp_ignore" 2>/dev/null || true
  [ -w "/proc/sys/net/ipv4/conf/${dev}/arp_announce" ] && echo 2 > "/proc/sys/net/ipv4/conf/${dev}/arp_announce" 2>/dev/null || true
done

# 2. 写入独立路由表与 OpenVPN 容器策略路由
clear_prio() {
  local p="$1"
  while ip rule del pref "$p" 2>/dev/null; do :; done
}

# pref 45: 目标为 Docker OpenVPN 桥接网段的回包和入站 DNAT 包必须查 main 表直达 br-ovpn
clear_prio 45
ip rule add to "$OVPN_BRIDGE_SUBNET" lookup main pref 45

while IFS='|' read -r IDX CTR_NAME CTR_IP IFACE PRIV_IP PREFIX SUBNET GATEWAY PUB_IP RT_TABLE; do
  case "$IDX" in ''|'#'*) continue ;; esac

  ip route replace "$SUBNET" dev "$IFACE" proto kernel scope link src "$PRIV_IP" table "$RT_TABLE" 2>/dev/null || \
    ip route replace "$SUBNET" dev "$IFACE" scope link src "$PRIV_IP" table "$RT_TABLE" 2>/dev/null || true
  ip route replace default via "$GATEWAY" dev "$IFACE" src "$PRIV_IP" table "$RT_TABLE" 2>/dev/null || \
    ip route replace default via "$GATEWAY" dev "$IFACE" onlink src "$PRIV_IP" table "$RT_TABLE"

  # pref 100+IDX: 本机对应私网 IP 走对应路由表（与 L2TP 脚本一致）
  # pref 240+IDX: 对应 OpenVPN 容器 IP 发出的一切回包和客户端出网流量走对应网卡路由表
  p_host=$((100 + IDX))
  p_ctr=$((240 + IDX))
  clear_prio "$p_host"
  clear_prio "$p_ctr"
  ip rule add from "${PRIV_IP}/32" lookup "$RT_TABLE" pref "$p_host"
  ip rule add from "${CTR_IP}/32" lookup "$RT_TABLE" pref "$p_ctr"
done < "$OVPN_TOPO_FILE"

clear_prio 95
if [ -n "$PRIM_RT_TABLE" ]; then
  ip rule add to 100.100.100.200/32 lookup "$PRIM_RT_TABLE" pref 95 2>/dev/null || true
fi

ip route flush cache 2>/dev/null || true

# 3. 挂载独立自定义链（置于链顶部，确保优先于 Docker 默认 MASQUERADE 与 FORWARD DROP，且不动 L2TP 链）
ensure_chain_top() {
  local table="$1" parent="$2" chain="$3"
  $IPT -t "$table" -N "$chain" 2>/dev/null || true
  $IPT -t "$table" -F "$chain"
  while $IPT -t "$table" -C "$parent" -j "$chain" 2>/dev/null; do
    $IPT -t "$table" -D "$parent" -j "$chain" 2>/dev/null || break
  done
  $IPT -t "$table" -I "$parent" 1 -j "$chain"
}

ensure_chain_top filter INPUT OVPN_INPUT
ensure_chain_top filter FORWARD OVPN_FORWARD
ensure_chain_top nat POSTROUTING OVPN_POSTROUTING
ensure_chain_top mangle FORWARD OVPN_MANGLE_FWD

$IPT -t filter -A OVPN_INPUT -p "$OVPN_PROTO" --dport "$OVPN_PORT" -j ACCEPT

for dev in $SEEN_IFACES; do
  $IPT -t filter -A OVPN_FORWARD -i "$DOCKER_BR_NAME" -o "$dev" -j ACCEPT
  $IPT -t filter -A OVPN_FORWARD -i "$dev" -o "$DOCKER_BR_NAME" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
done

while IFS='|' read -r IDX CTR_NAME CTR_IP IFACE PRIV_IP PREFIX SUBNET GATEWAY PUB_IP RT_TABLE; do
  case "$IDX" in ''|'#'*) continue ;; esac
  # 放行入站 DNAT 到容器 1194 端口的流量
  $IPT -t filter -A OVPN_FORWARD -d "${CTR_IP}/32" -o "$DOCKER_BR_NAME" -p "$OVPN_PROTO" --dport "$OVPN_PORT" -j ACCEPT
  # 精准 SNAT：容器 1/2/3 出物理网卡时强制转为各自私网 IP，杜绝落入 Docker 默认 MASQUERADE 串主 IP
  $IPT -t nat -A OVPN_POSTROUTING -s "${CTR_IP}/32" -o "$IFACE" -j SNAT --to-source "$PRIV_IP"
done < "$OVPN_TOPO_FILE"

$IPT -t mangle -A OVPN_MANGLE_FWD -i "$DOCKER_BR_NAME" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
$IPT -t mangle -A OVPN_MANGLE_FWD -o "$DOCKER_BR_NAME" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
OVPNAPPLY
  chmod 755 "$OVPN_APPLY_SCRIPT"
}

# ==============================================================================
# 4. 创建自定义 Docker 网络并启动 3 个独立 OpenVPN 容器
# ==============================================================================
deploy_containers() {
  bigecho "[7/8] 创建自定义 Docker 桥接网络 ($DOCKER_NET_NAME: $OVPN_BRIDGE_SUBNET) 并启动 ${IP_COUNT} 个 OpenVPN 容器..."

  # 停掉旧版单容器 openvpn 及其 watchdog（避免占住 0.0.0.0:1194）
  systemctl stop openvpn-watchdog@openvpn.timer 2>/dev/null || true
  systemctl disable openvpn-watchdog@openvpn.timer 2>/dev/null || true
  if docker ps -a --format '{{.Names}}' | grep -qx 'openvpn'; then
    echo "移除旧单IP容器 openvpn..."
    docker rm -f openvpn >/dev/null 2>&1 || true
  fi

  # 先清理可能存在的旧多IP容器（便于重建网络）
  local i
  for ((i=0; i<IP_COUNT; i++)); do
    systemctl stop "openvpn-watchdog@${ARR_CTR_NAME[$i]}.timer" 2>/dev/null || true
    if docker ps -a --format '{{.Names}}' | grep -qx "${ARR_CTR_NAME[$i]}"; then
      docker rm -f "${ARR_CTR_NAME[$i]}" >/dev/null 2>&1 || true
    fi
  done

  # 确保自定义桥接网络存在且子网匹配
  local cur_sub=""
  cur_sub=$(docker network inspect "$DOCKER_NET_NAME" --format '{{(index .IPAM.Config 0).Subnet}}' 2>/dev/null || true)
  if [ "$cur_sub" != "$OVPN_BRIDGE_SUBNET" ]; then
    docker network rm "$DOCKER_NET_NAME" >/dev/null 2>&1 || true
    docker network create \
      --driver bridge \
      --subnet="$OVPN_BRIDGE_SUBNET" \
      --gateway="$OVPN_BRIDGE_GW" \
      -o "com.docker.network.bridge.name=${DOCKER_BR_NAME}" \
      "$DOCKER_NET_NAME" >/dev/null
  fi

  # 先应用策略路由与私网 IP，确保所有绑定 IP 处于 UP 状态
  "$OVPN_APPLY_SCRIPT"

  local ipv6_flag=()
  if [ -f /proc/sys/net/ipv6/conf/all/forwarding ]; then
    ipv6_flag=(--sysctl net.ipv6.conf.all.forwarding=1)
  fi

  for ((i=0; i<IP_COUNT; i++)); do
    echo "启动容器 ${ARR_CTR_NAME[$i]} -> ${ARR_PRIV_IP[$i]}:${OVPN_PORT}/${OVPN_PROTO} (容器IP ${ARR_CTR_IP[$i]})..."
    docker run \
      --name "${ARR_CTR_NAME[$i]}" \
      --restart=always \
      --network "$DOCKER_NET_NAME" \
      --ip "${ARR_CTR_IP[$i]}" \
      -p "${ARR_PRIV_IP[$i]}:${OVPN_PORT}:${OVPN_PORT}/${OVPN_PROTO}" \
      -d \
      --cap-add=NET_ADMIN \
      --device=/dev/net/tun \
      --sysctl net.ipv4.ip_forward=1 \
      ${ipv6_flag[@]+"${ipv6_flag[@]}"} \
      "$OVPN_IMAGE" >/dev/null
  done

  # 容器启动后再次置顶 OVPN_POSTROUTING（确保压在 Docker 新增的规则之上）
  "$OVPN_APPLY_SCRIPT"

  # 实测各容器的真实公网出口 IP，并更新拓扑与客户端 .ovpn 文件
  echo "正在等待容器初始化并实测每个容器的公网出口..."
  sleep 4
  mkdir -p "$OVPN_CLIENT_DIR"
  chmod 700 "$OVPN_CLIENT_DIR"

  local idx egress ovpn_file
  for ((i=0; i<IP_COUNT; i++)); do
    idx=$((i + 1))
    egress=""
    for url in "http://ipv4.icanhazip.com" "http://api.ipify.org" "https://ip1.ipip.sh/"; do
      egress=$(docker exec "${ARR_CTR_NAME[$i]}" bash -c "curl -4 -fsS -m 6 '$url' 2>/dev/null || wget -qO- -T 6 '$url' 2>/dev/null" 2>/dev/null | tr -d ' \r\n' || true)
      check_ip "$egress" && break
    done
    if check_ip "$egress"; then
      ARR_PUB_IP[$i]="$egress"
      echo "  [容器 ${ARR_CTR_NAME[$i]}] 出口公网 IP 实测正常: ${egress}"
    else
      warn "  [容器 ${ARR_CTR_NAME[$i]}] 容器内出口探测超时，沿用 EIP: ${ARR_PUB_IP[$i]:-${ARR_PRIV_IP[$i]}}"
      [ -z "${ARR_PUB_IP[$i]}" ] && ARR_PUB_IP[$i]="${ARR_PRIV_IP[$i]}"
    fi

    # 导出并替换对应公网 IP 的 .ovpn 客户端配置（保留镜像原版全部证书与 tls-crypt 密钥）
    ovpn_file="${OVPN_CLIENT_DIR}/ip${idx}-${ARR_PUB_IP[$i]}.ovpn"
    if docker cp "${ARR_CTR_NAME[$i]}:/etc/openvpn/clients/client.ovpn" "$ovpn_file" 2>/dev/null; then
      sed -i -E "s|^remote[[:space:]]+[^[:space:]]+[[:space:]]+[0-9]+|remote ${ARR_PUB_IP[$i]} ${OVPN_PORT}|" "$ovpn_file"
      chmod 600 "$ovpn_file"
    else
      warn "未能从容器 ${ARR_CTR_NAME[$i]} 导出 /etc/openvpn/clients/client.ovpn"
    fi
  done

  # 回写包含实测公网 IP 的最终拓扑文件
  cat > "$OVPN_TOPO_FILE" <<'EOF'
# IDX|CTR_NAME|CTR_IP|IFACE|PRIV_IP|PREFIX|SUBNET|GATEWAY|PUB_IP|RT_TABLE
EOF
  for ((i=0; i<IP_COUNT; i++)); do
    idx=$((i + 1))
    printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' \
      "$idx" \
      "${ARR_CTR_NAME[$i]}" \
      "${ARR_CTR_IP[$i]}" \
      "${ARR_IFACE[$i]}" \
      "${ARR_PRIV_IP[$i]}" \
      "${ARR_PREFIX[$i]}" \
      "${ARR_SUBNET[$i]}" \
      "${ARR_GW[$i]}" \
      "${ARR_PUB_IP[$i]}" \
      "${ARR_RT_TABLE[$i]}" >> "$OVPN_TOPO_FILE"
  done
}

# ==============================================================================
# 5. 安装原版宿主机 Watchdog（多容器）、开机持久化与自检工具
# ==============================================================================
install_watchdogs_and_persistence() {
  bigecho "[8/8] 安装多容器 openvpn-watchdog、systemd 开机持久化与状态巡检工具..."

  # 1. 原版宿主机容器健康看门狗（支持 openvpn-1, openvpn-2, openvpn-3）
  cat >/usr/local/sbin/openvpn-watchdog <<'WATCHDOG'
#!/usr/bin/env bash
set -Eeuo pipefail

container=${1:-openvpn-1}
cooldown=${WATCHDOG_RESTART_COOLDOWN:-180}
if [[ ! "$container" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]+$ ]]; then
  echo "Invalid container name: $container" >&2
  exit 2
fi
if [[ ! "$cooldown" =~ ^[0-9]+$ ]]; then
  echo "WATCHDOG_RESTART_COOLDOWN must be a non-negative integer" >&2
  exit 2
fi

state_dir=/var/lib/openvpn-watchdog
install -d -m 700 "$state_dir"
last_restart_file="$state_dir/${container}.last-restart"
exec 9>"/run/openvpn-watchdog-${container}.lock"
if ! flock -n 9; then
  echo "Another watchdog check is already running for $container"
  exit 0
fi
if ! inspection=$(docker inspect --format '{{.State.Status}} {{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$container" 2>/dev/null); then
  echo "Container $container does not exist; refusing to recreate it automatically" >&2
  exit 1
fi
read -r status running health <<<"$inspection"
case "$status" in
  created|exited|dead)
    echo "Container $container is $status; starting it"
    docker start "$container"
    exit 0
    ;;
  paused)
    echo "Container $container is paused; unpausing it"
    docker unpause "$container"
    exit 0
    ;;
  restarting)
    echo "Container $container is already restarting"
    exit 0
    ;;
esac
case "$health" in
  healthy)
    rm -f "$last_restart_file"
    exit 0
    ;;
  starting)
    echo "Container $container health check is still starting"
    exit 0
    ;;
  unhealthy)
    now=$(date +%s)
    last=0
    if [[ -r "$last_restart_file" ]]; then
      read -r last <"$last_restart_file" || last=0
      [[ "$last" =~ ^[0-9]+$ ]] || last=0
    fi
    elapsed=$((now - last))
    if (( last > 0 && elapsed < cooldown )); then
      echo "Container $container remains unhealthy; restart cooldown has $((cooldown - elapsed))s remaining"
      exit 0
    fi
    echo "Container $container is unhealthy; restarting the whole container"
    docker restart --timeout 30 "$container"
    printf '%s\n' "$now" >"$last_restart_file"
    chmod 600 "$last_restart_file"
    exit 0
    ;;
  none)
    echo "Container $container has no Docker health check; refusing blind restarts" >&2
    exit 1
    ;;
  *)
    echo "Container $container has unexpected state: status=$status running=$running health=$health" >&2
    exit 1
    ;;
esac
WATCHDOG
  chmod 755 /usr/local/sbin/openvpn-watchdog

  cat >/etc/systemd/system/openvpn-watchdog@.service <<'UNIT'
[Unit]
Description=OpenVPN container watchdog (%i)
Requires=docker.service
After=docker.service network-online.target ovpn-multiip-net.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/openvpn-watchdog %i
UNIT

  cat >/etc/systemd/system/openvpn-watchdog@.timer <<'UNIT'
[Unit]
Description=Periodic OpenVPN container health watchdog (%i)

[Timer]
OnBootSec=2min
OnUnitInactiveSec=30s
AccuracySec=5s
Persistent=true

[Install]
WantedBy=timers.target
UNIT

  # 2. 开机自动应用 OpenVPN 多IP 策略路由与置顶 SNAT，并确保 docker 启动顺序正确
  mkdir -p /etc/systemd/system/docker.service.d
  cat >/etc/systemd/system/docker.service.d/20-ovpn-multiip.conf <<EOF
[Unit]
After=network.target network-online.target vpn-multiip-net.service
Wants=network-online.target

[Service]
ExecStartPost=${OVPN_APPLY_SCRIPT}
EOF

  cat >/etc/systemd/system/ovpn-multiip-net.service <<EOF
[Unit]
Description=Alibaba Cloud Multi-IP OpenVPN Policy Routing & SNAT
After=network.target network-online.target docker.service
Wants=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${OVPN_APPLY_SCRIPT}

[Install]
WantedBy=multi-user.target
EOF

  # 3. 定时自愈：防止 Docker 重载或 DHCP 续约导致 OVPN_POSTROUTING 被挤到 MASQUERADE 后面或规则丢失
  cat >"$OVPN_CHECK_SCRIPT" <<'OVPNCHECK'
#!/bin/bash
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
OVPN_TOPO_FILE="/etc/vpn-multiip/ovpn-topology.conf"
OVPN_APPLY_SCRIPT="/usr/local/sbin/ovpn-multiip-apply.sh"
[ -f "$OVPN_TOPO_FILE" ] || exit 0

if iptables -w -L -n >/dev/null 2>&1; then
  IPT="iptables -w"
else
  IPT="iptables"
fi

need_fix=0
# 检查 OVPN_POSTROUTING 是否已挂载且排在 Docker 的 MASQUERADE 规则之前（允许与 L2TP 的 VPN_POSTROUTING 互为前后）
ovpn_pos=$($IPT -t nat -S POSTROUTING 2>/dev/null | awk '/^-A POSTROUTING/{n++; if($0 ~ /-j OVPN_POSTROUTING/){print n; exit}}')
masq_pos=$($IPT -t nat -S POSTROUTING 2>/dev/null | awk '/^-A POSTROUTING/{n++; if($0 ~ /-j MASQUERADE/){print n; exit}}')
if [ -z "$ovpn_pos" ]; then
  need_fix=1
elif [ -n "$masq_pos" ] && [ "$ovpn_pos" -gt "$masq_pos" ]; then
  need_fix=1
fi

$IPT -t filter -C FORWARD -j OVPN_FORWARD 2>/dev/null || need_fix=1
$IPT -t filter -C INPUT -j OVPN_INPUT 2>/dev/null || need_fix=1
ip rule show 2>/dev/null | grep -Eq '^45:[[:space:]]' || need_fix=1

while IFS='|' read -r IDX CTR_NAME CTR_IP IFACE PRIV_IP PREFIX SUBNET GATEWAY PUB_IP RT_TABLE; do
  case "$IDX" in ''|'#'*) continue ;; esac
  ip rule show 2>/dev/null | grep -Eq "^$((240 + IDX)):[[:space:]]+from ${CTR_IP}(/32)? " || need_fix=1
  $IPT -t nat -S OVPN_POSTROUTING 2>/dev/null | grep -Eq -- "-s ${CTR_IP}/32 .*--to-source ${PRIV_IP}(\b|$)" || need_fix=1
done < "$OVPN_TOPO_FILE"

if [ "$need_fix" = "1" ]; then
  logger -t ovpn-multiip "Detected missing or misordered OpenVPN multi-IP rules, re-applying..."
  "$OVPN_APPLY_SCRIPT"
fi
OVPNCHECK
  chmod 755 "$OVPN_CHECK_SCRIPT"

  cat >/etc/systemd/system/ovpn-multiip-check.service <<EOF
[Unit]
Description=Check and Heal Multi-IP OpenVPN Rules

[Service]
Type=oneshot
ExecStart=${OVPN_CHECK_SCRIPT}
EOF

  cat >/etc/systemd/system/ovpn-multiip-check.timer <<'EOF'
[Unit]
Description=Periodic Self-Healing Check for Multi-IP OpenVPN Rules

[Timer]
OnBootSec=45s
OnUnitActiveSec=60s
Unit=ovpn-multiip-check.service

[Install]
WantedBy=timers.target
EOF

  # 4. 一键状态核验脚本 ovpn-multiip-status.sh
  cat >"$OVPN_STATUS_SCRIPT" <<'OVPNSTATUS'
#!/bin/bash
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
OVPN_TOPO_FILE="/etc/vpn-multiip/ovpn-topology.conf"
echo "================ 阿里云多IP OpenVPN 运行状态 ================"
printf '%-10s %-14s %-16s %-16s %-12s %-16s\n' "CONTAINER" "CTR_IP" "PRIV_IP" "CONFIG_EIP" "HEALTH" "LIVE_EGRESS"
while IFS='|' read -r IDX CTR_NAME CTR_IP IFACE PRIV_IP PREFIX SUBNET GATEWAY PUB_IP RT_TABLE; do
  case "$IDX" in ''|'#'*) continue ;; esac
  health=$(docker inspect --format '{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$CTR_NAME" 2>/dev/null || echo "missing")
  egress=$(docker exec "$CTR_NAME" bash -c "curl -4 -fsS -m 5 http://ipv4.icanhazip.com 2>/dev/null || wget -qO- -T 5 http://ipv4.icanhazip.com 2>/dev/null" 2>/dev/null | tr -d ' \r\n')
  [ -z "$egress" ] && egress="TIMEOUT"
  printf '%-10s %-14s %-16s %-16s %-12s %-16s\n' "$CTR_NAME" "$CTR_IP" "$PRIV_IP" "${PUB_IP:-N/A}" "$health" "$egress"
done < "$OVPN_TOPO_FILE"
echo ""
echo "--- TCP 1194 端口监听 ---"
ss -tlpn 2>/dev/null | grep ':1194\b' || netstat -tlpn 2>/dev/null | grep ':1194\b'
echo ""
echo "--- OVPN 精准 SNAT 规则 ---"
iptables -t nat -nvL OVPN_POSTROUTING 2>/dev/null
echo ""
echo "--- 导出的客户端配置文件 (/root/ovpn-clients/) ---"
ls -la /root/ovpn-clients/ 2>/dev/null || true
echo "============================================================="
OVPNSTATUS
  chmod 755 "$OVPN_STATUS_SCRIPT"

  systemctl daemon-reload
  systemctl enable --now ovpn-multiip-net.service >/dev/null 2>&1 || true
  systemctl enable --now ovpn-multiip-check.timer >/dev/null 2>&1 || true

  local i
  for ((i=0; i<IP_COUNT; i++)); do
    systemctl enable --now "openvpn-watchdog@${ARR_CTR_NAME[$i]}.timer" >/dev/null 2>&1 || true
  done
}

show_summary() {
  echo ""
  echo "========================================================================"
  echo " 阿里云 CentOS 7 多IP OpenVPN 部署完成！（与 L2TP 完美共存）"
  echo "========================================================================"
  docker ps --filter "name=^openvpn-" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
  echo "------------------------------------------------------------------------"
  echo " 已自动生成的客户端配置（已内置原镜像证书/密钥并替换为对应公网 IP）："
  ls -1 "${OVPN_CLIENT_DIR}"/*.ovpn 2>/dev/null | sed 's/^/   /'
  echo "------------------------------------------------------------------------"
  echo " 随时检查 3 容器健康与实测公网出口: ovpn-multiip-status.sh"
  echo " 阿里云安全组需放行入方向:          TCP ${OVPN_PORT}"
  echo "========================================================================"
}

main() {
  check_env
  ensure_centos7_repos
  run_ipip_init
  install_and_start_docker
  load_openvpn_image
  discover_ips
  write_ovpn_network_scripts
  deploy_containers
  install_watchdogs_and_persistence
  show_summary
}

main "$@"
