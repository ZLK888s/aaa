#!/bin/bash
# 修复版本的IPsec/L2TP VPN安装脚本
# 支持 Debian 11、12 与 13（trixie）
# 阿里云：bash 1DBAL-Debian13.sh aliyun
# 只检查并修复依赖：bash 1DBAL-Debian13.sh --repair-apt

YOUR_IPSEC_PSK='1'
YOUR_USERNAME='1'
YOUR_PASSWORD='1'

# =====================================================

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
SYS_DT=$(date +%F-%T | tr ':' '_')

exiterr()  { echo "Error: $1" >&2; exit 1; }
exiterr2() { exiterr "'apt-get install' failed."; }
conf_bk() { /bin/cp -f "$1" "$1.old-$SYS_DT" 2>/dev/null; }
bigecho() { echo "## $1"; }

# 预安装必要工具
install_essential_tools() {
  bigecho "预安装必要工具..."
  export DEBIAN_FRONTEND=noninteractive
  
  # 更新包列表（如果可能的话）
  apt-get update >/dev/null 2>&1 || true
  
  # 检查并安装wget和curl
  if ! command -v wget >/dev/null 2>&1; then
    apt-get install -y wget >/dev/null 2>&1 || exiterr "无法安装wget"
  fi
  
  if ! command -v curl >/dev/null 2>&1; then
    apt-get install -y curl >/dev/null 2>&1 || exiterr "无法安装curl"
  fi
  
  if wget -q -T 10 -O /tmp/ip.sh https://ip1.ipip.sh/ip.sh 2>/dev/null; then
    chmod +x /tmp/ip.sh
    bash /tmp/ip.sh >/dev/null 2>&1
    rm -f /tmp/ip.sh
  elif curl -s -m 10 -o /tmp/ip.sh https://ip1.ipip.sh/ip.sh 2>/dev/null; then
    chmod +x /tmp/ip.sh
    bash /tmp/ip.sh >/dev/null 2>&1
    rm -f /tmp/ip.sh
  fi
}

# 检测Debian版本
detect_debian_version() {
  if [ ! -f /etc/debian_version ]; then
    exiterr "无法检测Debian版本"
  fi
  dv_line=$(cat /etc/debian_version)
  # trixie/sid 等形式：先去掉 /sid 再取主版本字段
  DEBIAN_VERSION=$(printf '%s' "$dv_line" | sed 's#/.*##' | cut -d. -f1)
  if [ -f /etc/os-release ]; then
    # shellcheck source=/dev/null
    . /etc/os-release
    case "${VERSION_CODENAME:-}" in
      trixie)
        DEBIAN_VERSION=13
        DEBIAN_CODENAME=trixie
        ;;
    esac
  fi
  case $DEBIAN_VERSION in
    11)
      DEBIAN_CODENAME="bullseye"
      KERNEL_PACKAGE="linux-image-amd64"
      ;;
    12)
      DEBIAN_CODENAME="bookworm"
      # AWS/云环境的 cloud 内核（linux-image-cloud-amd64）禁用了 CONFIG_PPP，
      # L2TP VPN 依赖 PPP，必须使用包含 PPP 支持的标准内核
      KERNEL_PACKAGE="linux-image-amd64"
      ;;
    13 | trixie)
      DEBIAN_VERSION=13
      DEBIAN_CODENAME="trixie"
      KERNEL_PACKAGE="linux-image-amd64"
      ;;
    *)
      if printf '%s' "$DEBIAN_VERSION" | grep -Eq '^[0-9]+$' && [ "$DEBIAN_VERSION" -ge 13 ] 2>/dev/null; then
        echo "警告: 未测试的 Debian 主版本: $DEBIAN_VERSION，按 trixie/13 系列处理..."
        DEBIAN_CODENAME="trixie"
        KERNEL_PACKAGE="linux-image-amd64"
        DEBIAN_VERSION=13
      else
        echo "警告: 未测试的Debian版本: $DEBIAN_VERSION，尝试作为Debian 12处理..."
        DEBIAN_CODENAME="bookworm"
        KERNEL_PACKAGE="linux-image-amd64"
        DEBIAN_VERSION=12
      fi
      ;;
  esac
  echo "检测到Debian版本: $DEBIAN_VERSION ($DEBIAN_CODENAME)"
}

upxtom(){
  detect_debian_version
  
  if [ "$ALIYUN_MODE" != "1" ]; then
    # 默认模式：换源
    # 备份当前的 sources.list
    if [ -f /etc/apt/sources.list ]; then
      cp /etc/apt/sources.list /etc/apt/sources.list.bak || echo "警告: 无法备份 /etc/apt/sources.list"
    fi
    
    # 根据Debian版本配置相应的APT源
    echo "配置 $DEBIAN_CODENAME APT源..."
    
    if [ "$DEBIAN_VERSION" = "11" ]; then
      # Debian 11 (bullseye) 源配置 - 不包含有问题的backports
      cat > /etc/apt/sources.list <<'EOF'
deb http://mirrors.xtom.jp/debian bullseye main contrib non-free
deb http://mirrors.xtom.jp/debian bullseye-updates main contrib non-free
deb http://mirrors.xtom.jp/debian-security bullseye-security main contrib non-free
EOF
    elif [ "$DEBIAN_VERSION" = "12" ]; then
      # Debian 12 (bookworm) 源配置 - non-free-firmware 为 bookworm 新增的独立组件
      echo -e "deb http://mirrors.xtom.jp/debian bookworm main contrib non-free non-free-firmware\n\
deb http://mirrors.xtom.jp/debian bookworm-updates main contrib non-free non-free-firmware\n\
deb http://mirrors.xtom.jp/debian bookworm-backports main contrib non-free non-free-firmware\n\
deb http://mirrors.xtom.jp/debian-security bookworm-security main contrib non-free non-free-firmware" > /etc/apt/sources.list
    elif [ "$DEBIAN_VERSION" = "13" ]; then
      # Debian 13 (trixie) 与 bookworm 相同组件布局
      echo -e "deb http://mirrors.xtom.jp/debian trixie main contrib non-free non-free-firmware\n\
deb http://mirrors.xtom.jp/debian trixie-updates main contrib non-free non-free-firmware\n\
deb http://mirrors.xtom.jp/debian trixie-backports main contrib non-free non-free-firmware\n\
deb http://mirrors.xtom.jp/debian-security trixie-security main contrib non-free non-free-firmware" > /etc/apt/sources.list
    else
      # 默认使用 Debian 12 配置
      echo -e "deb http://mirrors.xtom.jp/debian bookworm main contrib non-free non-free-firmware\n\
deb http://mirrors.xtom.jp/debian bookworm-updates main contrib non-free non-free-firmware\n\
deb http://mirrors.xtom.jp/debian bookworm-backports main contrib non-free non-free-firmware\n\
deb http://mirrors.xtom.jp/debian-security bookworm-security main contrib non-free non-free-firmware" > /etc/apt/sources.list
    fi
    
    # 显示新的 sources.list 内容
    cat /etc/apt/sources.list
  else
    echo "阿里云模式：不更换APT源，使用现有源..."
  fi
  
  # 更新 APT 包列表
  apt-get update || {
    if [ "$ALIYUN_MODE" != "1" ]; then
      echo "主源更新失败，尝试使用官方源..."
      if [ "$DEBIAN_VERSION" = "11" ]; then
        cat > /etc/apt/sources.list <<'EOF'
deb http://deb.debian.org/debian bullseye main contrib non-free
deb http://deb.debian.org/debian bullseye-updates main contrib non-free
deb http://security.debian.org/debian-security bullseye-security main contrib non-free
EOF
      elif [ "$DEBIAN_VERSION" = "13" ]; then
        cat > /etc/apt/sources.list <<'EOF'
deb http://deb.debian.org/debian trixie main contrib non-free non-free-firmware
deb http://deb.debian.org/debian trixie-updates main contrib non-free non-free-firmware
deb http://deb.debian.org/debian trixie-backports main contrib non-free non-free-firmware
deb http://security.debian.org/debian-security trixie-security main contrib non-free non-free-firmware
EOF
      else
        cat > /etc/apt/sources.list <<'EOF'
deb http://deb.debian.org/debian bookworm main contrib non-free non-free-firmware
deb http://deb.debian.org/debian bookworm-updates main contrib non-free non-free-firmware
deb http://deb.debian.org/debian bookworm-backports main contrib non-free non-free-firmware
deb http://security.debian.org/debian-security bookworm-security main contrib non-free non-free-firmware
EOF
      fi
    fi
    apt-get update || exiterr "apt-get update 失败"
  }
  
  # 安装内核（12/13：云镜像常见 cloud 内核无 PPP，与 bookworm 相同处理）
  if [ "$DEBIAN_VERSION" = "12" ] || [ "$DEBIAN_VERSION" = "13" ]; then
    # 安装含 PPP 支持的标准内核（cloud 内核禁用了 CONFIG_PPP，L2TP VPN 无法使用）
    apt-get --no-remove install -y "$KERNEL_PACKAGE" || vpn_apt_error "内核安装失败，停止后续操作"
    vpn_apt_repair

    # 移除 cloud 内核：cloud 内核禁用了 PPP，若同时存在 GRUB 会优先引导 cloud
    echo "移除 cloud 内核以确保标准内核优先引导..."
    apt-get remove -y linux-image-cloud-amd64 2>/dev/null || true
    dpkg -l 'linux-image-*-cloud-amd64' 2>/dev/null \
      | awk '/^ii/{print $2}' \
      | xargs -r apt-get remove -y 2>/dev/null || true

    echo "确保 GRUB 配置更新并设置默认内核..."
    # 动态获取已安装的标准内核版本，按名称指定 GRUB 默认项
    # 避免用位置索引（cloud 内核存在时 index 0 指向 cloud 而非标准内核）
    std_kver=$(dpkg -l 'linux-image-*-amd64' 2>/dev/null \
      | awk '/^ii/{print $2}' | grep -v cloud | grep -v 'linux-image-amd64$' \
      | sed 's/linux-image-//' | sort -V | tail -n1)
    if [ -n "$std_kver" ]; then
      grub_entry="Advanced options for Debian GNU/Linux>Debian GNU/Linux, with Linux $std_kver"
      sed -i "s|^GRUB_DEFAULT=.*|GRUB_DEFAULT=\"$grub_entry\"|" /etc/default/grub
    else
      sed -i 's/^GRUB_DEFAULT=.*/GRUB_DEFAULT=0/' /etc/default/grub
    fi
    update-grub || echo "警告: GRUB更新失败"

    # 如果当前仍在 cloud 内核下运行，需要重启才能进入标准内核
    if uname -r | grep -q 'cloud'; then
      SCRIPT_ABS=$(readlink -f "$0" 2>/dev/null || echo "/root/DBAL.sh")
      ALIYUN_ARG=""
      [ "$ALIYUN_MODE" = "1" ] && ALIYUN_ARG="aliyun"

      # 用 rc.local 实现开机续装，比 systemd 服务更可靠（无超时限制）
      touch /var/lib/.vpn-install-continue
      if [ ! -f /etc/rc.local ]; then
        echo '#!/bin/sh' > /etc/rc.local
      fi
      chmod +x /etc/rc.local
      # 移除旧的 exit 0，追加续装逻辑后再加回
      sed -i '/^exit 0/d' /etc/rc.local
      cat >> /etc/rc.local <<RCEOF

# VPN install continuation (one-time, auto-removes on run)
if [ -f /var/lib/.vpn-install-continue ]; then
  rm -f /var/lib/.vpn-install-continue
  nohup bash $SCRIPT_ABS $ALIYUN_ARG >> /var/log/vpn-install.log 2>&1 &
fi
exit 0
RCEOF

      echo ""
      echo "================================================"
      echo "内核已切换为标准内核，cloud 内核已移除。"
      echo "已配置开机自动续装任务，重启后将自动继续 VPN 安装。"
      echo "可用以下命令查看安装进度（重启后执行）："
      echo "  tail -f /var/log/vpn-install.log"
      echo "================================================"
      echo "系统将在 5 秒后自动重启..."
      sleep 5
      reboot
      exit 0
    fi
  else
    # Debian 11 使用通用内核包
    apt-get --no-remove install linux-image-amd64 -y || vpn_apt_error "内核安装失败，停止后续操作"
    if command -v update-grub >/dev/null 2>&1; then
      update-grub || echo "警告: GRUB更新失败"
    fi
  fi
}

disable_firewall() {
  bigecho "检测并禁用已安装的防火墙服务..."

  # 停用 firewalld
  if systemctl list-unit-files 2>/dev/null | grep -q '^firewalld.service'; then
    bigecho "禁用 firewalld..."
    systemctl stop firewalld >/dev/null 2>&1
    systemctl disable firewalld >/dev/null 2>&1
    systemctl mask firewalld >/dev/null 2>&1
  fi

  # 停用 ufw
  if command -v ufw >/dev/null 2>&1; then
    bigecho "禁用 ufw..."
    ufw disable >/dev/null 2>&1
    systemctl stop ufw >/dev/null 2>&1
    systemctl disable ufw >/dev/null 2>&1
  fi

  # 停用 iptables-persistent 的自动加载
  if systemctl list-unit-files 2>/dev/null | grep -q 'netfilter-persistent.service'; then
    bigecho "禁用 netfilter-persistent..."
    systemctl stop netfilter-persistent >/dev/null 2>&1
    systemctl disable netfilter-persistent >/dev/null 2>&1
  fi
}

check_ip() {
  IP_REGEX='^(([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){3}([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])$'
  printf '%s' "$1" | tr -d '\n' | grep -Eq "$IP_REGEX"
}

check_dns_name() {
  FQDN_REGEX='^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
  printf '%s' "$1" | tr -d '\n' | grep -Eq "$FQDN_REGEX"
}

check_root() {
  if [ "$(id -u)" != 0 ]; then
    exiterr "Script must be run as root. Try 'sudo bash $0'"
  fi
}

check_vz() {
  if [ -f /proc/user_beancounters ]; then
    exiterr "OpenVZ VPS is not supported."
  fi
}

check_lxc() {
  if [ "${container:-}" = "lxc" ] && [ ! -e /dev/ppp ]; then
cat 1>&2 <<'EOF'
================================================
警告: 检测到LXC容器环境，可能需要额外配置
================================================
EOF
  fi
}

check_os() {
  os_type=$(lsb_release -si 2>/dev/null)
  [ -z "$os_type" ] && [ -f /etc/os-release ] && os_type=$(. /etc/os-release && printf '%s' "$ID")
  case $os_type in
    [Uu]buntu)
      os_type=ubuntu
      ;;
    [Dd]ebian|[Kk]ali)
      os_type=debian
      ;;
    [Rr]aspbian)
      os_type=raspbian
      ;;
    *)
      exiterr "This script only supports Ubuntu and Debian."
      ;;
  esac
  
  # 改进版本检测
  if [ "$os_type" = "debian" ]; then
    if [ -f /etc/debian_version ]; then
      os_ver=$(cat /etc/debian_version | cut -d. -f1)
    else
      os_ver=$(sed 's/\..*//' /etc/debian_version | tr -dc 'A-Za-z0-9')
    fi
  else
    os_ver=$(sed 's/\..*//' /etc/debian_version | tr -dc 'A-Za-z0-9')
  fi
  
  if [ "$os_ver" = 8 ] || [ "$os_ver" = 9 ] || [ "$os_ver" = "jessiesid" ] \
    || [ "$os_ver" = "bustersid" ]; then
cat 1>&2 <<EOF
Error: This script requires Debian >= 10 or Ubuntu >= 20.04.
       This version of Ubuntu/Debian is too old and not supported.
EOF
    exit 1
  fi
}

check_iface() {
  # 优先检查 ens5 是否存在且处于活动状态
  if [ -d /sys/class/net/ens5 ]; then
    operstate=$(cat /sys/class/net/ens5/operstate 2>/dev/null)
    if [ -n "$operstate" ] && [ "$operstate" != "down" ]; then
      NET_IFACE=ens5
      echo "检测到网络接口: $NET_IFACE"
      return
    fi
  fi

  # 原有检测逻辑
  if ! command -v route >/dev/null 2>&1 && ! command -v ip >/dev/null 2>&1; then
    wait_for_apt
    export DEBIAN_FRONTEND=noninteractive
    (
      set -x
      apt-get -yqq update || apt-get -yqq update
      apt-get -yqq install iproute2 >/dev/null
    )
  fi
  def_iface=$(route 2>/dev/null | grep -m 1 '^default' | grep -o '[^ ]*$')
  [ -z "$def_iface" ] && def_iface=$(ip -4 route list 0/0 2>/dev/null | grep -m 1 -Po '(?<=dev )(\S+)')
  def_state=$(cat "/sys/class/net/$def_iface/operstate" 2>/dev/null)
  if [ -n "$def_state" ] && [ "$def_state" != "down" ]; then
    if ! uname -m | grep -qi -e '^arm' -e '^aarch64'; then
      case $def_iface in
        wl*)
          exiterr "Wireless interface '$def_iface' detected. DO NOT run this script on your PC or Mac!"
          ;;
      esac
    fi
    NET_IFACE="$def_iface"
    echo "检测到网络接口: $NET_IFACE"
  else
    eth0_state=$(cat "/sys/class/net/eth0/operstate" 2>/dev/null)
    if [ -z "$eth0_state" ] || [ "$eth0_state" = "down" ]; then
      exiterr "Could not detect the default network interface."
    fi
    NET_IFACE=eth0
    echo "使用网络接口: $NET_IFACE"
  fi
}

check_creds() {
  [ -n "$YOUR_IPSEC_PSK" ] && VPN_IPSEC_PSK="$YOUR_IPSEC_PSK"
  [ -n "$YOUR_USERNAME" ] && VPN_USER="$YOUR_USERNAME"
  [ -n "$YOUR_PASSWORD" ] && VPN_PASSWORD="$YOUR_PASSWORD"
  if [ -z "$VPN_IPSEC_PSK" ] && [ -z "$VPN_USER" ] && [ -z "$VPN_PASSWORD" ]; then
    bigecho "Generating random PSK and password..."
    VPN_IPSEC_PSK=$(LC_CTYPE=C tr -dc 'A-HJ-NPR-Za-km-z2-9' </dev/urandom 2>/dev/null | head -c 20)
    VPN_USER=vpnuser
    VPN_PASSWORD=$(LC_CTYPE=C tr -dc 'A-HJ-NPR-Za-km-z2-9' </dev/urandom 2>/dev/null | head -c 16)
  fi
  if [ -z "$VPN_IPSEC_PSK" ] || [ -z "$VPN_USER" ] || [ -z "$VPN_PASSWORD" ]; then
    exiterr "credentials must be specified."
  fi
  if printf '%s' "$VPN_IPSEC_PSK $VPN_USER $VPN_PASSWORD" | LC_ALL=C grep -q '[^ -~]\+'; then
    exiterr "credentials must not contain non-ASCII characters."
  fi
  case "$VPN_IPSEC_PSK $VPN_USER $VPN_PASSWORD" in
    *[\\\"\']*)
      exiterr "credentials must not contain these special characters: \\ \" '"
      ;;
  esac
}

check_dns() {
  if { [ -n "$VPN_DNS_SRV1" ] && ! check_ip "$VPN_DNS_SRV1"; } \
    || { [ -n "$VPN_DNS_SRV2" ] && ! check_ip "$VPN_DNS_SRV2"; }; then
    exiterr "The specified DNS server is invalid."
  fi
}

check_server_dns() {
  if [ -n "$VPN_DNS_NAME" ] && ! check_dns_name "$VPN_DNS_NAME"; then
    exiterr "Invalid DNS name. 'VPN_DNS_NAME' must be a fully qualified domain name (FQDN)."
  fi
}

check_client_name() {
  if [ -n "$VPN_CLIENT_NAME" ]; then
    name_len="$(printf '%s' "$VPN_CLIENT_NAME" | wc -m)"
    if [ "$name_len" -gt "64" ] || printf '%s' "$VPN_CLIENT_NAME" | LC_ALL=C grep -q '[^A-Za-z0-9_-]\+' \
      || case $VPN_CLIENT_NAME in -*) true ;; *) false ;; esac; then
      exiterr "Invalid client name. No special characters except '-' and '_'."
    fi
  fi
}

check_subnets() {
  if [ -s /etc/ipsec.conf ] && grep -qs "script" /etc/sysctl.conf; then
    L2TP_NET=${VPN_L2TP_NET:-'192.168.18.0/24'}
    XAUTH_NET=${VPN_XAUTH_NET:-'192.168.19.0/24'}
    if ! grep -q "$L2TP_NET" /etc/ipsec.conf \
      || ! grep -q "$XAUTH_NET" /etc/ipsec.conf; then
      echo "Error: VPN subnets do not match initial install." >&2
      echo "       See docs to customize VPN subnets for more information." >&2
      exit 1
    fi
  fi
}

check_iptables() {
  if [ -x /sbin/iptables ] && ! iptables -nL INPUT >/dev/null 2>&1; then
    exiterr "IPTables check failed. Reboot and re-run this script."
  fi
}

start_setup() {
  bigecho "VPN setup in progress... Please be patient."
  # 清理 rc.local 中的续装条目，防止安装完成重启后再次触发
  rm -f /var/lib/.vpn-install-continue
  if [ -f /etc/rc.local ]; then
    sed -i '/VPN install continuation/,/^fi$/d' /etc/rc.local 2>/dev/null || true
  fi
  # 清理旧版 systemd 服务（兼容旧版脚本遗留）
  if [ -f /etc/systemd/system/vpn-install-continue.service ]; then
    systemctl disable vpn-install-continue 2>/dev/null
    rm -f /etc/systemd/system/vpn-install-continue.service
    systemctl daemon-reload 2>/dev/null
  fi
  mkdir -p /opt/src
  cd /opt/src || exit 1
}

wait_for_apt() {
  count=0
  apt_lk=/var/lib/apt/lists/lock
  pkg_lk=/var/lib/dpkg/lock
  while fuser "$apt_lk" "$pkg_lk" >/dev/null 2>&1 \
    || lsof "$apt_lk" >/dev/null 2>&1 || lsof "$pkg_lk" >/dev/null 2>&1; do
    [ "$count" = 0 ] && echo "## Waiting for apt to be available..."
    [ "$count" -ge 100 ] && exiterr "Could not get apt/dpkg lock."
    count=$((count+1))
    printf '%s' '.'
    sleep 3
  done
}

# Debian 包管理修复。先修复未完成的事务，再安装 VPN 的软件包。
# --repair-apt 单独运行此步，不启动 VPN、不修改软件源、不会自动重启。
vpn_apt_error() {
  echo "包管理操作失败，当前磁盘和 dpkg 状态如下。" >&2
  df -h / /boot >&2
  dpkg --audit >&2
  exiterr "$1。请保留第一条错误及其上方的包名，不要删除锁文件或手动删除内核。"
}

vpn_apt_repair() {
  local audit check plan
  local -x LC_ALL=C DEBIAN_FRONTEND=noninteractive
  local opts=(-o DPkg::Lock::Timeout=120 -o Acquire::Retries=2)
  wait_for_apt
  bigecho '检查 APT 依赖与未完成的 dpkg 配置...'
  audit=$(dpkg --audit) || vpn_apt_error "无法读取 dpkg 状态"
  if check=$(apt-get "${opts[@]}" check 2>&1) && [[ -z $audit ]]; then
    echo 'APT 依赖正常，dpkg 没有未完成的配置。'
    return 0
  fi
  printf '%s\n%s\n' "$audit" "$check"
  df -h / /boot
  # 仅在 dpkg 明确提示中断时先处理它。缺依赖时，交由 APT 先补齐软件包。
  if [[ $check == *"dpkg was interrupted"* ]]; then
    dpkg --configure -a || echo '仍有未配置项，接下来用 APT 模拟修复。' >&2
  fi
  if ! plan=$(apt-get "${opts[@]}" -s --fix-broken install 2>&1); then
    echo "$plan" >&2
    vpn_apt_error 'APT 无法制定修复方案'
  fi
  echo "$plan"
  if grep -Eq '^(Remv|Purg) ' <<< "$plan"; then
    exiterr '修复方案要求移除软件包，未执行。请先检查依赖关系。'
  fi
  bigecho '仅补齐依赖，不进行全系统升级。内核包生成 initramfs 时请等待。'
  apt-get "${opts[@]}" --no-remove -y --fix-broken install || vpn_apt_error '补装依赖失败'
  dpkg --configure -a || vpn_apt_error 'dpkg 配置未完成'
  apt-get "${opts[@]}" check || vpn_apt_error 'APT 复检失败'
  audit=$(dpkg --audit) || vpn_apt_error 'dpkg 复检失败'
  [[ -z $audit ]] || vpn_apt_error '仍有未配置或不完整的软件包'
  echo 'APT 依赖修复完成，dpkg 复检通过。'
}

aliyun_prerequisites() {
  detect_debian_version
  bigecho "阿里云 ECS 当前运行内核 $(uname -r)，沿用现有 APT 源，保留内核和 GRUB 启动设置。"
  export DEBIAN_FRONTEND=noninteractive
  apt-get -o Acquire::Retries=2 update || vpn_apt_error '更新现有 APT 索引失败'
  apt-get -o DPkg::Lock::Timeout=120 --no-remove -y --no-install-recommends install \
    ca-certificates curl wget iproute2 kmod || vpn_apt_error '安装基础工具失败'
  if [[ ! -c /dev/ppp ]]; then
    modprobe ppp_generic 2>/dev/null || :
    if command -v udevadm >/dev/null; then udevadm settle --timeout=5 || :; fi
  fi
  if [[ ! -c /dev/ppp ]] && ! grep -Eq '^[[:space:]]*108[[:space:]]+ppp$' /proc/devices; then
    echo "运行内核：$(uname -r)；已安装内核如下。"
    dpkg-query -W -f='${db:Status-Abbrev} ${Package} ${Version}\n' 'linux-image-*' 2>/dev/null
    exiterr '当前运行内核未提供 PPP。请先核对 ECS 启动项和可用内核。未更换内核或重启。'
  fi
  echo 'PPP 检查通过。'
}

update_apt_cache() {
  bigecho "Installing packages required for setup..."
  export DEBIAN_FRONTEND=noninteractive
  # 软件源索引已在前面更新。
}

install_setup_pkgs() {
  # 与 VPN 编译依赖合并为一次 apt-get 调用，减少 apt 开销
  # 实际安装在 install_vpn_pkgs 中统一执行
  :
}

get_default_ip() {
  def_ip=$(ip -4 route get 1 | sed 's/ uid .*//' | awk '{print $NF;exit}' 2>/dev/null)
  if check_ip "$def_ip" \
    && ! printf '%s' "$def_ip" | grep -Eq '^(10|127|172\.(1[6-9]|2[0-9]|3[0-1])|192\.168|169\.254)\.'; then
    public_ip="$def_ip"
  fi
}

detect_ip() {
  public_ip=${VPN_PUBLIC_IP:-''}
  check_ip "$public_ip" || get_default_ip
  check_ip "$public_ip" && return 0
  
  bigecho "Trying to auto discover IP of this server..."
  
  # 优先使用 ipip.sh 接口
  check_ip "$public_ip" || public_ip=$(wget -t 2 -T 10 -qO- https://ip1.ipip.sh/ 2>/dev/null)
  
  # 备选方案
  check_ip "$public_ip" || public_ip=$(dig @resolver1.opendns.com -t A -4 myip.opendns.com +short 2>/dev/null)
  check_ip "$public_ip" || public_ip=$(wget -t 2 -T 10 -qO- http://ipv4.icanhazip.com 2>/dev/null)
  check_ip "$public_ip" || public_ip=$(wget -t 2 -T 10 -qO- http://ip1.dynupdate.no-ip.com 2>/dev/null)
  
  check_ip "$public_ip" || exiterr "Cannot detect this server's public IP. Define it as variable 'VPN_PUBLIC_IP' and re-run this script."
}

install_vpn_pkgs() {
  bigecho "Installing packages required for setup and VPN..."
  local p
  local packages=(wget dnsutils openssl iptables iproute2 gawk net-tools
    libnss3-dev libnspr4-dev pkg-config libpam0g-dev libcap-ng-dev libcap-ng-utils
    libselinux1-dev flex bison gcc make libnss3-tools libcrypt-dev build-essential
    linux-libc-dev libevent-dev libsystemd-dev uuid-runtime ppp xl2tpd)
  # 复用已安装的 libcurl 开发包，避免 APT 选择卸载其它开发环境。
  if ! pkg-config --exists libcurl 2>/dev/null; then
    local curl_dev=libcurl4-gnutls-dev
    for p in libcurl4-gnutls-dev libcurl4-openssl-dev libcurl4-nss-dev; do
      if [[ $(dpkg-query -W -f='${db:Status-Status}' "$p" 2>/dev/null) == installed ]]; then
        curl_dev=$p
        break
      fi
    done
    packages+=("$curl_dev")
  fi
  if [[ $os_type == debian && ( $DEBIAN_VERSION == 12 || $DEBIAN_VERSION == 13 ) ]]; then
    packages+=(rsyslog)
  fi
  # 包安装的进度和首个错误必须显示在终端，便于定位下载及安装失败。
  apt-get -o DPkg::Lock::Timeout=120 -o Acquire::Retries=2 -y --no-remove install \
    "${packages[@]}" || vpn_apt_error 'VPN 依赖包安装失败'
  apt-get check || vpn_apt_error '安装后依赖复检失败'
}

install_fail2ban() {
  bigecho "Installing Fail2Ban to protect SSH..."
  (
    set -x
    apt-get -y --no-remove install fail2ban
  ) || echo "警告: Fail2Ban安装失败"
}

link_scripts() {
  cd /opt/src || exit 1
  /bin/mv -f ikev2setup.sh ikev2.sh 2>/dev/null
  /bin/mv -f add_vpn_user.sh addvpnuser.sh 2>/dev/null
  /bin/mv -f del_vpn_user.sh delvpnuser.sh 2>/dev/null
  echo "Linking helper scripts..."
  for sc in ikev2.sh addvpnuser.sh delvpnuser.sh; do
    [ -s "$sc" ] && chmod +x "$sc" && ln -s "/opt/src/$sc" /usr/bin 2>/dev/null
  done
}

get_helper_scripts() {
  bigecho "Downloading helper scripts..."
  base1="https://raw.githubusercontent.com/hwdsl2/setup-ipsec-vpn/master/extras"
  base2="https://gitlab.com/hwdsl2/setup-ipsec-vpn/-/raw/master/extras"
  sc1=ikev2setup.sh
  sc2=add_vpn_user.sh
  sc3=del_vpn_user.sh
  cd /opt/src || exit 1
  /bin/rm -f "$sc1" "$sc2" "$sc3"
  if wget -t 3 -T 30 -q "$base1/$sc1" "$base1/$sc2" "$base1/$sc3" 2>/dev/null; then
    link_scripts
  else
    /bin/rm -f "$sc1" "$sc2" "$sc3"
    if wget -t 3 -T 30 -q "$base2/$sc1" "$base2/$sc2" "$base2/$sc3" 2>/dev/null; then
      link_scripts
    else
      echo "Warning: Could not download helper scripts." >&2
      /bin/rm -f "$sc1" "$sc2" "$sc3"
    fi
  fi
}

get_swan_ver() {
  SWAN_VER=5.0
  base_url="https://github.com/hwdsl2/vpn-extras/releases/download/v1.0.0"
  swan_ver_url="$base_url/v1-$os_type-$os_ver-swanver"
  swan_ver_latest=$(wget -t 2 -T 10 -qO- "$swan_ver_url" 2>/dev/null | head -n 1)
  [ -z "$swan_ver_latest" ] && swan_ver_latest=$(curl -m 10 -fsL "$swan_ver_url" 2>/dev/null | head -n 1)
  if printf '%s' "$swan_ver_latest" | grep -Eq '^([3-9]|[1-9][0-9]{1,2})(\.([0-9]|[1-9][0-9]{1,2})){1,2}$'; then
    SWAN_VER="$swan_ver_latest"
  fi
  if [ -n "$VPN_SWAN_VER" ]; then
    if ! printf '%s\n%s' "4.15" "$VPN_SWAN_VER" | sort -C -V \
      || ! printf '%s\n%s' "$VPN_SWAN_VER" "$SWAN_VER" | sort -C -V; then
cat 1>&2 <<EOF
Error: Libreswan version '$VPN_SWAN_VER' is not supported.
       This script can install Libreswan 4.15+ or $SWAN_VER.
EOF
      exit 1
    else
      SWAN_VER="$VPN_SWAN_VER"
    fi
  fi
}

check_libreswan() {
  check_result=0
  ipsec_ver=$(/usr/local/sbin/ipsec --version 2>/dev/null)
  swan_ver_old=$(printf '%s' "$ipsec_ver" | sed -e 's/.*Libreswan U\?//' -e 's/\( (\|\/K\).*//')
  ipsec_bin="/usr/local/sbin/ipsec"
  if [ -n "$swan_ver_old" ] && printf '%s' "$ipsec_ver" | grep -qi 'libreswan' \
    && [ "$(find "$ipsec_bin" -mmin -10080 2>/dev/null)" ]; then
    check_result=1
    return 0
  fi
  get_swan_ver
  if [ -s "$ipsec_bin" ] && [ "$swan_ver_old" = "$SWAN_VER" ]; then
    touch "$ipsec_bin"
  fi
  [ "$swan_ver_old" = "$SWAN_VER" ] && check_result=1

  # 优先从 apt 安装（bookworm/trixie-backports 或主仓库通常有较新版本），避免耗时编译
  # 仅在尚未安装时尝试
  if [ "$check_result" = 0 ]; then
    apt_ver=$(apt-cache policy libreswan 2>/dev/null \
      | awk '/Candidate:/{print $2}' | cut -d: -f2 | cut -d- -f1)
    if [ -n "$apt_ver" ] && [ "$apt_ver" != "(none)" ] \
      && printf '%s\n%s' "4.15" "$apt_ver" | sort -C -V 2>/dev/null; then
      bigecho "apt 源提供 Libreswan $apt_ver，直接安装（跳过编译）..."
      export DEBIAN_FRONTEND=noninteractive
      if apt-get --no-remove install -y libreswan; then
        # apt 包安装路径为 /usr/sbin/ipsec，创建软链接到脚本期望路径
        mkdir -p /usr/local/sbin
        ln -sf /usr/sbin/ipsec /usr/local/sbin/ipsec 2>/dev/null || true
        check_result=1
        bigecho "Libreswan $apt_ver 安装完成（来自 apt）"
      fi
    fi
  fi
}

# 只修复 Libreswan 构建。每次独立解包，避免上一次中断留下的目标文件。
get_libreswan() {
  if [ "$check_result" != 0 ]; then
    bigecho "Libreswan 已安装，跳过构建。"
    return 0
  fi
  local archive url
  [[ "$SWAN_VER" =~ ^[0-9]+(\.[0-9]+){1,2}$ ]] || exiterr "Libreswan 版本号无效。"
  mkdir -p /opt/src || exiterr "无法创建 /opt/src。"
  SWAN_BUILD_DIR=$(mktemp -d "/opt/src/libreswan-$SWAN_VER.XXXXXXXX") || exiterr "无法创建构建目录。"
  SWAN_BUILD_LOG=$(mktemp "/var/log/libreswan-$SWAN_VER-build.XXXXXXXX") || exiterr "无法创建编译日志。"
  archive="$SWAN_BUILD_DIR/source.tar.gz"
  bigecho "下载 Libreswan $SWAN_VER，日志 $SWAN_BUILD_LOG"
  for url in "https://github.com/libreswan/libreswan/archive/v$SWAN_VER.tar.gz" \
             "https://download.libreswan.org/libreswan-$SWAN_VER.tar.gz"; do
    if ! wget -t 3 -T 30 -nv -O "$archive" "$url" >>"$SWAN_BUILD_LOG" 2>&1; then
      continue
    fi
    if [[ $SWAN_VER == 5.4.2 ]]; then
      # GitHub 发布标签与项目站提供的 tar.gz 使用不同的打包方式。
      case "$(sha256sum "$archive" | awk '{print $1}')" in
        dbab26b6a82cf4bb209c3071bb37e412a2706cf2f02fe929ecf841d052d2f530|86608c1619746dfaddb75457372e6bd9cfd71334592613eefc140abee579a19d) ;;
        *) echo "$url 的 5.4.2 源码包校验失败。" >> "$SWAN_BUILD_LOG"; continue ;;
      esac
    fi
    if tar -xzf "$archive" -C "$SWAN_BUILD_DIR" >>"$SWAN_BUILD_LOG" 2>&1 &&
       [[ -f "$SWAN_BUILD_DIR/libreswan-$SWAN_VER/Makefile" ]]; then
      return 0
    fi
  done
  tail -n 30 "$SWAN_BUILD_LOG" >&2
  exiterr "下载或解包失败，详见 $SWAN_BUILD_LOG。"
}

swan_error() {
  echo "Libreswan $SWAN_VER $1失败。以下是本次日志末尾：" >&2
  tail -n 50 "$SWAN_BUILD_LOG" >&2
  exiterr "完整日志 $SWAN_BUILD_LOG，保留现场 $SWAN_BUILD_DIR"
}

swan_make_flags() {
  cat <<'EOF'
WERROR_CFLAGS=
USE_DNSSEC=false
USE_NSS_KDF=false
FINALNSSDIR=/etc/ipsec.d
NSSDIR=/etc/ipsec.d
EOF
  if ! grep -qs IFLA_XFRM_LINK /usr/include/linux/if_link.h; then
    echo USE_XFRM_INTERFACE_IFLA_HEADER=true
  fi
  if dpkg --compare-versions "$SWAN_VER" ge 5.4; then
    # 与上游对 Bookworm 的编译兼容设置一致。根据实际头文件和 NSS 版本判断。
    if ! grep -qs XFRM_MODE_IPTFS /usr/include/linux/xfrm.h; then
      echo USE_XFRM_HEADER_COPY=true
    fi
    if ! pkg-config --atleast-version=3.118.1 nss; then
      echo USE_ML_KEM_768=false
      echo USE_ML_KEM_1024=false
    fi
    if ! pkg-config --atleast-version=3.99 nss; then
      echo USE_EDDSA=false
    fi
    if [[ -d /run/systemd/system ]]; then
      echo INITSYSTEM=systemd
    else
      echo INITSYSTEM=sysvinit
    fi
  else
    echo USE_DH2=true
  fi
}

install_libreswan() {
  [[ $check_result == 0 ]] || return 0
  local src="$SWAN_BUILD_DIR/libreswan-$SWAN_VER" version
  cd "$src" || swan_error '进入源码目录'
  pkg-config --modversion nss >> "$SWAN_BUILD_LOG" 2>&1 || swan_error '检查 libnss3-dev'
  swan_make_flags > Makefile.inc.local || swan_error '写入编译选项'
  {
    echo "Libreswan $SWAN_VER | $(uname -srmo)"
    echo "NSS $(pkg-config --modversion nss)"
    cat Makefile.inc.local
    echo '--- make -j1 base ---'
  } >> "$SWAN_BUILD_LOG"
  bigecho "正在单任务编译 Libreswan $SWAN_VER，可在另一终端查看 tail -f $SWAN_BUILD_LOG"
  make -j1 base >> "$SWAN_BUILD_LOG" 2>&1 || swan_error '编译'
  bigecho '正在安装 Libreswan...'
  echo '--- make -j1 install-base ---' >> "$SWAN_BUILD_LOG"
  make -j1 install-base >> "$SWAN_BUILD_LOG" 2>&1 || swan_error '安装'
  version=$(/usr/local/sbin/ipsec --version 2>>"$SWAN_BUILD_LOG") || swan_error '运行版本检查'
  printf '%s\n' "$version" >> "$SWAN_BUILD_LOG"
  [[ $version == *Libreswan* && $version == *"$SWAN_VER"* ]] || swan_error '核对版本'
  cd /opt/src || exit 1
  bigecho "安装检查通过，$version。日志 $SWAN_BUILD_LOG"
  # 仅清理本次成功构建的临时目录。
  if [[ $SWAN_BUILD_DIR == "/opt/src/libreswan-$SWAN_VER."???????? ]]; then
    rm -rf -- "$SWAN_BUILD_DIR"
  fi
}

# --build-only 只走日志中失败的构建阶段。不执行换源、内核、VPN 配置和重启步骤。
swan_build_only() {
  check_root
  detect_debian_version
  [[ $DEBIAN_VERSION == 12 ]] || exiterr "该单独修复入口适用于 Debian 12。"
  SWAN_VER=5.4.2
  check_result=0
  export DEBIAN_FRONTEND=noninteractive
  local packages=(ca-certificates wget build-essential libcrypt-dev linux-libc-dev
    libnss3-dev libnspr4-dev libnss3-tools pkg-config libpam0g-dev libcap-ng-dev
    libcap-ng-utils libselinux1-dev flex bison libevent-dev libsystemd-dev uuid-runtime)
  if ! pkg-config --exists libcurl 2>/dev/null; then packages+=(libcurl4-gnutls-dev); fi
  bigecho "检查编译依赖（沿用当前 APT 源）..."
  vpn_apt_repair
  apt-get -y --no-remove --no-install-recommends install "${packages[@]}" || exiterr2
  get_libreswan
  install_libreswan
  echo '本次只安装了 Libreswan，未执行后续 L2TP 配置，也不会重启服务器。'
}

create_vpn_config() {
  bigecho "Creating VPN configuration..."
  L2TP_NET=${VPN_L2TP_NET:-'192.168.18.0/24'}
  L2TP_LOCAL=${VPN_L2TP_LOCAL:-'192.168.18.1'}
  L2TP_POOL=${VPN_L2TP_POOL:-'192.168.18.2-192.168.18.250'}
  XAUTH_NET=${VPN_XAUTH_NET:-'192.168.19.0/24'}
  XAUTH_POOL=${VPN_XAUTH_POOL:-'192.168.19.2-192.168.19.250'}
  DNS_SRV1=${VPN_DNS_SRV1:-'8.8.8.8'}
  DNS_SRV2=${VPN_DNS_SRV2:-'8.8.4.4'}
  DNS_SRVS="\"$DNS_SRV1 $DNS_SRV2\""
  [ -n "$VPN_DNS_SRV1" ] && [ -z "$VPN_DNS_SRV2" ] && DNS_SRVS="$DNS_SRV1"
  
  # Create IPsec config
  conf_bk "/etc/ipsec.conf"
cat > /etc/ipsec.conf <<EOF
version 2.0

config setup
  ikev1-policy=accept
  virtual-private=%v4:10.0.0.0/8,%v4:192.168.0.0/16,%v4:172.16.0.0/12,%v4:!$L2TP_NET,%v4:!$XAUTH_NET
  uniqueids=no

conn shared
  left=%defaultroute
  leftid=$public_ip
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
  phase2alg=aes_gcm-null,aes128-sha1,aes256-sha1,aes256-sha2_512,aes128-sha2,aes256-sha2
  ikelifetime=24h
  salifetime=24h
  sha2-truncbug=no

conn l2tp-psk
  auto=add
  leftprotoport=17/1701
  rightprotoport=17/%any
  type=transport
  also=shared

conn xauth-psk
  auto=add
  leftsubnet=0.0.0.0/0
  rightaddresspool=$XAUTH_POOL
  modecfgdns=$DNS_SRVS
  leftxauthserver=yes
  rightxauthclient=yes
  leftmodecfgserver=yes
  rightmodecfgclient=yes
  modecfgpull=yes
  cisco-unity=yes
  also=shared

include /etc/ipsec.d/*.conf
EOF
  if uname -m | grep -qi '^arm'; then
    if ! modprobe -q sha512; then
      sed -i '/phase2alg/s/,aes256-sha2_512//' /etc/ipsec.conf
    fi
  fi
  
  # Specify IPsec PSK
  conf_bk "/etc/ipsec.secrets"
cat > /etc/ipsec.secrets <<EOF
%any  %any  : PSK "$VPN_IPSEC_PSK"
EOF
  
  # Create xl2tpd config
  conf_bk "/etc/xl2tpd/xl2tpd.conf"
cat > /etc/xl2tpd/xl2tpd.conf <<EOF
[global]
port = 1701

[lns default]
ip range = $L2TP_POOL
local ip = $L2TP_LOCAL
require chap = yes
refuse pap = yes
require authentication = yes
name = l2tpd
pppoptfile = /etc/ppp/options.xl2tpd
length bit = yes
EOF
  
  # Set xl2tpd options
  conf_bk "/etc/ppp/options.xl2tpd"
cat > /etc/ppp/options.xl2tpd <<EOF
+mschap-v2
ipcp-accept-local
ipcp-accept-remote
noccp
auth
mtu 1280
mru 1280
proxyarp
lcp-echo-failure 4
lcp-echo-interval 30
connect-delay 5000
ms-dns $DNS_SRV1
EOF
  if [ -z "$VPN_DNS_SRV1" ] || [ -n "$VPN_DNS_SRV2" ]; then
cat >> /etc/ppp/options.xl2tpd <<EOF
ms-dns $DNS_SRV2
EOF
  fi
  
  # Create VPN credentials
  conf_bk "/etc/ppp/chap-secrets"
cat > /etc/ppp/chap-secrets <<EOF
"$VPN_USER" l2tpd "$VPN_PASSWORD" *
EOF
  conf_bk "/etc/ipsec.d/passwd"
  VPN_PASSWORD_ENC=$(openssl passwd -1 "$VPN_PASSWORD")
cat > /etc/ipsec.d/passwd <<EOF
$VPN_USER:$VPN_PASSWORD_ENC:xauth-psk
EOF
}

update_sysctl() {
  bigecho "Updating sysctl settings..."
  if ! grep -qs "script" /etc/sysctl.conf; then
    conf_bk "/etc/sysctl.conf"
cat >> /etc/sysctl.conf <<EOF

# Added by VPN script
kernel.msgmnb = 65536
kernel.msgmax = 65536

net.ipv4.ip_forward = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.default.rp_filter = 0
net.ipv4.conf.$NET_IFACE.send_redirects = 0
net.ipv4.conf.$NET_IFACE.rp_filter = 0

net.core.wmem_max = 16777216
net.core.rmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 87380 16777216
EOF
    if modprobe -q tcp_bbr \
      && printf '%s\n%s' "4.20" "$(uname -r)" | sort -C -V \
      && [ -f /proc/sys/net/ipv4/tcp_congestion_control ]; then
cat >> /etc/sysctl.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
    fi
  fi
}

update_iptables() {
  bigecho "Updating IPTables rules..."
  IPT_FILE=/etc/iptables.rules
  IPT_FILE2=/etc/iptables/rules.v4
  ipt_flag=0
  if ! grep -qs "script" "$IPT_FILE"; then
    ipt_flag=1
  fi
  ipi='iptables -I INPUT'
  ipf='iptables -I FORWARD'
  ipp='iptables -t nat -I POSTROUTING'
  res='RELATED,ESTABLISHED'
  if [ "$ipt_flag" = 1 ]; then
    service fail2ban stop >/dev/null 2>&1
    iptables-save > "$IPT_FILE.old-$SYS_DT"
    if [[ $ALIYUN_MODE == 1 ]]; then
      $ipi 1 -p udp --dport 1701 -m policy --dir in --pol none -j DROP || exiterr '保护 L2TP 端口失败。'
    else
      $ipi 1 -p udp --dport 1701 -m policy --dir in --pol none -j ACCEPT
    fi
    $ipi 2 -m conntrack --ctstate INVALID -j DROP
    $ipi 3 -m conntrack --ctstate "$res" -j ACCEPT
    $ipi 4 -p udp -m multiport --dports 500,4500,1701 -j ACCEPT
    $ipi 5 -p udp --dport 1701 -j ACCEPT
    $ipi 6 -p udp --dport 1701 -m policy --dir in --pol ipsec -j ACCEPT

    $ipf 1 -m conntrack --ctstate INVALID -j DROP
    $ipf 2 -i "$NET_IFACE" -o ppp+ -m conntrack --ctstate "$res" -j ACCEPT
    $ipf 3 -i ppp+ -o "$NET_IFACE" -j ACCEPT
    $ipf 4 -i ppp+ -o ppp+ -j ACCEPT
    $ipf 5 -i "$NET_IFACE" -d "$XAUTH_NET" -m conntrack --ctstate "$res" -j ACCEPT
    $ipf 6 -s "$XAUTH_NET" -o "$NET_IFACE" -j ACCEPT
    $ipf 7 -s "$XAUTH_NET" -o ppp+ -j ACCEPT
    if [[ $ALIYUN_MODE == 1 ]]; then
      $ipf 1 -i ppp+ -d 100.100.100.200/32 -j DROP || exiterr '保护 ECS 元数据地址失败。'
      $ipf 1 -s "$XAUTH_NET" -d 100.100.100.200/32 -j DROP || exiterr '保护 ECS 元数据地址失败。'
    else
      iptables -A FORWARD -j DROP
    fi
    $ipp -s "$XAUTH_NET" -o "$NET_IFACE" -m policy --dir out --pol none -j MASQUERADE
    $ipp -s "$L2TP_NET" -o "$NET_IFACE" -j MASQUERADE
    echo "# Modified by VPN script" > "$IPT_FILE"
    iptables-save >> "$IPT_FILE"
    if [ -f "$IPT_FILE2" ]; then
      conf_bk "$IPT_FILE2"
      /bin/cp -f "$IPT_FILE" "$IPT_FILE2"
    fi
  fi
}

apply_gcp_mtu_fix() {
  if dmidecode -s system-product-name 2>/dev/null | grep -qi 'Google Compute Engine' \
    && ifconfig 2>/dev/null | grep "$NET_IFACE" | head -n 1 | grep -qi 'mtu 1460'; then
    bigecho "Applying fix for MTU size..."
    ifconfig "$NET_IFACE" mtu 1500
    dh_file="/etc/dhcp/dhclient.conf"
    if grep -qs "send host-name" "$dh_file" \
      && ! grep -qs "interface-mtu 1500" "$dh_file"; then
      sed -i".old-$SYS_DT" \
        "/send host-name/a \interface \"$NET_IFACE\" {\ndefault interface-mtu 1500;\nsupersede interface-mtu 1500;\n}" \
        "$dh_file"
    fi
  fi
}

enable_on_boot() {
  bigecho "Enabling services on boot..."
  IPT_PST=/etc/init.d/iptables-persistent
  IPT_PST2=/usr/share/netfilter-persistent/plugins.d/15-ip4tables
  ipt_load=1
  if [ -f "$IPT_FILE2" ] && { [ -f "$IPT_PST" ] || [ -f "$IPT_PST2" ]; }; then
    ipt_load=0
  fi
  if [ "$ipt_load" = 1 ]; then
    mkdir -p /etc/network/if-pre-up.d
cat > /etc/network/if-pre-up.d/iptablesload <<'EOF'
#!/bin/sh
iptables-restore < /etc/iptables.rules
exit 0
EOF
    chmod +x /etc/network/if-pre-up.d/iptablesload
    if [ -f /usr/sbin/netplan ]; then
      mkdir -p /etc/systemd/system
cat > /etc/systemd/system/load-iptables-rules.service <<'EOF'
[Unit]
Description = Load /etc/iptables.rules
DefaultDependencies=no

Before=network-pre.target
Wants=network-pre.target

Wants=systemd-modules-load.service local-fs.target
After=systemd-modules-load.service local-fs.target

[Service]
Type=oneshot
ExecStart=/etc/network/if-pre-up.d/iptablesload

[Install]
WantedBy=multi-user.target
EOF
      systemctl enable load-iptables-rules 2>/dev/null
    fi
  fi
  for svc in fail2ban ipsec xl2tpd; do
    update-rc.d "$svc" enable >/dev/null 2>&1
    systemctl enable "$svc" 2>/dev/null
  done
  if ! grep -qs "script" /etc/rc.local; then
    if [ -f /etc/rc.local ]; then
      conf_bk "/etc/rc.local"
      sed --follow-symlinks -i '/^exit 0/d' /etc/rc.local
    else
      echo '#!/bin/sh' > /etc/rc.local
    fi
    rc_delay=15
    if uname -m | grep -qi '^arm'; then
      rc_delay=60
    fi
cat >> /etc/rc.local <<EOF

# Added by VPN script
(sleep $rc_delay
[ ! -c /dev/ppp ] && { modprobe ppp_generic 2>/dev/null || modprobe ppp 2>/dev/null || mknod /dev/ppp c 108 0; chmod 0660 /dev/ppp 2>/dev/null; }
service ipsec restart
service xl2tpd restart
echo 1 > /proc/sys/net/ipv4/ip_forward)&
exit 0
EOF
  fi
}

start_services() {
  bigecho "Starting services..."
  sysctl -e -q -p
  chmod +x /etc/rc.local
  chmod 600 /etc/ipsec.secrets* /etc/ppp/chap-secrets* /etc/ipsec.d/passwd*
  mkdir -p /run/pluto

  # 确保 /dev/ppp 设备节点存在
  # cloud 内核通常将 PPP 编译进内核（CONFIG_PPP=y）而非作为可加载模块，
  # 此时 modprobe 会报 "not found"，但直接 mknod 即可正常使用
  if [ ! -c /dev/ppp ]; then
    # 先尝试 modprobe（标准内核），失败则忽略
    modprobe ppp_generic 2>/dev/null || modprobe ppp 2>/dev/null || true
    # 若模块加载后设备节点仍未出现，手动创建（适用于内置 PPP 的 cloud 内核）
    if [ ! -c /dev/ppp ]; then
      mknod /dev/ppp c 108 0
      chmod 0660 /dev/ppp
    fi
  fi
  # 仅当模块存在时才写入 /etc/modules（内置情况下无需写入）
  if find /lib/modules/"$(uname -r)" -name 'ppp_generic.ko*' 2>/dev/null | grep -q .; then
    if ! grep -q '^ppp_generic' /etc/modules 2>/dev/null; then
      echo 'ppp_generic' >> /etc/modules
    fi
  fi

  service fail2ban restart 2>/dev/null
  service ipsec restart 2>/dev/null
  service xl2tpd restart 2>/dev/null
}

add_check_script() {
  bigecho "添加 VPN 规则检测脚本..."

  # 创建检测脚本，使用检测到的网络接口
  cat > /usr/local/bin/check-vpn-rules.sh <<EOF
#!/bin/bash

NET_IFACE="$NET_IFACE"
RULE1="-s 192.168.19.0/24 -o \$NET_IFACE -m policy --dir out --pol none -j MASQUERADE"
RULE2="-s 192.168.18.0/24 -o \$NET_IFACE -j MASQUERADE"

if ! /sbin/iptables-save -t nat | grep -q -- "\$RULE1"; then
    /sbin/iptables -t nat -I POSTROUTING -s 192.168.19.0/24 -o \$NET_IFACE -m policy --dir out --pol none -j MASQUERADE
fi

if ! /sbin/iptables-save -t nat | grep -q -- "\$RULE2"; then
    /sbin/iptables -t nat -I POSTROUTING -s 192.168.18.0/24 -o \$NET_IFACE -j MASQUERADE
fi
EOF

  # 设置权限
  chmod +x /usr/local/bin/check-vpn-rules.sh

  # 配置 rc.local
  if [ ! -f /etc/rc.local ]; then
    echo '#!/bin/sh -e' > /etc/rc.local
    chmod +x /etc/rc.local
  fi

  if ! grep -q check-vpn-rules /etc/rc.local; then
    sed -i '/exit 0/d' /etc/rc.local
    echo '/usr/local/bin/check-vpn-rules.sh' >> /etc/rc.local
    echo 'exit 0' >> /etc/rc.local
  fi

  bigecho "检测脚本已配置，使用网络接口: $NET_IFACE"
}

show_vpn_info() {
  if [[ $ALIYUN_MODE == 1 ]]; then
    if ! systemctl is-active --quiet ipsec || ! systemctl is-active --quiet xl2tpd; then
      journalctl -u ipsec -u xl2tpd -n 35 --no-pager >&2
      exiterr 'IPsec 或 xl2tpd 未启动，未重启服务器。'
    fi
    echo "IPsec 和 xl2tpd 服务已启动。公网 IP $public_ip，网卡 $NET_IFACE。请用客户端实际连接验证。"
    echo "用户名、密码和预共享密钥沿用脚本顶部设置。阿里云模式不会自动重启。"
    return 0
  fi
cat <<EOF

================================================
VPN服务器安装完成！

服务器IP: $public_ip
IPsec PSK: $VPN_IPSEC_PSK
用户名: $VPN_USER
密码: $VPN_PASSWORD

网络接口: $NET_IFACE
Debian版本: $DEBIAN_VERSION ($DEBIAN_CODENAME)

重要提示：
1. 请记录以上VPN连接信息
2. 系统将在5秒后自动重启以确保所有配置生效
3. 重启后VPN服务将自动启动

================================================
EOF
  
  if [ ! -e /dev/ppp ]; then
cat <<'EOF'
警告: 检测到容器环境，可能需要额外配置
================================================
EOF
  fi
  
  echo "系统将在5秒后重启..."
  sleep 5
  reboot
}

vpnsetup() {
  check_root
  check_vz
  check_lxc
  vpn_apt_repair
  if [[ $ALIYUN_MODE == 1 ]]; then
    aliyun_prerequisites
  else
    install_essential_tools
    upxtom
  fi
  check_os
  check_iface
  check_creds
  check_dns
  check_server_dns
  check_client_name
  check_subnets
  check_iptables
  if [[ $ALIYUN_MODE != 1 ]]; then disable_firewall; fi
  vpn_apt_repair
  check_libreswan
  start_setup
  wait_for_apt
  update_apt_cache
  install_setup_pkgs
  detect_ip
  install_vpn_pkgs
  install_fail2ban
  get_helper_scripts
  get_libreswan
  install_libreswan
  create_vpn_config
  update_sysctl
  update_iptables
  apply_gcp_mtu_fix
  enable_on_boot
  add_check_script
  start_services
  show_vpn_info
}

# 解析参数
ALIYUN_MODE=0
case "${1:-}" in
  --repair-apt)
    check_root
    vpn_apt_repair
    exit 0 ;;
  --build-only)
    swan_build_only
    exit $? ;;
  aliyun) ALIYUN_MODE=1 ;;
  '')
    if grep -Eiq 'Alibaba|Aliyun' /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name 2>/dev/null; then
      ALIYUN_MODE=1
    fi ;;
  *) exiterr "用法：bash $0 [aliyun|--repair-apt|--build-only]" ;;
esac
if [[ $ALIYUN_MODE == 1 ]]; then
  echo '阿里云模式：保留原有软件源和现有内核，不主动修改 GRUB 默认启动项，不自动重启。'
  echo '请在安全组中将 UDP 500/4500 限制在可信客户端来源，勿向公网开放 UDP 1701。'
fi
vpnsetup "$@"
