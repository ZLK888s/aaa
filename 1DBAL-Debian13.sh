#!/bin/bash
# 1DBAL IPsec/L2TP + XAuth，按上传的 1DBAL-Debian13.sh 修改。
# Debian 11/12/13 (systemd)。会停用防火墙并自动重启。请先确认云安全组和控制台访问。
# Debian 12/13 amd64 会在验证标准内核可用后自动移除 cloud 内核。
# 默认安装；--check 只诊断；--repair-apt 只修复软件包状态。兼容 aliyun 参数。
set +x
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
umask 022

exiterr() { printf '错误：%s\n' "$*" >&2; exit 1; }
bigecho() { printf '\n## %s\n' "$*"; }
usage() {
  cat <<'HELP'
用法：bash 1DBAL-Debian13-fixed.sh [aliyun] [--check | --repair-apt]
  默认        修复依赖并安装 VPN。请在专用服务器上运行，会备份并更新 VPN 配置。
              停用 firewalld、UFW 和 netfilter-persistent，完成后自动重启。
              在 Debian 12/13 amd64 上自动切换标准内核，验证后删除云内核。
  --check     用本机已有的软件包索引诊断，不更新索引、不安装软件。
  --repair-apt  更新索引，尝试修复依赖并验证，不执行 VPN 配置。
默认生成随机密码和预共享密钥。可设置 VPN_PUBLIC_IP 指定服务器公网 IPv4。
HELP
}

check_os() {
  [[ -r /etc/os-release ]] || exiterr '找不到 /etc/os-release。'
  # shellcheck source=/dev/null
  . /etc/os-release
  [[ ${ID:-} == debian && ${VERSION_ID:-} =~ ^(11|12|13)$ ]] ||
    exiterr '本版适用于 Debian 11、12 或 13。'
  DEBIAN_VERSION=$VERSION_ID
  bigecho "Debian $DEBIAN_VERSION，使用当前 APT 源"
}

# 仅使用发行版的二进制包。Libreswan 不需要额外安装 gcc、libcurl 开发包等。
packages=(ca-certificates curl openssl iproute2 iptables kmod procps
          libnss3-tools libreswan ppp xl2tpd)
apt_run() {
  apt-get -o DPkg::Lock::Timeout=120 -o Acquire::Retries=2 "$@"
}

apt_diagnostics() {
  bigecho "dpkg 未完成的操作"
  dpkg --audit || :
  bigecho "已锁定的软件包"
  apt-mark showhold || :
  bigecho "VPN 相关软件包版本"
  apt-cache policy libreswan ppp xl2tpd libnss3 libcurl4-gnutls-dev \
    libsystemd-dev libsystemd0 libpam0g libpam0g-dev || :
}

apt_error() {
  apt_diagnostics >&2
  exiterr "$1。请检查上面的 Depends、Conflicts、held 或 dpkg 提示。未强制移除或解锁任何包。"
}

check_only() {
  local rc=0
  apt_diagnostics
  bigecho '模拟修复依赖，不改动系统'
  apt_run -s --no-remove --fix-broken install || rc=1
  bigecho '模拟安装 VPN 所需软件包'
  apt_run -s --no-remove --no-install-recommends install "${packages[@]}" || rc=1
  if (( rc )); then
    exiterr '模拟失败。请查看上方具体包名和版本。'
  fi
  echo '模拟完成。未执行安装。'
}

repair_apt() {
  local pending=0
  export DEBIAN_FRONTEND=noninteractive
  bigecho '更新软件包索引'
  apt_run -o APT::Update::Error-Mode=any update || apt_error '更新失败，请先检查当前镜像和 DNS'
  bigecho '检查未完成的 dpkg 配置和依赖'
  # 若上一次 dpkg 被中断，apt-get 有时会要求先运行这一步。
  # 缺少依赖时它也可能失败，此时继续由 APT 给出修复方案。
  if ! dpkg --configure -a; then
    pending=1
    echo 'dpkg 尚有未完成配置，继续尝试修复依赖。' >&2
  fi
  if ! apt_run check || (( pending )); then
    bigecho '模拟修复，禁止卸载现有包'
    apt_run -s --no-remove --fix-broken install || apt_error '没有可直接应用的修复方案'
    apt_run -y --no-remove --fix-broken install || apt_error '依赖修复失败'
    dpkg --configure -a || apt_error 'dpkg 配置仍未完成'
    apt_run check || apt_error '软件包依赖仍有问题'
  fi
  echo 'APT 依赖检查通过。'
}

install_vpn_pkgs() {
  bigecho '使用 Debian 的 Libreswan、PPP 和 xl2tpd 软件包'
  local -a args=(--no-remove --no-install-recommends install "${packages[@]}")
  apt_run -s "${args[@]}" || apt_error '模拟安装失败'
  apt_run -y "${args[@]}" || apt_error '安装 VPN 依赖失败'
  apt_run check || apt_error '安装后依赖检查失败'
}

install_fail2ban() {
  # 与原版一样，Fail2Ban 不可用时给出警告；若出现损坏的依赖，停止安装。
  local -a args=(--no-remove --no-install-recommends install fail2ban python3-systemd rsyslog)
  bigecho '安装 Fail2Ban 和日志支持'
  if ! apt_run -s "${args[@]}" || ! apt_run -y "${args[@]}"; then
    echo '警告：Fail2Ban 或日志组件未能安装，请检查上面的 APT 提示。' >&2
    apt_run check || apt_error '安装 Fail2Ban 后依赖异常'
  fi
}

check_ppp() {
  local kernel arch
  kernel=$(uname -r)
  if ! grep -Eq '^[[:space:]]*108[[:space:]]+ppp$' /proc/devices; then
    modprobe ppp_generic 2>/dev/null || :
  fi
  if ! grep -Eq '^[[:space:]]*108[[:space:]]+ppp$' /proc/devices; then
    arch=$(dpkg --print-architecture)
    echo "当前内核 $kernel 未注册 PPP，L2TP 无法运行。" >&2
    if [[ $arch == amd64 || $arch == arm64 ]]; then
      echo "虚拟机可先安装标准内核：apt-get --no-remove install linux-image-$arch" >&2
      echo '请保留旧内核，通过云控制台选择支持 PPP 的内核启动后再运行本脚本。' >&2
    fi
    exiterr '容器需由宿主机提供 PPP。脚本没有删除内核、修改 GRUB 或重启。'
  fi
  if [[ ! -e /dev/ppp ]]; then
    mknod -m 600 /dev/ppp c 108 0 || exiterr '无法创建 /dev/ppp。'
  fi
  if [[ ! -c /dev/ppp ]] || ! (exec 3<>/dev/ppp); then
    exiterr '无法访问 /dev/ppp，请检查设备权限。'
  fi
}

check_ip() {
  local octet
  [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  for octet in ${1//./ }; do
    (( 10#$octet < 256 )) || return 1
  done
}

detect_ip() {
  local route url
  route=$(ip -4 route get 1.1.1.1) || exiterr '找不到 IPv4 默认路由。'
  NET_IFACE=$(awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1);exit}}' <<<"$route")
  [[ $NET_IFACE =~ ^[[:alnum:]_.:-]+$ ]] || exiterr '未检测到有效网卡。'
  public_ip=${VPN_PUBLIC_IP:-}
  if [[ -z $public_ip ]]; then
    # 仅使用纯文本 IPv4 结果，绝不下载或执行 IP 查询脚本。
    for url in https://api.ipify.org https://ipv4.icanhazip.com; do
      public_ip=$(curl -4fsS --connect-timeout 5 --max-time 10 --max-filesize 64 "$url") || continue
      if check_ip "$public_ip"; then break; fi
      public_ip=
    done
  fi
  check_ip "$public_ip" || exiterr '请用 VPN_PUBLIC_IP=公网IPv4 bash 脚本路径 手动指定地址。'
  echo "网卡 $NET_IFACE，公网 IPv4 $public_ip"
}

# Debian 12/13 amd64：先试启动标准内核，确认 PPP 可用再移除 cloud 内核。
# 只在需要切换内核时注册一次续装，万一切换失败也不会循环重启。
resume_dir=/var/lib/1dbal
resume_unit=1dbal-resume.service

running_kernel() { uname -r; }

kernel_ready() {
  local k=$1
  [[ $k =~ ^[0-9][a-zA-Z0-9.+_-]*-amd64$ && $k != *-cloud-* &&
     -s /boot/vmlinuz-$k && -s /boot/initrd.img-$k && -d /lib/modules/$k ]] &&
    grep -Eq '^CONFIG_PPP=(y|m)$' "/boot/config-$k"
}

# 从 GRUB 配置中取实际菜单 ID，兼容不同语言的菜单标题。
grub_entry() {
  awk -F"'" -v k="$1" '
    /^[[:space:]]*submenu / {
      for(i=2;i<=NF;i+=2) if(index($i,"gnulinux-advanced-")==1) subid=$i
    }
    /^[[:space:]]*menuentry / {
      for(i=2;i<=NF;i+=2) if(index($i,"gnulinux-" k "-advanced-")==1) {
        if($0 ~ /^menuentry /) print $i
        else if(subid!="") print subid ">" $i
        exit
      }
    }' "$2"
}

list_kernels() {
  dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 'linux-image-*' |
    awk '$1=="ii" {print $2}' | sort -Vr
}

schedule_resume() {
  local k=$1 entry=$2 var
  [[ -f ${BASH_SOURCE[0]} ]] || exiterr '切换内核需要从已保存的 .sh 文件执行。'
  install -d -m 700 "$resume_dir"
  install -m 700 "${BASH_SOURCE[0]}" "$resume_dir/installer.sh"
  # 私有文件只用于把已验证的安装参数带到第一次重启后。
  (
    umask 077
    : > "$resume_dir/options"
    for var in VPN_PUBLIC_IP VPN_USER VPN_PASSWORD VPN_IPSEC_PSK VPN_L2TP_NET \
      VPN_L2TP_LOCAL VPN_L2TP_POOL VPN_XAUTH_NET VPN_XAUTH_POOL VPN_DNS_SRV1 VPN_DNS_SRV2; do
      if [[ -v $var ]]; then printf '%s=%q\n' "$var" "${!var}" >> "$resume_dir/options"; fi
    done
    printf '%s\n' "$k" > "$resume_dir/expected"
  )
  cat > "/etc/systemd/system/$resume_unit" <<'UNIT'
[Unit]
Description=Continue 1DBAL VPN setup after kernel switch
Wants=network-online.target
After=network-online.target
ConditionPathExists=/var/lib/1dbal/expected

[Service]
Type=exec
ExecStart=/bin/bash /var/lib/1dbal/installer.sh --resume
Restart=no

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable "$resume_unit"
  if ! grub-reboot "$entry" || ! grub-editenv /boot/grub/grubenv list | grep -Fx "next_entry=$entry" >/dev/null; then
    systemctl disable "$resume_unit" || :
    rm -f "$resume_dir/expected" "$resume_dir/options"
    exiterr '无法确认 GRUB 下次启动项，已保留云内核，不重启。'
  fi
  echo "下次启动 $k。续装进度可用 journalctl -u $resume_unit -f 查看。"
  reboot_in_five
  exit 0
}

resume_setup() {
  local expected
  [[ -s $resume_dir/expected && -f $resume_dir/options ]] || exiterr '没有等待续装的任务。'
  read -r expected < "$resume_dir/expected"
  rm -f "$resume_dir/expected"
  systemctl disable "$resume_unit"
  # shellcheck source=/dev/null
  source "$resume_dir/options"
  rm -f "$resume_dir/options"
  [[ $(running_kernel) == "$expected" ]] ||
    exiterr '未进入预定的标准内核。保留云内核并停止，不会再次重启。'
  bigecho "已切换到 $expected，继续安装"
}

prepare_kernel() {
  local current package k entry names
  current=$(running_kernel)
  [[ $current == *-cloud-amd64 ]] || return 0
  [[ $DEBIAN_VERSION == 12 || $DEBIAN_VERSION == 13 ]] ||
    exiterr '仅在 Debian 12/13 amd64 上自动切换云内核。'
  for package in update-grub grub-reboot grub-editenv; do
    command -v "$package" >/dev/null || exiterr "找不到 $package，未移除当前内核。"
  done
  bigecho '安装标准内核，暂时保留正在运行的 cloud 内核'
  apt_run -y --no-remove install linux-image-amd64 || apt_error '标准内核安装失败'
  update-grub
  names=$(list_kernels)
  while read -r package; do
    k=${package#linux-image-}
    kernel_ready "$k" || continue
    entry=$(grub_entry "$k" /boot/grub/grub.cfg)
    [[ -n $entry ]] || continue
    schedule_resume "$k" "$entry"
  done <<< "$names"
  exiterr '未找到含 PPP、initramfs 和 GRUB 启动项的标准内核。已保留云内核。'
}

remove_cloud_kernels() {
  local current package plan target names action
  local -a cloud=()
  current=$(running_kernel)
  [[ $DEBIAN_VERSION == 12 || $DEBIAN_VERSION == 13 ]] || return 0
  [[ $current == *-amd64 && $current != *-cloud-* ]] || return 0
  names=$(list_kernels)
  while read -r package; do
    case "$package" in
      linux-image-cloud-amd64|linux-image-[0-9]*-cloud-amd64) cloud+=("$package") ;;
    esac
  done <<< "$names"
  (( ${#cloud[@]} )) || return 0
  kernel_ready "$current" || exiterr '当前标准内核启动文件或 PPP 配置不完整，未删除云内核。'
  grep -Fx "linux-image-$current" <<< "$names" >/dev/null ||
    exiterr '当前内核没有匹配的已安装镜像包，未删除云内核。'
  # 确保标准内核元包持续接收更新。保留云内核直到完整检查通过。
  apt_run -y --no-remove install linux-image-amd64 || apt_error '安装标准内核元包失败'
  update-grub
  target=$(grub_entry "$current" /boot/grub/grub.cfg)
  [[ -n $target ]] || exiterr '未找到正在使用的标准内核 GRUB 项，未删除云内核。'
  bigecho "标准内核和 PPP 已确认，准备自动移除：${cloud[*]}"
  plan=$(apt_run -s remove "${cloud[@]}") || apt_error '模拟删除云内核失败'
  printf '%s\n' "$plan"
  while read -r action package _; do
    case "$action" in
      Remv|Purg)
        [[ " ${cloud[*]} " == *" $package "* ]] ||
          exiterr "还需删除其他软件包 $package，已中止。"
        ;;
    esac
  done <<< "$plan"
  apt_run -y remove "${cloud[@]}" || apt_error '移除云内核失败'
  update-grub
  kernel_ready "$current" && [[ -n $(grub_entry "$current" /boot/grub/grub.cfg) ]] ||
    exiterr '移除后启动项检查未通过，请在云控制台确认引导配置，暂不重启。'
  apt_run check || apt_error '内核切换后依赖检查失败'
}

disable_firewall() {
  bigecho '按原脚本关闭 firewalld、UFW 和 netfilter-persistent，再应用 VPN 规则'
  if systemctl cat firewalld.service >/dev/null 2>&1 &&
     [[ $(systemctl is-enabled firewalld.service 2>/dev/null || :) != masked ]]; then
    systemctl stop firewalld.service
    systemctl disable firewalld.service
    systemctl mask firewalld.service
  fi
  if command -v ufw >/dev/null; then
    ufw disable
    if systemctl cat ufw.service >/dev/null 2>&1; then
      systemctl stop ufw.service
      systemctl disable ufw.service
    fi
  fi
  if systemctl cat netfilter-persistent.service >/dev/null 2>&1; then
    systemctl stop netfilter-persistent.service
    systemctl disable netfilter-persistent.service
  fi
}

reboot_in_five() {
  echo '5 秒后自动重启，SSH 会断开。'
  sleep 5
  systemctl reboot
}

check_creds() {
  local -a saved=()
  # 重跑时沿用本修复版生成的凭据，以免更改已连接客户端的密码。
  if [[ -z ${VPN_USER:-}${VPN_PASSWORD:-}${VPN_IPSEC_PSK:-} ]]; then
    if [[ -f /etc/1dbal/credentials ]]; then
      mapfile -t saved < /etc/1dbal/credentials
      [[ ${#saved[@]} == 3 ]] || exiterr '已有凭据文件不完整，请检查 /etc/1dbal/credentials。'
      VPN_USER=${saved[0]}
      VPN_PASSWORD=${saved[1]}
      VPN_IPSEC_PSK=${saved[2]}
    else
      VPN_USER=vpnuser
      VPN_PASSWORD=$(openssl rand -hex 16)
      VPN_IPSEC_PSK=$(openssl rand -hex 24)
    fi
  fi
  [[ ${VPN_USER:-} =~ ^[a-zA-Z0-9_.-]{1,64}$ &&
     ${VPN_PASSWORD:-} =~ ^[a-zA-Z0-9_@%+=.-]{12,64}$ &&
     ${VPN_IPSEC_PSK:-} =~ ^[a-zA-Z0-9_@%+=.-]{20,64}$ ]] ||
    exiterr '如需自定义凭据，请同时提供 VPN_USER、VPN_PASSWORD（12–64 位）、VPN_IPSEC_PSK（20–64 位），建议使用字母数字。'
}

check_settings() {
  L2TP_NET=${VPN_L2TP_NET:-'192.168.18.0/24'}
  L2TP_LOCAL=${VPN_L2TP_LOCAL:-'192.168.18.1'}
  L2TP_POOL=${VPN_L2TP_POOL:-'192.168.18.2-192.168.18.250'}
  XAUTH_NET=${VPN_XAUTH_NET:-'192.168.19.0/24'}
  XAUTH_POOL=${VPN_XAUTH_POOL:-'192.168.19.2-192.168.19.250'}
  DNS_SRV1=${VPN_DNS_SRV1:-'8.8.8.8'}
  DNS_SRV2=${VPN_DNS_SRV2:-'8.8.4.4'}
  DNS_SRVS="\"$DNS_SRV1 $DNS_SRV2\""
  [ -n "${VPN_DNS_SRV1:-}" ] && [ -z "${VPN_DNS_SRV2:-}" ] && DNS_SRVS="$DNS_SRV1"

  local value
  for value in "$DNS_SRV1" "$DNS_SRV2" "$L2TP_LOCAL"; do
    check_ip "$value" || exiterr 'DNS 或 L2TP 本地地址无效。'
  done
  for value in "$L2TP_NET" "$XAUTH_NET"; do
    if [[ ! $value =~ ^[0-9.]+/([1-9]|[12][0-9]|3[0-2])$ ]] || ! check_ip "${value%/*}"; then
      exiterr 'VPN 网段格式应为 IPv4/前缀长度。'
    fi
  done
  for value in "$L2TP_POOL" "$XAUTH_POOL"; do
    if [[ $value != *-* ]] || ! check_ip "${value%-*}" || ! check_ip "${value#*-}"; then
      exiterr 'VPN 地址池格式应为起始IPv4-结束IPv4。'
    fi
  done
}

create_vpn_config() {
  local ike_selection=ikev2=no swan_version
  swan_version=$(dpkg-query -W -f='${Version}' libreswan)
  if dpkg --compare-versions "$swan_version" ge 5; then
    ike_selection=keyexchange=ikev1
  fi
  # 先在私有目录中生成配置，检查通过后再部署。
cat > "$stage"/etc/ipsec.conf <<EOF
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
  $ike_selection
  ike=aes256-sha2;modp2048,aes256-sha2;modp3072,aes256-sha2;modp4096,aes128-sha2;modp2048,aes128-sha2;modp3072,aes256-sha1;modp2048,aes128-sha1;modp2048
  esp=aes_gcm-null,aes128-sha1,aes256-sha1,aes256-sha2_512,aes128-sha2,aes256-sha2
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
  xauthby=file
  rightxauthclient=yes
  leftmodecfgserver=yes
  rightmodecfgclient=yes
  modecfgpull=yes
  cisco-unity=yes
  also=shared

include /etc/ipsec.d/*.conf
EOF
  if [[ $(uname -m) == arm* ]]; then
    if ! modprobe -q sha512; then
      sed -i '/esp=/s/,aes256-sha2_512//' "$stage"/etc/ipsec.conf
    fi
  fi

  # IPsec 预共享密钥
cat > "$stage"/etc/ipsec.secrets <<EOF
%any  %any  : PSK "$VPN_IPSEC_PSK"
EOF

  # L2TP 服务
cat > "$stage"/etc/xl2tpd/xl2tpd.conf <<EOF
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

  # PPP 选项
cat > "$stage"/etc/ppp/options.xl2tpd <<EOF
require-mschap-v2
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
  if [ -z "${VPN_DNS_SRV1:-}" ] || [ -n "${VPN_DNS_SRV2:-}" ]; then
cat >> "$stage"/etc/ppp/options.xl2tpd <<EOF
ms-dns $DNS_SRV2
EOF
  fi

  # PPP 和 XAuth 账户
  if [[ -f /etc/ppp/chap-secrets ]]; then
    awk -v u="$VPN_USER" '!(($1==u || $1=="\"" u "\"") && $2=="l2tpd")' \
      /etc/ppp/chap-secrets > "$stage"/etc/ppp/chap-secrets
  fi
cat >> "$stage"/etc/ppp/chap-secrets <<EOF
"$VPN_USER" l2tpd "$VPN_PASSWORD" *
EOF
  local VPN_PASSWORD_ENC
  VPN_PASSWORD_ENC=$(openssl passwd -6 -stdin <<<"$VPN_PASSWORD")
  if [[ -f /etc/ipsec.d/passwd ]]; then
    awk -F: -v u="$VPN_USER" '!($1==u && $3=="xauth-psk")' \
      /etc/ipsec.d/passwd > "$stage"/etc/ipsec.d/passwd
  fi
cat >> "$stage"/etc/ipsec.d/passwd <<EOF
$VPN_USER:$VPN_PASSWORD_ENC:xauth-psk
EOF
}

# 只插入本 VPN 所需的规则，不清空规则表，不改 INPUT/FORWARD 的默认策略。
# 拒绝未经 IPsec 保护的 1701，避免暴露明文 L2TP。
write_network_config() {
  cat > "$stage/etc/sysctl.d/90-1dbal-vpn.conf" <<'EOF'
net.ipv4.ip_forward = 1
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
EOF
  {
    echo '#!/bin/bash'
    echo 'set -eu'
    echo 'export PATH=/usr/sbin:/usr/bin:/sbin:/bin'
    printf 'netif=%q\nl2tp=%q\nxauth=%q\n' "$NET_IFACE" "$L2TP_NET" "$XAUTH_NET"
    cat <<'RULES'
rule() {
  local table=$1 chain=$2
  shift 2
  iptables -w 10 -t "$table" -C "$chain" "$@" 2>/dev/null ||
    iptables -w 10 -t "$table" -I "$chain" 1 "$@"
}
rule filter INPUT -p udp --dport 1701 -m policy --dir in --pol none -j DROP
rule filter INPUT -p udp --dport 1701 -m policy --dir in --pol ipsec -j ACCEPT
rule filter INPUT -i "$netif" -p udp -m multiport --dports 500,4500 -j ACCEPT
rule filter FORWARD -i ppp+ -s "$l2tp" -o "$netif" -j ACCEPT
rule filter FORWARD -i "$netif" -o ppp+ -d "$l2tp" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
rule filter FORWARD -s "$xauth" -o "$netif" -m policy --dir in --pol ipsec -j ACCEPT
rule filter FORWARD -i "$netif" -d "$xauth" -m policy --dir out --pol ipsec -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
rule nat POSTROUTING -s "$l2tp" -o "$netif" -j MASQUERADE
rule nat POSTROUTING -s "$xauth" -o "$netif" -m policy --dir out --pol none -j MASQUERADE
RULES
  } > "$stage/usr/local/sbin/1dbal-vpn-rules"
  cat > "$stage/etc/systemd/system/1dbal-vpn-rules.service" <<'UNIT'
[Unit]
Description=Apply 1DBAL IPsec and L2TP rules
After=systemd-modules-load.service netfilter-persistent.service nftables.service ufw.service firewalld.service
Before=ipsec.service xl2tpd.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/1dbal-vpn-rules
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
  cat > "$stage/etc/systemd/system/xl2tpd.service.d/1dbal.conf" <<'UNIT'
[Unit]
Requires=1dbal-vpn-rules.service
After=1dbal-vpn-rules.service ipsec.service
UNIT
  printf '%s\n' ppp_generic > "$stage/etc/modules-load.d/1dbal-ppp.conf"
}

stage_files() {
  local dir
  stage=$(mktemp -d /run/1dbal.XXXXXXXX)
  for dir in /etc/{1dbal,ipsec.d,xl2tpd,ppp,sysctl.d,modules-load.d,systemd/system/xl2tpd.service.d} /usr/local/sbin; do
    mkdir -p "$stage$dir"
  done
  printf '%s\n' "$VPN_USER" "$VPN_PASSWORD" "$VPN_IPSEC_PSK" > "$stage/etc/1dbal/credentials"
  create_vpn_config
  write_network_config
  bash -n "$stage/usr/local/sbin/1dbal-vpn-rules"
  /usr/libexec/ipsec/addconn --config "$stage/etc/ipsec.conf" --checkconfig ||
    exiterr 'Libreswan 配置检查失败，未覆盖原 VPN 配置。'
}

deploy_files() {
  local path mode
  local -a files=(
    /etc/ipsec.conf /etc/ipsec.secrets /etc/ipsec.d/passwd /etc/ppp/chap-secrets
    /etc/ppp/options.xl2tpd /etc/xl2tpd/xl2tpd.conf /etc/1dbal/credentials
    /etc/sysctl.d/90-1dbal-vpn.conf /etc/modules-load.d/1dbal-ppp.conf
    /usr/local/sbin/1dbal-vpn-rules /etc/systemd/system/1dbal-vpn-rules.service
    /etc/systemd/system/xl2tpd.service.d/1dbal.conf
  )
  backup=$(mktemp -d /var/backups/1dbal-XXXXXXXX)
  echo "原配置备份目录：$backup"
  for path in "${files[@]}"; do
    if [[ -e $path || -L $path ]]; then
      # 先建目标目录，避开 Debian 12 的 cp -a --parents 绝对路径问题。
      mkdir -p -- "$backup${path%/*}"
      cp -a -- "$path" "$backup$path"
    else
      printf '%s\n' "$path" >> "$backup/new-files"
    fi
  done
  iptables-save > "$backup/iptables.v4"
  install -d -m 700 /etc/1dbal
  for path in "${files[@]}"; do
    case "$path" in
      /usr/local/sbin/*) mode=755 ;;
      /etc/systemd/*|/etc/sysctl.d/*|/etc/modules-load.d/*) mode=644 ;;
      *) mode=600 ;;
    esac
    install -D -m "$mode" "$stage$path" "$path"
  done
}

start_services() {
  local svc
  systemctl daemon-reload
  systemctl enable 1dbal-vpn-rules.service ipsec.service xl2tpd.service
  for svc in 1dbal-vpn-rules ipsec xl2tpd; do
    if ! systemctl restart "$svc.service" || ! systemctl is-active --quiet "$svc.service"; then
      exiterr "服务 $svc 启动失败。用 journalctl -u $svc -n 40 --no-pager 查看原因。原配置在 $backup"
    fi
  done
  sysctl -q -p /etc/sysctl.d/90-1dbal-vpn.conf
  [[ $(sysctl -n net.ipv4.ip_forward) == 1 ]] || exiterr 'IPv4 转发未开启。'
  if systemctl cat fail2ban.service >/dev/null 2>&1; then
    if ! systemctl enable fail2ban.service || ! systemctl restart fail2ban.service; then
      echo '警告：Fail2Ban 没有正常启动，请查看 journalctl -u fail2ban。' >&2
    fi
  fi
}

show_vpn_info() {
  bigecho 'VPN 服务已启动，请从客户端测试连接。'
  echo "服务器 IPv4：$public_ip"
  if [[ -t 1 ]]; then
    printf '用户名：%s\n密码：%s\nIPsec 预共享密钥：%s\n' "$VPN_USER" "$VPN_PASSWORD" "$VPN_IPSEC_PSK"
  fi
  echo '凭据保存在 /etc/1dbal/credentials，依次为用户名、密码、预共享密钥。请勿外发。'
  echo '在云安全组中允许来自 VPN 客户端的 UDP 500 和 4500。不要向公网开放明文 UDP 1701。'
}

vpnsetup() {
  local mode=install arg
  for arg in "$@"; do
    case "$arg" in
      -h|--help) usage; return 0 ;;
      aliyun) : ;;  # 所有模式都沿用当前源
      --check|--repair-apt|--resume)
        [[ $mode == install ]] || exiterr '请选择一种模式。'
        mode=$arg ;;
      *) usage >&2; exiterr "未知参数：$arg" ;;
    esac
  done
  [[ $EUID == 0 ]] || exiterr '请使用 root 运行。'
  check_os
  if [[ $mode == --check ]]; then check_only; return 0; fi
  exec 9>/run/1dbal-install.lock
  flock -n 9 || exiterr '另一个安装进程正在运行。'
  if [[ $mode == --resume ]]; then resume_setup; fi
  repair_apt
  if [[ $mode == --repair-apt ]]; then return 0; fi
  [[ -d /run/systemd/system ]] || exiterr 'VPN 服务需要 systemd。'
  check_settings
  echo '将自动处理云内核、停用防火墙并重启。请确保云安全组已限制管理端口。'
  install_vpn_pkgs
  prepare_kernel
  check_ppp
  detect_ip
  iptables -w 10 -nL INPUT >/dev/null || exiterr '系统不允许管理 iptables。'
  install_fail2ban
  bigecho '生成并验证 VPN 配置'
  umask 077
  check_creds
  stage_files
  umask 022
  remove_cloud_kernels
  umask 077
  deploy_files
  disable_firewall
  start_services
  show_vpn_info
  if [[ $mode == --resume ]]; then
    rm -f "/etc/systemd/system/$resume_unit" "$resume_dir/installer.sh"
    systemctl daemon-reload
  fi
  reboot_in_five
}

cleanup() {
  if [[ ${stage:-} == /run/1dbal.???????? ]]; then rm -rf -- "$stage"; fi
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  stage=
  trap cleanup EXIT
  trap 'printf "第 %s 行执行失败，请查看上方错误。\n" "$LINENO" >&2' ERR
  vpnsetup "$@"
fi
