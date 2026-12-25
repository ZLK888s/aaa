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

# 本地专用，内含未加密的原密钥。请勿上传或分享本脚本。
# 下方只填 openvpn-v2-debian12-base.tar.gz 的 GitHub Release 下载直链。
OVPN_IMAGE_URL='https://github.com/ZLK888s/123/releases/download/1.0/openvpn-v2-debian12-base.tar.gz'

# ===================== 用户可修改配置区 =====================
OVPN_PORT='1194'
OVPN_PROTO='tcp'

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

# 先检测运行中的内核。只有不支持 BBR 时，才在部署结束后准备新内核。
OVPN_BBR_NEEDS_KERNEL=0
OVPN_BBR_TARGET='4.19.91-28.7.al7.x86_64'
OVPN_BBR_NOTE='未检查'
OVPN_BBR_SYSCTL=()
enable_tcp_bbr() {
  local cc='net.ipv4.tcp_congestion_control' qdisc='net.core.default_qdisc'
  local idle='net.ipv4.tcp_slow_start_after_idle'
  local old_cc old_qdisc old_idle available cfg tmp inside
  cfg=/etc/sysctl.d/99-openvpn-multiip-bbr.conf
  old_cc=$(sysctl -n "$cc" 2>/dev/null || true)
  modprobe tcp_bbr >/dev/null 2>&1 || true
  available=$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || true)
  if [[ " $available " != *" bbr "* ]]; then
    if [[ -n "$available" && -n "$old_cc" && "$old_cc" != bbr ]]; then OVPN_BBR_NEEDS_KERNEL=1; fi
    OVPN_BBR_NOTE="内核 $(uname -r) 未提供 BBR，保持 ${old_cc:-原有算法}"
    warn "$OVPN_BBR_NOTE"
    return 0
  fi

  old_qdisc=$(sysctl -n "$qdisc" 2>/dev/null || true)
  old_idle=$(sysctl -n "$idle" 2>/dev/null || true)
  if [[ -z "$old_cc" || -z "$old_qdisc" || -z "$old_idle" ]]; then
    OVPN_BBR_NOTE='无法读取原 TCP 配置，跳过 BBR'
    warn "$OVPN_BBR_NOTE"
    return 0
  fi
  modprobe sch_fq >/dev/null 2>&1 || true
  if ! sysctl -q -w "$qdisc=fq" "$cc=bbr" "$idle=0" >/dev/null 2>&1 ||
     [[ $(sysctl -n "$cc" 2>/dev/null) != bbr ||
        $(sysctl -n "$qdisc" 2>/dev/null) != fq ||
        $(sysctl -n "$idle" 2>/dev/null) != 0 ]]; then
    OVPN_BBR_NOTE='BBR 配置未通过核验'
    if sysctl -q -w "$cc=$old_cc" "$qdisc=$old_qdisc" "$idle=$old_idle" >/dev/null 2>&1; then
      OVPN_BBR_NOTE+='，已恢复原设置'
    else
      OVPN_BBR_NOTE+='，恢复未完全成功，请检查 sysctl'
    fi
    warn "$OVPN_BBR_NOTE"
    return 0
  fi

  OVPN_BBR_NOTE='宿主机 BBR + fq 已开启并核验'
  if tmp=$(mktemp "$cfg.XXXXXX") &&
     printf '%s\n' "$qdisc = fq" "$cc = bbr" "$idle = 0" >"$tmp" &&
     chmod 0644 "$tmp" && mv -fT -- "$tmp" "$cfg"; then
    OVPN_BBR_NOTE+='，已保存开机配置'
  else
    if [[ -n "$tmp" ]]; then rm -f -- "$tmp" || true; fi
    OVPN_BBR_NOTE+='，未能保存开机配置'
    warn "$OVPN_BBR_NOTE"
  fi

  # 部分内核使用全局拥塞算法，不能给这种内核传递容器级参数。
  inside=$(unshare --net -- sysctl -n "$cc" 2>/dev/null || true)
  if [[ -n "$inside" && "$inside" != bbr ]] &&
     unshare --net -- sysctl -q -w "$cc=bbr" >/dev/null 2>&1; then
    OVPN_BBR_SYSCTL=(--sysctl "$cc=bbr")
  fi
  echo "$OVPN_BBR_NOTE"
}

check_container_bbr() {
  local current
  current=$(docker exec "$1" cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null || true)
  case "$current" in
    bbr) echo "$1 TCP 拥塞控制已核验为 bbr" ;;
    '') echo "$1 没有可单独读取的拥塞控制参数，详见宿主机状态" ;;
    *) warn "$1 当前拥塞算法为 $current，容器未启用 BBR" ;;
  esac
}

# 安装流程末尾才准备内核。保留正在运行的内核，仅安排下一次启动试用。
stage_bbr_kernel() (
  set -u -o pipefail
  umask 077
  export LC_ALL=C
  local ver="$OVPN_BBR_TARGET"
  local pkg="kernel-$ver" new="/boot/vmlinuz-$ver" initrd="/boot/initramfs-$ver.img"
  local base='https://mirrors.aliyun.com/alinux'
  local key_sha='0809a3c485ad9323901cbd01dc9dde09dc10da21dd57272dd8b0d124d1ee6395'
  local rpm_sha='3f8fdaeaa5c89e1f35c95ad4f4c9e4ca1a3f5d6bafd860b5f25837d51216d77b'
  local dir=/var/lib/ovpn-bbr helper=/usr/local/sbin/ovpn-bbr-boot
  local old cfg envfile prev title tmp cmd available boot_space root_space
  local restore=0 armed=0 success=0

  fail_stage() { printf 'BBR 内核升级未完成：%s\n' "$*" >&2; exit 1; }
  [[ $(uname -m) == x86_64 && $(uname -r) == 3.10.0-*.el7* ]] ||
    fail_stage '只为 CentOS 7 x86_64 原版 3.10 内核安排升级'
  grep -Eq '^CentOS .*release 7[.]' /etc/centos-release ||
    fail_stage '未识别为 CentOS 7，保留原内核'
  for cmd in curl sha256sum rpm grubby grub2-editenv lsinitrd modinfo timeout \
             flock awk df mktemp systemctl sysctl install dracut new-kernel-pkg; do
    command -v "$cmd" >/dev/null || fail_stage "缺少 $cmd，未改变启动配置"
  done
  exec 8>/run/ovpn-bbr-stage.lock || fail_stage '无法创建升级锁'
  flock -n 8 || fail_stage '已有内核准备任务正在执行'
  validate_boot_cfg() {
    if command -v grub2-script-check >/dev/null; then grub2-script-check "$cfg"; else grubby --info=ALL >/dev/null; fi
  }
  if [[ -d /sys/firmware/efi ]]; then
    local sb=/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c
    [[ -r "$sb" && $(od -An -j4 -N1 -tu1 "$sb" | tr -d '[:space:]') == 0 ]] ||
      fail_stage 'Secure Boot 已开启或状态未知，不切换内核'
    cfg=$(readlink -e /etc/grub2-efi.cfg) || fail_stage '找不到 EFI GRUB 配置'
  else
    cfg=/boot/grub2/grub.cfg
  fi
  envfile=$(readlink -e "$(dirname "$cfg")/grubenv") || fail_stage '找不到 GRUB 环境'
  [[ -s "$cfg" && -w "$envfile" && "$envfile" == /boot/* ]] &&
    grep -Eq '^[[:space:]]*save_env[[:space:]]+next_entry' "$cfg" &&
    grep -q 'saved_entry' "$cfg" && validate_boot_cfg ||
    fail_stage '无法确认 GRUB 支持一次性启动'
  old=$(grubby --default-kernel) || fail_stage '无法读取默认启动项'
  [[ "$old" == "/boot/vmlinuz-$(uname -r)" && -s "$old" &&
     -s "/boot/initramfs-$(uname -r).img" ]] ||
    fail_stage '已有其他待切换的默认内核或缺少回退文件'
  prev=$(grub2-editenv "$envfile" list) || fail_stage '无法读取 GRUB 环境'
  if grep -q '^next_entry=.' <<<"$prev"; then
    if [[ -f "$dir/pending" && $(cat "$dir/pending") == "$ver" ]] &&
       [[ $(grep '^next_entry=' <<<"$prev") == *"$ver"* ]] &&
       [[ -s "$new" && -s "$initrd" && -x "$helper" ]] &&
       systemctl is-enabled --quiet ovpn-bbr-boot.service &&
       systemctl is-enabled --quiet ovpn-bbr-confirm.service; then
      echo '保留已安排的试启动项。'
      exit 10  # 之前已安排，本次不能再次触发重启
    fi
    fail_stage '存在其他一次性启动项，不覆盖'
  fi
  if [[ -e "$dir/pending" ]]; then
    fail_stage '上次试启动未确认，不重复切换，请检查 ovpn-bbr-confirm.service 日志'
  fi

  tmp=$(mktemp -d /var/tmp/ovpn-bbr.XXXXXXXX) || fail_stage '无法创建内核校验目录'
  finish_stage() {
    if (( ! success )); then
      if (( armed )); then
        grub2-editenv "$envfile" unset next_entry || echo '警告：请在重启前核对 GRUB 一次性启动项' >&2
        rm -f -- "$dir/pending"
      fi
      if (( restore )); then
        grubby --set-default="$old" && [[ $(grubby --default-kernel) == "$old" ]] ||
          echo '警告：原默认启动项未能恢复，请先检查 GRUB，暂勿重启' >&2
      fi
    fi
    if [[ "$tmp" == /var/tmp/ovpn-bbr.???????? ]]; then rm -rf -- "$tmp"; fi
  }
  trap finish_stage EXIT
  trap 'exit 1' HUP INT TERM

  fetch_checked() {
    local from=$1 to=$2 want=$3
    curl -q -4 -fsSL --proto '=https' --proto-redir '=https' --retry 2 \
      --connect-timeout 15 --max-time 600 --output "$to" "$from" &&
      printf '%s  %s\n' "$want" "$to" | sha256sum -c - >/dev/null
  }
  if ! rpm -q "$pkg" >/dev/null 2>&1; then
    boot_space=$(df -Pk /boot | awk 'END {print $4}')
    root_space=$(df -Pk /lib/modules | awk 'END {print $4}')
    available=$(df -Pk /var/tmp | awk 'END {print $4}')
    [[ "$boot_space" -ge 163840 && "$root_space" -ge 614400 && "$available" -ge 131072 ]] ||
      fail_stage '内核、启动分区或临时目录空间不足，不删除旧内核'
    echo "正在下载并核验阿里云 Linux 2 兼容内核 $ver ..."
    fetch_checked "$base/RPM-GPG-KEY-ALinux-7" "$tmp/key" "$key_sha" ||
      fail_stage '签名公钥下载或 SHA-256 校验失败'
    fetch_checked "$base/2.1903/plus/x86_64/Packages/$pkg.rpm" "$tmp/kernel.rpm" "$rpm_sha" ||
      fail_stage '内核包下载或 SHA-256 校验失败'
    mkdir "$tmp/keys" &&
      rpm --dbpath "$tmp/keys" --initdb &&
      rpm --dbpath "$tmp/keys" --import "$tmp/key" &&
      rpm --dbpath "$tmp/keys" -Kv "$tmp/kernel.rpm" >"$tmp/verified" &&
      grep -Eiq 'RSA/SHA256.*873141a8: OK' "$tmp/verified" ||
      fail_stage '未通过阿里云 RPM 签名校验'
    [[ $(rpm --dbpath "$tmp/keys" -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}' "$tmp/kernel.rpm") == "$pkg" ]] ||
      fail_stage '包名、版本或架构不符合预期'
    rpm -i --test "$tmp/kernel.rpm" || fail_stage '内核依赖不满足或存在冲突'
    # 使用并行安装，禁止升级删除现有内核。RPM 的安装钩子可能改变默认项。
    restore=1
    rpm -ih "$tmp/kernel.rpm" || fail_stage '内核安装失败'
    grubby --set-default="$old" || fail_stage '未能保留旧内核默认项'
  fi
  [[ $(grubby --default-kernel) == "$old" ]] || fail_stage '原默认启动项不一致'
  restore=0
  [[ -s "$new" && -s "$initrd" && -s "/boot/config-$ver" ]] &&
    lsinitrd "$initrd" >/dev/null && validate_boot_cfg ||
    fail_stage '新内核、initramfs 或 GRUB 配置未通过检查'
  # 使用已验证的 RPM 文件清单复核已安装的内核和模块，包括重复安装的情况。
  verify_file() {
    [[ -n "$1" && -f "$1" ]] && printf '%s  %s\n' "$2" "$1" | sha256sum -c - >/dev/null
  }
  verify_file "$new" 4fe9409ae1c9b708c899141b06ad525a2d33b3c93cc87ae550f47aca5ce6e9bd &&
    verify_file "/boot/config-$ver" e06a42e2f4ac8a5585874d69b63924aef9f3124dc21c85da64f55d320a12a0f5 &&
    verify_file "$(modinfo -k "$ver" -n tcp_bbr)" e23270a131528a9dcab42cb4bb020fc2b40c4c12e60cc34d9e4521b1468b27ce &&
    verify_file "$(modinfo -k "$ver" -n sch_fq)" 8f836d016fc8c7fb1de031077ee14858ee2de9ce8b479219df907b594f726ae2 &&
    verify_file "$(modinfo -k "$ver" -n tun)" e7f357fc6f076af52e666a9f7cef774ed76a2639e740143f73ad2cbebf279828 ||
    fail_stage '新内核或网络模块与签名包不一致'
  grubby --info="$new" >"$tmp/grub-entry" && grep -Fq "initramfs-$ver.img" "$tmp/grub-entry" ||
    fail_stage '未找到新内核及对应 initramfs 启动项'
  title=$(awk -F"'" -v v="$ver" '/^[[:space:]]*menuentry[[:space:]]/ && index($2,v) && $2 !~ /rescue/ {print $2}' "$cfg")
  [[ -n "$title" && "$title" != *$'\n'* ]] || fail_stage '找不到唯一的新内核菜单项'

  # 只写入独立的启动检查程序，不把安装脚本或私钥复制到 systemd。
  cat >"$tmp/boot" <<'BBR_BOOT' || fail_stage '无法生成开机检查脚本'
#!/bin/bash
set -eu -o pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
dir=/var/lib/ovpn-bbr
target='4.19.91-28.7.al7.x86_64'
cc=net.ipv4.tcp_congestion_control
qdisc=net.core.default_qdisc
idle=net.ipv4.tcp_slow_start_after_idle
[[ $(uname -r) == "$target" ]] || { echo '未运行目标内核，保留原设置'; exit 0; }
verify_bbr() {
  [[ $(sysctl -n "$cc") == bbr && $(sysctl -n "$qdisc") == fq &&
     $(sysctl -n "$idle") == 0 ]]
}
case "$1" in
  apply)
    modprobe tcp_bbr
    modprobe sch_fq
    sysctl -q -w "$qdisc=fq" "$cc=bbr" "$idle=0"
    verify_bbr || { echo 'BBR / fq 参数核验失败'; exit 1; }
    echo '宿主机 BBR 和 fq 已在 Docker 启动前开启'
    ;;
  confirm)
    [[ -s "$dir/pending" && $(cat "$dir/pending") == "$target" ]] || exit 0
    verify_bbr || { echo 'BBR 未生效，保留旧默认内核'; exit 1; }
    old=$(cat "$dir/previous")
    current="/boot/vmlinuz-$target"
    [[ "$old" == /boot/vmlinuz-* && -s "$old" && -s "$current" ]]
    ok=0
    deadline=$((SECONDS + 360))
    while (( SECONDS < deadline )); do
      if systemctl is-active --quiet sshd.service && systemctl is-active --quiet docker.service &&
         [[ -n $(ip -4 route show default) ]] && [[ -s "$dir/containers" ]]; then
        ok=1
        while IFS= read -r name; do
          [[ "$name" =~ ^openvpn-[1-9][0-9]*$ ]] || { ok=0; break; }
          state=$(timeout 5 docker inspect --format '{{.State.Health.Status}}' "$name" 2>/dev/null || true)
          [[ "$state" == healthy ]] || { ok=0; break; }
          # 较早内核无容器独立参数，此时读取宿主机全局值即可。
          alg=$(timeout 5 docker exec "$name" sh -c 'p=/proc/sys/net/ipv4/tcp_congestion_control; if [ -e "$p" ]; then cat "$p"; else echo global; fi' 2>/dev/null || true)
          [[ "$alg" == bbr || "$alg" == global ]] || { ok=0; break; }
        done <"$dir/containers"
        if (( ok )); then break; fi
      fi
      sleep 4
    done
    (( ok )) || { echo '网络、SSH、容器健康或 BBR 核验未通过，保留旧默认内核'; exit 1; }
    default=$(grubby --default-kernel)
    [[ "$default" == "$old" || "$default" == "$current" ]] ||
      { echo '管理员已改变默认内核，停止自动切换'; exit 1; }
    if ! grubby --set-default="$current" || [[ $(grubby --default-kernel) != "$current" ]]; then
      grubby --set-default="$old" || echo '警告：恢复旧默认内核失败，请检查 GRUB' >&2
      exit 1
    fi
    mv -fT -- "$dir/pending" "$dir/confirmed"
    echo '新内核、BBR、默认路由、SSH 和容器检查通过，已确认新默认内核'
    ;;
  *) exit 2 ;;
esac
BBR_BOOT
  cat >"$tmp/ovpn-bbr-boot.service" <<'BBR_START' || fail_stage '无法生成 BBR 单元'
[Unit]
Description=Enable BBR before Docker on the verified kernel
After=local-fs.target systemd-sysctl.service systemd-modules-load.service
Before=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ovpn-bbr-boot apply
RemainAfterExit=yes
TimeoutStartSec=30

[Install]
WantedBy=multi-user.target
BBR_START
  cat >"$tmp/ovpn-bbr-confirm.service" <<'BBR_CONFIRM' || fail_stage '无法生成试启动核验单元'
[Unit]
Description=Confirm trial kernel after network and OpenVPN health checks
ConditionPathExists=/var/lib/ovpn-bbr/pending
After=ovpn-bbr-boot.service network-online.target sshd.service docker.service ovpn-multiip-net.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ovpn-bbr-boot confirm
TimeoutStartSec=450

[Install]
WantedBy=multi-user.target
BBR_CONFIRM
  bash -n "$tmp/boot" && install -d -m 0700 "$dir" &&
    install -m 0755 "$tmp/boot" "$helper" &&
    install -m 0644 "$tmp/ovpn-bbr-boot.service" "$tmp/ovpn-bbr-confirm.service" /etc/systemd/system/ ||
    fail_stage '开机单元安装失败'
  [[ "$IP_COUNT" -ge 1 ]] || fail_stage '没有可核验的容器'
  printf '%s\n' "$old" >"$dir/previous" &&
    printf '%s\n' "${ARR_CTR_NAME[@]}" >"$dir/containers" ||
    fail_stage '无法保存原内核和容器清单'
  systemctl daemon-reload &&
    systemctl enable ovpn-bbr-boot.service ovpn-bbr-confirm.service &&
    systemctl is-enabled --quiet ovpn-bbr-boot.service &&
    systemctl is-enabled --quiet ovpn-bbr-confirm.service ||
    fail_stage '开机单元没有启用，保留原默认项'
  [[ $(grubby --default-kernel) == "$old" ]] || fail_stage '默认内核已被修改'
  prev=$(grub2-editenv "$envfile" list) || fail_stage '无法确认 GRUB 环境'
  if grep -q '^next_entry=.' <<<"$prev"; then fail_stage '出现其他一次性启动项，取消设置'; fi
  armed=1
  printf '%s\n' "$ver" >"$dir/pending" &&
    grub2-editenv "$envfile" set "next_entry=$title" &&
    prev=$(grub2-editenv "$envfile" list) &&
    grep -Fxq "next_entry=$title" <<<"$prev" ||
    fail_stage '一次性启动项写入失败'
  success=1
  exit 0
)

prepare_bbr_upgrade() {
  OVPN_BBR_REBOOT_READY=0
  if [[ "$OVPN_BBR_NEEDS_KERNEL" != 1 ]]; then return 0; fi
  bigecho 'VPN 部署完成，准备 BBR 内核。本次升级核验通过后将自动重启一次'
  if stage_bbr_kernel; then
    OVPN_BBR_REBOOT_READY=1
    OVPN_BBR_NOTE='新内核已准备，完成最后核验后自动重启，开机时启用并检查 BBR'
  elif [[ $? == 10 ]]; then
    OVPN_BBR_NOTE='已有待试启动的内核，本次未重复升级或请求重启'
  else
    OVPN_BBR_NOTE='内核升级未完成，BBR 尚未开启，不自动重启，请核对前面的错误信息'
    warn "$OVPN_BBR_NOTE"
  fi
}

# 只允许当前安装流程在输出汇总后请求一次正常重启。开机单元不调用此函数。
reboot_after_bbr_upgrade() (
  [[ "$OVPN_BBR_NEEDS_KERNEL" == 1 && "$OVPN_BBR_REBOOT_READY" == 1 ]] || exit 0
  local dir=/var/lib/ovpn-bbr cfg envfile version current entries title
  exec 8>/run/ovpn-bbr-stage.lock && flock -n 8 ||
    { warn '内核升级锁不可用，取消自动重启'; exit 1; }
  current=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null) && [[ -n "$current" ]] ||
    { warn '无法核实当前拥塞算法，取消自动重启'; exit 1; }
  if [[ "$current" == bbr ]]; then
    echo '当前已启用 BBR，无需重启。'
    exit 0
  fi

  cfg=/boot/grub2/grub.cfg
  if [[ -d /sys/firmware/efi ]]; then
    cfg=$(readlink -e /etc/grub2-efi.cfg) || { warn '无法确认 EFI 启动项，取消自动重启'; exit 1; }
  fi
  if ! { version=$(cat "$dir/pending") && [[ "$version" == "$OVPN_BBR_TARGET" ]] &&
         [[ -s "/boot/vmlinuz-$version" && -s "/boot/initramfs-$version.img" ]] &&
         [[ $(grubby --default-kernel) == "/boot/vmlinuz-$(uname -r)" ]] &&
         title=$(awk -F"'" -v v="$version" '/^[[:space:]]*menuentry[[:space:]]/ && index($2,v) && $2 !~ /rescue/ {print $2}' "$cfg") &&
         [[ -n "$title" && "$title" != *$'\n'* ]] &&
         envfile=$(readlink -e "$(dirname "$cfg")/grubenv") &&
         entries=$(grub2-editenv "$envfile" list) &&
         [[ $(grep '^next_entry=' <<<"$entries") == "next_entry=$title" ]] &&
         systemctl is-enabled --quiet ovpn-bbr-boot.service &&
         systemctl is-enabled --quiet ovpn-bbr-confirm.service; }; then
    warn '试启动项或 BBR 开机服务未通过最终核验，取消自动重启'
    exit 1
  fi
  echo "内核 $version 核验通过，服务器即将重启，SSH 和 VPN 连接将暂时中断。"
  sync && systemctl --no-block reboot ||
    { warn '自动重启请求失败，未强制重启，请检查系统日志'; exit 1; }
)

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


# 只下载不含原证书的公开基础镜像。部署所需的私有数据在本地脚本中。
OVPN_IMAGE='my-openvpn:v2-debian12'
OVPN_SCRIPT_DIR=$(cd -- "$(dirname -- "$0")" && pwd -P)
OVPN_PUBLIC_SHA='ac28b41ee55ccef9f36e9c7e339692955478785ec5bec7f932bd93439fff0f6e'
OVPN_PRIVATE_SHA='de700e385fc477d98303918a0d1289e679f2f7f5d7295a335abef4f67837bfa7'
OVPN_EXPECTED_CONFIG='sha256:b393f10f580f17aa17a7fcb57eb0a011437332016c0deeb17b204b1807c1fbb2'
OVPN_EXPECTED_MANIFEST='sha256:3479bdb958fc5f54950e43d5f0c15d770d3d2740cd461e0ca0761f8e070c5c53'
image_has_expected_id() {
  local actual
  actual=$(docker image inspect --format '{{.Id}}' "$OVPN_IMAGE" 2>/dev/null) || return 1
  [[ "$actual" == "$OVPN_EXPECTED_CONFIG" || "$actual" == "$OVPN_EXPECTED_MANIFEST" ]]
}
image_hash_ok() {
  local digest
  [[ -f "$1" && ! -L "$1" ]] || return 1
  digest=$(sha256sum -- "$1") || return 1
  [[ "$digest" == "$2 "* ]]
}
image_abort() { printf '%s\n' "$1" >&2; exit 1; }
load_openvpn_image() (
  set -Eeuo pipefail
  umask 077
  if image_has_expected_id; then echo '已加载本次指定的完整镜像，镜像 ID 校验通过'; exit 0; fi
  local scratch='' asset='' dir
  scratch=$(mktemp -d /root/.ovpn-import.XXXXXXXX)
  trap 'if [[ "$scratch" == /root/.ovpn-import.???????? ]]; then rm -rf -- "$scratch"; fi' EXIT
  for dir in "$OVPN_SCRIPT_DIR" /root; do
    if image_hash_ok "$dir/openvpn-v2-debian12-base.tar.gz" "$OVPN_PUBLIC_SHA"; then
      asset="$dir/openvpn-v2-debian12-base.tar.gz"
      break
    fi
  done
  if [[ -z "$asset" ]]; then
    [[ "$OVPN_IMAGE_URL" == https://* ]] || image_abort '请填写 GitHub Release 基础包 HTTPS 直链，或将已校验的基础包放在脚本旁。'
    asset="$scratch/base.tar.gz"
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 --connect-timeout 15 --max-time 600 --output "$asset" -- "$OVPN_IMAGE_URL" || image_abort '下载失败。请核对 Release 资产直链。'
  fi
  image_hash_ok "$asset" "$OVPN_PUBLIC_SHA" || image_abort '下载包 SHA-256 不匹配。未导入，请核对版本。'
  mkdir -m 700 "$scratch/image"
  # 只取已校验的公开层，不采用其他来源的镜像配置。
  tar -xzf "$asset" -C "$scratch/image" -- \
    blobs/sha256/4f533ded413922a274cb1da49863b31e97ccade8007d1238b7644a7534bc3200 \
    blobs/sha256/bc5fa1cbc10071e80780e3bf899e9971077a6f9d536e7c004f4bf7a0d1d588f9 \
    blobs/sha256/419f0f4c2818916a579c41300dddf13d6e68bc0d2bfd67020c99bd02d7075eb5 \
    blobs/sha256/cd1bf045ba5826697ca260cc93f16d3dd3ba2c4adbcff30cde549618ad96e44c \
    blobs/sha256/e1a861b00a9c7d9f4dbfd116719564bf0756f3040de54f042ffec64c27fe1828 \
    blobs/sha256/7072ecaf9c35319e7392fd5328956be773942aad2d517ff9fd8fd2d8050fbc98 \
    blobs/sha256/155d2c94921fd08756719a1c457012c6d47d4fadb996f7fa99ce750cd0ae16c7 \
    blobs/sha256/1fd8f6db085bd9250ac034718f29fc0c7f51418b07484f94f09c9a51fd559bee
  # 下段是未加密的本地配置。严禁上传本脚本或公开其内容。
  base64 -d > "$scratch/identity.tgz" <<'PRIVATE_OVPN_LAYER_END'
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
3ULd/o6i+LfuvxL4VwL/30ng/wB6cmc9AKAAAA==
PRIVATE_OVPN_LAYER_END
  image_hash_ok "$scratch/identity.tgz" "$OVPN_PRIVATE_SHA" || image_abort '私有数据不完整。未导入。'
  tar -xzf "$scratch/identity.tgz" -C "$scratch/image"
  tar -cf - -C "$scratch/image" oci-layout index.json manifest.json blobs | docker load || image_abort 'Docker 导入失败。'
  image_has_expected_id || image_abort '镜像 ID 校验失败，未继续部署。'
  echo '本地镜像恢复完成，基础包、私有数据和镜像 ID 已校验'
)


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
    local bound_ip
    bound_ip="${ARR_PUB_IP[$i]:-}"
    if ! check_ip "$bound_ip" || is_private_ip "$bound_ip" || [[ "$bound_ip" == 0.* ]]; then
      bound_ip=''
    fi
    docker run \
      --name "${ARR_CTR_NAME[$i]}" \
      -e "VPN_PUBLIC_IP=$bound_ip" \
      --restart=always \
      --network "$DOCKER_NET_NAME" \
      --ip "${ARR_CTR_IP[$i]}" \
      -p "${ARR_PRIV_IP[$i]}:${OVPN_PORT}:${OVPN_PORT}/${OVPN_PROTO}" \
      -d \
      --cap-add=NET_ADMIN \
      --device=/dev/net/tun \
      --sysctl net.ipv4.ip_forward=1 \
      ${OVPN_BBR_SYSCTL[@]+"${OVPN_BBR_SYSCTL[@]}"} \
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
    check_container_bbr "${ARR_CTR_NAME[$i]}"
    for url in "https://api.ipify.org" "https://checkip.amazonaws.com" "https://ipv4.icanhazip.com"; do
      egress=$(docker exec "${ARR_CTR_NAME[$i]}" bash -c "curl -4 -fsS -m 6 '$url' 2>/dev/null || wget -qO- -T 6 '$url' 2>/dev/null" 2>/dev/null | tr -d ' \r\n' || true)
      check_ip "$egress" && break
    done

    # 容器已按网卡分别绑定。出口验证不会覆盖已明确指定的公网入口。
    local profile_ip='' tick
    for tick in {1..15}; do
      profile_ip=$(docker exec "${ARR_CTR_NAME[$i]}" awk '$1=="remote" {print $2;exit}' /etc/openvpn/clients/client.ovpn 2>/dev/null || true)
      if check_ip "$profile_ip" && ! is_private_ip "$profile_ip" && [[ "$profile_ip" != 0.* ]]; then break; fi
      sleep 1
    done
    if ! check_ip "$profile_ip" || is_private_ip "$profile_ip" || [[ "$profile_ip" == 0.* ]]; then
      warn "未确认第 $idx 个公网入口，跳过导出，避免写入错误的客户端地址。"
      continue
    fi
    if check_ip "$egress" && [[ "$egress" != "$profile_ip" ]]; then
      warn "第 $idx 个入口 $profile_ip 和实测出口 $egress 不一致，请核对映射。"
    fi
    ARR_PUB_IP[$i]="$profile_ip"
    echo "第 $idx 个客户端入口为 $profile_ip，实测出口为 ${egress:-未确认}。"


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
  echo " TCP 拥塞控制  $OVPN_BBR_NOTE"
  echo "========================================================================"
}

main() {
  check_env
  ensure_centos7_repos
  install_and_start_docker
  load_openvpn_image
  discover_ips
  enable_tcp_bbr
  write_ovpn_network_scripts
  deploy_containers
  install_watchdogs_and_persistence
  prepare_bbr_upgrade
  show_summary
  reboot_after_bbr_upgrade
}

main "$@"
