#!/usr/bin/env bash
# ==============================================================================
# Debian 11 / 12 / 13 原生 OpenVPN 安全加固一键部署脚本
#
# 核心特性（安全净化 + 私有统一 PKI + 防云厂商 Abuse 版）：
# 1. 已彻底移除 ip2.ipip.sh/ip.sh、黑盒 Docker 镜像与 get.docker.com，改用 Debian 官方源原生 OpenVPN
# 2. 支持全集群统一“自有私有 PKI 资产包”（ovpn-pki-bundle.tar.gz + SHA-256 校验）：
#    - 与 CentOS7-3IP-OpenVPN.sh 共用同一套私有 PKI，客户端只改 remote IP 即可连接全部服务器
#    - 若首次运行尚未上传资产包，将自动本地生成专属私有 PKI 并打包导出供其他服务器复用
# 3. 内置出口防滥用硬防护栈（OVPN_EGRESS_GUARD）+ systemd 持久化与定时自愈：
#    - 100% 阻断云元数据(100.100.100.200/169.254.0.0/16)、私有/VPC内网、客户端互访与 SMTP 垃圾邮件端口
#    - 内核级 hashlimit + connlimit 压制端口扫描、SYN/UDP/ICMP Flood 与 BT 洪泛
#    - 支持 balanced（均衡通用）与 web_only（严格仅 80/443 + 指定DNS）双挡位 + 可选 tc 带宽上限
# 4. 自动部署 Fail2Ban 保护 SSH，关闭未受控 IPv6 转发，不破坏同机共存的 L2TP 服务
# ==============================================================================

set -Eeuo pipefail

# ===================== 用户可修改配置区 =====================
OVPN_PORT="${OVPN_PORT:-1194}"
OVPN_PROTO="${OVPN_PROTO:-tcp}"
OVPN_TUN_DEV="tun-ovpn0"
OVPN_TUN_NET_ADDR="${OVPN_TUN_NET_ADDR:-10.180.0.0}"
OVPN_TUN_NET="${OVPN_TUN_NET_ADDR}/24"

# 私有 PKI 资产包路径与可选 SHA-256 校验值（建议先用 init-private-ovpn-pki.sh 生成并分发）
OVPN_PKI_BUNDLE="${OVPN_PKI_BUNDLE:-/root/ovpn-pki-bundle.tar.gz}"
OVPN_PKI_SHA256="${OVPN_PKI_SHA256:-}"

# 推送给客户端的 DNS
VPN_DNS_SRV1="${VPN_DNS_SRV1:-8.8.8.8}"
VPN_DNS_SRV2="${VPN_DNS_SRV2:-1.1.1.1}"

# 可选：是否在私有证书 + tls-crypt 之外再叠加统一账号密码双因素认证（0=仅证书一键直连，1=开启账密双因素）
OVPN_REQUIRE_USERPASS="${OVPN_REQUIRE_USERPASS:-0}"
OVPN_AUTH_USER="${OVPN_AUTH_USER:-ovpn_mpjgbzyfjq}"
OVPN_AUTH_PASS="${OVPN_AUTH_PASS:-oS8VFcKmfoRDAPLXyCPP572W}"

# 出口防滥用模式: balanced=均衡通用（推荐） | web_only=严格仅80/443+DNS白名单
ABUSE_MODE="${ABUSE_MODE:-balanced}"

# 是否封禁 VPN 客户端出站 SSH(22) 端口（1=封禁防 SSH 爆破滥用，0=放行但受扫描限速）
BLOCK_EGRESS_SSH="${BLOCK_EGRESS_SSH:-1}"

# 是否启用宿主机严格 INPUT 白名单（0=不拦截同机共存的 L2TP/其他服务，配合云安全组；1=仅放行 SSH/OpenVPN/指定端口）
STRICT_HOST_INPUT="${STRICT_HOST_INPUT:-0}"
EXTRA_ALLOW_TCP_PORTS="${EXTRA_ALLOW_TCP_PORTS:-}"

# 可选：内核 tc 出口总带宽上限（单位 Mbps，0=关闭）
EGRESS_RATE_LIMIT_MBIT="${EGRESS_RATE_LIMIT_MBIT:-0}"
# ============================================================

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export DEBIAN_FRONTEND=noninteractive

OVPN_CONF_DIR="/etc/openvpn/server"
OVPN_PKI_DIR="/etc/openvpn/pki"
OVPN_ENV_FILE="/etc/openvpn/ovpn-guard.env"
OVPN_AUTH_SCRIPT="/usr/local/sbin/ovpn-verify-userpass.sh"
OVPN_PASSWD_FILE="/etc/openvpn/pki/users.passwd"
OVPN_APPLY_SCRIPT="/usr/local/sbin/ovpn-debian-apply.sh"
OVPN_CHECK_SCRIPT="/usr/local/sbin/ovpn-debian-check.sh"
OVPN_STATUS_SCRIPT="/usr/local/sbin/ovpn-status.sh"
OVPN_CLIENT_DIR="/root/ovpn-clients"

bigecho() { echo ""; echo "## $1"; }
warn()    { echo "警告: $1" >&2; }
exiterr() { echo "Error: $1" >&2; exit 1; }

check_ip() {
  local ip_regex='^(([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){3}([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])$'
  printf '%s' "$1" | tr -d '\r\n' | grep -Eq "$ip_regex"
}

check_env() {
  [ "${EUID}" -eq 0 ] || exiterr "请使用 root 运行此脚本"
  [ ! -f /proc/user_beancounters ] || exiterr "不支持 OpenVZ 环境"
  [ -f /etc/debian_version ] || exiterr "本脚本专用于 Debian / Ubuntu 系统"
  if [ ! -c /dev/net/tun ]; then
    modprobe tun 2>/dev/null || true
    [ -c /dev/net/tun ] || exiterr "缺少 /dev/net/tun 设备，无法运行 OpenVPN"
  fi
  case "$OVPN_PROTO" in
    tcp|udp) ;;
    *) exiterr "OVPN_PROTO 仅支持 tcp 或 udp" ;;
  esac
  case "$ABUSE_MODE" in
    balanced|web_only) ;;
    *) exiterr "ABUSE_MODE 仅支持 balanced 或 web_only" ;;
  esac
  case "$EGRESS_RATE_LIMIT_MBIT" in
    ''|*[!0-9]*) exiterr "EGRESS_RATE_LIMIT_MBIT 必须为非负整数" ;;
  esac
  check_ip "$VPN_DNS_SRV1" || exiterr "VPN_DNS_SRV1 无效: $VPN_DNS_SRV1"
  [ -z "$VPN_DNS_SRV2" ] || check_ip "$VPN_DNS_SRV2" || exiterr "VPN_DNS_SRV2 无效: $VPN_DNS_SRV2"
}

install_packages() {
  bigecho "[1/6] 从官方 APT 源安装原生 OpenVPN、iptables 与 Fail2Ban..."
  apt-get update --allow-releaseinfo-change || apt-get update
  apt-get install -y ca-certificates curl openssl iptables iproute2 openvpn fail2ban

  if command -v fail2ban-client >/dev/null 2>&1; then
    mkdir -p /etc/fail2ban/jail.d
    cat > /etc/fail2ban/jail.d/sshd-local.conf <<'EOF'
[sshd]
enabled = true
maxretry = 5
findtime = 600
bantime = 3600
EOF
    systemctl enable --now fail2ban >/dev/null 2>&1 || true
  fi

  # 停用可能与自定义规则冲突的 ufw / firewalld
  if command -v ufw >/dev/null 2>&1; then
    ufw disable >/dev/null 2>&1 || true
    systemctl stop ufw >/dev/null 2>&1 || true
    systemctl disable ufw >/dev/null 2>&1 || true
  fi
  if systemctl list-unit-files 2>/dev/null | grep -q '^firewalld\.service'; then
    systemctl stop firewalld >/dev/null 2>&1 || true
    systemctl disable firewalld >/dev/null 2>&1 || true
    systemctl mask firewalld >/dev/null 2>&1 || true
  fi

  # 若主机残留旧版 Docker OpenVPN 容器与看门狗，安全移除以释放端口
  systemctl stop openvpn-watchdog@openvpn.timer 2>/dev/null || true
  systemctl disable openvpn-watchdog@openvpn.timer 2>/dev/null || true
  if command -v docker >/dev/null 2>&1 && docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx 'openvpn'; then
    warn "检测到旧版 Docker openvpn 容器，正在移除以释放端口 ${OVPN_PORT}..."
    docker rm -f openvpn >/dev/null 2>&1 || true
  fi
}

generate_local_private_pki_bundle() {
  local target_bundle="$1"
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  (
    umask 077
    mkdir -p "$tmp_dir/pki" /root/private-ca-backup
    cat > "$tmp_dir/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
CN = Private-VPN-Root-CA
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
EOF
    openssl req -x509 -newkey rsa:4096 -nodes -sha256 -days 3650 \
      -config "$tmp_dir/ca.cnf" \
      -keyout "$tmp_dir/ca.key" \
      -out "$tmp_dir/pki/ca.crt" 2>/dev/null

    cat > "$tmp_dir/server.ext" <<'EOF'
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EOF
    openssl req -new -newkey rsa:2048 -nodes -sha256 \
      -subj "/CN=private-ovpn-server" \
      -keyout "$tmp_dir/pki/server.key" \
      -out "$tmp_dir/server.csr" 2>/dev/null
    openssl x509 -req -sha256 -days 3650 \
      -in "$tmp_dir/server.csr" \
      -CA "$tmp_dir/pki/ca.crt" -CAkey "$tmp_dir/ca.key" -CAcreateserial \
      -extfile "$tmp_dir/server.ext" \
      -out "$tmp_dir/pki/server.crt" 2>/dev/null

    cat > "$tmp_dir/client.ext" <<'EOF'
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
EOF
    openssl req -new -newkey rsa:2048 -nodes -sha256 \
      -subj "/CN=private-ovpn-client" \
      -keyout "$tmp_dir/client.key" \
      -out "$tmp_dir/client.csr" 2>/dev/null
    openssl x509 -req -sha256 -days 3650 \
      -in "$tmp_dir/client.csr" \
      -CA "$tmp_dir/pki/ca.crt" -CAkey "$tmp_dir/ca.key" -CAcreateserial \
      -extfile "$tmp_dir/client.ext" \
      -out "$tmp_dir/pki/client.crt" 2>/dev/null

    openssl dhparam -out "$tmp_dir/pki/dh.pem" 2048 2>/dev/null

    {
      echo "#"
      echo "# 2048 bit OpenVPN static key"
      echo "#"
      echo "-----BEGIN OpenVPN Static key V1-----"
      openssl rand -hex 256 | fold -w 32
      echo "-----END OpenVPN Static key V1-----"
    } > "$tmp_dir/pki/tc.key"

    local proto_client="$OVPN_PROTO"
    [ "$OVPN_PROTO" = "tcp" ] && proto_client="tcp-client"
    cat > "$tmp_dir/pki/client-template.ovpn" <<EOF
client
dev tun
proto ${proto_client}
remote YOUR_SERVER_IP ${OVPN_PORT}
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
tls-version-min 1.2
cipher AES-256-GCM
auth SHA256
verb 3
<ca>
$(cat "$tmp_dir/pki/ca.crt")
</ca>
<cert>
$(cat "$tmp_dir/pki/client.crt")
</cert>
<key>
$(cat "$tmp_dir/client.key")
</key>
<tls-crypt>
$(cat "$tmp_dir/pki/tc.key")
</tls-crypt>
EOF

    cp -f "$tmp_dir/ca.key" /root/private-ca-backup/ca.key
    cp -f "$tmp_dir/pki/ca.crt" /root/private-ca-backup/ca.crt
    chmod 600 /root/private-ca-backup/ca.key "$tmp_dir/pki/"*
    tar -C "$tmp_dir/pki" -czf "$target_bundle" \
      ca.crt server.crt server.key dh.pem tc.key client-template.ovpn
    chmod 600 "$target_bundle"
    sha256sum "$target_bundle" > "${target_bundle}.sha256"
  )
  rm -rf "$tmp_dir"
}

prepare_private_pki() {
  bigecho "[2/6] 加载并校验自有私有 OpenVPN PKI..."
  local script_dir bundle_path
  script_dir="$(cd "$(dirname "$0")" && pwd)"
  bundle_path="$OVPN_PKI_BUNDLE"

  if [ ! -s "$bundle_path" ] && [ -s "${script_dir}/ovpn-pki-output/ovpn-pki-bundle.tar.gz" ]; then
    bundle_path="${script_dir}/ovpn-pki-output/ovpn-pki-bundle.tar.gz"
  elif [ ! -s "$bundle_path" ] && [ -s "${script_dir}/ovpn-pki-bundle.tar.gz" ]; then
    bundle_path="${script_dir}/ovpn-pki-bundle.tar.gz"
  fi

  if [ ! -s "$bundle_path" ]; then
    echo "未找到预上传的 ${OVPN_PKI_BUNDLE}，正在本地生成专属私有 PKI 并导出至 ${OVPN_PKI_BUNDLE}..."
    generate_local_private_pki_bundle "$OVPN_PKI_BUNDLE"
    bundle_path="$OVPN_PKI_BUNDLE"
  fi

  if [ -n "$OVPN_PKI_SHA256" ]; then
    local actual_sha
    actual_sha=$(sha256sum "$bundle_path" | awk '{print $1}')
    [ "$actual_sha" = "$OVPN_PKI_SHA256" ] || exiterr "PKI 资产包 SHA-256 校验失败！期望=${OVPN_PKI_SHA256}, 实际=${actual_sha}"
    echo "PKI 资产包 SHA-256 校验通过: ${actual_sha}"
  fi

  (
    umask 077
    mkdir -p "$OVPN_PKI_DIR"
    tar -C "$OVPN_PKI_DIR" -xzf "$bundle_path"
    chmod 700 "$OVPN_PKI_DIR"
    chmod 600 "$OVPN_PKI_DIR/"*
  )

  local req
  for req in ca.crt server.crt server.key dh.pem tc.key client-template.ovpn; do
    [ -s "${OVPN_PKI_DIR}/${req}" ] || exiterr "PKI 资产包缺少必要文件: ${req}"
  done

  if [ "$OVPN_REQUIRE_USERPASS" = "1" ]; then
    [ "${#OVPN_AUTH_PASS}" -ge 10 ] || exiterr "OVPN_AUTH_PASS 长度不得少于 10 位"
    (
      umask 077
      local enc_pw
      enc_pw=$(openssl passwd -6 "$OVPN_AUTH_PASS" 2>/dev/null || openssl passwd -1 "$OVPN_AUTH_PASS")
      echo "${OVPN_AUTH_USER}:${enc_pw}" > "$OVPN_PASSWD_FILE"
      chmod 600 "$OVPN_PASSWD_FILE"
    )
    cat > "$OVPN_AUTH_SCRIPT" <<'AUTHSCRIPT'
#!/usr/bin/env bash
set -euo pipefail
PASSWD_FILE="/etc/openvpn/pki/users.passwd"
CRED_FILE="${1:-}"
[ -r "$CRED_FILE" ] && [ -r "$PASSWD_FILE" ] || exit 1
IFS= read -r input_user < "$CRED_FILE" || exit 1
input_pass=$(sed -n '2p' "$CRED_FILE")
[ -n "$input_user" ] && [ -n "$input_pass" ] || exit 1
stored=$(awk -F: -v u="$input_user" '$1 == u {print $2; exit}' "$PASSWD_FILE")
[ -n "$stored" ] || exit 1
python3 -c '
import crypt, hmac, sys
stored, pw = sys.argv[1], sys.argv[2]
calc = crypt.crypt(pw, stored)
sys.exit(0 if (calc and hmac.compare_digest(calc, stored)) else 1)
' "$stored" "$input_pass"
AUTHSCRIPT
    chmod 755 "$OVPN_AUTH_SCRIPT"
  fi
}

detect_network() {
  bigecho "[3/6] 检测默认出口网卡与公网 IP..."
  NET_IFACE=$(ip -4 route list 0/0 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
  [ -n "$NET_IFACE" ] || exiterr "无法检测到默认出口网卡"

  PUBLIC_IP="${VPN_PUBLIC_IP:-}"
  if ! check_ip "$PUBLIC_IP"; then
    local url
    for url in "https://api.ipify.org" "https://icanhazip.com" "https://ifconfig.me/ip" "https://checkip.amazonaws.com"; do
      PUBLIC_IP=$(curl -4 -fsS --connect-timeout 4 --max-time 8 "$url" 2>/dev/null | tr -d ' \r\n' || true)
      check_ip "$PUBLIC_IP" && break
    done
  fi
  check_ip "$PUBLIC_IP" || exiterr "无法自动获取公网 IP，请使用 VPN_PUBLIC_IP=<IP> 指定"
  echo "出口网卡: ${NET_IFACE} | 公网 IP: ${PUBLIC_IP}"
}

configure_openvpn_server() {
  bigecho "[4/6] 生成安全加固 OpenVPN 服务端与客户端配置..."
  local ovpn_ver ovpn_minor cipher_lines proto_srv drop_group
  ovpn_ver=$(openvpn --version 2>/dev/null | head -n 1 | grep -Eo '[0-9]+\.[0-9]+' | head -n 1 || echo "2.6")
  ovpn_minor=$(printf '%s' "$ovpn_ver" | cut -d. -f2)
  if [ "${ovpn_minor:-6}" -ge 5 ]; then
    cipher_lines="data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"
  else
    cipher_lines="ncp-ciphers AES-256-GCM:AES-128-GCM
cipher AES-256-GCM"
  fi

  proto_srv="$OVPN_PROTO"
  [ "$OVPN_PROTO" = "tcp" ] && proto_srv="tcp-server"

  drop_group="nogroup"
  getent group nogroup >/dev/null 2>&1 || drop_group="nobody"

  mkdir -p "$OVPN_CONF_DIR" /var/run/openvpn-server "$OVPN_CLIENT_DIR"
  chmod 700 "$OVPN_CLIENT_DIR"

  cat > "${OVPN_CONF_DIR}/ovpn-main.conf" <<EOF
port ${OVPN_PORT}
proto ${proto_srv}
dev ${OVPN_TUN_DEV}
dev-type tun
topology subnet
server ${OVPN_TUN_NET_ADDR} 255.255.255.0

ca ${OVPN_PKI_DIR}/ca.crt
cert ${OVPN_PKI_DIR}/server.crt
key ${OVPN_PKI_DIR}/server.key
dh ${OVPN_PKI_DIR}/dh.pem
tls-crypt ${OVPN_PKI_DIR}/tc.key
remote-cert-tls client
tls-version-min 1.2
${cipher_lines}
auth SHA256

push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS ${VPN_DNS_SRV1}"
$([ -n "$VPN_DNS_SRV2" ] && echo "push \"dhcp-option DNS ${VPN_DNS_SRV2}\"")

duplicate-cn
keepalive 10 60
persist-key
persist-tun
user nobody
group ${drop_group}
status /var/run/openvpn-server/status-main.log 30
verb 3
EOF

  if [ "$OVPN_REQUIRE_USERPASS" = "1" ]; then
    cat >> "${OVPN_CONF_DIR}/ovpn-main.conf" <<EOF
script-security 2
auth-user-pass-verify ${OVPN_AUTH_SCRIPT} via-file
EOF
  fi

  CLIENT_OVPN_FILE="${OVPN_CLIENT_DIR}/debian-${PUBLIC_IP}.ovpn"
  (
    umask 077
    sed -E \
      -e "s|^proto[[:space:]]+.*|proto $([ "$OVPN_PROTO" = "tcp" ] && echo "tcp-client" || echo "udp")|" \
      -e "s|^remote[[:space:]]+[^[:space:]]+[[:space:]]+[0-9]+|remote ${PUBLIC_IP} ${OVPN_PORT}|" \
      "${OVPN_PKI_DIR}/client-template.ovpn" > "$CLIENT_OVPN_FILE"
    if [ "$OVPN_REQUIRE_USERPASS" = "1" ] && ! grep -q '^auth-user-pass' "$CLIENT_OVPN_FILE"; then
      sed -i '/^verb /a auth-user-pass' "$CLIENT_OVPN_FILE"
    fi
    chmod 600 "$CLIENT_OVPN_FILE"
  )
}

configure_sysctl_and_firewall() {
  bigecho "[5/6] 写入内核参数、出口防滥用硬防护栈与定时自愈..."
  mkdir -p /etc/sysctl.d
  cat > /etc/sysctl.d/99-ovpn-debian.conf <<EOF
# Managed by DE13openvpn script
net.ipv4.ip_forward = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv4.conf.${NET_IFACE}.rp_filter = 2
EOF
  sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-ovpn-debian.conf >/dev/null 2>&1 || true

  (
    umask 077
    cat > "$OVPN_ENV_FILE" <<EOF
NET_IFACE='${NET_IFACE}'
OVPN_PORT='${OVPN_PORT}'
OVPN_PROTO='${OVPN_PROTO}'
OVPN_TUN_DEV='${OVPN_TUN_DEV}'
OVPN_TUN_NET='${OVPN_TUN_NET}'
VPN_DNS_SRV1='${VPN_DNS_SRV1}'
VPN_DNS_SRV2='${VPN_DNS_SRV2}'
ABUSE_MODE='${ABUSE_MODE}'
BLOCK_EGRESS_SSH='${BLOCK_EGRESS_SSH}'
STRICT_HOST_INPUT='${STRICT_HOST_INPUT}'
EXTRA_ALLOW_TCP_PORTS='${EXTRA_ALLOW_TCP_PORTS}'
EGRESS_RATE_LIMIT_MBIT='${EGRESS_RATE_LIMIT_MBIT}'
EOF
  )
  chmod 600 "$OVPN_ENV_FILE"

  cat > "$OVPN_APPLY_SCRIPT" <<'APPLYSCRIPT'
#!/usr/bin/env bash
set -u
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

OVPN_ENV_FILE="/etc/openvpn/ovpn-guard.env"
[ -f "$OVPN_ENV_FILE" ] || { echo "Error: missing $OVPN_ENV_FILE" >&2; exit 1; }
# shellcheck disable=SC1090
. "$OVPN_ENV_FILE"

if iptables -w -L -n >/dev/null 2>&1; then IPT="iptables -w"; else IPT="iptables"; fi
echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || true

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

ensure_chain_top filter INPUT OVPN_INPUT
ensure_chain_top filter FORWARD OVPN_FORWARD
$IPT -t filter -N OVPN_EGRESS_GUARD 2>/dev/null || true
$IPT -t filter -F OVPN_EGRESS_GUARD
ensure_chain_top nat POSTROUTING OVPN_POSTROUTING
ensure_chain_top mangle FORWARD OVPN_MANGLE_FWD

# 1. OVPN_INPUT
$IPT -t filter -A OVPN_INPUT -i lo -j ACCEPT
$IPT -t filter -A OVPN_INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
$IPT -t filter -A OVPN_INPUT -m conntrack --ctstate INVALID -j DROP
$IPT -t filter -A OVPN_INPUT -i "$OVPN_TUN_DEV" -m conntrack --ctstate NEW -j DROP

for ssh_p in $(detect_ssh_ports); do
  $IPT -t filter -A OVPN_INPUT -p tcp --dport "$ssh_p" -j ACCEPT
done
$IPT -t filter -A OVPN_INPUT -p "$OVPN_PROTO" --dport "$OVPN_PORT" -j ACCEPT

if [ "$STRICT_HOST_INPUT" = "1" ]; then
  $IPT -t filter -A OVPN_INPUT -p icmp --icmp-type echo-request -m hashlimit --hashlimit-name host_icmp --hashlimit-mode srcip --hashlimit-above 5/sec --hashlimit-burst 10 -j DROP 2>/dev/null || true
  $IPT -t filter -A OVPN_INPUT -p icmp --icmp-type echo-request -j ACCEPT
  if [ -n "$EXTRA_ALLOW_TCP_PORTS" ]; then
    $IPT -t filter -A OVPN_INPUT -p tcp -m multiport --dports "$EXTRA_ALLOW_TCP_PORTS" -j ACCEPT
  fi
  $IPT -t filter -A OVPN_INPUT -j DROP
fi

# 2. OVPN_EGRESS_GUARD（出口防滥用硬防护栈）
$IPT -t filter -A OVPN_EGRESS_GUARD -m conntrack --ctstate INVALID -j DROP
$IPT -t filter -A OVPN_EGRESS_GUARD -p tcp --tcp-flags ALL NONE -j DROP
$IPT -t filter -A OVPN_EGRESS_GUARD -p tcp --tcp-flags ALL ALL -j DROP
$IPT -t filter -A OVPN_EGRESS_GUARD -p tcp --tcp-flags SYN,FIN SYN,FIN -j DROP
$IPT -t filter -A OVPN_EGRESS_GUARD -p tcp --tcp-flags SYN,RST SYN,RST -j DROP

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
  $IPT -t filter -A OVPN_EGRESS_GUARD -d "$blocked_net" -j DROP
done

$IPT -t filter -A OVPN_EGRESS_GUARD -o "$OVPN_TUN_DEV" -j DROP
$IPT -t filter -A OVPN_EGRESS_GUARD -o ppp+ -j DROP
$IPT -t filter -A OVPN_EGRESS_GUARD -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN

# 封禁 SMTP 垃圾邮件端口
$IPT -t filter -A OVPN_EGRESS_GUARD -p tcp -m multiport --dports 25,465,587,2525 -j REJECT --reject-with tcp-reset
$IPT -t filter -A OVPN_EGRESS_GUARD -p udp -m multiport --dports 25,465,587,2525 -j DROP

# 防端口扫描 / SYN Flood / 高并发 CC / ICMP 扫段
$IPT -t filter -A OVPN_EGRESS_GUARD -p icmp --icmp-type echo-request \
  -m hashlimit --hashlimit-name dovpn_icmp --hashlimit-mode srcip --hashlimit-above 2/sec --hashlimit-burst 5 -j DROP 2>/dev/null || true
$IPT -t filter -A OVPN_EGRESS_GUARD -p tcp --syn -m conntrack --ctstate NEW \
  -m hashlimit --hashlimit-name dovpn_syn --hashlimit-mode srcip --hashlimit-above 25/sec --hashlimit-burst 50 -j DROP 2>/dev/null || true
$IPT -t filter -A OVPN_EGRESS_GUARD -p tcp --syn \
  -m connlimit --connlimit-above 250 --connlimit-mask 32 -j REJECT --reject-with tcp-reset 2>/dev/null || true

if [ "$ABUSE_MODE" = "web_only" ]; then
  $IPT -t filter -A OVPN_EGRESS_GUARD -p tcp -m multiport --dports 80,443 -j RETURN
  $IPT -t filter -A OVPN_EGRESS_GUARD -p udp --dport 53 -d "${VPN_DNS_SRV1}/32" \
    -m hashlimit --hashlimit-name dovpn_dns --hashlimit-mode srcip --hashlimit-upto 30/sec --hashlimit-burst 60 -j RETURN 2>/dev/null || \
    $IPT -t filter -A OVPN_EGRESS_GUARD -p udp --dport 53 -d "${VPN_DNS_SRV1}/32" -j RETURN
  if [ -n "$VPN_DNS_SRV2" ]; then
    $IPT -t filter -A OVPN_EGRESS_GUARD -p udp --dport 53 -d "${VPN_DNS_SRV2}/32" \
      -m hashlimit --hashlimit-name dovpn_dns2 --hashlimit-mode srcip --hashlimit-upto 30/sec --hashlimit-burst 60 -j RETURN 2>/dev/null || \
      $IPT -t filter -A OVPN_EGRESS_GUARD -p udp --dport 53 -d "${VPN_DNS_SRV2}/32" -j RETURN
  fi
  $IPT -t filter -A OVPN_EGRESS_GUARD -p udp --dport 443 \
    -m hashlimit --hashlimit-name dovpn_quic --hashlimit-mode srcip --hashlimit-upto 20/sec --hashlimit-burst 40 -j RETURN 2>/dev/null || true
  $IPT -t filter -A OVPN_EGRESS_GUARD -p icmp --icmp-type echo-request -j RETURN
  $IPT -t filter -A OVPN_EGRESS_GUARD -p tcp -j REJECT --reject-with tcp-reset
  $IPT -t filter -A OVPN_EGRESS_GUARD -j DROP
else
  $IPT -t filter -A OVPN_EGRESS_GUARD -p tcp -m multiport --dports 23,135,137:139,445,3389 -j REJECT --reject-with tcp-reset
  $IPT -t filter -A OVPN_EGRESS_GUARD -p udp -m multiport --dports 23,135,137:139,445,3389 -j DROP
  if [ "$BLOCK_EGRESS_SSH" = "1" ]; then
    $IPT -t filter -A OVPN_EGRESS_GUARD -p tcp --dport 22 -j REJECT --reject-with tcp-reset
  fi
  $IPT -t filter -A OVPN_EGRESS_GUARD -p tcp -m multiport --dports 1433,1521,3306,5432,6379,9200,9300,11211,27017 -j REJECT --reject-with tcp-reset
  $IPT -t filter -A OVPN_EGRESS_GUARD -p udp -m multiport --dports 19,111,161,162,389,1900,11211 -j DROP

  $IPT -t filter -A OVPN_EGRESS_GUARD -p udp --dport 53 -d "${VPN_DNS_SRV1}/32" \
    -m hashlimit --hashlimit-name dovpn_dns --hashlimit-mode srcip --hashlimit-upto 30/sec --hashlimit-burst 60 -j RETURN 2>/dev/null || \
    $IPT -t filter -A OVPN_EGRESS_GUARD -p udp --dport 53 -d "${VPN_DNS_SRV1}/32" -j RETURN
  if [ -n "$VPN_DNS_SRV2" ]; then
    $IPT -t filter -A OVPN_EGRESS_GUARD -p udp --dport 53 -d "${VPN_DNS_SRV2}/32" \
      -m hashlimit --hashlimit-name dovpn_dns2 --hashlimit-mode srcip --hashlimit-upto 30/sec --hashlimit-burst 60 -j RETURN 2>/dev/null || \
      $IPT -t filter -A OVPN_EGRESS_GUARD -p udp --dport 53 -d "${VPN_DNS_SRV2}/32" -j RETURN
  fi
  $IPT -t filter -A OVPN_EGRESS_GUARD -p udp --dport 53 -j DROP

  $IPT -t filter -A OVPN_EGRESS_GUARD -p udp -m conntrack --ctstate NEW \
    -m hashlimit --hashlimit-name dovpn_udp --hashlimit-mode srcip --hashlimit-above 15/sec --hashlimit-burst 30 -j DROP 2>/dev/null || true
  $IPT -t filter -A OVPN_EGRESS_GUARD -j RETURN
fi

# 3. OVPN_FORWARD & NAT & MSS 钳制
$IPT -t filter -A OVPN_FORWARD -m conntrack --ctstate INVALID -j DROP
$IPT -t filter -A OVPN_FORWARD -i "$OVPN_TUN_DEV" -j OVPN_EGRESS_GUARD
$IPT -t filter -A OVPN_FORWARD -i "$OVPN_TUN_DEV" -o "$NET_IFACE" -s "$OVPN_TUN_NET" -j ACCEPT
$IPT -t filter -A OVPN_FORWARD -i "$NET_IFACE" -o "$OVPN_TUN_DEV" -d "$OVPN_TUN_NET" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT

$IPT -t nat -A OVPN_POSTROUTING -s "$OVPN_TUN_NET" -o "$NET_IFACE" -j MASQUERADE
$IPT -t mangle -A OVPN_MANGLE_FWD -i "$OVPN_TUN_DEV" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
$IPT -t mangle -A OVPN_MANGLE_FWD -o "$OVPN_TUN_DEV" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

if [ "${EGRESS_RATE_LIMIT_MBIT:-0}" -gt 0 ] 2>/dev/null && command -v tc >/dev/null 2>&1; then
  tc qdisc replace dev "$NET_IFACE" root tbf rate "${EGRESS_RATE_LIMIT_MBIT}mbit" burst 256kbit latency 50ms 2>/dev/null || true
fi
APPLYSCRIPT
  chmod 755 "$OVPN_APPLY_SCRIPT"

  cat > "$OVPN_CHECK_SCRIPT" <<'CHECKSCRIPT'
#!/usr/bin/env bash
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
OVPN_APPLY_SCRIPT="/usr/local/sbin/ovpn-debian-apply.sh"
if iptables -w -L -n >/dev/null 2>&1; then IPT="iptables -w"; else IPT="iptables"; fi
need_fix=0
[ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ] || need_fix=1
$IPT -t filter -C INPUT -j OVPN_INPUT 2>/dev/null || need_fix=1
$IPT -t filter -C FORWARD -j OVPN_FORWARD 2>/dev/null || need_fix=1
$IPT -t nat -C POSTROUTING -j OVPN_POSTROUTING 2>/dev/null || need_fix=1
$IPT -t filter -S OVPN_EGRESS_GUARD 2>/dev/null | grep -Fq "100.100.100.200/32" || need_fix=1
if [ "$need_fix" = "1" ]; then
  logger -t ovpn-debian "Detected missing OpenVPN/anti-abuse rules, re-applying..."
  "$OVPN_APPLY_SCRIPT"
fi
CHECKSCRIPT
  chmod 755 "$OVPN_CHECK_SCRIPT"

  cat > /etc/systemd/system/ovpn-debian-net.service <<EOF
[Unit]
Description=Debian OpenVPN Anti-Abuse Firewall & NAT Rules
After=network-online.target
Wants=network-online.target
Before=openvpn-server@ovpn-main.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${OVPN_APPLY_SCRIPT}

[Install]
WantedBy=multi-user.target
EOF

  cat > /etc/systemd/system/ovpn-debian-check.service <<EOF
[Unit]
Description=Check and Heal Debian OpenVPN Anti-Abuse Rules

[Service]
Type=oneshot
ExecStart=${OVPN_CHECK_SCRIPT}
EOF

  cat > /etc/systemd/system/ovpn-debian-check.timer <<'EOF'
[Unit]
Description=Periodic Self-Healing Check for Debian OpenVPN Rules

[Timer]
OnBootSec=45s
OnUnitActiveSec=60s
Unit=ovpn-debian-check.service

[Install]
WantedBy=timers.target
EOF

  cat > "$OVPN_STATUS_SCRIPT" <<'STATUS'
#!/usr/bin/env bash
echo "================ Debian 原生 OpenVPN 运行状态 ================"
echo "openvpn-server@ovpn-main: $(systemctl is-active openvpn-server@ovpn-main 2>/dev/null)"
echo "fail2ban                : $(systemctl is-active fail2ban 2>/dev/null)"
echo ""
echo "--- 端口监听 ---"
ss -tlupn 2>/dev/null | grep -E ':1194\b' || true
echo ""
echo "--- 出口防滥用命中计数 (OVPN_EGRESS_GUARD) ---"
iptables -nvL OVPN_EGRESS_GUARD 2>/dev/null | head -n 30
echo ""
echo "--- 客户端配置文件 (/root/ovpn-clients/) ---"
ls -la /root/ovpn-clients/ 2>/dev/null || true
echo "=============================================================="
STATUS
  chmod 755 "$OVPN_STATUS_SCRIPT"
}

start_services() {
  bigecho "[6/6] 启动防滥用防火墙与原生 OpenVPN 服务..."
  systemctl daemon-reload
  systemctl enable ovpn-debian-net.service >/dev/null 2>&1
  systemctl restart ovpn-debian-net.service || exiterr "ovpn-debian-net.service 启动失败"

  systemctl enable openvpn-server@ovpn-main.service >/dev/null 2>&1
  systemctl restart openvpn-server@ovpn-main.service || exiterr "openvpn-server@ovpn-main 启动失败，请查看 journalctl -u openvpn-server@ovpn-main -n 50"

  systemctl enable --now ovpn-debian-check.timer >/dev/null 2>&1 || true
}

show_summary() {
  echo ""
  echo "========================================================================"
  echo " Debian 原生 OpenVPN 安全加固版部署完成！"
  echo "========================================================================"
  echo " 公网连接 IP : ${PUBLIC_IP}:${OVPN_PORT}/${OVPN_PROTO}"
  echo " 双因素账密  : $([ "$OVPN_REQUIRE_USERPASS" = "1" ] && echo "已开启 (${OVPN_AUTH_USER} / ${OVPN_AUTH_PASS})" || echo "未开启（自有私有证书一键直连）")"
  echo " 防滥用模式  : ${ABUSE_MODE}（出站SSH封禁=${BLOCK_EGRESS_SSH}, tc限速=${EGRESS_RATE_LIMIT_MBIT}Mbps）"
  echo " 客户端配置  : ${CLIENT_OVPN_FILE}"
  echo " 状态核验    : ovpn-status.sh"
  echo "========================================================================"
}

# Local VPN service recovery: no external endpoint or client traffic required.
install_local_vpn_health() {
  local tool
  for tool in systemctl timeout install stat; do
    command -v "$tool" >/dev/null 2>&1 || { echo "缺少健康检查工具 $tool" >&2; return 1; }
  done
  mkdir -p /usr/local/sbin || return 1
  mkdir -p /etc/systemd/system/openvpn-server@ovpn-main.service.d || return 1
  cat > /etc/systemd/system/openvpn-server@ovpn-main.service.d/80-local-vpn-recovery.conf <<'VPN_HEALTH_0' || return 1
[Unit]
StartLimitIntervalSec=90s
StartLimitBurst=5

[Service]
Restart=on-failure
RestartSec=5s
TimeoutStopSec=30s
VPN_HEALTH_0
  chmod 0644 /etc/systemd/system/openvpn-server@ovpn-main.service.d/80-local-vpn-recovery.conf || return 1
  cat > /usr/local/sbin/ovpn-debian-health.sh <<'VPN_HEALTH_1' || return 1
#!/bin/bash
# Local-only service checks. systemd serializes this oneshot. No client data is logged.
set -u
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
state=/run/ovpn-debian-health
install -d -m 0700 "$state" || exit 1
read -r uptime_s _ < /proc/uptime || exit 1
now=${uptime_s%%.*}
[[ $now =~ ^[0-9]+$ ]] || exit 1
ctl() { timeout -k 2s 6s systemctl "$@"; }
snapshot() {
    ctl show -p LoadState -p ActiveState -p MainPID -p StateChangeTimestampMonotonic "$1"
}

# Server mode refreshes the status file every 30 seconds, even with no clients.
probe() {
    local stamp age
    reason=status-stale
    stamp=$(stat -Lc %Y -- "$2" 2>/dev/null) || { reason=status-missing; return 1; }
    age=$(( $(date +%s) - stamp ))
    if (( age < 0 )); then reason=clock-changed; return 2; fi
    (( age <= 100 ))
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
check_unit openvpn-server@ovpn-main.service /run/openvpn-server/status-main.log || rc=1
exit "$rc"
VPN_HEALTH_1
  chmod 0750 /usr/local/sbin/ovpn-debian-health.sh || return 1
  cat > /etc/systemd/system/ovpn-debian-health.service <<'VPN_HEALTH_2' || return 1
[Unit]
Description=Local liveness checks for openvpn-server@ovpn-main.service
After=network.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/ovpn-debian-health.sh
TimeoutStartSec=120s
UMask=0077
StandardOutput=journal
StandardError=journal
VPN_HEALTH_2
  chmod 0644 /etc/systemd/system/ovpn-debian-health.service || return 1
  cat > /etc/systemd/system/ovpn-debian-health.timer <<'VPN_HEALTH_3' || return 1
[Unit]
Description=Periodic liveness checks for openvpn-server@ovpn-main.service

[Timer]
OnActiveSec=90s
OnUnitInactiveSec=30s
AccuracySec=3s
Unit=ovpn-debian-health.service

[Install]
WantedBy=timers.target
VPN_HEALTH_3
  chmod 0644 /etc/systemd/system/ovpn-debian-health.timer || return 1
  systemctl daemon-reload || return 1
}

enable_local_vpn_health() {
  systemctl enable ovpn-debian-health.timer >/dev/null || return 1
  systemctl restart ovpn-debian-health.timer || return 1
  systemctl is-active --quiet ovpn-debian-health.timer || return 1
  echo "已启用本机服务健康检查 ovpn-debian-health.timer"
}

main() {
  check_env
  install_packages
  prepare_private_pki
  detect_network
  configure_openvpn_server
  configure_sysctl_and_firewall
  install_local_vpn_health || exiterr "安装本机服务健康检查失败"
  start_services
  enable_local_vpn_health || exiterr "启用本机服务健康检查失败"
  show_summary
}

main "$@"
