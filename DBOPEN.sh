#!/usr/bin/env bash
set -Eeuo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "请使用 root 运行此脚本"
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive


has_apt_lock() {
  if command -v fuser >/dev/null 2>&1; then
    fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock /var/cache/apt/archives/lock >/dev/null 2>&1 && return 0
  fi
  if command -v pgrep >/dev/null 2>&1; then
    pgrep -x '^(apt-get|apt|dpkg|unattended-upgr)$' >/dev/null 2>&1 && return 0
  fi
  return 1
}

wait_apt_ready() {
  local waited=0
  local max_wait=180
  while has_apt_lock; do
    if (( waited >= max_wait )); then
      echo "等待 apt/dpkg 锁已达 ${max_wait}s，尝试继续..."
      break
    fi
    if (( waited % 10 == 0 )); then
      echo "检测到其他 apt/dpkg 进程占用锁，等待释放 (${waited}s/${max_wait}s)..."
    fi
    sleep 2
    waited=$((waited + 2))
  done
  if command -v dpkg >/dev/null 2>&1; then
    if ls /var/lib/dpkg/updates/[0-9]* >/dev/null 2>&1 || [[ -n "$(dpkg --audit 2>/dev/null || true)" ]]; then
      DEBIAN_FRONTEND=noninteractive dpkg --configure -a --force-confdef --force-confold >/dev/null 2>&1 || true
    fi
  fi
}

apt_retry() {
  local attempt=1
  while (( attempt <= 4 )); do
    wait_apt_ready
    if apt-get -o DPkg::Lock::Timeout=180 -o Acquire::Retries=5 -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" "$@"; then
      return 0
    fi
    echo "apt-get $* 第 ${attempt} 次执行失败，5 秒后自动修复并重试..."
    DEBIAN_FRONTEND=noninteractive dpkg --configure -a --force-confdef --force-confold >/dev/null 2>&1 || true
    sleep 5
    attempt=$((attempt + 1))
  done
  return 1
}

download_retry() {
  local url="$1"
  local dest="$2"
  local attempt=1
  while (( attempt <= 6 )); do
    if command -v wget >/dev/null 2>&1; then
      if wget --tries=3 --timeout=60 --waitretry=3 -q -O "$dest" "$url" && [[ -s "$dest" ]]; then
        return 0
      fi
    fi
    if command -v curl >/dev/null 2>&1; then
      if curl -fsSL --retry 3 --retry-delay 3 --connect-timeout 20 --max-time 600 -o "$dest" "$url" && [[ -s "$dest" ]]; then
        return 0
      fi
    fi
    echo "下载 ${url} 第 ${attempt} 次失败，5 秒后重试..."
    rm -f "$dest"
    sleep 5
    attempt=$((attempt + 1))
  done
  return 1
}

enable_tcp_bbr() {
  # 开启内核 BBR + fq 拥塞控制，显著提升跨国 OpenVPN (TCP 1194) 与 SSH 连接速度
  modprobe tcp_bbr >/dev/null 2>&1 || true
  if sysctl net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
    cat >/etc/sysctl.d/99-openvpn-bbr.conf <<'SYSCTL'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_slow_start_after_idle = 0
SYSCTL
    sysctl -p /etc/sysctl.d/99-openvpn-bbr.conf >/dev/null 2>&1 || true
  fi
}

install_host_watchdog() {
  cat >/usr/local/sbin/openvpn-watchdog <<'WATCHDOG'
#!/usr/bin/env bash
set -Eeuo pipefail

container=${1:-openvpn}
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
After=docker.service network-online.target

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
  systemctl daemon-reload
  systemctl enable --now openvpn-watchdog@openvpn.timer >/dev/null 2>&1
}

echo "[1/7] 安装基础工具与开启 TCP BBR..."
enable_tcp_bbr
if command -v wget >/dev/null 2>&1 && command -v curl >/dev/null 2>&1 && command -v screen >/dev/null 2>&1 && command -v nload >/dev/null 2>&1; then
  echo "基础工具已齐全，跳过 apt 安装"
else
  apt_retry update --allow-releaseinfo-change
  apt_retry install -y wget curl screen nload
fi

cd /root

echo "[3/7] 安装 Docker..."
if ! command -v docker >/dev/null 2>&1; then
  docker_ok=0
  for attempt in 1 2 3; do
    wait_apt_ready
    if curl -fsSL --retry 5 --retry-delay 3 --connect-timeout 15 https://get.docker.com | bash -s docker; then
      docker_ok=1
      break
    fi
    echo "Docker 安装第 ${attempt} 次失败，等待 8 秒自动修复并重试..."
    DEBIAN_FRONTEND=noninteractive dpkg --configure -a --force-confdef --force-confold >/dev/null 2>&1 || true
    sleep 8
  done
  if [[ "$docker_ok" -ne 1 ]] || ! command -v docker >/dev/null 2>&1; then
    echo "Docker 安装失败" >&2
    exit 1
  fi
else
  echo "Docker 已安装，跳过"
fi

echo "[4/7] 启动 Docker 服务..."
systemctl enable --now docker 2>/dev/null || service docker start
for _i in $(seq 1 20); do
  if docker info >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

echo "[5/7] 检查/下载镜像包..."
cd /root
if docker image inspect my-openvpn:v2-debian12 >/dev/null 2>&1; then
  echo "镜像 my-openvpn:v2-debian12 已加载，跳过下载与导入"
else
  load_ok=0
  for attempt in 1 2 3; do
    if [[ ! -s /root/openvpn-v2-debian12.tar.gz ]]; then
      download_retry "https://ip2.ipip.sh/openvpn-v2-debian12.tar.gz" "/root/openvpn-v2-debian12.tar.gz"
    fi
    echo "[6/7] 加载镜像 (第 ${attempt} 次)..."
    if docker load -i /root/openvpn-v2-debian12.tar.gz; then
      load_ok=1
      break
    fi
    echo "镜像包损坏或导入失败，清理后重新下载..."
    rm -f /root/openvpn-v2-debian12.tar.gz
    sleep 2
  done
  if [[ "$load_ok" -ne 1 ]]; then
    echo "镜像加载失败" >&2
    exit 1
  fi
fi

echo "[7/7] 启动 OpenVPN 容器..."
systemctl stop openvpn-watchdog@openvpn.timer 2>/dev/null || true
if docker ps -a --format '{{.Names}}' | grep -qx 'openvpn'; then
  echo "检测到已有 openvpn 容器，先删除旧容器..."
  docker rm -f openvpn
fi

docker run \
  --name openvpn \
  --restart=always \
  -p 1194:1194/tcp \
  -d \
  --cap-add=NET_ADMIN \
  --device=/dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 \
  --sysctl net.ipv6.conf.all.forwarding=1 \
  my-openvpn:v2-debian12

install_host_watchdog

echo
echo "===== 容器状态检查 ====="
docker ps | grep openvpn

echo
echo "部署完成"
