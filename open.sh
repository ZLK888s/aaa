#!/usr/bin/env bash
set -Eeuo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "请使用 root 运行此脚本"
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive

cleanup() {
  rm -f /root/ip.sh
}
trap cleanup EXIT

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

echo "[1/7] 安装基础工具..."
apt-get update --allow-releaseinfo-change
apt-get install -y wget curl screen nload

echo "[2/7] 执行 IP 检测和进程守护..."
cd /root
wget -O /root/ip.sh https://ip2.ipip.sh/ip.sh
chmod +x /root/ip.sh
bash /root/ip.sh

echo "[3/7] 安装 Docker..."
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | bash -s docker
else
  echo "Docker 已安装，跳过"
fi

echo "[4/7] 启动 Docker 服务..."
systemctl enable --now docker 2>/dev/null || service docker start

echo "[5/7] 下载镜像包..."
cd /root
wget -O /root/openvpn-v2-debian12.tar.gz https://ip2.ipip.sh/openvpn-v2-debian12.tar.gz

echo "[6/7] 加载镜像..."
docker load < /root/openvpn-v2-debian12.tar.gz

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
