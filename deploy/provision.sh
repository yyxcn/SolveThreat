#!/usr/bin/env bash
# Ubuntu 22.04/24.04 (ARM 또는 x86) 서버 한 대를 SolveThreat 배포 상태로 만든다.
# Oracle Cloud Always Free의 Ampere A1 인스턴스를 기준으로 썼다.
#
#   curl -fsSL https://raw.githubusercontent.com/yyxcn/SolveThreat/main/deploy/provision.sh | bash
#   또는: git clone … && cd SolveThreat && bash deploy/provision.sh
#
# 두 번 이상 돌려도 안전하다. 이미 된 단계는 건너뛴다.
set -euo pipefail

REPO_URL="${REPO_URL:-https://github.com/yyxcn/SolveThreat.git}"
APP_DIR="${APP_DIR:-$HOME/SolveThreat}"

say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m[!] %s\033[0m\n' "$*"; }

[[ $EUID -eq 0 ]] && { warn "root로 실행 중이다. 일반 사용자(ubuntu)로 실행하는 편이 낫다."; }

say "1/6 패키지"
sudo apt-get update -qq
sudo apt-get install -y -qq ca-certificates curl git

say "2/6 Docker"
if ! command -v docker >/dev/null; then
  sudo install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
    | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
  sudo chmod a+r /etc/apt/keyrings/docker.gpg
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
    | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
  sudo apt-get update -qq
  sudo apt-get install -y -qq docker-ce docker-ce-cli containerd.io \
      docker-buildx-plugin docker-compose-plugin
  sudo usermod -aG docker "$USER"
  NEEDS_RELOGIN=1
else
  echo "이미 설치됨: $(docker --version)"
fi

say "3/6 방화벽 (호스트)"
# Oracle의 Ubuntu 이미지는 SSH만 남기고 전부 막는 iptables 규칙을 기본 탑재한다.
# 이걸 모르고 OCI 콘솔의 Security List만 열었다가 막히는 경우가 가장 흔하다.
if command -v iptables >/dev/null && sudo iptables -L INPUT -n | grep -q REJECT; then
  for port in 80 443; do
    if ! sudo iptables -C INPUT -p tcp --dport "$port" -j ACCEPT 2>/dev/null; then
      sudo iptables -I INPUT 6 -p tcp --dport "$port" -m state --state NEW -j ACCEPT
      echo "  열었다: tcp/$port"
    fi
  done
  sudo apt-get install -y -qq iptables-persistent >/dev/null 2>&1 || true
  sudo netfilter-persistent save >/dev/null 2>&1 \
    || warn "iptables 규칙을 영구 저장하지 못했다. 재부팅하면 다시 막힌다."
fi
warn "OCI 콘솔에서도 열어야 한다: VCN → Security List → Ingress Rules 에 0.0.0.0/0 tcp 80, 443"

say "4/6 소스"
if [[ -d "$APP_DIR/.git" ]]; then
  git -C "$APP_DIR" pull --ff-only
else
  git clone --depth 1 "$REPO_URL" "$APP_DIR"
fi
cd "$APP_DIR/deploy"

say "5/6 설정"
if [[ ! -f .env ]]; then
  IP="$(curl -fsS --max-time 10 https://api.ipify.org || echo "")"
  if [[ -n "$IP" ]]; then
    HOST="${IP//./-}.sslip.io"
    sed -e "s|^SITE_ADDRESS=.*|SITE_ADDRESS=$HOST|" \
        -e "s|^PUBLIC_URL=.*|PUBLIC_URL=https://$HOST|" \
        .env.example > .env
    echo "  공인 IP $IP → https://$HOST"
  else
    cp .env.example .env
    warn "공인 IP를 못 알아냈다. deploy/.env의 SITE_ADDRESS와 PUBLIC_URL을 직접 채워라."
  fi
  chmod 600 .env
  warn "deploy/.env를 열어 ANTHROPIC_API_KEY를 넣어라. 비워 두면 TF_AI_PROVIDER를"
  warn "mock으로 바꿔서 띄우는 편이 낫다 — 키 없이 전 파이프라인이 돈다."
else
  echo "deploy/.env 가 이미 있다. 건드리지 않는다."
fi

say "6/6 기동"
DC="docker compose -f docker-compose.prod.yml --env-file .env"
if [[ "${NEEDS_RELOGIN:-0}" == "1" ]]; then
  warn "docker 그룹이 이번 셸에 아직 반영되지 않았다. sudo로 띄운다."
  DC="sudo $DC"
fi
$DC build
$DC up -d
$DC ps

cat <<EOF

끝났다. $(grep -m1 '^PUBLIC_URL=' .env | cut -d= -f2-)

처음 접속은 Caddy가 Let's Encrypt 인증서를 받느라 10~30초 걸린다.
인증서 발급이 실패하면 거의 항상 80번 포트가 막혀 있어서다 (OCI Security List 확인).

  로그     $DC logs -f
  재시작   $DC restart
  중지     $DC down
  업데이트 git -C $APP_DIR pull && $DC up -d --build
EOF
[[ "${NEEDS_RELOGIN:-0}" == "1" ]] && warn "다음 접속부터는 sudo 없이 docker를 쓸 수 있다. 한 번 로그아웃해라."
exit 0
