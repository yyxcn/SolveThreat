# 서버 배포

배포 경험이 없다는 전제로 쓴다. 목표는 **공짜이고, 항상 켜져 있고, 처음 접속이 느리지 않은** 주소다.

## 왜 Oracle Cloud인가

| 후보 | 결론 |
|---|---|
| **Oracle Cloud Always Free** | **채택.** ARM 2 OCPU / 12 GB RAM, 디스크 200 GB, 월 10 TB 전송. 영구 무료, 항상 켜짐 |
| Render Free | 탈락. 15분 유휴 후 잠들고, 깨어나는 데 수십 초. 512 MB / 0.1 vCPU로는 대형 레포 분석이 버겁다 |
| Fly.io | 탈락. 2026년 기준 무료 구간이 사실상 사라졌고 카드 등록 후 월 $5 크레딧이다 |
| Hugging Face Spaces | 탈락. Docker Space는 유료 플랜(PRO $9/월)이 필요하다 |
| Google Cloud Run | 탈락. 응답을 보낸 뒤 CPU가 끊긴다. 이 앱은 응답 후 60초 동안 백그라운드로 분석한다 |

**Oracle의 함정 두 가지**를 미리 알고 시작해라.

1. 7일 동안 CPU·네트워크·메모리 사용률이 **전부 20% 미만**이면 인스턴스가 회수될 수 있다.
   해커톤 기간엔 문제없지만, 장기 운영하려면 Pay As You Go로 전환해야 한다(여전히 Always Free 자원은 무료).
2. Ampere A1은 인기가 많아 **"Out of capacity"로 생성이 거절되는 일이 잦다.** 리전을 바꾸거나
   시간을 두고 재시도하면 된다. 한국이면 서울(ap-seoul-1), 안 되면 오사카(ap-osaka-1)나 도쿄.
   춘천(ap-chuncheon-1)에서는 A1을 만들 수 없다.

## 구조

Caddy 한 대가 앞에 서서 **하나의 도메인**으로 프런트와 API를 모두 서비스한다.

```
https://<주소>/            → web   (Next.js :3000)
https://<주소>/api/*       → api   (FastAPI :8000)
https://<주소>/health
```

이렇게 하면 두 가지가 공짜로 해결된다.

- **CORS 설정이 필요 없다.** 브라우저가 보기에 같은 출처다.
- **`NEXT_PUBLIC_API` 빌드 타임 문제가 사라진다.** 빈 값으로 빌드하면 프런트가 `/api/...`
  상대 경로를 쓴다. 백엔드 주소를 미리 알 필요가 없다.

API 포트는 호스트에 열지 않는다. Caddy를 거치지 않으면 닿을 수 없다.

## 0. 먼저 할 일 — API 키 교체

**지금 쓰는 키를 폐기하고 새로 발급해라.** 개발 중 대화에 붙여넣은 키는 로컬 로그 파일에
평문으로 남아 있다. 공개 URL에 올리기 전에 반드시 바꾼다.

그리고 **공개된 엔드포인트에 붙은 키는 URL을 아는 누구나 쓸 수 있다.** 분석 한 건이 약 $0.39다.
`TF_AI_DAILY_LIMIT`가 유일한 방어선이다. 기본값 20이면 하루 최대 약 $8.

데모만 보여줄 거라면 `TF_AI_PROVIDER=mock`이 가장 안전하다. 키 없이 전 파이프라인이 돌고,
결과물에는 `DEMO / MOCK DATA` 배너와 PDF 워터마크가 강제로 붙는다.

## 1. 인스턴스 만들기

1. <https://www.oracle.com/cloud/free/> 가입. 카드가 필요하지만 Always Free 자원에는 청구되지 않는다
2. 홈 리전은 가입 후 바꿀 수 없다. 서울 또는 오사카를 고른다
3. Compute → Instances → **Create instance**
   - Image: **Ubuntu 24.04**
   - Shape: **Ampere / VM.Standard.A1.Flex**, OCPU **2**, Memory **12 GB**
     ("Always Free eligible" 딱지가 붙는지 확인)
   - SSH keys: **Save private key** 눌러 받아 둔다. 다시 못 받는다
4. 만들어지면 **Public IP address**를 적어 둔다

## 2. 포트 열기 (두 군데 다 해야 한다)

여기서 막히는 사람이 제일 많다. Oracle은 **방화벽이 두 겹**이다.

**(a) OCI 콘솔**
Instance → Virtual cloud network → Security Lists → Default Security List
→ Add Ingress Rules, 아래 두 개:

| Source CIDR | IP Protocol | Destination Port |
|---|---|---|
| `0.0.0.0/0` | TCP | `80` |
| `0.0.0.0/0` | TCP | `443` |

**(b) 서버 안의 iptables** — 아래 설치 스크립트가 알아서 연다.

## 3. 설치

```bash
chmod 600 ~/Downloads/ssh-key-*.key
ssh -i ~/Downloads/ssh-key-*.key ubuntu@<공인IP>
```

접속되면 한 줄이면 된다.

```bash
curl -fsSL https://raw.githubusercontent.com/yyxcn/SolveThreat/main/deploy/provision.sh | bash
```

스크립트가 하는 일: Docker 설치 → iptables 80/443 개방 → 저장소 clone →
공인 IP로 `deploy/.env` 생성 → 빌드 → 기동.

도메인이 없어도 된다. **sslip.io**가 IP를 그대로 호스트명으로 해석해 주므로
(`140.238.1.2` → `140-238-1-2.sslip.io`) Caddy가 진짜 Let's Encrypt 인증서를 받는다.

## 4. 키 넣고 재기동

```bash
cd ~/SolveThreat/deploy
nano .env          # ANTHROPIC_API_KEY=... 채우고, 상한을 확인한다
docker compose -f docker-compose.prod.yml --env-file .env up -d
```

`TF_AI_PROVIDER=mock`으로 둘 거라면 키는 비워도 된다.

## 5. 확인

```bash
curl https://<주소>/health
# {"ok":true,"analyzer":"/usr/local/bin/tf-analyzer","pdf":true,"ai":"claude"}
```

브라우저로 `https://<주소>` 를 연다. 첫 접속은 인증서 발급 때문에 10~30초 걸린다.

## 막혔을 때

| 증상 | 원인 |
|---|---|
| 브라우저가 계속 돌다 타임아웃 | 80/443이 막혔다. **OCI Security List와 서버 iptables 둘 다** 확인 |
| 인증서 오류 / HTTP로만 열림 | Let's Encrypt가 80번으로 검증하는데 막혀 있다. `docker compose logs caddy` |
| "Out of capacity" | A1 재고가 없다. 리전을 바꾸거나 시간을 두고 재시도 |
| 분석이 `running`에서 안 끝남 | `docker compose logs api`. 메모리 부족이면 `TF_MAX_CONCURRENT=1` |
| `/api/...`가 404 | Caddy가 `web`으로 보내고 있다. `deploy/Caddyfile`의 `@api` 경로 목록 확인 |

```bash
cd ~/SolveThreat/deploy
docker compose -f docker-compose.prod.yml --env-file .env logs -f      # 전체 로그
docker compose -f docker-compose.prod.yml --env-file .env ps           # 상태
git -C ~/SolveThreat pull && docker compose -f docker-compose.prod.yml --env-file .env up -d --build   # 업데이트
```

## 급할 때 — 2분짜리 임시 공개 URL

서버를 못 만들었는데 당장 보여줘야 한다면, 맥에서 돌고 있는 것을 그대로 노출할 수 있다.

```bash
brew install cloudflared
cd ~/Hackathon/Solana-Busan/deploy
cloudflared tunnel --url http://localhost:8080
```

`https://<랜덤>.trycloudflare.com` 주소가 뜬다. 계정도 도메인도 필요 없고 콜드스타트도 없다.
대신 **맥이 꺼지거나 명령을 멈추면 같이 죽고, 주소도 매번 바뀐다.** 심사 뒤에 다시 열어볼
링크로는 쓸 수 없다. 실시간 시연 전용이다.

## 로컬에서 배포 설정 그대로 돌려 보기

```bash
cd deploy
cp .env.example .env
sed -i '' -e 's|^SITE_ADDRESS=.*|SITE_ADDRESS=:8080|' \
          -e 's|^PUBLIC_URL=.*|PUBLIC_URL=http://localhost:8080|' \
          -e 's|^TF_AI_PROVIDER=.*|TF_AI_PROVIDER=mock|' .env
docker compose -f docker-compose.prod.yml --env-file .env up -d --build
open http://localhost:8080
```

이 구성으로 `https://github.com/squads-protocol/v4`(757파일) 분석과 PDF 12쪽 생성까지
확인했다. 서버에서 처음 보는 문제를 만나지 않도록, 바꾼 설정은 여기서 먼저 돌려 봐라.
