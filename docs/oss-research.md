# OSS research mode (local)

This branch adds `ctfos research` as a separate local ledger. It does not use CTF flag candidates, accepted submissions, solve transitions, or automatic disclosure. The researcher chooses one source tree and records an exact release tag or commit as `--version`. The ledger also records Git HEAD and dirty status when available. A dirty source is identifiable, but the version string alone does not prove source identity; use a clean checkout and verify its upstream release before reporting.

## Start and organize

```sh
ctfos --root /path/to/workspace init
ctfos --root /path/to/workspace research pin-image
ctfos --root /path/to/workspace research create libfoo /path/to/clean/libfoo --version v1.2.3
ctfos --root /path/to/workspace research inventory libfoo
ctfos --root /path/to/workspace research note libfoo 'src/parser.c: parser entry and call graph; see docs/format.md'
ctfos --root /path/to/workspace research hypothesis libfoo 'A length check may be bypassed by a short header'
ctfos --root /path/to/workspace research status libfoo
```

`inventory` stores a bounded source directory and local documentation index in the ledger. Review official upstream documentation separately and record its exact URL/version as a note.

Keep source under a local, approved path. Record official documentation URLs and exact document versions as notes; copy or cite relevant local document locations. The source is mounted read only at `/source`. It is never copied into `incoming/` or modified by the engine. Do not put credentials in notes, commands, source files, or output.

## Build and test

The research image must be pinned in `.ctfos/engine.toml`. Commands run in Docker with `--network none`, a read only container root, a read only source mount, a writable per-run `/work`, and the configured CPU and memory limits. Use an image that has the project's build tools. Runs are synchronous; use a separate terminal for `status` during a long run.

```sh
ctfos --root /path/to/workspace research run libfoo --timeout 3600 -- sh -c 'cp -a /source/. /work/src && cd /work/src && make && make test'
ctfos --root /path/to/workspace research status libfoo
ctfos --root /path/to/workspace research observation libfoo 'Regression test passed on v1.2.3' --run RUN_ID
ctfos --root /path/to/workspace research verify libfoo
```

Run the same regression on a separately registered fixed version or on a local fixture, then compare the two run IDs. An exit code of zero is a **command pass**, not proof of a vulnerability. `state.json` records command, image, exit code, output file paths, byte counts, and SHA-256 hashes. Raw stdout and stderr live under `.ctfos/research/ID/runs/RUN_ID/`; each stream is capped at 16 MiB. `verify` rehashes them. If a process dies mid-run, `recover` marks its partial run interrupted after checking the recorded Linux process identity; rerun the command to obtain a complete record.

Close after human review, including when no valid finding exists:

```sh
ctfos --root /path/to/workspace research close libfoo --review 'No valid finding; reviewed source and regression results'
```

A finding and responsible disclosure remain human decisions. Review affected versions, reproduction steps, impact, evidence hashes, and a fixed-version regression before contacting maintainers. The CLI does not send reports.

## Reused implementation and boundaries

`ctfos` CLI, TOML configuration, pinned Docker image setting, atomic JSON writer, file lock, and resource settings are reused. Existing challenge state, context pack/archive, Fact/Hypothesis/Experiment records, run receipts, background supervisor, and CTF proof paths remain available for CTF work but are not wired into the new ledger. The research ledger is a small separate `state.json` owned by `ctf_os.engine.research`. Model-driven research orchestration and context packing are not implemented for this mode. Configure models via `[models]` in `.ctfos/engine.toml`; the research commands themselves make no model calls. Docker daemon and host kernel are trusted. There is no KVM integration, remote target access, disclosure workflow, or performance claim in this mode.

## 모델과 추론 레벨 설정

연구 질의의 공통 모델은 `.ctfos/engine.toml`의 다음 항목에서 지정합니다.

```toml
[research]
model = "gpt-6-sol"
```

`research ask`는 표준 입력으로 받은 질문을 Codex에 한 번 전달합니다.
각 터미널에서 `--effort`를 독립적으로 지정할 수 있으며, 생략하면 모델 기본값을 사용합니다.
승인된 공개 자료만 입력하십시오. 이 명령의 응답은 터미널로 반환되며
프로젝트 기록이나 재개 가능한 Live 세션으로 저장되지 않습니다.

```sh
printf '%s\n' '공개 프로젝트의 빌드 절차를 검토해 주세요.' | ctfos research ask libfoo --effort high
```

## Phase 2 연구 대화

`dialogue`는 사용자가 입력할 때마다 도구를 비활성화한 Codex 호출을 한 번 실행합니다.
프로젝트와 대화 ID로 모델, 추론 레벨, 역할 및 지난 답변을 보존합니다.
같은 ID로 다시 열면 최근 대화와 현재 프로젝트 기록을 가져옵니다.
`--share-context`는 질문과 프로젝트 기록의 발췌를 모델에 전송하는 데 동의한다는 뜻입니다.
공개 자료를 담은 프로젝트에서 사용하십시오.

```sh
ctfos research dialogue libfoo main --share-context --role captain --effort high
# /exit를 입력하면 종료
ctfos research dialogue libfoo main --share-context
ctfos research dialogue libfoo independent --share-context --role review --effort medium
ctfos research dialogues libfoo
ctfos research status libfoo
```

`--role source`는 소스 설명에, `--role test`는 일반 빌드와 회귀 결과 검토에 사용합니다.
모델을 바꾸려면 새 대화 ID에 `--model`을 지정합니다.
Herdr에서는 프로젝트나 대화별로 터미널을 열고 같은 `--root`를 사용합니다.
기존 Herdr 서버 프로세스가 Docker 그룹 변경 전에 시작됐다면 새 로그인에서 서버를 시작하고
새 터미널에서 `id -nG`와 `docker info`로 확인합니다.

프로젝트 JSON의 모델 답변은 `model_claimed`로 기록합니다. 로컬 명령의 종료 코드와
증거 해시는 실행 기록에서 확인합니다. 컨텍스트의 항목별 생략 수와 입력 원문 해시는
`dialogue-context/` 및 대화 기록에 보존합니다. 전체 CTF context pack은 flag, 목표,
CTF 상태 모델에 결합되어 있어 연구 기록에는 동일한 JSONL 형식과 기존 archive 저장소를
사용합니다. CTF Batch와 동일한 워크스페이스 내 provider limiter를 공유하며, 사용자가
입력하는 동안에는 모델 호출 슬롯을 점유하지 않습니다.

### 검증 현황

| 항목 | 결과 |
|---|---|
| Python 환경 | uv 0.13.12, Python 3.13.18, `uv sync --frozen` 완료 |
| 실제 모델 대화 | Codex 0.173.0, GPT-6 Sol에서 프로젝트 표식 참조, 종료 후 같은 ID 재개, 독립 검토 대화 확인 |
| 상태 충돌 | 같은 대화 ID 잠금 테스트 및 병렬 노트 12건 보존 확인 |
| Docker | 임시 Docker 그룹 셸과 로컬 Ubuntu 이미지 pin으로 네트워크 차단 fixture, 타임아웃, 증거 해시 확인 |
| Doctor | Docker 및 pin은 확인. Ubuntu 이미지에 `ctf-capabilities`가 없어 CTF managed readiness 실패 |
| 하드웨어 | 호스트 12 논리 CPU, RAM 30.96 GiB, RTX 4060 Ti 8188 MiB 인식, KVM 사용 가능. 컨테이너 GPU, 혼합 부하, 장시간 부하 미검증 |

Codex 네이티브 Live 스레드 재개, 자동으로 계속되는 작업, Docker GPU 할당,
durable background supervisor 연결은 미완료입니다. 아래 절차에서 CLI 강제 종료 뒤 컨테이너 정리를 검증했습니다.

## 운영 설정 및 장시간 실행

`[research]`의 `image`와 `image_digest`는 `[runtime]`과 별개입니다.
이전 버전에서 연구 작업에 `[runtime]` pin을 사용했다면, 같은 이미지를 계속 쓸 경우
그 이름을 `[research].image`에도 지정하고 연구 pin을 새로 생성하십시오.

```sh
ctfos init
ctfos research pin-image
ctfos research doctor
ctfos doctor
```

연구 doctor는 Docker에서 로컬 이미지와 pin 일치를 확인합니다.
`ctfos doctor`는 기존 CTF managed capability 기준을 적용합니다.
새 로그인에서 `id -nG`와 `docker info`를 실행한 뒤, Herdr 새 pane에서도 같은
명령을 실행해 확인하십시오. Docker 그룹 변경 이전에 실행한 Herdr 서버의 pane은
기존 그룹을 상속할 수 있습니다.

```sh
# 전용 로그 경로를 준비한 뒤 실행
nohup ctfos research run libfoo --timeout 3600 -- make -C /work check \
  > libfoo-run.json 2>&1 < /dev/null &
ctfos research status libfoo
ctfos research stop libfoo RUN_ID
ctfos research recover libfoo
ctfos research verify libfoo
```

빌드가 소스를 쓰는 경우 먼저 `/source`에서 `/work`로 복사합니다.
`stop`은 실행 기록에 연결된 컨테이너를 제거합니다. 종료한 실행 프로세스의 기록이
`running`이면 Docker 접근이 가능한 터미널에서 `recover`를 실행합니다.
같은 워크스페이스에서 연구 실행 슬롯을 하나만 허용하고, 복구가 필요한 기록이 있으면
새 실행을 차단합니다. 기존 CTF background supervisor는 challenge scope,
broker와 durable lease에 결합되어 있습니다. 현재 연구 경로는 파일 잠금을 재사용하며
독립된 워크스페이스와 CTF 작업 사이에는 자원 예산을 공유하지 않습니다.

### 대화와 토큰 기록

현재 대화는 각 질의에서 최신 프로젝트 자료와 해당 대화의 최근 응답을 다시 읽습니다.
독립 대화는 프로젝트 공통 자료를 공유하고 다른 대화의 응답은 포함하지 않습니다.
상태와 정확한 입력의 해시를 자체 저장하므로 Codex thread 없이 재개할 수 있습니다.
반면 오래된 항목은 발췌에서 빠지고 공통 자료는 질의마다 다시 전송됩니다.
필요한 옛 근거는 연구 노트에 다시 요약하거나 그 질의에서 직접 인용하십시오.
Native Codex resume은 동일 스레드에서 과거 대화에 이어서 작업할 수 있으나, 프로젝트의
변경 사항과 증거를 최신 상태로 반영하려면 입력을 별도로 갱신해야 합니다.
네이티브 resume과의 통제된 토큰 비교는 미실시입니다.

실제 GPT-6 Sol 대화에서 첫 질의와 직전 응답을 반복하는 둘째 질의가 모두
`OK`를 반환했습니다. 첫째는 컨텍스트 1,392바이트, 입력 8,139토큰,
캐시 입력 0토큰이었습니다. 둘째는 컨텍스트 1,513바이트, 입력 8,180토큰,
캐시 입력 6,784토큰이었습니다. 컨텍스트는 다시 전달됐으며 이 실행에서는 두 번째
질의에 캐시가 적용됐습니다.
`dialogues`에서 질의별 `context_bytes`와 `token_usage`를 볼 수 있습니다.
CLI는 결제 금액을 보고하지 않으므로 기록은 토큰 사용량입니다.

### 운영 검증 결과

- 새 로컬 사용자 프로세스에서 Docker 그룹이 적용됐습니다. localhost SSH는 연결이
  거부됐으며 신규 Herdr pane 및 SSH 로그아웃 후의 동작은 미검증입니다.
- pin한 Ubuntu 이미지에서 `nohup` 실행, `stop`, CLI 강제 종료 후 `recover`를
  검증했습니다. 두 실행 모두 로그가 보존되었고 SHA-256 검증이 통과했습니다.
  컨테이너 ID가 기록되기 전의 강제 종료는 미검증입니다.
  별도 fixture의 cgroup은 CPU 8개 분량과 메모리 18 GiB 제한을 보고했고,
  해당 실행 중 두 번째 연구 실행은 거부됐습니다.
- Ryzen 5 7500F의 논리 CPU 12개를 사용한 12초 OpenSSL SHA-256 측정에서
  Tctl은 41.1°C에서 관측 최고 56.8°C까지 상승했습니다. 별도 8 GiB 메모리
  시험은 10.41초 완료됐고 호스트 OOM 카운터는 0을 유지했습니다.
- 915 GiB 파일시스템에서 822 GiB가 사용 가능했습니다. 64 MiB direct write
  시험은 1,882 MiB/s를 기록했습니다. RTX 4060 Ti는 8,188 MiB 및 유휴 38°C로
  인식됐습니다.
- 이 짧은 시험은 장시간 최대 부하, GPU 연산과 혼합 부하, thermal throttling,
  부하 중 SSH 응답성을 검증하지 않습니다. 장시간 예산은 확정하지 않았으며,
  기존 CPU/RAM 설정과 연구 실행 한 슬롯을 초기 운영값으로 유지합니다.

## 최종 운영 수용 판정

| 검증 항목 | 판정 | 근거와 범위 |
|---|---|---|
| Tailscale SSH 설정 | PASS | Tailscale이 Running이고 서버의 RunSSH가 true였습니다. localhost OpenSSH는 검증 기준에 포함하지 않습니다. |
| 신규 로컬 Herdr 그룹 | PASS | 로그인 그룹을 갱신한 별도 Herdr 서버의 신규 pane 셸에 Docker GID 984가 포함됐습니다. |
| 외부 Tailscale SSH 로그인, 원격 Herdr, 연결 종료 | UNVERIFIED | 호스트 자체에서 자신의 tailnet 주소로 시도한 연결은 거부됐습니다. 별도 tailnet 클라이언트에서 아래 절차를 실행해야 합니다. |
| 컨테이너 ID 기록 전 종료 | PASS | Docker에 요청을 보내기 전 클라이언트를 멈춘 fixture에서 CLI 강제 종료 후 `recover`가 interrupted를 기록했습니다. |
| Docker 생성 요청 이후부터 ID 기록 전까지 | UNVERIFIED | 실제 데몬 생성 요청이 진행 중인 좁은 구간은 재현하지 못했습니다. ID 없이 생성된 컨테이너 정리도 미검증입니다. |
| ID 기록 후 종료 및 반복 복구 | PASS | CLI 강제 종료 뒤 기록된 컨테이너가 제거되고 출력 해시 검증이 통과했습니다. 추가 복구 호출은 상태 파일 바이트를 바꾸지 않습니다. |
| 워크스페이스 내부 중복 실행 | PASS | 동일 워크스페이스에서 한 작업이 실행 중이면 두 번째 작업이 거부됩니다. |
| 호스트 전체 자원 충돌 방지 | FAIL | 두 워크스페이스에서 실제 Docker 작업이 동시에 시작됐습니다. CTF의 lease 경로도 작업공간별이며 연구 실행은 그 lease에 등록되지 않습니다. |
| 장시간 세션의 기록 보존 | PASS | 40개 대화 응답과 22개 노트 fixture에서 오래된 근거는 원장에 남고 최근 답변은 모델 입력에 남았습니다. |
| 오래된 중요 근거의 자동 컨텍스트 포함 | FAIL | 22개 노트 중 첫 번째 근거가 발췌에서 빠졌습니다. 필요할 때 원장을 조회해 근거 ID와 함께 다시 인용하십시오. |
| GPU 전송·짧은 혼합 부하 | PASS | GPU 단독 및 CPU·RAM·GPU·NVMe 혼합 smoke가 종료됐고 GPU 메모리 사용량이 기준 수준으로 돌아왔습니다. |
| 장시간 최대 지속 운용, throttling, 부하 중 SSH 응답성 | UNVERIFIED | 짧은 smoke 결과로 장시간 최대 예산을 결정할 수 없습니다. |

별도 8초 OpenSSL SHA-256 시험에서 12개 논리 CPU의 평균 비유휴 비율은
99.67%였고, 중간 단일 샘플의 평균 클럭은 4,230 MHz 및 Tctl 58.9°C였습니다.
GPU 시험은 두 개의 256 MiB 버퍼 사이에서 8초간 CUDA 장치 내 복사를 실행했습니다.
단독과 혼합 모두 113.5 GiB/s, 샘플 최고 GPU 사용률 100%, VRAM 642 MiB,
47°C, 66.46 W, SM 클럭 2,775 MHz였습니다. 혼합 시험은 OpenSSL SHA-256
6개 프로세스, 4 GiB 메모리 부하, fio 128 MiB direct write를 함께 시작했습니다.
CPU Tctl의 관측 최고는 69.6°C, 스토리지 시험은 2,098 MiB/s였습니다.
호스트 OOM 카운터는 0을 유지했고 종료 후 GPU는 2 MiB, 40°C, 7.72 W를 보고했습니다.
Swap 사용량은 0이었습니다. GPU 전송 측정은 장시간 GPU 산술 커널 적격성을 입증하지 않습니다.

이 호스트에서 CTF 작업과 연구 작업을 각각 CPU 8개·RAM 18 GiB 한도로 실행하면
합계 상한이 CPU 16개·RAM 36 GiB로 호스트의 12 논리 CPU 및 약 31 GiB를 초과합니다.
최대 지속 예산이 검증되기 전에는 높은 부하가 예상되는 작업을 순서대로 실행하십시오.
CTF supervisor와 durable lease를 연구에 연결하려면 challenge scope 및 컨테이너의
launch receipt를 연구 작업 모델에 연결해야 합니다. 이번 수용 시험에서는 기존 구조를 유지했습니다.

### 외부 클라이언트에서 확인할 명령

별도 tailnet 장치에서 팀에 등록된 호스트 이름으로 로그인합니다.
`ACCEPTANCE`에는 pin이 준비된 disposable 연구 프로젝트 ID를 넣습니다.

```sh
ssh choijiwng@TAILNET_HOST
id -nG
docker info --format '{{.ServerVersion}}'
cd ~/Projects/wt-research-engine
herdr --session wt-acceptance-client
```

새 Herdr pane에서 `id -nG`와 `docker info`를 반복합니다. SSH 세션에서
다음 작업을 시작하고 연결을 종료합니다. 별도 클라이언트에서 재접속해
`running` 또는 타임아웃 안에 `passed`로 전이했는지 확인합니다.

```sh
nohup .venv/bin/ctfos research run ACCEPTANCE --timeout 120 -- /bin/sh -c 'echo start; sleep 60; echo done' \
  > /tmp/wt-acceptance-run.json 2>&1 < /dev/null &
exit
# 새 SSH 연결에서 저장소로 이동한 뒤
.venv/bin/ctfos research status ACCEPTANCE
.venv/bin/ctfos research verify ACCEPTANCE
```

### 회귀 테스트

Python 3.13에서 아래 집중 회귀 203개는 PASS였습니다.

```sh
.venv/bin/python -m unittest tests.test_config tests.test_models tests.test_research \
  tests.test_research_dialogue tests.test_store tests.test_cli tests.test_doctor \
  tests.test_background_supervisor tests.test_resources -q
```

`.venv/bin/python -m unittest discover -s tests -q` 전체 실행은 약 7분 경과 후
기존 Pwn 상태 검증 테스트에서 중단했습니다. 전체 회귀 판정은 UNVERIFIED입니다.
중단 지점과 실행 로그는 로컬 `.ctfos/phase2-acceptance-tests.log`에 남겼습니다.

## OSS 전용 수용 보완

이 절은 위의 이전 수용 판정을 갱신합니다. OSS 연구 모드는 CTF managed
readiness나 카테고리별 release acceptance를 수용 조건으로 사용하지 않습니다.

### 오래된 기록을 다시 사용하는 방법

```sh
ctfos research search libfoo 'keyword'
ctfos research show-record libfoo RECORD_ID
ctfos research pin-record libfoo RECORD_ID
ctfos research dialogue libfoo main --share-context
# 대화 입력 예시: 이 관찰을 @RECORD_ID 와 비교해 주세요.
ctfos research unpin-record libfoo RECORD_ID
ctfos research dialogues libfoo
```

기록 ID는 검색 결과에서 복사합니다. 프로젝트당 최대 네 건을 고정할 수 있습니다.
컨텍스트에서 고정 항목, 질문의 명시적 ID, 키워드 관련 항목, 최근 항목 순서로 선택합니다.
프로젝트 기록 6,500바이트와 대화 이력 3,000바이트를 따로 배정하고 질문 JSONL은
8,192바이트로 제한합니다. 고정·명시 항목이 배정을 넘으면 해당 질의를 거부합니다.
바이트 제한은 입력 크기 관리에 사용하며 실제 사용량은 Codex가 보고한 토큰을 기록합니다.
일부 텍스트는 발췌되어 `show-record`로 원문을 확인할 수 있습니다.
포함·제외 ID와 포함 이유는 대화의 `context_selection`에 기록되며, 정확한 모델 입력은
해시와 함께 별도 archive에 보존됩니다. 모델 응답은 주장으로 저장됩니다.
실행 기록은 종료 코드와 증거 해시이며 관찰 노트는 그 실행에 대한 사람의 해석입니다.

### 자원 및 복구

```sh
ctfos research resources
ctfos research run libfoo --timeout 900 -- /bin/true
ctfos research run --gpu libfoo --timeout 900 -- nvidia-smi
ctfos research status libfoo
ctfos research stop libfoo RUN_ID
ctfos research recover libfoo
ctfos research verify libfoo
```

동일 Linux 계정의 워크스페이스는 `~/.local/state/wt-research-engine/leases`를
공유합니다. 기본 운영 상한은 CPU 8개 분량, RAM 18 GiB, GPU 작업 1개입니다.
워크스페이스별 CPU·RAM 요청량은 `[resources]`의 `tool_cpu_budget`,
`tool_memory_gib`로 낮출 수 있습니다. 요청 합계가 상한을 넘거나 즉시 예약할 수
없으면 거부합니다. Linux `MemAvailable`이 전체 예약과 2 GiB 여유분을 합친 값보다
작아도 거부합니다. 연구 컨테이너의 swap 한도는 0입니다.
`research resources`의 예약량은 상한이며, `observed_host`는 현재 호스트의
가용 메모리와 부하 평균입니다. 다른 Linux 계정과 엔진 외부 프로세스는 이 예약에
참여하지 않으므로 CPU·GPU 동시 사용은 운영자가 조정해야 합니다.

실행은 기록된 식별 라벨을 사용해 Docker 컨테이너를 먼저 생성하고, ID를
저장한 뒤 내부 명령을 시작합니다. 실행 프로세스 사망 시 durable lease는 남고,
`recover`는 생성 클라이언트의 잠금이 풀린 뒤 해당 라벨만 조회합니다.
컨테이너 정리를 확인한 뒤 예약을 반환하고 출력 해시를 보존합니다.
복구는 Docker에 접근 가능한 동일 계정에서 실행합니다. Docker 데몬 자체가
재시작되거나 응답하지 않는 경우의 복구는 아래 검증 범위에 포함되지 않습니다.

### 실제 실행 결과

| 항목 | 판정 | 관측 |
|---|---|---|
| 고정 근거·재개 | PASS | 40개 응답·22개 노트 fixture에서 오래된 고정 근거, 명시 참조 및 선택 기록을 확인했습니다. 실제 GPT-6 Sol을 두 번 열어 `MAGENTA-772`를 재확인했습니다. 입력 8,846·9,047토큰, 캐시 입력 각 6,784토큰, 출력 18·8토큰, 추론 출력 8·0토큰이었습니다. |
| 공통 자원 예약 | PASS | 별도 워크스페이스에서 두 번째 전체 예산 요청이 거부됐고 복구 뒤 실행됐습니다. cgroup은 CPU 8개 분량, RAM 18 GiB와 swap 0을 보고했습니다. GPU 슬롯 제외와 durable 예약 유지·회수는 broker fixture에서 확인했습니다. |
| Docker 생성 후 ID 기록 전 강제 종료 | PASS | 실제 컨테이너를 생성한 Docker 클라이언트의 ID 전달을 멈춘 뒤 엔진에 SIGKILL을 보냈습니다. `recover`는 관련 컨테이너와 예약을 제거했고 같은 데몬의 무관한 컨테이너는 보존했습니다. 반복 복구의 상태 바이트는 동일했고 로그 해시도 검증됐습니다. |
| 컨테이너 GPU 실행 | FAIL | Docker가 `failed to discover GPU vendor from CDI: no known GPU vendor found`를 반환했습니다. 실패 후 GPU 예약은 반환됐습니다. 호스트 GPU 전송에 대한 시험은 아래와 별개입니다. |
| 개별 smoke 및 64초 혼합 부하 | PASS | 기존 개별 smoke에 이어 8개 OpenSSL SHA-256 작업, 8 GiB 메모리 작업, CUDA 장치 내 메모리 전송, 대역폭 제한 NVMe direct I/O를 함께 실행했습니다. |
| 최대 지속 부하·throttling·부하 중 외부 SSH | UNVERIFIED | 제한 시간과 중단 기준을 적용한 혼합 시험입니다. 장시간 최대 지속 예산을 확정하지 않았습니다. |
| OSS 및 공통 회귀 | PASS | Python 3.13에서 `tests.test_research tests.test_research_dialogue tests.test_resources tests.test_config` 65개 통과. CTF 전용 테스트는 수용 범위에서 제외했습니다. |

혼합 부하는 64.3초 동안 31회 샘플링했습니다. CPU Tctl 최고 72.8°C,
샘플 평균 CPU 클럭의 최고값 4,748 MHz, GPU 사용률 최고 100%, VRAM
642 MiB, GPU 55°C·67.51 W·2,775 MHz였습니다. GPU 장치 내 전송은
113.5 GiB/s였으며, NVMe 256 MiB rate-limited 시험은 읽기와 쓰기 각각
64.5 MiB/s였습니다. 최소 가용 RAM은 약 21.0 GiB, swap 사용량과 OOM
증분은 0이었습니다. 종료 후 VRAM은 2 MiB로 돌아왔고 커널 오류 조회에
출력은 없었습니다. 시험 중단 기준은 CPU 80°C, GPU 75°C, 가용 RAM
4 GiB 미만 또는 OOM 증가였습니다. 기존 운영 상한을 유지합니다.

## Phase 2 종료 설정 · 개인 서버 최대 활용

이 절의 값이 위 운영 수용 시험 당시의 CPU 8개·RAM 18 GiB 상한을 대체합니다.
연구 실행은 호스트 논리 CPU 전체와 `MemTotal - 2 GiB`를 동일 계정의 워크스페이스
공통 예산으로 사용합니다. 이 서버의 적용값은 **CPU 12개 분량, RAM 29,654 MiB
(약 29.0 GiB), RTX 4060 Ti 한 장**입니다.

옵션을 생략하면 남은 CPU 예산과 현재 할당 가능한 RAM을 한 작업에 예약합니다.
RAM은 남은 예약량과 `MemAvailable - 2 GiB` 중 작은 값입니다. 확인용 기본
실행에서 CPU 12개 분량, RAM 27,725 MiB, swap 0이 컨테이너에 설정됐습니다.
병렬 실행을 계획한다면 프로젝트 이름 앞에 각 작업의 `--cpus`, `--memory-gib`를
지정하십시오. 기존 `[resources].tool_cpu_budget`과 `tool_memory_gib`는
연구 실행의 상한으로 사용하지 않습니다.

```sh
ctfos research resources
ctfos research run libfoo -- /bin/true
ctfos research run --gpu libfoo -- nvidia-smi
ctfos research run --cpus 6 --memory-gib 12 libfoo -- /bin/sh -c 'YOUR_LOCAL_COMMAND'
ctfos research run --cpus 6 --memory-gib 12 libfoo --timeout 7200 -- /bin/sh -c 'OTHER_LOCAL_COMMAND'
ctfos research status libfoo
ctfos research stop libfoo RUN_ID
ctfos research recover libfoo
ctfos research verify libfoo
```

두 작업을 병렬로 실행하려면 별도 터미널에서 시작합니다. 같은 프로젝트에서도
예약 합계가 한도 안이면 실행할 수 있습니다. 한도 초과 요청은 즉시 거부합니다.
작업 명령의 실행 시간은 기본적으로 무제한이며, 필요할 때만 초 단위
`--timeout`을 지정합니다. Docker 생성과 정리 요청에는 별도의 짧은 제한 시간이
있습니다. 모델 호출과 provider limiter는 로컬 연산 예약을 사용하지 않습니다.
다른 Linux 계정이나 엔진 외부 프로세스와는 자원 예약을 공유하지 않습니다.

### Docker GPU

기존 Docker의 GPU 공급업체 탐지 오류는 NVIDIA Container Toolkit 1.20.2-1
설치와 `nvidia-cdi-refresh.service`로 CDI 목록을 생성해 해결했습니다.
Docker 데몬을 재시작할 필요는 없었습니다. `--gpu`는 CDI 장치
`nvidia.com/gpu=0`를 사용하며 한 연구 작업이 GPU 전체를 예약합니다.
별도 연산 또는 VRAM 할당 제한을 설정하지 않습니다. 실제 pinned Ubuntu
컨테이너의 `nvidia-smi`에서 RTX 4060 Ti와 8,188 MiB를 확인했습니다.
재설치 절차는 [NVIDIA Toolkit 설치 가이드](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/install-guide.html)와
[CDI 가이드](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html)를 참고합니다.

같은 프로젝트에서 CPU 6개·RAM 12 GiB 작업 두 개가 동시에 시작됐고, GPU 예약
하나를 포함한 합산 예약은 CPU 12개·RAM 24 GiB였습니다. 추가 요청은 거부됐고
종료 후 예약은 모두 반환됐습니다. 기본 무제한 설정과 별도 1초 시간 제한,
GPU 실행의 출력 해시를 확인했습니다. 이전 하드웨어 부하 및 SSH 검증은
이번 변경의 시험에서 반복하지 않았습니다.
