# OSS research mode (local)

This branch adds `ctfos research` as a separate local ledger. It does not use CTF flag candidates, accepted submissions, solve transitions, or automatic disclosure. The researcher chooses one source tree and records an exact release tag or commit as `--version`. The ledger also records Git HEAD and dirty status when available. A dirty source is identifiable, but the version string alone does not prove source identity; use a clean checkout and verify its upstream release before reporting.

## Start and organize

```sh
ctfos --root /path/to/workspace init
ctfos --root /path/to/workspace pin-image
ctfos --root /path/to/workspace research create libfoo /path/to/clean/libfoo --version v1.2.3
ctfos --root /path/to/workspace research inventory libfoo
ctfos --root /path/to/workspace research note libfoo 'src/parser.c: parser entry and call graph; see docs/format.md'
ctfos --root /path/to/workspace research hypothesis libfoo 'A length check may be bypassed by a short header'
ctfos --root /path/to/workspace research status libfoo
```

`inventory` stores a bounded source directory and local documentation index in the ledger. Review official upstream documentation separately and record its exact URL/version as a note.

Keep source under a local, approved path. Record official documentation URLs and exact document versions as notes; copy or cite relevant local document locations. The source is mounted read only at `/source`. It is never copied into `incoming/` or modified by the engine. Do not put credentials in notes, commands, source files, or output.

## Build and test

The runtime image must be pinned in `.ctfos/engine.toml`. Commands run in Docker with `--network none`, a read only container root, a read only source mount, a writable per-run `/work`, and the configured CPU and memory limits. Use an image that has the project's build tools. Runs are synchronous; use a separate terminal for `status` during a long run.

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
