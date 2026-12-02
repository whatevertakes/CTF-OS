# CTF-OS implementation rules

- The product unit is one challenge. Humans decide which challenge sessions to
  open; do not add a scheduler, priority queue, or automatic challenge switch.
- Keep logical roles and wave widths independent from account/provider
  concurrency. Provider limits queue model calls; they never remove roles or
  silently narrow a wave.
- Challenge input under `incoming/` is untrusted and immutable to the engine.
  Execute challenge binaries, parsers, browsers, and remote requests only
  through the challenge-scoped sandbox boundary.
- Default network access is denied. Remote tools require an explicit
  per-challenge target allowlist.
- `state.json` is the canonical state. Only the engine/store may replace it;
  workers write run-specific proposals and artifacts.
- Preserve raw output in bounded files and give models summaries plus exact
  pointers. Never pass secrets or credentials into model prompts or run logs.
- A flag-looking string is a candidate, not proof. Print candidates immediately
  for the operator, never submit automatically, and record manual outcomes.
- Keep the core standard-library-first. Do not add a database, task queue,
  container SDK, or service framework unless measured use requires it.
- Preserve the existing `ctf_os.agent_tools` and `ctf-container` behavior while
  routing new functionality through the `ctfos` CLI.
- Tests must not make model API calls or remote CTF requests.

## OSS 연구와 Native Codex

- 연구 세션은 이 저장소에서 `codex`로 시작하고 `codex resume`으로 재개한다.
- 모든 세션에서 같은 절대 경로를 `ctfos --root <workspace>`에 지정한다. 프로젝트별 기록은 해당 workspace에 공유된다.
- `.agents/skills/wt-research/SKILL.md`와 `docs/oss-research.md`를 따라 필요한 기록만 검색하고, 가설과 실험 결과를 구분한다.
- 연구 대상 코드는 호스트에서 실행하지 않고 기존 Docker 연구 실행 경계와 권한 승인을 따른다.
