# 대표님 보고 게시 사이트 (GitHub Pages)

fsk-report와 같은 방식(계정별 암호화·워터마크)·같은 계정으로 대표님 보고만 올리는 공개 저장소. 원본 보고서·관리자 키·계정 정보는 `../build/`(비공개)에만 둠.

- 판 교체·계정 맞추기: `.\publish.ps1` 한 번. fsk-report의 `data/keys.json`·`u.enc.json`을 복사하고 새 판을 만들어 예전 판을 지운 뒤 게시함. 관리 도구는 fsk-report의 `tools/site.mjs`를 씀(이 저장소엔 사본 없음).
- 계정·비밀번호의 원본은 fsk-report. 관리자 초기화·계정 추가 뒤에는 `.\publish.ps1`을 실행해야 이 사이트에도 반영됨.
- 비밀번호 셀프 변경: 이 사이트 변경 창도 fsk-report `/api/pw`로 보냄 → fsk-report `pw.yml`이 fsk-report에 반영한 뒤 이 저장소에도 같은 코드를 반영(DASH_DEPLOY_KEY). 관리자 명령(reset·계정 추가)은 자동으로 넘어오지 않으니 `.publish.ps1`을 실행할 것.
