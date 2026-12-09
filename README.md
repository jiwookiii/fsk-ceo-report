# 대표님 보고 게시 사이트 (GitHub Pages)

fsk-report와 같은 방식(계정별 암호화·워터마크)·같은 계정으로 대표님 보고만 올리는 공개 저장소. 원본 보고서·관리자 키·계정 정보는 `../build/`(비공개)에만 둠.

- 판 교체(fsk-report\ceo-site에서): `$env:FSK_SITE=$PWD; node tools/site.mjs add --html ..\build-nov\11월_대표님보고_초안.html --month 2026-11 --label "대표님 보고" ...` → 이전 판 `drop` → `.\deploy.ps1 -VercelUrl '' -SiteUrl https://jiwookiii.github.io/fsk-dashboard-summary/`
- 계정·비밀번호: fsk-report `data/keys.json`·`data/u.enc.json`을 복사해 씀. fsk-report에서 계정·비밀번호가 바뀌면 두 파일을 다시 복사하고 판을 다시 추가해야 함.
- 비밀번호 변경 자동 전송(api/pw)은 Vercel 전용이라 여기선 안 됨 — 변경은 fsk-report에서.
