// 보안 보고서 사이트 관리 도구 (v4: 계정별 키 쌍 + 판별 보관 + 비밀번호 셀프 변경 코드)
//
// 구조
//   site/data/keys.json     공개. 계정 목록: 아이디 해시(h), 비밀번호로 잠근 개인키(s,i,k), 공개키(pub). 관리자 공개키(admin)
//   site/data/catalog.json  공개. 판 목록: 판마다 일회용 공개키(epk), 계정별로 잠근 판 열쇠+워터마크(r[h]), 판 열쇠로 잠근 설명(meta)
//   site/data/r/<vid>.enc.json  공개. 판 본문(판 열쇠로 AES-256-GCM). vid는 무작위(월·버전이 파일명에 드러나지 않음)
//   build/secrets/admin.json   비공개. 관리자 개인키 — 잃으면 새 판 게시·계정 변경 불가. 반드시 별도 백업
//   build/secrets/users.json   비공개. 계정 정보(아이디·이름·부서·사번), 비밀번호 없음
//   build/secrets/backup/      변경 직전 상태 자동 백업(최근 5개). 변경 중 오류가 나면 자동 복원
//
// 사용 (build 폴더에서 node tools/site.mjs … — build/tools/site.mjs가 이 파일을 불러옴)
//   node tools/site.mjs init [--title "보안 문서"]
//   node tools/site.mjs users --csv <계정목록.csv> [--prune] [--set-pw]  CSV로 계정 추가·정보 갱신(기존 계정 비밀번호는 그대로). --prune: CSV에 없는 계정 삭제
//                                                                 --set-pw: 셀프 변경한 적 없는 기존 계정도 CSV 비밀번호로 초기화. 관리자가 정한 비밀번호는 모두 첫 로그인 때 변경 강제(f:1)
//   node tools/site.mjs reset <아이디>                            비밀번호 분실: 임시 비밀번호 발급(secrets/임시비밀번호_*.csv에 기록)
//   node tools/site.mjs remove <아이디>
//   node tools/site.mjs apply <변경코드 | @파일>                  사용자가 보낸 비밀번호 변경 코드 반영
//   node tools/site.mjs add --html <원본.html> --month 2026-10 --label "결산 v0.83" --date 2026-11-20 --summary "…"
//   node tools/site.mjs list
//   node tools/site.mjs verify [--csv <계정목록.csv>]             전 판 본문·설명 복호화 확인 + (CSV 있으면) 계정별 로그인 확인
//   node tools/site.mjs export <vid> <출력.html>                  판 원본 꺼내기(비공개 보관용)
//   node tools/site.mjs drop <vid>                                판 삭제(저장소 이력에는 남음)
// 비밀번호 변경·재발급·계정 삭제 때는 모든 판을 새 판 열쇠로 다시 암호화함(이전 비밀번호·이력으로 현재 파일을 못 열게)
// 변경 후 게시: site 폴더에서 .\deploy.ps1
import { readFileSync, writeFileSync, existsSync, mkdirSync, unlinkSync, readdirSync, renameSync, openSync, closeSync, rmSync, copyFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';

const S = globalThis.crypto.subtle, te = new TextEncoder(), td = new TextDecoder();
// 이 파일은 site 저장소(tools/)에 있음 — 로컬은 build/tools/site.mjs가 불러 쓰고, GitHub Actions(비밀번호 자동 반영)도 같은 파일을 씀
// FSK_SEC: 비밀 폴더 위치(Actions는 임시 폴더에 관리자 키만 둠). 기본은 ../build/secrets
const SITE = process.env.FSK_SITE ? path.resolve(process.env.FSK_SITE) : path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DATA = path.join(SITE, 'data'), SEC = process.env.FSK_SEC ? path.resolve(process.env.FSK_SEC) : path.resolve(SITE, '..', 'build', 'secrets');
const ITER = 600000, CO = 'FSK L&S', EC = { name: 'ECDH', namedCurve: 'P-256' };
const b64 = u => Buffer.from(u).toString('base64'), ub = s => new Uint8Array(Buffer.from(s, 'base64'));
const hex = n => Buffer.from(rnd(n)).toString('hex');
const rnd = n => globalThis.crypto.getRandomValues(new Uint8Array(n));
class Fail extends Error {}
const die = m => { throw new Fail(m); };
const rj = (p, d) => existsSync(p) ? JSON.parse(readFileSync(p, 'utf8')) : d;
// 쓰기는 임시 파일 → 이름 바꾸기(파일 하나 단위 원자적). 여러 파일 사이 일관성은 백업·자동 복원으로 보장
const wraw = (p, s) => { mkdirSync(path.dirname(p), { recursive: true }); const t = p + '.tmp-' + process.pid; writeFileSync(t, s); renameSync(t, p); };
const wj = (p, o) => wraw(p, JSON.stringify(o));          // 공개 파일은 공백 없는 정규형(점검 스크립트가 확인)
const wjs = (p, o) => wraw(p, JSON.stringify(o, null, 1));

// ---- 암호 기본 동작 (index.html과 같은 규칙) ----
async function kek(pw, salt, use) {
  const base = await S.importKey('raw', te.encode(pw.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  return S.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, [use]);
}
async function gEnc(key, bytes) { const iv = rnd(12); return { iv: b64(iv), ct: b64(new Uint8Array(await S.encrypt({ name: 'AES-GCM', iv }, key, bytes))) }; }
async function gDec(key, o) { return new Uint8Array(await S.decrypt({ name: 'AES-GCM', iv: ub(o.iv) }, key, ub(o.ct))); }
const aesKey = (raw, use) => S.importKey('raw', raw, 'AES-GCM', false, use);
const genPair = () => S.generateKey(EC, true, ['deriveBits']);
const pubRaw = async k => b64(new Uint8Array(await S.exportKey('raw', k)));
const impPub = s => S.importKey('raw', ub(s), EC, false, []);
const impPriv = jwk => S.importKey('jwk', jwk, EC, false, ['deriveBits']);
async function hkdf(priv, pub, salt, info, alg, use) {
  const bits = await S.deriveBits({ name: 'ECDH', public: pub }, priv, 256);
  const h = await S.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  return S.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: te.encode(salt), info: te.encode(info) }, h, alg, false, use);
}
const wrapKey = (priv, pub, vid, h) => hkdf(priv, pub, vid, 'fsk-v4:' + h, { name: 'AES-GCM', length: 256 }, ['encrypt', 'decrypt']);
const macKey = (priv, pub) => hkdf(priv, pub, '', 'fsk-v4-change', { name: 'HMAC', hash: 'SHA-256', length: 256 }, ['sign', 'verify']);
async function idHash(id, salt) { const s = te.encode(id.trim().toLowerCase()), u = new Uint8Array(salt.length + s.length); u.set(salt); u.set(s, salt.length); return b64(new Uint8Array(await S.digest('SHA-256', u))); }
// 분실 재설정 본인 확인값: SHA-256(아이디 솔트 + 'fsk-rs|' + 이름 + '|' + 사번), 공백 제거. index.html과 같은 식
async function verifyHash(nm, em, salt) { const s = te.encode('fsk-rs|' + String(nm || '').replace(/\s+/g, '') + '|' + String(em || '').replace(/\s+/g, '')), u = new Uint8Array(salt.length + s.length); u.set(salt); u.set(s, salt.length); return b64(new Uint8Array(await S.digest('SHA-256', u))); }
const wmOf = u =>[CO, u.dp, u.em, u.pn].filter(Boolean).join(' / ');
function pwRule(id, pw, init) {   // init: 관리자가 정한 초기 비밀번호(첫 로그인 때 변경 강제) → 8자 이상 허용
  if (!pw || pw.length < (init ? 8 : 10)) die(`비밀번호 ${init ? 8 : 10}자 미만: ${id}`);
  if (/[ㄱ-ㅎㅏ-ㅣ가-힣]/.test(pw)) die(`비밀번호에 한글: ${id}`);
  if (pw.trim() !== pw) die(`비밀번호 앞뒤 공백: ${id}`);
}
function genPw() { const A = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%'; let s = ''; while (s.length < 14) { const x = rnd(1)[0]; if (x < 256 - (256 % A.length)) s += A[x % A.length]; } return s; }

// CSV: 받는 사람,아이디,비밀번호,부서,사번,성명[,워터마크]. 따옴표·쉼표 처리, 머리글 자동 인식
function parseCsv(file) {
  const t = readFileSync(file, 'utf8').replace(/^﻿/, ''), rows = [];
  let row = [], c = '', q = false;
  for (let i = 0; i < t.length; i++) { const x = t[i];
    if (q) { if (x === '"') { if (t[i + 1] === '"') { c += '"'; i++; } else q = false; } else c += x; }
    else if (x === '"') q = true; else if (x === ',') { row.push(c); c = ''; }
    else if (x === '\n' || x === '\r') { if (x === '\r' && t[i + 1] === '\n') i++; row.push(c); c = ''; if (row.some(v => v.trim())) rows.push(row); row = []; }
    else c += x; }
  if (q) die('CSV 따옴표 짝이 맞지 않음: ' + file);
  if (c || row.length) { row.push(c); if (row.some(v => v.trim())) rows.push(row); }
  if (rows[0] && rows[0][1]?.trim() === '아이디') rows.shift();
  rows.forEach((r, i) => { if (r.length < 6) die(`CSV ${i + 2}행 열이 ${r.length}개 — 받는 사람,아이디,비밀번호,부서,사번,성명 6열 필요`); });
  if (!rows.length) die('CSV에 계정 행이 없음: ' + file);
  return rows.map(r => { const [nm, id, pw, dp, em, pn] = r; return { nm: nm.trim(), id: id.trim(), pw, dp: dp.trim(), em: em.trim(), pn: pn.trim() }; });
}

// ---- 상태: 잠금 → 백업 → 변경 → 저장 (오류 시 백업으로 복원) ----
const P = { uenc: path.join(DATA, 'u.enc.json'), keys: path.join(DATA, 'keys.json'), cat: path.join(DATA, 'catalog.json'), admin: path.join(SEC, 'admin.json'), users: path.join(SEC, 'users.json'), lock: path.join(SEC, '.lock'), active: path.join(SEC, '.active') };
// 계정 정보(이름·부서·사번 — 워터마크용)는 data/u.enc.json에 관리자 키로 암호화해 저장소에 함께 둠 → Actions에서도 같은 정보로 다시 잠금
const usersKey = async A => hkdf(await adminPriv(A), await impPub(A.pub), '', 'fsk-v4-users', { name: 'AES-GCM', length: 256 }, ['encrypt', 'decrypt']);
async function load() {
  const K = rj(P.keys), C = rj(P.cat), A = rj(P.admin);
  let U = rj(P.users); const ue = rj(P.uenc);
  if (A && ue) { U = JSON.parse(td.decode(await gDec(await usersKey(A), ue))); if (!process.env.CI) wjs(P.users, U); }
  if (!K || !C || !A) die('초기화 안 됨: node tools/site.mjs init');
  if (!U) die('secrets/users.json 없음 — 계정 정보 파일을 복구한 뒤 실행(없으면 중복 계정이 생길 수 있음)');
  if (K.admin !== A.pub) die('keys.json의 관리자 공개키가 secrets/admin.json과 다름 — 다른 PC의 키인지 확인');
  const a = K.users.map(u => u.h).sort().join(), b = U.map(u => u.h).sort().join();
  if (a !== b) die('keys.json 계정과 secrets/users.json 계정이 서로 다름 — 백업(secrets/backup)에서 맞는 쌍을 복구할 것');
  return { K, C, A, U };
}
function snapshot() {
  const dir = path.join(SEC, 'backup', new Date().toISOString().replace(/[:.]/g, '-'));
  mkdirSync(path.join(dir, 'r'), { recursive: true });
  for (const [f, src] of [['keys.json', P.keys], ['catalog.json', P.cat], ['users.json', P.users], ['u.enc.json', P.uenc]]) if (existsSync(src)) copyFileSync(src, path.join(dir, f));
  const rd = path.join(DATA, 'r'); if (existsSync(rd)) for (const f of readdirSync(rd)) copyFileSync(path.join(rd, f), path.join(dir, 'r', f));
  const all = readdirSync(path.join(SEC, 'backup')).sort(); for (const old of all.slice(0, Math.max(0, all.length - 5))) rmSync(path.join(SEC, 'backup', old), { recursive: true, force: true });
  return dir;
}
function restore(dir) {
  for (const [f, dst] of [['keys.json', P.keys], ['catalog.json', P.cat], ['users.json', P.users], ['u.enc.json', P.uenc]]) if (existsSync(path.join(dir, f))) copyFileSync(path.join(dir, f), dst);
  const rd = path.join(DATA, 'r'); mkdirSync(rd, { recursive: true });
  const keep = new Set(readdirSync(path.join(dir, 'r')));
  for (const f of readdirSync(rd)) if (!keep.has(f)) unlinkSync(path.join(rd, f));
  for (const f of keep) copyFileSync(path.join(dir, 'r', f), path.join(rd, f));
}
const AFTER = [];   // 변경이 저장·점검까지 성공한 뒤에만 실행(임시 비밀번호 파일 등)
// 로컬 변경 전 원격 최신본 받기: 사용자가 바꾼 비밀번호를 Actions가 반영해 두었을 수 있음(받지 않고 고치면 덮어써 버림)
function pull() {
  if (process.env.CI || !existsSync(path.join(SITE, '.git'))) return;
  try { execFileSync('git', ['-C', SITE, 'pull', '--ff-only', '--quiet'], { stdio: ['ignore', 'ignore', 'pipe'] }); }
  catch (e) { die('사이트 저장소를 최신으로 받지 못함(git pull --ff-only 실패) — site 폴더에서 git status 확인 후 다시 실행: ' + String(e.stderr || e.message).trim().slice(0, 200)); }
}
async function mutate(fn) {
  mkdirSync(SEC, { recursive: true });
  if (existsSync(P.active)) die('이전 작업이 중단된 흔적 있음 — node tools/site.mjs recover 로 직전 상태 복원 후 다시 실행');
  let fd; try { fd = openSync(P.lock, 'wx'); } catch { die('다른 작업(관리 도구 또는 deploy.ps1)이 진행 중(secrets/.lock). 아무것도 실행 중이 아니면 node tools/site.mjs recover'); }
  let bak, ok = false;
  try { pull(); const st = await load(); bak = snapshot(); writeFileSync(P.active, bak); await fn(st); save(st); await saveU(st); await check(st); ok = true; }
  catch (e) { if (bak) { restore(bak); console.error('변경 취소 — 이전 상태로 복원함'); } throw e; }
  finally { if (ok || bak) try { unlinkSync(P.active); } catch {} closeSync(fd); try { unlinkSync(P.lock); } catch {} }
  for (const f of AFTER.splice(0)) f();
}
function save(st) {
  st.K.users.sort((a, b) => a.h < b.h ? -1 : 1);
  wjs(P.users, st.U); wj(P.cat, st.C); wj(P.keys, st.K);

}
async function saveU(st) { wj(P.uenc, { v: 4, ...(await gEnc(await usersKey(st.A), te.encode(JSON.stringify(st.U)))) }); }
async function adminPriv(A) { return impPriv(A.priv); }

async function makeSlot(pw) {   // 새 키 쌍 + 비밀번호로 잠근 개인키
  const pair = await genPair(), s = rnd(16), jwk = await S.exportKey('jwk', pair.privateKey);
  const o = await gEnc(await kek(pw, s, 'encrypt'), te.encode(JSON.stringify({ d: jwk })));
  return { s: b64(s), i: o.iv, k: o.ct, pub: await pubRaw(pair.publicKey) };
}

// 판 열쇠 꺼내기(관리자)
async function versionKey(v, A) {
  const k = await wrapKey(await adminPriv(A), await impPub(v.epk), v.vid, 'admin');
  return JSON.parse(td.decode(await gDec(k, v.r.admin))).k;
}
// 모든 판을 현재 계정 전원 + 관리자에게 새 일회용 키로 다시 잠금.
// rotate=true: 판 열쇠 자체를 새로 만들어 본문·설명을 다시 암호화(비밀번호 변경·재발급·삭제 때). 이전 열쇠로는 새 파일을 못 엶
async function regrant(st, rotate) {
  const { K, C, A, U } = st, prof = Object.fromEntries(U.map(u => [u.h, u]));
  for (const v of C.versions) {
    let ck = await versionKey(v, A);
    if (rotate) {
      const old = await aesKey(ub(ck), ['decrypt']), body = await gDec(old, rj(path.join(DATA, v.f))), meta = await gDec(old, v.meta);
      const nk = rnd(32), key = await aesKey(nk, ['encrypt']);
      wj(path.join(DATA, v.f), { v: 4, ...(await gEnc(key, body)) }); v.meta = await gEnc(key, meta); ck = b64(nk);
    }
    const E = await genPair(), r = {};
    const rcp = [['admin', K.admin, ''], ...K.users.map(u => [u.h, u.pub, wmOf(prof[u.h] || {})])];
    for (const [h, pub, w] of rcp) r[h] = await gEnc(await wrapKey(E.privateKey, await impPub(pub), v.vid, h), te.encode(JSON.stringify({ k: ck, w })));
    v.epk = await pubRaw(E.publicKey); v.r = r;
  }
}
// 저장 직후 자체 점검: 모든 판이 관리자 키로 열리고, 수신 계정이 현재 계정과 같은지
async function check(st) {
  const rk = path.join(DATA, 'r'), files = new Set(st.C.versions.map(v => v.f));
  for (const v of st.C.versions) {
    const key = await aesKey(ub(await versionKey(v, st.A)), ['decrypt']);
    await gDec(key, rj(path.join(DATA, v.f))); JSON.parse(td.decode(await gDec(key, v.meta)));
    const hs = Object.keys(v.r).filter(h => h !== 'admin').sort().join(), us = st.K.users.map(u => u.h).sort().join();
    if (hs !== us) die(`${v.vid}: 수신 계정이 현재 계정 목록과 다름`);
  }
  if (existsSync(rk)) for (const f of readdirSync(rk)) if (!files.has('r/' + f)) die('목록에 없는 판 파일: data/r/' + f);
}

// ---- 명령 ----
const argv = process.argv.slice(2), cmd = argv[0];
const opt = k => { const i = argv.indexOf(k); return i < 0 ? null : argv[i + 1]; };
const flag = k => argv.includes(k);
const tmpPwFile = rows => { const fp = path.join(SEC, `임시비밀번호_${Date.now()}.csv`); writeFileSync(fp, '﻿받는 사람,아이디,비밀번호\n' + rows.map(x => x.map(v => `"${String(v).replace(/"/g, '""')}"`).join(',')).join('\n')); return fp; };

try {
if (cmd === 'init') {
  mkdirSync(SEC, { recursive: true });
  let A = rj(P.admin);
  if (!A && (existsSync(P.keys) || existsSync(P.cat))) die('공개 데이터는 있는데 secrets/admin.json이 없음 — 백업한 관리자 키를 먼저 복원(새 키를 만들면 기존 판을 관리할 수 없음)');
  if (!A) { const pr = await genPair(); A = { priv: await S.exportKey('jwk', pr.privateKey), pub: await pubRaw(pr.publicKey), created: new Date().toISOString() }; wjs(P.admin, A); console.log('관리자 키 생성: ' + P.admin + ' (반드시 별도 백업)'); }
  if (!existsSync(P.keys)) wj(P.keys, { v: 4, it: ITER, title: opt('--title') || '보안 문서', ids: b64(rnd(16)), admin: A.pub, users: [] });
  if (!existsSync(P.cat)) wj(P.cat, { v: 4, versions: [] });
  if (!existsSync(P.users)) wjs(P.users, []);
  if (rj(P.keys).admin !== A.pub) die('keys.json의 관리자 공개키가 secrets/admin.json과 다름');
  console.log('초기화 완료');
}

else if (cmd === 'users') {
  const f = opt('--csv'); if (!f) die('--csv <파일> 필요');
  const rows = parseCsv(f);
  await mutate(async st => {
    const salt = ub(st.K.ids), seen = new Set(), made = []; let reset = 0;
    for (const r of rows) {
      if (!r.id) die('아이디가 빈 행이 있음');
      if (seen.has(r.id.toLowerCase())) die('CSV 아이디 중복: ' + r.id); seen.add(r.id.toLowerCase());
      const h = await idHash(r.id, salt), p = { id: r.id, nm: r.nm, dp: r.dp, em: r.em, pn: r.pn, h };
      const ex = st.U.find(u => u.h === h);
      const given = r.pw && !/수정 반영/.test(r.pw) ? r.pw : '';   // '기 수정 반영' = 본인이 이미 바꿈 → 비밀번호 건드리지 않음
      if (ex) {   // 기존 계정: 정보만 갱신, 비밀번호는 사용자 것 유지(--set-pw면 셀프 변경 안 한 계정만 초기화)
        Object.assign(ex, p);
        if (flag('--set-pw') && given && !/셀프 변경/.test(ex.changed || '')) {
          pwRule(r.id, given, true); const i = st.K.users.findIndex(u => u.h === h);
          st.K.users[i] = { h, ...(await makeSlot(given)), f: 1 }; ex.changed = new Date().toISOString().slice(0, 10) + ' 초기화'; reset++; console.log('초기화: ' + r.id);
        }
        continue;
      }
      let pass = given; if (!pass) { pass = genPw(); made.push([r.nm, r.id, pass]); } pwRule(r.id, pass, true);
      st.K.users.push({ h, ...(await makeSlot(pass)), f: 1 }); st.U.push({ ...p, created: new Date().toISOString().slice(0, 10) });
      console.log('추가: ' + r.id);
    }
    let removed = 0;
    if (flag('--prune')) {
      const gone = st.U.filter(u => !seen.has(u.id.toLowerCase()));
      if (gone.length === st.U.length) die('--prune이 모든 계정을 지우게 됨 — CSV 확인');
      for (const u of gone) console.log('삭제: ' + u.id);
      const g = new Set(gone.map(u => u.h)); st.U = st.U.filter(u => !g.has(u.h)); st.K.users = st.K.users.filter(u => !g.has(u.h)); removed = gone.length;
    }
    await regrant(st, removed > 0 || reset > 0);
    if (made.length) AFTER.push(() => console.log(`자동 생성 비밀번호 ${made.length}개 → ${tmpPwFile(made)} (전달 후 삭제)`));
    console.log(`계정 ${st.K.users.length}개 · 판 ${st.C.versions.length}개 다시 잠금 완료${removed ? ' (판 열쇠 교체)' : ''}`);
  });
}

else if (cmd === 'reset' || cmd === 'remove') {
  const id = argv[1]; if (!id) die('아이디 필요');
  await mutate(async st => {
    const h = await idHash(id, ub(st.K.ids)), i = st.K.users.findIndex(u => u.h === h); if (i < 0) die('없는 아이디: ' + id);
    if (cmd === 'remove') {
      if (st.K.users.length === 1) die('마지막 계정은 삭제할 수 없음(게시할 수 없는 상태가 됨)');
      st.K.users.splice(i, 1); st.U = st.U.filter(u => u.h !== h); console.log('삭제: ' + id);
    } else {
      const pw = genPw(); st.K.users[i] = { h, ...(await makeSlot(pw)), f: 1 };
      const u = st.U.find(x => x.h === h); if (u) u.changed = new Date().toISOString().slice(0, 10) + ' 재발급';
      AFTER.push(() => console.log('임시 비밀번호 → ' + tmpPwFile([[u ? u.nm : '', id, pw]]) + ' (전달 후 삭제)'));
    }
    await regrant(st, true); console.log('판 열쇠 교체·다시 잠금 완료');
  });
}

else if (cmd === 'apply') {
  let code = argv[1]; if (!code) die('변경 코드 필요');
  if (code.startsWith('@')) code = readFileSync(code.slice(1), 'utf8');
  code = code.replace(/\s+/g, ''); if (!/^FSK(PW|RS)1\./.test(code)) die('변경 코드 형식 아님');
  let o; try { o = JSON.parse(Buffer.from(code.slice(7), 'base64url').toString('utf8')); } catch { die('변경 코드를 읽을 수 없음(일부만 복사됐는지 확인)'); }
  if (code.startsWith('FSKRS1.')) {   // 비밀번호 분실 재설정: 현재 키가 없으므로 서명 대신 이름·사번 해시로 본인 확인
    await mutate(async st => {
      if (Object.keys(o).join() !== 'h,vh,s,i,k,pub,ts' || typeof o.vh !== 'string') die('재설정 코드 항목 이상');
      if (!(Math.abs(Date.now() - o.ts) < 30 * 60 * 1000)) die('재설정 코드가 오래됨(30분 초과) — 다시 요청');
      const cur = st.K.users.find(u => u.h === o.h), u = st.U.find(x => x.h === o.h); if (!cur || !u) die('재설정 코드의 계정이 현재 목록에 없음');
      if (o.vh !== await verifyHash(u.nm, u.em, ub(st.K.ids))) die('본인 확인 실패(이름·사번 불일치) — 반영 안 함');
      if (ub(o.s).length !== 16 || ub(o.i).length !== 12 || ub(o.pub).length !== 65 || ub(o.k).length < 64) die('재설정 코드 값 길이 이상');
      await impPub(o.pub);
      Object.assign(cur, { s: o.s, i: o.i, k: o.k, pub: o.pub }); delete cur.f;
      u.changed = new Date(o.ts).toISOString().slice(0, 10) + ' 분실 재설정';
      await regrant(st, true);
      console.log(`분실 재설정 반영: ${u.id} · 판 열쇠 교체`);
    });
  } else
  await mutate(async st => {
    const { mac, ...pl } = o;
    if (Object.keys(pl).join() !== 'h,s,i,k,pub,ts' || typeof mac !== 'string') die('변경 코드 항목 이상');
    const cur = st.K.users.find(u => u.h === pl.h); if (!cur) die('변경 코드의 계정이 현재 목록에 없음');
    // 서명 확인: 사용자의 현재 개인키로만 만들 수 있는 값 → 남이 대신 만든 코드·이미 반영된 코드는 거부
    const mk = await macKey(await adminPriv(st.A), await impPub(cur.pub));
    if (!(await S.verify('HMAC', mk, ub(mac), te.encode(JSON.stringify(pl))))) die('서명 불일치 — 이미 반영된 코드이거나 다른 계정·위조 코드. 사용자에게 다시 만들어 달라고 할 것');
    if (ub(pl.s).length !== 16 || ub(pl.i).length !== 12 || ub(pl.pub).length !== 65 || ub(pl.k).length < 64) die('변경 코드 값 길이 이상');
    await impPub(pl.pub);
    Object.assign(cur, { s: pl.s, i: pl.i, k: pl.k, pub: pl.pub }); delete cur.f;
    const u = st.U.find(x => x.h === pl.h); if (u) u.changed = new Date(pl.ts).toISOString().slice(0, 10) + ' 셀프 변경';
    await regrant(st, true);
    console.log(`비밀번호 변경 반영: ${u ? u.id : pl.h} (${new Date(pl.ts).toLocaleString('ko-KR')} 요청) · 판 열쇠 교체`);
  });
}

else if (cmd === 'add') {
  const html = opt('--html'), month = opt('--month'), label = opt('--label'), date = opt('--date') || new Date().toISOString().slice(0, 10), summary = opt('--summary') || '';
  if (!html || !month || !label) die('--html, --month, --label 필요');
  if (!/^\d{4}-\d{2}$/.test(month)) die('--month 형식: 2026-10');
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) die('--date 형식: 2026-11-20');
  const src = readFileSync(html, 'utf8'); if (/"ct":"|crypto\.subtle\.decrypt/.test(src.slice(0, 5000))) die('이미 암호화된 파일로 보임 — 원본 HTML을 지정할 것');
  await mutate(async st => {
    const vid = opt('--vid') || 'v' + hex(6);
    if (!/^[0-9a-z][0-9a-z-]{2,60}$/.test(vid)) die('vid 형식 오류: ' + vid);
    if (st.C.versions.some(v => v.vid === vid)) die('이미 있는 판: ' + vid);
    const ck = rnd(32), key = await aesKey(ck, ['encrypt']), f = `r/${vid}.enc.json`;
    wj(path.join(DATA, f), { v: 4, ...(await gEnc(key, te.encode(src))) });
    const meta = { month, label, date, summary, title: (src.match(/<title>([^<]*)<\/title>/i) || [])[1] || '' };
    const E = await genPair();   // 관리자 몫만 먼저 잠그고 regrant에서 전원 몫 생성
    const v = { vid, f, epk: await pubRaw(E.publicKey), meta: await gEnc(key, te.encode(JSON.stringify(meta))), r: {} };
    v.r.admin = await gEnc(await wrapKey(E.privateKey, await impPub(st.K.admin), vid, 'admin'), te.encode(JSON.stringify({ k: b64(ck), w: '' })));
    st.C.versions.push(v);
    await regrant(st, false); console.log(`판 추가: ${vid} (${month} · ${label} · ${date}) → data/${f}`);
  });
}

else if (cmd === 'sync') {   // 변경 없이 다시 저장(u.enc.json 생성 등)
  await mutate(async () => {}); console.log('저장 완료');
}

else if (cmd === 'recover') {   // 중단된 작업 복원 + 잠금 해제
  if (existsSync(P.active)) { const d = readFileSync(P.active, 'utf8').trim(); if (existsSync(d)) { restore(d); console.log('직전 상태로 복원: ' + d); } unlinkSync(P.active); }
  try { unlinkSync(P.lock); } catch {}
  await load(); console.log('복원·잠금 해제 완료 — verify로 확인 권장');
}

else if (cmd === 'list') {
  const st = await load(), prof = Object.fromEntries(st.U.map(u => [u.h, u]));
  console.log(`계정 ${st.K.users.length}개`); for (const u of st.K.users) { const p = prof[u.h] || {}; console.log(`  ${p.id || '(정보 없음)'}\t${p.nm || ''}\t${wmOf(p)}\t${p.changed || ''}`); }
  console.log(`판 ${st.C.versions.length}개`);
  for (const v of st.C.versions) { const m = JSON.parse(td.decode(await gDec(await aesKey(ub(await versionKey(v, st.A)), ['decrypt']), v.meta))); console.log(`  ${v.vid}\t${m.month}\t${m.label}\t${m.date}\t${m.summary}`); }
}

else if (cmd === 'verify') {
  const st = await load(); await check(st);
  for (const v of st.C.versions) { const key = await aesKey(ub(await versionKey(v, st.A)), ['decrypt']); const m = JSON.parse(td.decode(await gDec(key, v.meta))), body = td.decode(await gDec(key, rj(path.join(DATA, v.f))));
    if (!m.month || !m.label || !m.date) die(`${v.vid}: 설명(월·버전·게시일) 누락`); console.log(`  ${v.vid}: ${m.month} · ${m.label} · 본문 ${body.length}자 · 수신 ${Object.keys(v.r).length - 1}명`); }
  const csv = opt('--csv'); let tested = 0, skipped = 0, bad = 0;
  if (csv) {
    const prof = Object.fromEntries(st.U.map(u => [u.id.toLowerCase(), u]));
    for (const r of parseCsv(csv)) {
      const p = prof[r.id.toLowerCase()], u = p && st.K.users.find(x => x.h === p.h);
      if (!u) { bad++; console.log(`  ${r.id}: 계정 없음`); continue; }
      if (p.changed && !/초기화/.test(p.changed)) { skipped++; console.log(`  ${r.id}: 비밀번호 변경됨(${p.changed}) — CSV 비밀번호 확인 생략`); continue; }
      try {
        const pr = await impPriv(JSON.parse(td.decode(await gDec(await kek(r.pw, ub(u.s), 'decrypt'), { iv: u.i, ct: u.k }))).d);
        let n = 0, wm = '';
        for (const v of st.C.versions) { const o = JSON.parse(td.decode(await gDec(await wrapKey(pr, await impPub(v.epk), v.vid, u.h), v.r[u.h]))); const key = await aesKey(ub(o.k), ['decrypt']); JSON.parse(td.decode(await gDec(key, v.meta))); await gDec(key, rj(path.join(DATA, v.f))); n++; wm = o.w; }
        tested++; console.log(`  ${r.id}: 로그인 확인 · 판 ${n}개 열림 · 워터마크 "${wm}"`);
      } catch (e) { bad++; console.log(`  ${r.id}: 실패 (${e.message})`); }
    }
    console.log(`계정 확인: 로그인 성공 ${tested} · 생략 ${skipped} · 실패 ${bad}`);
  } else console.log('관리자 키 기준 확인만 함(계정별 로그인은 --csv로 확인)');
  if (bad) die(`확인 실패 ${bad}건`); console.log('확인 통과');
}

else if (cmd === 'export') {
  const st = await load(), v = st.C.versions.find(x => x.vid === argv[1]); if (!v || !argv[2]) die('export <vid> <출력.html>');
  writeFileSync(argv[2], td.decode(await gDec(await aesKey(ub(await versionKey(v, st.A)), ['decrypt']), rj(path.join(DATA, v.f)))));
  console.log('꺼냄: ' + argv[2] + ' (평문 — 외부 배포 금지)');
}

else if (cmd === 'drop') {
  await mutate(async st => {
    const i = st.C.versions.findIndex(x => x.vid === argv[1]); if (i < 0) die('없는 판');
    if (st.C.versions.length === 1) die('마지막 판은 삭제할 수 없음');
    const [v] = st.C.versions.splice(i, 1); unlinkSync(path.join(DATA, v.f)); console.log('판 삭제: ' + v.vid);
  });
}

else console.log(readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n').filter(l => l.startsWith('//')).slice(0, 26).join('\n'));
} catch (e) { if (e instanceof Fail) { console.error('오류: ' + e.message); process.exit(1); } throw e; }
