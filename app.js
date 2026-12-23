/*
 * 등록 → 암호화 저장 → 비밀번호로 열기.
 * - 비밀번호는 어디에도 저장하지 않습니다.
 * - 비밀번호에서 PBKDF2(SHA-256, 60만 번)로 키를 만들고, 집계 결과를 AES-GCM 256으로 암호화해 localStorage에 둡니다.
 * - 풀린 결과는 메모리에만 있고, 잠그거나 10분 동안 쓰지 않으면 지웁니다.
 * - 오래 걸리는 작업은 시작할 때의 "세대(epoch)"를 기억했다가, 그사이 잠그거나 프로필이 바뀌면 결과를 버립니다.
 */
(() => {
  'use strict';

  const STORE_KEY = 'claude-usage-notes:v1';
  const ITERATIONS = 600000;
  const AUTO_LOCK_MS = 10 * 60 * 1000;
  const MIN_PW = 8;
  const SESSIONS_SHOWN = 15;
  const MAX_LINE = 64 * 1024 * 1024;

  const $ = (id) => document.getElementById(id);
  const state = { profile: null, rev: 0, key: null, data: null, view: null, metric: 'total', allSessions: false, lastActive: Date.now() };
  let epoch = 0;           // 잠그기·열기·취소 때마다 올라갑니다.
  let busy = false;        // 오래 걸리는 작업이 진행 중인지
  const stillValid = (my) => my === epoch;

  /* ---------- 보관 ---------- */
  class StaleError extends Error {}
  let storeBroken = false;
  // 저장된 프로필이 예상한 모양인지 하나하나 확인합니다. 반복 횟수도 정해진 범위만 받습니다.
  const B64 = /^[A-Za-z0-9+/]+={0,2}$/;
  const num = (v) => v === undefined || (typeof v === 'number' && Number.isFinite(v));
  const validProfile = (p) => p && typeof p === 'object' && !Array.isArray(p)
    && typeof p.id === 'string' && p.id.length > 0 && p.id.length <= 64
    && ['created', 'updated', 'rev', 'fails', 'lockUntil'].every((k) => num(p[k]))
    && typeof p.name === 'string' && p.name.length <= 60
    && typeof p.iv === 'string' && B64.test(p.iv) && typeof p.ct === 'string' && B64.test(p.ct)
    && p.kdf && typeof p.kdf.salt === 'string' && B64.test(p.kdf.salt)
    && Number.isInteger(p.kdf.iterations) && p.kdf.iterations >= 100000 && p.kdf.iterations <= 10000000;
  const loadDB = () => {
    const raw = localStorage.getItem(STORE_KEY);
    if (raw == null) { storeBroken = false; return { v: 1, profiles: [] }; }
    try {
      const db = JSON.parse(raw);
      if (db && Array.isArray(db.profiles) && db.profiles.every(validProfile)
        && new Set(db.profiles.map((p) => p.id)).size === db.profiles.length) { storeBroken = false; return db; }
    } catch (e) { /* 아래에서 처리 */ }
    // 읽을 수 없는 데이터는 덮어쓰지 않고 그대로 둡니다.
    storeBroken = true;
    return { v: 1, profiles: [] };
  };
  const saveDB = (db) => {
    if (storeBroken) throw new Error('저장된 데이터를 읽을 수 없어 쓰지 않았습니다.');
    localStorage.setItem(STORE_KEY, JSON.stringify(db));
  };
  const getProfile = (id) => loadDB().profiles.find((p) => p.id === id) || null;
  // 여러 탭이 같은 저장소를 고칠 때 한 번에 한 탭만 읽고-고치고-쓰도록 줄을 세웁니다(Web Locks).
  // Web Locks가 없는 브라우저는 시작할 때 막으므로 여기서는 항상 있습니다.
  const withLock = (fn) => navigator.locks.request(STORE_KEY, () => fn());
  const addProfile = (profile) => withLock(() => {
    const db = loadDB();
    db.profiles.push(profile);
    saveDB(db);
  });
  // 암호문을 바꾸는 쓰기는 읽었을 때의 rev와 같을 때만 합니다. 없어진 프로필은 되살리지 않습니다.
  const updateSealed = (id, expectedRev, patch) => withLock(() => {
    const db = loadDB();
    const p = db.profiles.find((x) => x.id === id);
    if (!p || (p.rev || 0) !== expectedRev) throw new StaleError('stale');
    Object.assign(p, patch, { rev: expectedRev + 1, updated: Date.now() });
    saveDB(db);
    return p;
  });
  // 실패 횟수 같은 잠금 정보만 바꿉니다. patch는 지금 값을 받아 바꿀 값을 돌려주는 함수입니다.
  const updateMeta = (id, patch) => withLock(() => {
    const db = loadDB();
    const p = db.profiles.find((x) => x.id === id);
    if (!p) return null;
    Object.assign(p, patch(p));
    saveDB(db);
    return p;
  });
  const removeProfile = (id) => withLock(() => {
    const db = loadDB();
    db.profiles = db.profiles.filter((p) => p.id !== id);
    saveDB(db);
  });

  /* ---------- 암호화 ---------- */
  const b64 = (buf) => {
    const b = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
    return btoa(s);
  };
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const newId = () => (crypto.randomUUID ? crypto.randomUUID()
    : [...crypto.getRandomValues(new Uint8Array(16))].map((x) => x.toString(16).padStart(2, '0')).join(''));
  const deriveKey = async (password, salt, iterations) => {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
    );
  };
  // 프로필 id를 추가 인증 데이터로 묶어, 암호문을 다른 프로필로 옮겨 붙일 수 없게 합니다.
  const encrypt = async (key, id, obj) => {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(id) },
      key, new TextEncoder().encode(JSON.stringify(obj)),
    );
    return { iv: b64(iv), ct: b64(ct) };
  };
  // 비밀번호가 틀리면 AuthError, 데이터가 깨졌으면 그 밖의 오류를 냅니다.
  class AuthError extends Error {}
  const decrypt = async (key, profile) => {
    let pt;
    try {
      pt = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: unb64(profile.iv), additionalData: new TextEncoder().encode(profile.id) },
        key, unb64(profile.ct),
      );
    } catch (e) {
      throw new AuthError('auth');
    }
    return JSON.parse(new TextDecoder().decode(pt));
  };
  const keyFor = (profile, password) => deriveKey(password, unb64(profile.kdf.salt), profile.kdf.iterations);
  const newSealed = async (password, id, data) => {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await deriveKey(password, salt, ITERATIONS);
    const sealed = await encrypt(key, id, data);
    return { key, fields: { kdf: { alg: 'PBKDF2-SHA256', iterations: ITERATIONS, salt: b64(salt) }, iv: sealed.iv, ct: sealed.ct } };
  };

  /* ---------- 비밀번호 강도 ---------- */
  const COMMON = ['password', 'password1', '12345678', '123456789', '1234567890', 'qwerty123', 'qwertyuiop', '11111111', '00000000', 'iloveyou', 'abcd1234', 'asdf1234', 'q1w2e3r4', '1q2w3e4r', '1q2w3e4r5t', 'sarang123'];
  const SEQUENCES = ['0123456789', 'abcdefghijklmnopqrstuvwxyz', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm', 'ㄱㄴㄷㄹㅁㅂㅅㅇㅈㅊㅋㅌㅍㅎ'];
  // 반복과 연속 글자를 걷어낸 "실제 길이"로 셉니다.
  const effectiveLength = (pw) => {
    const s = pw.toLowerCase();
    const rep = s.match(/^(.+?)\1+$/);
    let core = rep ? rep[1] : s;
    let len = 0;
    for (let i = 0; i < core.length; i++) {
      const a = core[i - 1], b = core[i];
      const seq = a && SEQUENCES.some((q) => { const j = q.indexOf(a); return j >= 0 && (q[j + 1] === b || q[j - 1] === b); });
      len += a === b || seq ? 0.25 : 1;
    }
    return len;
  };
  const strength = (pw) => {
    if (!pw) return { score: 0, text: `${MIN_PW}자 이상, 띄어쓰기를 섞은 긴 문장을 추천해요` };
    if (pw.length < MIN_PW) return { score: 1, text: `${MIN_PW}자 이상이어야 해요` };
    let pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/[0-9]/.test(pw)) pool += 10;
    if (/[^a-zA-Z0-9가-힣\s]/.test(pw)) pool += 30;
    if (/[가-힣]/.test(pw)) pool += 400;
    let bits = effectiveLength(pw) * Math.log2(Math.max(pool, 2));
    if (/\s\S+\s/.test(pw)) bits += 8; // 단어가 셋 이상인 문장
    if (COMMON.includes(pw.toLowerCase())) bits = 0;
    if (bits < 50) return { score: 1, text: '너무 쉬워요. 단어 몇 개를 이어 더 길게 만들어 보세요' };
    if (bits < 70) return { score: 2, text: '쓸 수는 있지만 조금 더 길면 좋아요' };
    if (bits < 95) return { score: 3, text: '좋아요' };
    return { score: 4, text: '아주 튼튼해요' };
  };
  const bindMeter = (input, meter, text) => {
    input.addEventListener('input', () => {
      const s = strength(input.value);
      meter.dataset.score = String(s.score);
      text.textContent = s.text;
    });
  };
  const resetMeter = (meter, text) => { meter.dataset.score = '0'; text.textContent = strength('').text; };

  /* ---------- 숫자 표기 ---------- */
  const trim = (x, d) => String(parseFloat(x.toFixed(d)));
  const short = (v) => {
    const n = +v, a = Math.abs(n);
    if (a >= 1e9) return trim(n / 1e9, 2) + 'B';
    if (a >= 1e8) return trim(n / 1e6, 1) + 'M';
    if (a >= 1e6) return trim(n / 1e6, 2) + 'M';
    if (a >= 1e4) return Math.round(n / 1e3) + 'K';
    if (a >= 1e3) return trim(n / 1e3, 1) + 'K';
    return String(Math.round(n));
  };
  const int = (v) => Math.round(+v).toLocaleString('ko-KR');
  const pct = (v) => { const p = +v * 100; return (p >= 10 ? p.toFixed(1) : p.toFixed(2)) + '%'; };
  const parts = (s) => String(s).match(/(\d{4})-(\d{2})-(\d{2})(?: (\d{2}):(\d{2}))?/);
  const dot = (s) => { const m = parts(s); return m ? `${m[1]}.${m[2]}.${m[3]}` : String(s); };
  const time = (s) => { const m = parts(s); return m && m[4] ? `${m[4]}:${m[5]}` : ''; };
  const md = (s) => { const m = parts(s); return m ? `${+m[2]}.${+m[3]}` : String(s); };
  const korDay = (s) => { const m = parts(s); return m ? `${+m[2]}월 ${+m[3]}일` : String(s); };
  const dur = (mins) => { const t = Math.round(+mins), h = Math.floor(t / 60), m = t % 60; return h ? `${h}시간 ${m}분` : `${m}분`; };
  const ymd = (ms) => { const u = new Date(ms); return `${u.getFullYear()}.${String(u.getMonth() + 1).padStart(2, '0')}.${String(u.getDate()).padStart(2, '0')}`; };

  /* ---------- 화면 전환 ---------- */
  const screens = ['screen-lock', 'screen-register', 'screen-dash'];
  const show = (id) => {
    screens.forEach((s) => { $(s).hidden = s !== id; });
    $('top-actions').hidden = id !== 'screen-dash';
    window.scrollTo(0, 0);
  };
  const notice = (text) => {
    const n = $('notice');
    n.textContent = text || '';
    n.hidden = !text;
  };
  const setBusy = (on) => {
    busy = on;
    ['btn-forgot', 'btn-new', 'btn-refresh', 'btn-password', 'reg-submit', 'unlock-submit'].forEach((id) => { $(id).disabled = on; });
    document.querySelectorAll('.profile-btn').forEach((b) => { b.disabled = on; });
  };

  /* ---------- 민감한 입력 비우기 ---------- */
  let pickedFiles = []; // { file, path }
  let pickGen = 0;      // 고른 파일 목록을 비울 때마다 올라갑니다.
  const clearSensitiveInputs = () => {
    pickGen++;
    ['unlock-pw', 'reg-pw', 'reg-pw2', 'pw-old', 'pw-new', 'pw-new2'].forEach((id) => { $(id).value = ''; });
    $('reg-files').value = '';
    $('refresh-files').value = '';
    pickedFiles = [];
    $('picked').textContent = '';
    $('btn-clear-picked').hidden = true;
    $('drop').classList.remove('done');
    resetMeter($('meter'), $('meter-text'));
    resetMeter($('meter2'), $('meter2-text'));
  };

  /* ---------- 기록 읽기 ---------- */
  // 파일마다 폴더 안 경로를 붙여 둡니다. 어느 도구의 기록인지와 Antigravity 대화 id를 경로로 압니다.
  const entryOf = (file, path) => ({ file, path: String(path || file.webkitRelativePath || file.name).replace(/\\/g, '/').replace(/^\/+/, '') });
  const logsOf = (list) => UsageParser.pickLogs(list);
  const filesFromDrop = async (dataTransfer) => {
    const entries = [...dataTransfer.items].map((i) => (i.webkitGetAsEntry ? i.webkitGetAsEntry() : null)).filter(Boolean);
    const out = [];
    const walk = async (entry) => {
      if (entry.isFile) {
        if (/\.jsonl$/i.test(entry.name)) out.push(entryOf(await new Promise((res, rej) => entry.file(res, rej)), entry.fullPath));
      } else if (entry.isDirectory) {
        const reader = entry.createReader();
        for (;;) {
          const batch = await new Promise((res, rej) => reader.readEntries(res, rej));
          if (!batch.length) break;
          for (const e of batch) await walk(e);
        }
      }
    };
    for (const e of entries) await walk(e);
    return out;
  };
  const mb = (bytes) => (bytes < 1048576 ? `${Math.max(1, Math.round(bytes / 1024))}KB` : (bytes / 1048576).toFixed(bytes > 1048576 * 100 ? 0 : 1) + 'MB');
  // 파일을 조각으로 읽습니다. File.stream()이 없는 브라우저는 slice로 읽습니다.
  async function* chunks(file) {
    if (typeof file.stream === 'function') {
      const reader = file.stream().getReader();
      for (;;) {
        const { value, done } = await reader.read();
        if (done) return;
        yield value;
      }
    }
    const SIZE = 4 * 1024 * 1024;
    for (let at = 0; at < file.size; at += SIZE) {
      const part = file.slice(at, at + SIZE);
      yield new Uint8Array(part.arrayBuffer ? await part.arrayBuffer() : await new Response(part).arrayBuffer());
    }
  }
  const parseFiles = async (files, onProgress, isCurrent) => {
    const agg = UsageParser.createAggregator();
    const totalBytes = files.reduce((a, f) => a + f.file.size, 0) || 1;
    let done = 0, failed = 0, oversized = 0, lastYield = performance.now();
    for (const { file, path } of files) {
      if (!isCurrent()) return null;
      try {
        const dec = new TextDecoder();
        let buf = '', skipping = false;
        for await (const value of chunks(file)) {
          done += value.byteLength;
          buf += dec.decode(value, { stream: true });
          const lines = buf.split('\n');
          buf = lines.pop();
          for (const line of lines) {
            if (skipping) { skipping = false; continue; } // 너무 긴 줄의 끝부분
            agg.addLine(line, path);
          }
          if (buf.length > MAX_LINE) { buf = ''; skipping = true; oversized++; }
          if (performance.now() - lastYield > 60) {
            onProgress(done / totalBytes, done, totalBytes);
            await new Promise((r) => setTimeout(r, 0));
            if (!isCurrent()) return null;
            lastYield = performance.now();
          }
        }
        buf += dec.decode();
        if (buf && !skipping) agg.addLine(buf, path);
      } catch (e) {
        failed++;
      }
    }
    onProgress(1, totalBytes, totalBytes);
    return { data: agg.finish(), failed, oversized, skipped: agg.skippedLines() };
  };
  const partialWarning = (r) => {
    const bits = [];
    if (r.failed) bits.push(`파일 ${r.failed}개를 읽지 못했어요`);
    if (r.oversized) bits.push(`너무 긴 기록 ${r.oversized}줄을 건너뛰었어요`);
    if (r.skipped) bits.push(`읽을 수 없는 기록 ${r.skipped}줄을 건너뛰었어요`);
    return bits.join(', ');
  };

  /* ---------- 잠금 화면 ---------- */
  let selectedId = null;
  const renderProfiles = () => {
    const list = $('profile-list');
    list.textContent = '';
    for (const p of loadDB().profiles) {
      const li = document.createElement('li');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'profile-btn';
      btn.disabled = busy;
      btn.setAttribute('aria-current', String(p.id === selectedId));
      const name = document.createElement('span');
      name.className = 'profile-name';
      name.textContent = p.name;
      const meta = document.createElement('span');
      meta.className = 'profile-meta';
      meta.textContent = `갱신 ${ymd(p.updated)}`;
      btn.append(name, meta);
      btn.addEventListener('click', () => selectProfile(p.id));
      li.appendChild(btn);
      list.appendChild(li);
    }
  };
  const selectProfile = (id) => {
    selectedId = id;
    const p = getProfile(id);
    renderProfiles();
    $('form-unlock').hidden = !p;
    if (!p) return;
    $('unlock-name').textContent = p.name;
    $('unlock-err').textContent = '';
    $('unlock-pw').value = '';
    $('unlock-pw').focus();
    updateLockout(p);
  };
  // 여러 번 틀리면 잠시 기다리게 합니다. 같은 화면에서 하나씩 대입해 보는 것을 늦추는 장치입니다.
  let lockoutTimer = null;
  const updateLockout = (p) => {
    clearInterval(lockoutTimer);
    const btn = $('unlock-submit');
    const tick = () => {
      const left = Math.ceil(((p.lockUntil || 0) - Date.now()) / 1000);
      if (left > 0) {
        btn.disabled = true;
        $('unlock-err').textContent = `여러 번 틀려서 ${left}초 뒤에 다시 시도할 수 있어요.`;
      } else {
        btn.disabled = busy;
        clearInterval(lockoutTimer);
        if (/초 뒤에/.test($('unlock-err').textContent)) $('unlock-err').textContent = '';
      }
    };
    tick();
    if ((p.lockUntil || 0) > Date.now()) lockoutTimer = setInterval(tick, 1000);
  };
  const openLock = () => {
    const profiles = loadDB().profiles;
    if (storeBroken) {
      show('screen-lock');
      $('profile-list').textContent = '';
      $('form-unlock').hidden = true;
      $('btn-new').hidden = true;
      notice('이 브라우저에 저장된 데이터를 읽을 수 없습니다. 지우지 않고 그대로 두었습니다. 브라우저의 사이트 데이터를 지우면 다시 등록할 수 있어요.');
      return;
    }
    $('btn-new').hidden = false;
    if (!profiles.length) return openRegister();
    show('screen-lock');
    selectedId = profiles.length === 1 ? profiles[0].id : (profiles.some((p) => p.id === selectedId) ? selectedId : null);
    renderProfiles();
    if (selectedId) selectProfile(selectedId); else $('form-unlock').hidden = true;
  };

  $('form-unlock').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (busy) return;
    const p = getProfile(selectedId);
    if (!p) return openLock();
    if ((p.lockUntil || 0) > Date.now()) return updateLockout(p);
    const pw = $('unlock-pw').value;
    $('unlock-pw').value = '';
    if (!pw) { $('unlock-err').textContent = '비밀번호를 넣어 주세요.'; return; }
    const my = ++epoch;
    setBusy(true);
    $('unlock-err').textContent = '확인하는 중…';
    let key, data;
    try {
      key = await keyFor(p, pw);
      data = await decrypt(key, p);
    } catch (err) {
      setBusy(false);
      if (!stillValid(my)) return;
      if (err instanceof AuthError) {
        let fresh = null;
        try {
          fresh = await updateMeta(p.id, (cur) => {
            const fails = (cur.fails || 0) + 1;
            return { fails, lockUntil: fails >= 5 ? Date.now() + Math.min(15 * 60, 30 * 2 ** (fails - 5)) * 1000 : 0 };
          });
        } catch (ex) { /* 저장소가 깨졌으면 아래 메시지만 */ }
        if (!stillValid(my)) return;
        $('unlock-err').textContent = '비밀번호가 맞지 않아요.';
        if (fresh) updateLockout(fresh);
      } else {
        $('unlock-err').textContent = '저장된 데이터가 손상되어 열 수 없어요.';
      }
      return;
    }
    if (!stillValid(my)) { setBusy(false); return; }
    // 그사이 지워졌거나 다른 탭에서 바뀌었으면 열지 않습니다.
    // 확인과 실패 횟수 초기화를 같은 잠금 안에서 해서, 그 사이에 끼어드는 변경이 없게 합니다.
    let now = null;
    try {
      now = await withLock(() => {
        const db = loadDB();
        const cur = db.profiles.find((x) => x.id === p.id);
        if (!cur || (cur.rev || 0) !== (p.rev || 0) || cur.iv !== p.iv || cur.ct !== p.ct) return null;
        cur.fails = 0; cur.lockUntil = 0;
        saveDB(db);
        return cur;
      });
    } catch (ex) { now = null; }
    setBusy(false);
    if (!stillValid(my)) return;
    if (!now) { $('unlock-err').textContent = '그사이 프로필이 바뀌었어요. 다시 시도해 주세요.'; return openLock(); }
    try {
      $('unlock-err').textContent = '';
      openDash(now, key, data);
    } catch (ex) {
      lock('대시보드를 그리지 못했어요. 다시 열어 주세요.');
    }
  });
  $('btn-forgot').addEventListener('click', async () => {
    if (busy) return;
    const p = getProfile(selectedId);
    if (!p) return;
    const ok = window.confirm(`비밀번호는 되찾을 방법이 없습니다.\n“${p.name}” 프로필을 지우고 다시 등록할까요? 지운 데이터는 되돌릴 수 없습니다.`);
    if (!ok) return;
    epoch++;
    await removeProfile(p.id);
    selectedId = null;
    notice(`“${p.name}” 프로필을 지웠습니다. 기록 폴더로 다시 등록하면 됩니다.`);
    openLock();
  });
  $('btn-new').addEventListener('click', () => { if (!busy) openRegister(); });

  /* ---------- 등록 ---------- */
  const describe = (list) => UsageParser.TOOLS.map(([k, name]) => {
    const n = list.filter((e) => UsageParser.toolOfPath(e.path) === k).length;
    return n ? `${name} ${n}개` : '';
  }).filter(Boolean).join(' · ');
  // 폴더를 여러 번 추가할 수 있게 경로 기준으로 모읍니다.
  const addPicked = (list) => {
    const found = logsOf(list);
    const seen = new Set(pickedFiles.map((e) => e.path));
    found.forEach((e) => { if (!seen.has(e.path)) { pickedFiles.push(e); seen.add(e.path); } });
    const total = pickedFiles.reduce((a, e) => a + e.file.size, 0);
    $('picked').textContent = pickedFiles.length
      ? `${describe(pickedFiles)} · ${mb(total)}${found.length ? '' : ' (방금 고른 폴더에는 기록 파일이 없어요)'}`
      : (list.length ? '이 폴더에는 기록 파일(.jsonl)이 없어요' : '');
    $('drop').classList.toggle('done', pickedFiles.length > 0);
    $('btn-clear-picked').hidden = !pickedFiles.length;
  };
  const openRegister = () => {
    show('screen-register');
    $('form-register').reset();
    clearSensitiveInputs();
    $('reg-err').textContent = '';
    $('reg-progress').hidden = true;
    $('reg-cancel').hidden = loadDB().profiles.length === 0;
    $('reg-name').focus();
  };
  const drop = $('drop');
  drop.addEventListener('click', () => $('reg-files').click());
  drop.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('reg-files').click(); } });
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', async (e) => {
    e.preventDefault();
    drop.classList.remove('over');
    if (busy) return;
    // 폴더를 훑는 사이 취소하거나 화면을 떠나면 결과를 버립니다.
    const my = pickGen;
    $('picked').textContent = '파일을 찾는 중…';
    try {
      const found = await filesFromDrop(e.dataTransfer);
      if (my === pickGen && !busy && !$('screen-register').hidden) addPicked(found);
    } catch (ex) {
      if (my === pickGen) $('picked').textContent = '폴더를 읽지 못했어요. 눌러서 골라 주세요.';
    }
  });
  $('reg-files').addEventListener('change', (e) => {
    if (busy) { e.target.value = ''; return; }
    addPicked([...e.target.files].map((f) => entryOf(f)));
    e.target.value = ''; // 고른 파일 목록을 입력칸에 남겨 두지 않습니다.
  });
  $('btn-clear-picked').addEventListener('click', () => { if (!busy) { pickGen++; pickedFiles = []; addPicked([]); } });
  bindMeter($('reg-pw'), $('meter'), $('meter-text'));
  $('reg-cancel').addEventListener('click', () => {
    epoch++;          // 진행 중인 등록 결과를 버립니다.
    setBusy(false);
    $('reg-progress').hidden = true;
    clearSensitiveInputs();
    openLock();
  });

  const progress = (barId, statusId) => (ratio, done, total) => {
    $(barId).style.width = `${Math.round(ratio * 100)}%`;
    $(statusId).textContent = `기록 읽는 중 ${Math.round(ratio * 100)}% · ${mb(done)} / ${mb(total)}`;
  };

  $('form-register').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (busy) return;
    const err = $('reg-err');
    const name = $('reg-name').value.trim();
    const pw = $('reg-pw').value, pw2 = $('reg-pw2').value;
    if (!name) { err.textContent = '이름을 적어 주세요.'; return $('reg-name').focus(); }
    if (loadDB().profiles.some((p) => p.name === name)) { err.textContent = '같은 이름의 프로필이 이미 있어요.'; return; }
    if (!pickedFiles.length) { err.textContent = '기록 폴더를 골라 주세요.'; return; }
    if (strength(pw).score < 2) { err.textContent = '비밀번호가 너무 짧거나 쉬워요.'; return $('reg-pw').focus(); }
    if (pw !== pw2) { err.textContent = '두 비밀번호가 서로 달라요.'; return $('reg-pw2').focus(); }
    err.textContent = '';
    const my = ++epoch;
    const files = pickedFiles.slice();
    setBusy(true);
    $('reg-cancel').disabled = false; // 등록 중에도 취소는 할 수 있습니다.
    $('reg-progress').hidden = false;
    try {
      const result = await parseFiles(files, progress('reg-bar', 'reg-status'), () => stillValid(my));
      if (!stillValid(my) || !result) return;
      if (!result.data) throw new Error('이 폴더의 기록에서 사용량을 찾지 못했어요. ~/.claude/projects 폴더가 맞는지 확인해 주세요.');
      const warn = partialWarning(result);
      if (warn && !window.confirm(`${warn}. 읽은 것만으로 저장할까요?`)) { err.textContent = warn; return; }
      $('reg-status').textContent = '암호화하는 중…';
      const id = newId();
      const { key, fields } = await newSealed(pw, id, result.data);
      if (!stillValid(my)) return;
      const now = Date.now();
      const profile = Object.assign({ id, name, created: now, updated: now, rev: 1, fails: 0, lockUntil: 0 }, fields);
      await addProfile(profile);
      if (!stillValid(my)) return;
      clearSensitiveInputs();
      openDash(profile, key, result.data);
    } catch (ex) {
      if (stillValid(my)) err.textContent = ex && ex.name === 'QuotaExceededError' ? '브라우저 저장 공간이 부족해요.' : (ex.message || '기록을 읽지 못했어요.');
    } finally {
      if (stillValid(my)) { setBusy(false); $('reg-progress').hidden = true; }
    }
  });

  /* ---------- 대시보드 ---------- */
  const openDash = (profile, key, data) => {
    epoch++;
    setBusy(false);
    state.profile = profile;
    state.rev = profile.rev || 0;
    state.key = key;
    state.data = data;
    state.view = UsageParser.combine(data);
    state.allSessions = false;
    state.lastActive = Date.now();
    notice('');
    $('who').textContent = profile.name;
    show('screen-dash');
    render();
  };
  const lock = (why) => {
    epoch++;          // 진행 중인 작업 결과를 모두 버립니다.
    setBusy(false);
    state.profile = null;
    state.rev = 0;
    state.key = null;
    state.data = null;
    state.view = null;
    // 숨긴 화면에도 숫자가 남지 않게 모두 비웁니다.
    ['chart-daily', 'chart-hours', 'models', 'tools', 'mix-bar', 'mix-legend', 't-folders', 't-sessions', 't-days', 'lead', 'who', 'foot-meta'].forEach((id) => { $(id).textContent = ''; });
    document.querySelectorAll('#screen-dash [id^="v-"]').forEach((e) => { e.textContent = '—'; e.removeAttribute('title'); });
    $('btn-more').hidden = true;
    $('btn-more').textContent = '';
    if ($('dlg-password').open) $('dlg-password').close();
    $('form-password').reset();
    clearSensitiveInputs();
    notice(why || '');
    openLock();
  };
  $('btn-lock').addEventListener('click', () => lock('잠갔습니다.'));

  const text = (id, value) => { $(id).textContent = value; };
  const el = (tag, cls, content) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (content != null) e.textContent = content;
    return e;
  };

  const render = () => {
    const d = state.view;
    if (!d) return;
    const T = d.total;

    // 큰 숫자: 단위만 강조색
    const tot = short(T.total);
    const hero = $('v-total');
    hero.textContent = '';
    const m = tot.match(/^([\d.]+)([KMB]?)$/);
    hero.append(document.createTextNode(m ? m[1] : tot));
    if (m && m[2]) hero.append(el('span', 'unit', m[2]));
    hero.setAttribute('title', `${int(T.total)} 토큰`);

    const peak = d.days.reduce((a, b) => (b.total > a.total ? b : a), d.days[0]);
    const lead = $('lead');
    lead.textContent = '';
    const say = (t) => lead.append(document.createTextNode(t));
    const bold = (t) => lead.append(el('b', null, t));
    say(`${state.profile.name}님은 `); bold(korDay(d.first)); say('부터 '); bold(korDay(d.last));
    say(`까지 ${d.spanDays}일 가운데 `); bold(`${d.activeDays}일`);
    say(` ${d.tools.map((x) => x.name.replace(/ /g, '\u00a0')).join(', ')}를 썼습니다.`);
    if (peak && peak.total > 0) {
      say(' 가장 바빴던 날은 '); bold(korDay(peak.date));
      say(`로, 하루에만 ${short(peak.total)} 토큰이 오갔습니다.`);
    }

    text('v-first', dot(d.first)); text('v-first-t', time(d.first));
    text('v-last', dot(d.last)); text('v-last-t', time(d.last));
    text('v-span', String(d.spanDays));
    text('v-active', String(d.activeDays)); text('v-active-of', `/ ${d.spanDays}일`);
    text('v-sessions', int(d.sessions));
    text('v-prompts', int(d.prompts));
    text('v-output', short(T.output));
    text('v-calls', int(T.api_calls)); text('v-sub', d.subagentCalls ? `서브 ${int(d.subagentCalls)}` : '');

    renderTools(d.tools, T);
    renderMix(T);
    renderModels(d.models);
    renderFolders(d.folders);
    fillTable($('t-days'), d.days.filter((x) => x.api_calls > 0 || x.prompts > 0), [
      ['date', dot], ['total', short, 'n'], ['output', short, 'n'], ['cache_read', short, 'n'], ['prompts', int, 'n'], ['sessions', int, 'n'], ['api_calls', int, 'n'],
    ]);
    renderSessions(d.topSessions);
    drawCharts();

    text('foot-meta', `집계 ${new Date(d.generatedAt).toLocaleString('ko-KR')} · 시간대 ${d.timeZone} · 저장 데이터는 이 브라우저에만 암호화되어 있음`);
  };

  const MIX = [
    ['input', '입력', '새로 보낸, 캐시되지 않은 내용'],
    ['output', '출력', 'Claude가 쓴 응답과 생각'],
    ['cache_write', '캐시 쓰기', '다음에 다시 쓰려고 저장한 입력'],
    ['cache_read', '캐시 읽기', '저장해 둔 대화를 다시 읽은 양'],
  ];
  const renderMix = (T) => {
    const bar = $('mix-bar'), legend = $('mix-legend');
    bar.textContent = ''; legend.textContent = '';
    MIX.forEach(([k, label, desc], i) => {
      const share = T.total ? T[k] / T.total : 0;
      if (share > 0) {
        const seg = el('span', `mix-${i}`);
        seg.style.flexGrow = String(Math.max(share, 0.004));
        seg.title = `${label} ${pct(share)}`;
        bar.appendChild(seg);
      }
      const li = el('li');
      const key = el('span', 'mix-k');
      key.append(el('i', `mix-${i}`), document.createTextNode(label));
      const val = el('p', 'mix-v', short(T[k]));
      val.append(el('small', null, pct(share)));
      li.append(key, val, el('p', 'mix-d', desc));
      legend.appendChild(li);
    });
  };

  // 항목 하나(예: "출력 5.9K")가 두 줄로 갈라지지 않게 묶습니다.
  const meta = (items) => {
    const box = el('span', 'model-meta');
    items.forEach((t, i) => { if (i) box.append(document.createTextNode(' · ')); box.append(el('span', 'kv', t)); });
    return box;
  };
  const renderTools = (tools, T) => {
    const ul = $('tools');
    ul.textContent = '';
    const total = T.total || 1;
    for (const x of tools) {
      const li = el('li');
      const track = el('span', 'model-track');
      const fill = el('i');
      fill.style.width = `${(x.total / total) * 100}%`;
      track.appendChild(fill);
      li.append(
        el('span', 'model-name tool-name', x.name),
        el('span', 'model-share', pct(x.total / total)),
        track,
        meta([`${dot(x.first)} – ${dot(x.last)}`, `세션 ${int(x.sessions)}`, `메시지 ${int(x.prompts)}`, `출력 ${short(x.output)}`, `총 ${short(x.total)}`]),
      );
      ul.appendChild(li);
    }
  };
  const renderModels = (models) => {
    const ul = $('models');
    ul.textContent = '';
    const total = models.reduce((a, x) => a + x.output, 0) || 1;
    for (const x of models) {
      const li = el('li');
      const track = el('span', 'model-track');
      const fill = el('i');
      fill.style.width = `${(x.output / total) * 100}%`;
      track.appendChild(fill);
      li.append(
        el('span', 'model-name', x.model),
        el('span', 'model-share', pct(x.output / total)),
        track,
        meta([toolName(x.tool), `출력 ${short(x.output)}`, `호출 ${int(x.api_calls)}회`, `총 ${short(x.total)}`]),
      );
      ul.appendChild(li);
    }
  };

  const fillTable = (tbody, rows, cols) => {
    tbody.textContent = '';
    for (const r of rows) {
      const tr = document.createElement('tr');
      for (const [key, fmt, cls] of cols) {
        tr.appendChild(el('td', cls || null, fmt ? fmt(r[key]) : String(r[key] ?? '')));
      }
      tbody.appendChild(tr);
    }
  };
  const toolName = (k) => UsageParser.TOOL_NAME[k] || k;
  const renderFolders = (rows) => fillTable($('t-folders'), rows, [
    ['tool', toolName], ['folder'], ['sessions', int, 'n'], ['api_calls', int, 'n'], ['output', short, 'n'], ['cache_read', short, 'n'], ['total', short, 'n'],
  ]);
  const renderSessions = (rows) => {
    const shown = state.allSessions ? rows : rows.slice(0, SESSIONS_SHOWN);
    fillTable($('t-sessions'), shown, [
      ['tool', toolName], ['session', null, 'id'], ['folder'], ['start', (s) => `${dot(s)} ${time(s)}`], ['minutes', dur, 'n'], ['api_calls', int, 'n'], ['output', short, 'n'], ['total', short, 'n'],
    ]);
    const more = $('btn-more');
    more.hidden = rows.length <= SESSIONS_SHOWN;
    more.textContent = state.allSessions ? `상위 ${SESSIONS_SHOWN}개만 보기` : `${rows.length}개 모두 보기`;
  };
  $('btn-more').addEventListener('click', () => {
    state.allSessions = !state.allSessions;
    if (state.view) renderSessions(state.view.topSessions);
  });

  /* ---------- 차트 ---------- */
  const NS = 'http://www.w3.org/2000/svg';
  const svgEl = (tag, attrs, parent) => {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  };
  // 토큰·횟수는 모두 정수라서 눈금도 정수로만 만듭니다.
  const niceScale = (max) => {
    if (!(max > 0)) return { top: 4, ticks: [0, 2, 4] };
    const raw = max / 4, p = 10 ** Math.floor(Math.log10(raw)), r = raw / p;
    const step = Math.max(1, Math.round((r <= 1 ? 1 : r <= 2 ? 2 : r <= 5 ? 5 : 10) * p));
    const top = Math.ceil(max / step) * step;
    const ticks = [];
    for (let v = 0; v <= top; v += step) ticks.push(v);
    return { top, ticks };
  };

  const barChart = (box, rows, o) => {
    box.textContent = '';
    const W = Math.max(260, Math.floor(box.clientWidth)), H = o.height || 240, mt = 26, mb = 28, mr = 2;
    const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'img', 'aria-label': o.label }, box);
    const values = rows.map((r) => +r[o.y] || 0);
    const { top, ticks } = niceScale(Math.max(...values, 0));

    // 세로축 글자 폭을 재서 왼쪽 여백을 정합니다.
    const gy = svgEl('g', {}, svg);
    let lw = 0;
    const labels = ticks.map((v) => {
      const t = svgEl('text', { x: 0, y: 0, 'text-anchor': 'end', 'dominant-baseline': 'middle' }, gy);
      t.textContent = o.yfmt(v);
      lw = Math.max(lw, t.getComputedTextLength());
      return t;
    });
    const ml = Math.ceil(lw) + 12;
    const plotH = H - mt - mb;
    const y = (v) => mt + plotH * (1 - v / top);
    ticks.forEach((v, i) => {
      labels[i].setAttribute('x', ml - 8);
      labels[i].setAttribute('y', y(v));
      svgEl('line', { x1: ml, x2: W - mr, y1: y(v), y2: y(v), class: v === 0 ? 'base' : 'grid' }, svg);
    });

    const n = rows.length, step = (W - ml - mr) / n;
    const bw = Math.max(1, step * (n > 40 ? 0.78 : 0.6));
    const every = Math.max(1, Math.ceil(n / Math.max(1, Math.floor((W - ml) / o.minTick))));
    const peakIndex = values.indexOf(Math.max(...values));
    const gb = svgEl('g', {}, svg);
    const bars = rows.map((r, i) => {
      const v = values[i];
      const h = Math.max(0, plotH * (v / top));
      // 위쪽 끝만 둥글게, 바닥은 기준선에 붙입니다.
      const x0 = ml + i * step + (step - bw) / 2, y0 = y(v), rad = Math.min(4, bw / 2, h);
      const dPath = h <= 0 ? '' : `M${x0},${y0 + h}V${y0 + rad}Q${x0},${y0} ${x0 + rad},${y0}H${x0 + bw - rad}Q${x0 + bw},${y0} ${x0 + bw},${y0 + rad}V${y0 + h}Z`;
      return svgEl('path', { d: dPath, class: i === peakIndex && v > 0 ? 'bar hi' : 'bar' }, gb);
    });
    rows.forEach((r, i) => {
      const label = o.xfmt(r[o.x], i);
      if (!label || (o.every !== false && i % every)) return;
      const t = svgEl('text', { x: ml + i * step + step / 2, y: H - 8, 'text-anchor': 'middle' }, svg);
      t.textContent = label;
    });
    if (values[peakIndex] > 0) {
      const cx = ml + peakIndex * step + step / 2;
      const anchor = cx < ml + 40 ? 'start' : cx > W - 60 ? 'end' : 'middle';
      const t = svgEl('text', { x: anchor === 'start' ? cx - bw / 2 : anchor === 'end' ? cx + bw / 2 : cx, y: y(values[peakIndex]) - 9, 'text-anchor': anchor, class: 'anno' }, svg);
      t.textContent = `최고 ${o.yfmt(values[peakIndex])}`;
    }

    // 말풍선
    const tip = el('div', 'tip');
    tip.hidden = true;
    box.appendChild(tip);
    const showTip = (i) => {
      const r = rows[i];
      tip.textContent = '';
      tip.appendChild(el('div', 'tip-h', o.title(r)));
      for (const [k, v] of o.tip(r)) {
        const line = el('div', 'tip-r');
        line.append(el('span', null, k), el('b', null, v));
        tip.appendChild(line);
      }
      tip.hidden = false;
      const cx = ml + i * step + step / 2;
      const left = Math.min(Math.max(0, cx - tip.offsetWidth / 2), box.clientWidth - tip.offsetWidth);
      const topPx = Math.max(0, y(values[i]) - tip.offsetHeight - 12);
      tip.style.left = `${left}px`;
      tip.style.top = `${topPx}px`;
      bars.forEach((b, j) => b.classList.toggle('dim', j !== i));
    };
    const hideTip = () => { tip.hidden = true; bars.forEach((b) => b.classList.remove('dim')); };
    rows.forEach((r, i) => {
      const hit = svgEl('rect', { x: ml + i * step, y: mt, width: step, height: plotH, class: 'hit' }, svg);
      hit.addEventListener('pointerenter', () => showTip(i));
      hit.addEventListener('pointerdown', () => showTip(i));
      hit.addEventListener('pointerleave', hideTip);
    });
  };

  const METRICS = {
    total: { label: '총 토큰', fmt: short },
    output: { label: '출력 토큰', fmt: short },
    prompts: { label: '보낸 메시지', fmt: int },
    api_calls: { label: 'API 호출', fmt: int },
  };
  const drawCharts = () => {
    const d = state.view;
    if (!d) return;
    const metric = METRICS[state.metric];
    barChart($('chart-daily'), d.days, {
      x: 'date', y: state.metric, minTick: 46,
      label: `날짜별 ${metric.label} 막대 차트`,
      xfmt: (v) => md(v),
      yfmt: metric.fmt,
      title: (r) => `${dot(r.date)} (${korDay(r.date)})`,
      tip: (r) => [
        ['총 토큰', short(r.total)], ['출력', short(r.output)], ['캐시 읽기', short(r.cache_read)],
        ['메시지', `${int(r.prompts)}개`], ['세션', `${int(r.sessions)}개`], ['호출', `${int(r.api_calls)}회`],
      ],
    });
    const hours = d.hours.map((v, h) => ({ hour: h, output: v }));
    barChart($('chart-hours'), hours, {
      x: 'hour', y: 'output', minTick: 20, every: false, height: 220,
      label: '시간대별 출력 토큰 막대 차트, 0시부터 23시',
      xfmt: (h) => (h % 6 === 0 ? `${h}시` : ''),
      yfmt: short,
      title: (r) => `${r.hour}시 – ${r.hour + 1}시`,
      tip: (r) => [['출력 토큰', short(r.output)]],
    });
  };
  document.querySelectorAll('#daily-seg button').forEach((b) => {
    b.addEventListener('click', () => {
      state.metric = b.dataset.metric;
      document.querySelectorAll('#daily-seg button').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
      drawCharts();
    });
  });
  let lastWidth = 0;
  if (window.ResizeObserver) {
    new ResizeObserver(() => {
      const w = $('chart-daily').clientWidth;
      if (state.view && w && Math.abs(w - lastWidth) > 2) { lastWidth = w; drawCharts(); }
    }).observe($('screen-dash'));
  }

  /* ---------- 기록 갱신 ---------- */
  $('btn-refresh').addEventListener('click', () => { if (!busy) $('refresh-files').click(); });
  $('refresh-files').addEventListener('change', async (e) => {
    const files = logsOf([...e.target.files].map((f) => entryOf(f)));
    e.target.value = '';
    if (busy || !state.profile || !state.key) return;
    if (!files.length) { notice('이 폴더에는 기록 파일(.jsonl)이 없어요.'); return; }
    // 시작할 때의 프로필·키·rev를 붙잡아 두고, 끝날 때 그대로인지 확인합니다.
    const my = epoch, id = state.profile.id, key = state.key, rev = state.rev;
    setBusy(true);
    try {
      const result = await parseFiles(files, (ratio) => notice(`기록 다시 읽는 중 ${Math.round(ratio * 100)}%`), () => stillValid(my));
      if (!stillValid(my) || !result) return;
      if (!result.data) { notice('이 폴더의 기록에서 사용량을 찾지 못했어요. 저장된 내용은 그대로입니다.'); return; }
      const warn = partialWarning(result);
      if (warn && !window.confirm(`${warn}. 읽은 것만으로 지금 저장된 내용을 바꿀까요?`)) { notice(`${warn}. 저장된 내용은 그대로입니다.`); return; }
      // 이번에 읽은 도구만 바꾸고 나머지 도구는 그대로 둡니다.
      const plan = UsageParser.mergePlan(state.data, result.data);
      const asks = [];
      plan.shrunk.forEach((x) => asks.push(`${toolName(x.tool)} 호출 수가 ${int(x.before)}회에서 ${int(x.after)}회로 줄어듭니다. 고른 폴더가 전체 기록 폴더가 맞는지 확인해 주세요.`));
      if (plan.dropped.length) asks.push(`이 컴퓨터의 시간대(${result.data.timeZone})가 저장할 때와 달라, ${plan.dropped.map(toolName).join(', ')} 기록은 빼고 저장합니다. 그 도구 폴더도 다시 골라 주세요.`);
      if (asks.length && !window.confirm(`${asks.join('\n')}\n\n이대로 바꿀까요?`)) { notice('저장된 내용은 그대로입니다.'); return; }
      if (!stillValid(my)) return;
      const merged = plan.merged;
      const replaced = Object.keys(result.data.tools).map(toolName).join(', ');
      const sealed = await encrypt(key, id, merged);
      if (!stillValid(my)) return;
      const p = await updateSealed(id, rev, sealed);
      if (!stillValid(my)) return;
      state.profile = p;
      state.rev = p.rev;
      state.data = merged;
      state.view = UsageParser.combine(merged);
      render();
      notice(`${replaced} 기록을 새로 읽어 다시 잠가 두었습니다.`);
    } catch (ex) {
      if (!stillValid(my)) return;
      if (ex instanceof StaleError) lock('다른 탭에서 이 프로필이 바뀌어 잠갔습니다. 다시 열어 주세요.');
      else notice('기록을 다시 읽지 못했어요. 저장된 내용은 그대로입니다.');
    } finally {
      if (stillValid(my)) setBusy(false);
    }
  });

  /* ---------- 비밀번호 변경·삭제 ---------- */
  const dlg = $('dlg-password');
  bindMeter($('pw-new'), $('meter2'), $('meter2-text'));
  const openDialog = () => { if (dlg.showModal) dlg.showModal(); else dlg.setAttribute('open', ''); };
  const closeDialog = () => { if (dlg.close) dlg.close(); else dlg.removeAttribute('open'); };
  dlg.addEventListener('close', () => {
    $('form-password').reset();
    ['pw-old', 'pw-new', 'pw-new2'].forEach((i) => { $(i).value = ''; });
    resetMeter($('meter2'), $('meter2-text'));
  });
  $('btn-password').addEventListener('click', () => {
    if (busy) return;
    $('form-password').reset();
    $('pw-err').textContent = '';
    resetMeter($('meter2'), $('meter2-text'));
    openDialog();
    $('pw-old').focus();
  });
  $('pw-cancel').addEventListener('click', closeDialog);
  $('form-password').addEventListener('submit', async (e) => {
    e.preventDefault();
    if (busy || !state.profile || !state.data) return;
    const err = $('pw-err');
    const my = epoch, id = state.profile.id, rev = state.rev, data = state.data;
    const p = getProfile(id);
    if (!p || (p.rev || 0) !== rev) return lock('다른 탭에서 이 프로필이 바뀌어 잠갔습니다. 다시 열어 주세요.');
    const oldPw = $('pw-old').value, pw = $('pw-new').value, pw2 = $('pw-new2').value;
    if (strength(pw).score < 2) { err.textContent = '새 비밀번호가 너무 짧거나 쉬워요.'; return; }
    if (pw !== pw2) { err.textContent = '새 비밀번호 두 개가 서로 달라요.'; return; }
    setBusy(true);
    err.textContent = '확인하는 중…';
    try {
      try {
        await decrypt(await keyFor(p, oldPw), p);
      } catch (ex) {
        if (stillValid(my)) err.textContent = ex instanceof AuthError ? '지금 비밀번호가 맞지 않아요.' : '저장된 데이터를 확인하지 못했어요.';
        return;
      }
      if (!stillValid(my)) return;
      const { key, fields } = await newSealed(pw, id, data);
      if (!stillValid(my)) return;
      const saved = await updateSealed(id, rev, Object.assign(fields, { fails: 0, lockUntil: 0 }));
      if (!stillValid(my)) return;
      state.profile = saved;
      state.rev = saved.rev;
      state.key = key;
      closeDialog();
      notice('비밀번호를 바꿨습니다.');
    } catch (ex) {
      if (!stillValid(my)) return;
      if (ex instanceof StaleError) lock('다른 탭에서 이 프로필이 바뀌어 잠갔습니다. 다시 열어 주세요.');
      else err.textContent = '비밀번호를 바꾸지 못했어요.';
    } finally {
      if (stillValid(my)) setBusy(false);
    }
  });
  $('btn-delete').addEventListener('click', async () => {
    if (busy || !state.profile) return;
    const name = state.profile.name;
    if (!window.confirm(`“${name}” 프로필과 저장된 사용량을 지울까요? 되돌릴 수 없습니다.`)) return;
    if (!state.profile) return;
    await removeProfile(state.profile.id);
    closeDialog();
    lock(`“${name}” 프로필을 지웠습니다.`);
  });

  /* ---------- 다른 탭에서 바뀐 경우 ---------- */
  window.addEventListener('storage', (e) => {
    if (e.key !== STORE_KEY && e.key !== null) return;
    if (state.profile) {
      const p = getProfile(state.profile.id);
      if (!p || (p.rev || 0) !== state.rev || p.iv !== state.profile.iv) lock('다른 탭에서 이 프로필이 바뀌어 잠갔습니다. 다시 열어 주세요.');
    } else if (!$('screen-lock').hidden && !busy) {
      openLock();
    }
  });

  /* ---------- 자동 잠금 ---------- */
  // 마지막 사용 시각을 새로 적기 전에, 이미 시간이 지났는지 먼저 봅니다.
  const checkIdle = () => {
    if (state.data && Date.now() - state.lastActive > AUTO_LOCK_MS) {
      lock('10분 동안 쓰지 않아 자동으로 잠갔습니다.');
      return true;
    }
    return false;
  };
  const touch = () => { if (!checkIdle()) state.lastActive = Date.now(); };
  ['pointerdown', 'keydown', 'wheel', 'touchstart'].forEach((ev) => window.addEventListener(ev, touch, { capture: true, passive: true }));
  let moveThrottle = 0;
  window.addEventListener('pointermove', () => { const n = Date.now(); if (n - moveThrottle > 5000) { moveThrottle = n; touch(); } }, { passive: true });
  setInterval(checkIdle, 15000);
  document.addEventListener('visibilitychange', checkIdle);
  window.addEventListener('pageshow', checkIdle);
  window.addEventListener('focus', checkIdle);

  /* ---------- 시작 ---------- */
  // 다른 페이지 안(iframe)에 넣어 띄우면 아예 동작하지 않습니다.
  if (window.top !== window.self) {
    document.body.textContent = '이 페이지는 다른 페이지 안에서 열 수 없습니다.';
    return;
  }
  const missing = [];
  if (!window.isSecureContext || !window.crypto || !crypto.subtle || !crypto.getRandomValues) missing.push('암호화(Web Crypto)');
  if (!window.TextEncoder || !window.TextDecoder) missing.push('글자 변환');
  if (!navigator.locks || !navigator.locks.request) missing.push('탭 사이 잠금(Web Locks)');
  try { localStorage.getItem(STORE_KEY); } catch (e) { missing.push('브라우저 저장소'); }
  if (missing.length) {
    show('screen-lock');
    $('profile-list').textContent = '';
    $('btn-new').hidden = true;
    notice(`이 브라우저 환경에서는 ${missing.join(', ')} 기능을 쓸 수 없습니다. https 주소에서 최신 Chrome·Edge·Safari·Firefox로 열어 주세요.`);
    return;
  }
  if (!('webkitdirectory' in document.createElement('input'))) {
    $('drop-help').textContent = '이 브라우저는 폴더 고르기를 지원하지 않습니다. 폴더를 끌어 놓거나, 컴퓨터의 Chrome·Edge·Safari·Firefox를 써 주세요.';
  }
  openLock();
})();
