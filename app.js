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
  const ACCOUNT_TAIL = 2 * 1024 * 1024;
  const LIVE_MS = 60 * 1000;
  const CHUNK = 4 * 1024 * 1024;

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
    if (storeBroken) throw new Error('저장된 데이터를 읽을 수 없어 저장하지 않았어요.');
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
  // guard: 잠금 차례가 왔을 때 아직 저장해도 되는지(그사이 잠그거나 연결을 끊지 않았는지) 다시 봅니다.
  class CancelledError extends Error {}
  const updateSealed = (id, expectedRev, patch, guard) => withLock(() => {
    if (guard && !guard()) throw new CancelledError('cancelled');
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
  const removeProfile = (id) => { forgetRoots(id); return removeProfileNow(id); };
  const removeProfileNow = (id) => withLock(() => {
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
    ['btn-forgot', 'btn-new', 'btn-refresh', 'btn-live', 'btn-password', 'reg-submit', 'unlock-submit'].forEach((id) => { $(id).disabled = on; });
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
    pickedRoots = [];
    $('picked').textContent = '';
    $('btn-clear-picked').hidden = true;
    $('btn-pick-legacy').hidden = !canLink;
    $('drop').classList.remove('done');
    resetMeter($('meter'), $('meter-text'));
    resetMeter($('meter2'), $('meter2-text'));
  };

  /* ---------- 기록 읽기 ---------- */
  // 파일마다 폴더 안 경로를 붙여 둡니다. 어느 도구의 기록인지와 Antigravity 대화 id를 경로로 압니다.
  const entryOf = (file, path) => ({ file, path: String(path || file.webkitRelativePath || file.name).replace(/\\/g, '/').replace(/^\/+/, '') });
  const logsOf = (list) => UsageParser.pickLogs(list);
  const filesFromDrop = async (entries) => {
    const out = [];
    const walk = async (entry) => {
      if (entry.isFile) {
        if (/\.jsonl$/i.test(entry.name) || UsageParser.isAccountLog(entry.fullPath.replace(/^\/+/, ''))) out.push(entryOf(await new Promise((res, rej) => entry.file(res, rej)), entry.fullPath));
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
        if (UsageParser.isAccountLog(path)) {
          // 계정 로그는 끝부분만 읽어 마지막 로그인 계정을 찾습니다.
          agg.addAccountLog(await file.slice(Math.max(0, file.size - ACCOUNT_TAIL)).text());
          done += file.size;
          continue;
        }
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

  /* ---------- 폴더 연결(실시간) ---------- */
  // Chrome·Edge에서는 폴더를 "연결"해 두고, 1분마다 새로 쓰인 줄만 더 읽습니다.
  // 연결한 폴더 권한은 메모리에만 두고 어디에도 저장하지 않습니다. 잠그거나 페이지를 닫으면 사라집니다.
  // (같은 github.io 주소를 쓰는 다른 사이트가 저장해 둔 권한을 꺼내 쓰지 못하게 하려는 것입니다.)
  const canLink = typeof window.showDirectoryPicker === 'function';
  // 기록이 없는, 크기만 큰 폴더는 들어가지 않습니다.
  const SKIP_DIRS = new Set(['chunks', 'media_cas', 'cache', 'node_modules', '.git', 'file-history', 'shell-snapshots', 'plugins',
    'telemetry', 'backups', 'session-env', 'vendor_imports', 'generated_images', 'sqlite', 'tmp', '.tmp', 'crashes', 'updater',
    'builtin', 'skills', 'conversations', 'implicit', 'presence', 'computer-use', 'visualizations', 'node_repl', 'uploads']);
  const newLive = (roots) => ({ roots: roots || [], files: new Map(), agg: UsageParser.createAggregator(), timer: 0, running: false, at: 0, error: '' });
  let live = null;          // 대시보드에 연결된 폴더
  let pendingRoots = null;  // 기억해 둔 폴더 중 다시 허락받아야 하는 것

  // 연결한 폴더를 기억해 두었다가, 비밀번호로 열 때 실시간 연결을 다시 켭니다.
  // 폴더 핸들은 IndexedDB에 프로필별로 둡니다(같은 주소의 다른 페이지도 읽을 수 있다는 점은 README에 적어 둠).
  const HANDLE_DB = 'ai-usage-notes-folders';
  const idbRun = (mode, fn) => new Promise((resolve, reject) => {
    if (!window.indexedDB) { resolve(null); return; }
    const open = indexedDB.open(HANDLE_DB, 1);
    open.onupgradeneeded = () => open.result.createObjectStore('roots');
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const db = open.result;
      let req;
      try {
        const tx = db.transaction('roots', mode);
        req = fn(tx.objectStore('roots'));
        tx.oncomplete = () => { db.close(); resolve(req ? req.result : null); };
        tx.onerror = tx.onabort = () => { db.close(); reject(tx.error); };
      } catch (ex) { db.close(); reject(ex); }
    };
  });
  const saveRoots = (id, roots) => (canLink && id && roots && roots.length ? idbRun('readwrite', (st) => st.put(roots.slice(), id)).catch(() => {}) : Promise.resolve());
  const loadRoots = (id) => (canLink && id ? idbRun('readonly', (st) => st.get(id)).catch(() => null) : Promise.resolve(null));
  const forgetRoots = (id) => (id ? idbRun('readwrite', (st) => st.delete(id)).catch(() => {}) : Promise.resolve());
  let pickedRoots = [];     // 등록 화면에서 연결한 폴더
  // prefix: 이름이 같은 다른 폴더를 둘 연결해도 섞이지 않도록 폴더마다 붙이는 번호
  const walkRoot = async (root, out, prefix) => {
    const go = async (dir, prefix, depth) => {
      for await (const [name, h] of dir.entries()) {
        const path = `${prefix}/${name}`;
        if (h.kind === 'directory') {
          if (depth < 12 && !SKIP_DIRS.has(name.toLowerCase())) await go(h, path, depth + 1);
        } else if (/\.jsonl$/i.test(name) || UsageParser.isAccountLog(path)) {
          out.push({ handle: h, path });
        }
      }
    };
    await go(root, (prefix || '') + root.name, 0);
    return out;
  };
  const joinBytes = (a, b) => {
    if (!a || !a.length) return b;
    const c = new Uint8Array(a.length + b.length);
    c.set(a); c.set(b, a.length);
    return c;
  };
  // from 바이트부터 읽어 완성된 줄마다 onLine을 부르고, 마지막 줄바꿈 다음 위치를 돌려줍니다.
  // 아직 쓰이는 중인 마지막 줄은 다음에 다시 읽습니다. 줄바꿈은 UTF-8 글자 안에 나오지 않으므로 거기서 자르면 글자가 깨지지 않습니다.
  // prevTail: 지난번에 줄바꿈 없이 끝나 이미 읽은 마지막 줄. 그 줄이 다시 나오면 두 번 세지 않습니다.
  const readLines = async (file, from, onLineRaw, onBytes, prevTail) => {
    let pos = from, offset = from, carry = null, skipping = false, firstLine = true, tail = '', tailRaw = null;
    const oversized = []; // 너무 긴 줄이 시작하는 위치(같은 줄을 두 번 세지 않도록 위치로 기억)
    const onLine = (line) => {
      const again = firstLine && prevTail && line.trim() === prevTail;
      firstLine = false;
      if (!again) onLineRaw(line);
    };
    const dec = new TextDecoder();
    while (pos < file.size) {
      const part = file.slice(pos, Math.min(file.size, pos + CHUNK));
      let buf = new Uint8Array(part.arrayBuffer ? await part.arrayBuffer() : await new Response(part).arrayBuffer());
      const at = pos;
      pos += buf.length;
      onBytes(buf.length);
      let begin = 0;
      if (skipping) {
        const nl = buf.indexOf(10);
        if (nl === -1) continue;
        skipping = false;
        begin = nl + 1;
        offset = at + begin;
      }
      const last = buf.lastIndexOf(10);
      if (last < begin) {
        carry = joinBytes(carry, buf.subarray(begin));
      } else {
        const text = dec.decode(joinBytes(carry, buf.subarray(begin, last)));
        carry = buf.slice(last + 1);
        offset = at + last + 1;
        for (const line of text.split('\n')) onLine(line);
      }
      if (carry && carry.length > MAX_LINE) { carry = null; skipping = true; oversized.push(offset); }
      buf = null;
      await new Promise((r) => setTimeout(r, 0));
    }
    // 줄바꿈 없이 끝난 줄이 완성된 기록처럼 보이면 읽어 두되, 위치는 그 줄 앞에 둡니다.
    if (carry && carry.length && !skipping) {
      const t = dec.decode(carry).trim();
      let whole = false;
      if (t[0] === '{' && t[t.length - 1] === '}') { try { JSON.parse(t); whole = true; } catch (e) { /* 아직 쓰는 중 */ } }
      if (whole) { onLine(t); tail = t; tailRaw = carry; }
    }
    return { offset, oversized, tail, tailRaw };
  };
  // 연결한 폴더에서 바뀐 파일만, 지난번에 읽은 곳부터 읽습니다.
  const CHECK = 256; // 지난번에 읽은 끝부분을 이만큼 기억해 두었다가, 파일이 통째로 바뀌었는지 봅니다.
  const bytesAt = async (file, from, to) => {
    const part = file.slice(Math.max(0, from), to);
    return new Uint8Array(part.arrayBuffer ? await part.arrayBuffer() : await new Response(part).arrayBuffer());
  };
  const sameBytes = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
  const scanLive = async (L, onProgress, isCurrent) => {
    const found = [];
    for (let i = 0; i < L.roots.length; i++) await walkRoot(L.roots[i], found, `${i}~/`);
    if (!isCurrent()) return null;
    const work = [];
    let failed = 0;
    const logs = UsageParser.pickLogs(found);
    // 전에 읽은 파일이 없어졌으면(지웠거나 이름을 바꿈) 처음부터 다시 셉니다. 이름만 바뀐 파일을 두 번 세지 않기 위해서입니다.
    const present = new Set(logs.map((e) => e.path));
    for (const k of L.files.keys()) if (!present.has(k)) return { rebuild: true };
    for (const e of logs) {
      let file;
      const st = L.files.get(e.path);
      // 한 번도 읽지 못한 파일(예: Windows 경로 길이 제한)은 더한 적이 없으니 건너뛰고 개수만 알립니다.
      // 전에 읽던 파일을 못 읽게 되면 지금까지 읽은 것도 믿지 않고 다시 읽습니다.
      try { file = await e.handle.getFile(); } catch (ex) {
        if (ex && ex.name === 'NotAllowedError') throw ex;
        if (st) failed++; else (L.unread = L.unread || new Set()).add(e.path);
        continue;
      }
      if (L.unread) L.unread.delete(e.path);
      if (st && st.size === file.size && st.mtime === file.lastModified) continue;
      // 파일이 줄었거나, 지난번에 읽은 끝부분이 달라졌으면(지웠다 다시 쓴 경우) 처음부터 다시 셉니다.
      if (st && file.size < st.offset) return { rebuild: true };
      if (st && st.check && !sameBytes(await bytesAt(file, st.offset - st.check.length, st.offset), st.check)) return { rebuild: true };
      if (st && st.head && !sameBytes(await bytesAt(file, 0, st.head.length), st.head)) return { rebuild: true };
      // 줄바꿈 없이 끝나 이미 읽어 둔 마지막 줄이 다른 내용으로 바뀌었어도 처음부터 다시 셉니다.
      if (st && st.tailRaw && !sameBytes(await bytesAt(file, st.offset, st.offset + st.tailRaw.length), st.tailRaw)) return { rebuild: true };
      work.push({ path: e.path, file, from: st ? st.offset : 0, tail: st ? st.tail : '', tailRaw: st ? st.tailRaw : null });
    }
    // 읽지 못한 파일이 있으면 지금까지 읽은 것도 믿지 않고, 다음에 처음부터 다시 읽습니다.
    if (failed) return { broken: true, failed };
    const totalBytes = work.reduce((a, w) => a + (w.file.size - w.from), 0) || 1;
    let done = 0, lastYield = performance.now();
    for (const w of work) {
      if (!isCurrent()) return null;
      try {
        if (UsageParser.isAccountLog(w.path)) {
          L.agg.addAccountLog(await w.file.slice(Math.max(0, w.file.size - ACCOUNT_TAIL)).text());
          done += w.file.size - w.from;
          L.files.set(w.path, { offset: w.file.size, size: w.file.size, mtime: w.file.lastModified });
          continue;
        }
        const r = await readLines(w.file, w.from, (line) => L.agg.addLine(line, w.path), (n) => {
          done += n;
          if (performance.now() - lastYield > 120) { lastYield = performance.now(); onProgress(done / totalBytes, done, totalBytes); }
        }, w.tail);
        L.big = L.big || new Set();
        r.oversized.forEach((o) => L.big.add(`${w.path}@${o}`));
        L.oversized = L.big.size;
        // 끝 줄을 이미 읽었고 그 뒤로 아무것도 안 붙었으면, 다음에도 그 줄은 다시 세지 않도록 기억합니다.
        L.files.set(w.path, {
          offset: r.offset, size: w.file.size, mtime: w.file.lastModified,
          tail: r.tail || (r.offset === w.from ? w.tail : ''),
          tailRaw: r.tailRaw || (r.offset === w.from ? w.tailRaw : null),
          check: await bytesAt(w.file, r.offset - CHECK, r.offset),
          head: await bytesAt(w.file, 0, Math.min(CHECK, r.offset)),
        });
      } catch (ex) {
        L.broken = true; // 권한이 끊긴 경우도 일부만 더해졌을 수 있으므로 다음에 처음부터 다시 읽습니다.
        if (ex && ex.name === 'NotAllowedError') throw ex;
        // 파일을 읽다 만 경우: 일부만 더해졌을 수 있으므로 이번 결과는 버리고 다음에 처음부터 다시 읽습니다.
        return { broken: true, failed: 1 };
      }
    }
    onProgress(1, totalBytes, totalBytes);
    return { changed: work.length > 0, failed: 0, unread: L.unread ? L.unread.size : 0, oversized: L.oversized || 0, skipped: L.agg.skippedLines() };
  };
  // 처음부터 다시 읽으면, 등록 때 받아들인 "읽을 수 없는 줄"도 다시 확인받아야 합니다.
  const resetLive = (L) => { L.agg = UsageParser.createAggregator(); L.files.clear(); L.unread = new Set(); L.broken = false; L.oversized = 0; L.big = new Set(); L.okSkipped = 0; L.okOversized = 0; };
  const scanLiveFully = async (L, onProgress, isCurrent) => {
    if (L.broken) resetLive(L);
    let r = await scanLive(L, onProgress, isCurrent);
    if (r && r.rebuild) {
      resetLive(L);
      r = await scanLive(L, onProgress, isCurrent);
    }
    if (!r) return null;
    if (r.rebuild) return { broken: true, failed: 0 };
    if (r.broken) L.broken = true;
    return r;
  };
  const pickRoot = async () => {
    try {
      return await window.showDirectoryPicker({ mode: 'read' });
    } catch (ex) {
      if (ex && ex.name === 'AbortError') return null;
      throw ex;
    }
  };
  // 같은 폴더를 두 번 연결하지 않습니다.
  const addRoot = async (list, h) => {
    for (const r of list) if (await r.isSameEntry(h)) return false;
    list.push(h);
    return true;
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
      notice('저장된 데이터를 읽을 수 없어 지우지 않고 그대로 두었어요. 브라우저 사이트 데이터를 지우면 다시 등록할 수 있어요.');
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
      lock('화면을 불러오지 못했어요. 다시 열어 주세요.');
    }
  });
  $('btn-forgot').addEventListener('click', async () => {
    if (busy) return;
    const p = getProfile(selectedId);
    if (!p) return;
    const ok = await askConfirm(`비밀번호는 되찾을 수 없어요.\n“${p.name}” 프로필을 지우고 다시 등록할까요? 지운 데이터는 되돌릴 수 없어요.`, '지우고 다시 등록');
    if (!ok || !getProfile(p.id)) return;
    epoch++;
    await removeProfile(p.id);
    selectedId = null;
    notice(`“${p.name}” 프로필을 지웠어요. 기록 폴더로 다시 등록하면 돼요.`);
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
    // 같은 파일을 두 번 고른 것만 하나로 칩니다. 다른 곳의 같은 이름 폴더는 크기·수정 시각이 달라 따로 남습니다.
    const idOf = (e) => `${e.path}|${e.file.size}|${e.file.lastModified}`;
    const seen = new Set(pickedFiles.map(idOf));
    found.forEach((e) => { const k = idOf(e); if (!seen.has(k)) { pickedFiles.push(e); seen.add(k); } });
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
  // Chrome·Edge는 폴더를 "연결"해서 등록한 뒤에도 그대로 실시간으로 이어 읽습니다. 그 밖의 브라우저는 폴더 고르기로 읽습니다.
  const linkForRegister = async (handles) => {
    const my = pickGen;
    $('picked').textContent = '파일을 찾는 중…';
    try {
      const entries = [], roots = [];
      for (const h of handles) {
        const before = entries.length;
        for (const e of await walkRoot(h, [])) {
          try { entries.push({ file: await e.handle.getFile(), path: e.path, handle: e.handle }); } catch (ex) { /* 읽을 수 없는 파일은 건너뜁니다 */ }
        }
        if (logsOf(entries.slice(before)).length) roots.push(h);
      }
      if (my !== pickGen || busy || $('screen-register').hidden) return;
      for (const h of roots) await addRoot(pickedRoots, h);
      addPicked(entries);
    } catch (ex) {
      if (my === pickGen) $('picked').textContent = '폴더를 읽지 못했어요. 다시 골라 주세요.';
    }
  };
  const pickForRegister = async () => {
    if (busy) return;
    if (!canLink) { $('reg-files').click(); return; }
    let h;
    try {
      h = await pickRoot();
    } catch (ex) {
      // 폴더 연결이 막힌 창(앱 안 미리보기 등)에서는 예전 방식으로 고르도록 안내합니다.
      $('picked').textContent = '이 창에서는 폴더 연결이 막혀 있어요. 아래 “다른 방법으로 고르기”를 눌러 주세요.';
      $('btn-pick-legacy').hidden = false;
      return;
    }
    if (h) await linkForRegister([h]);
  };
  const drop = $('drop');
  drop.addEventListener('click', pickForRegister);
  drop.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pickForRegister(); } });
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', async (e) => {
    e.preventDefault();
    drop.classList.remove('over');
    if (busy) return;
    // 끌어 놓은 항목은 이벤트가 끝나면 사라지므로 여기서 바로 모두 받아 둡니다.
    const items = [...e.dataTransfer.items].filter((i) => i.kind === 'file');
    const handleJobs = canLink ? items.map((i) => (i.getAsFileSystemHandle ? i.getAsFileSystemHandle() : null)) : [];
    const entries = items.map((i) => (i.webkitGetAsEntry ? i.webkitGetAsEntry() : null)).filter(Boolean);
    // Chrome·Edge에서 폴더를 끌어 놓으면 "연결"로 받아 실시간으로도 이어 읽습니다.
    if (handleJobs.length && handleJobs.every(Boolean)) {
      try {
        const handles = await Promise.all(handleJobs);
        if (handles.every((h) => h && h.kind === 'directory')) { await linkForRegister(handles); return; }
      } catch (ex) { /* 아래 방식으로 읽습니다 */ }
    }
    // 폴더를 훑는 사이 취소하거나 화면을 떠나면 결과를 버립니다.
    const my = pickGen;
    $('picked').textContent = '파일을 찾는 중…';
    try {
      const found = await filesFromDrop(entries);
      if (my === pickGen && !busy && !$('screen-register').hidden) addPicked(found);
    } catch (ex) {
      if (my === pickGen) $('picked').textContent = '폴더를 읽지 못했어요. 눌러서 골라 주세요.';
    }
  });
  $('btn-pick-legacy').addEventListener('click', () => { if (!busy) $('reg-files').click(); });
  $('reg-files').addEventListener('change', (e) => {
    if (busy) { e.target.value = ''; return; }
    addPicked([...e.target.files].map((f) => entryOf(f)));
    e.target.value = ''; // 고른 파일 목록을 입력칸에 남겨 두지 않습니다.
  });
  $('btn-clear-picked').addEventListener('click', () => { if (!busy) { pickGen++; pickedFiles = []; pickedRoots = []; addPicked([]); } });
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
    // 모두 연결한 폴더에서 고른 것이면, 같은 방식으로 읽어 등록 뒤에도 이어서 읽습니다.
    const linked = pickedRoots.length > 0 && files.every((f) => f.handle) ? newLive(pickedRoots.slice()) : null;
    setBusy(true);
    $('reg-cancel').disabled = false; // 등록 중에도 취소는 할 수 있습니다.
    $('reg-progress').hidden = false;
    try {
      let result;
      if (linked) {
        const r = await scanLiveFully(linked, progress('reg-bar', 'reg-status'), () => stillValid(my));
        if (r && r.broken) throw new Error('기록을 읽는 사이 파일이 바뀌었거나 읽지 못한 파일이 있어요. 잠시 뒤 다시 등록해 주세요.');
        result = r && { data: linked.agg.finish(), failed: r.failed + (r.unread || 0), oversized: r.oversized, skipped: r.skipped };
        if (result) { linked.okSkipped = r.skipped; linked.okOversized = r.oversized; } // 등록할 때 확인한 만큼은 받아들입니다.
      } else {
        result = await parseFiles(files, progress('reg-bar', 'reg-status'), () => stillValid(my));
      }
      if (!stillValid(my) || !result) return;
      if (!result.data) throw new Error('이 폴더의 기록에서 사용량을 찾지 못했어요. 안내한 기록 폴더가 맞는지 확인해 주세요.');
      const warn = partialWarning(result);
      if (warn && !(await askConfirm(`${warn}. 읽은 것만으로 저장할까요?`, '저장'))) { if (stillValid(my)) err.textContent = warn; return; }
      if (!stillValid(my)) return;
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
      if (linked) startLive(linked);
    } catch (ex) {
      if (stillValid(my)) err.textContent = ex && ex.name === 'QuotaExceededError' ? '브라우저 저장 공간이 부족해요.' : (ex.message || '기록을 읽지 못했어요.');
    } finally {
      if (stillValid(my)) { setBusy(false); $('reg-progress').hidden = true; }
    }
  });

  /* ---------- 확인 대화상자 ---------- */
  // window.confirm은 화면을 멈춰 자동 잠금이 못 돌기 때문에 페이지 안 대화상자로 묻습니다. 잠그면 "아니요"로 닫힙니다.
  let confirmDone = null;
  const askConfirm = (message, yes) => new Promise((resolve) => {
    if (confirmDone) confirmDone(false);
    confirmDone = (v) => { confirmDone = null; const d = $('dlg-confirm'); if (d.open) { if (d.close) d.close(); else d.removeAttribute('open'); } resolve(v); };
    $('confirm-text').textContent = message;
    $('confirm-yes').textContent = yes || '계속';
    const d = $('dlg-confirm');
    if (d.showModal) d.showModal(); else d.setAttribute('open', '');
    $('confirm-no').focus();
  });
  $('confirm-yes').addEventListener('click', () => { if (confirmDone) confirmDone(true); });
  $('confirm-no').addEventListener('click', () => { if (confirmDone) confirmDone(false); });
  $('dlg-confirm').addEventListener('cancel', (e) => { e.preventDefault(); if (confirmDone) confirmDone(false); });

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
    renderLive();
    resumeLive(true);
  };
  const lock = (why) => {
    epoch++;          // 진행 중인 작업 결과를 모두 버립니다.
    stopLive();       // 연결한 폴더 권한과 읽어 둔 기록도 버립니다.
    setBusy(false);
    state.profile = null;
    state.rev = 0;
    state.key = null;
    state.data = null;
    state.view = null;
    // 숨긴 화면에도 숫자가 남지 않게 모두 비웁니다.
    ['chart-daily', 'chart-hours', 'models', 'tools', 'mix-bar', 'mix-legend', 't-folders', 't-sessions', 't-days', 'limits', 'who', 'foot-meta'].forEach((id) => { $(id).textContent = ''; });
    document.querySelectorAll('#screen-dash [id^="v-"]').forEach((e) => { e.textContent = '—'; e.removeAttribute('title'); });
    $('btn-more').hidden = true;
    $('btn-more').textContent = '';
    if ($('dlg-password').open) $('dlg-password').close();
    closeAccount();
    if (confirmDone) confirmDone(false);
    $('form-password').reset();
    clearSensitiveInputs();
    notice(why || '');
    openLock();
  };
  $('btn-lock').addEventListener('click', () => lock('잠갔어요.'));

  const text = (id, value) => { $(id).textContent = value; };
  const el = (tag, cls, content) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (content != null) e.textContent = content;
    return e;
  };

  /* ---------- 주간 한도 ---------- */
  const winName = (m) => (m >= 10080 ? '주간' : m >= 1440 ? `${Math.round(m / 1440)}일` : m >= 60 ? `${Math.round(m / 60)}시간` : `${m}분`);
  const when = (ms) => new Date(ms).toLocaleString('ko-KR', { month: 'numeric', day: 'numeric', weekday: 'short', hour: '2-digit', minute: '2-digit', hour12: false });
  const LIMIT_NONE = {
    claude: 'Claude Code 기록에는 한도 정보가 남지 않아요. Claude 앱의 설정 › 사용량에서 볼 수 있어요. Claude 채팅·앱과 같은 한도를 함께 써요.',
    antigravity: 'Antigravity 기록에는 한도 정보가 남지 않아요.',
  };
  const renderLimits = (d) => {
    const ul = $('limits');
    ul.textContent = '';
    for (const t of d.tools) {
      const li = el('li', 'limit');
      const nm = el('p', 'limit-name'); nm.append(el('i', `sw t-${t.tool}`), document.createTextNode(t.name));
      li.append(nm);
      const L = t.limits;
      if (!L) { li.append(el('p', 'limit-none', LIMIT_NONE[t.tool] || '기록에 한도 정보가 없어요.')); ul.append(li); continue; }
      const now = Date.now();
      const wins = L.windows.slice().sort((a, b) => b.minutes - a.minutes);
      for (const w of wins) {
        const used = Math.max(0, Math.min(100, w.used));
        const expired = w.resets && w.resets <= now;
        const row = el('div', 'limit-row');
        const nums = el('p', 'limit-nums');
        nums.append(el('span', 'limit-win', `${winName(w.minutes)} 한도`));
        if (expired) {
          nums.append(el('span', 'limit-left', '100%'), el('span', 'limit-left-l', '남음'));
          nums.append(el('span', 'limit-used reset', `지난 주기 ${used}% 사용 후 초기화`));
        } else {
          nums.append(el('span', 'limit-left', `${Math.round((100 - used) * 10) / 10}%`), el('span', 'limit-left-l', '남음'));
          nums.append(el('span', 'limit-used', `${used}% 사용`));
        }
        const bar = el('div', 'limit-bar');
        bar.setAttribute('role', 'meter');
        bar.setAttribute('aria-valuemin', '0'); bar.setAttribute('aria-valuemax', '100');
        bar.setAttribute('aria-valuenow', String(expired ? 0 : used));
        bar.setAttribute('aria-label', `${t.name} ${winName(w.minutes)} 한도 사용률`);
        const fill = el('span', `limit-fill t-${t.tool}`);
        fill.style.width = `${expired ? 0 : used}%`;
        bar.append(fill);
        row.append(nums, bar);
        if (w.resets) row.append(el('p', 'limit-meta', expired ? `초기화: ${when(w.resets)} (지남)` : `초기화: ${when(w.resets)}`));
        li.append(row);
      }
      li.append(el('p', 'limit-meta', `${when(L.t)} 마지막 기록 기준${L.plan ? ` · 요금제 ${L.plan}` : ''}`));
      ul.append(li);
    }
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

    renderLimits(d);

    text('v-first', dot(d.first)); text('v-first-t', time(d.first));
    text('v-last', dot(d.last)); text('v-last-t', time(d.last));
    text('v-span', String(d.spanDays));
    text('v-active', String(d.activeDays)); text('v-active-of', `/ ${d.spanDays}일`);
    text('v-sessions', int(d.sessions));
    text('v-prompts', int(d.prompts));
    text('v-output', short(T.output));
    text('v-calls', int(T.api_calls)); text('v-sub', d.subagentCalls ? `보조 ${int(d.subagentCalls)}` : '');

    renderTools(d.tools, T);
    renderMix(T);
    renderModels(d.models);
    renderFolders(d.folders);
    fillTable($('t-days'), d.days.filter((x) => x.api_calls > 0 || x.prompts > 0), [
      ['date', dot], ['total', short, 'n'], ['output', short, 'n'], ['cache_read', short, 'n'], ['prompts', int, 'n'], ['sessions', int, 'n'], ['api_calls', int, 'n'],
    ]);
    renderSessions(d.topSessions);
    drawCharts();

    text('foot-meta', `기준 ${new Date(d.generatedAt).toLocaleString('ko-KR')} · 시간대 ${d.timeZone} · 이 브라우저에만 암호화해 저장돼요`);
  };

  const MIX = [
    ['input', '입력', '캐시 없이 새로 보낸 내용'],
    ['output', '출력', 'Claude가 쓴 응답과 생각'],
    ['cache_write', '캐시 저장', '다음에 다시 쓰려고 저장한 입력'],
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
  // 계정은 앞 몇 글자만 저장돼 있습니다. 나머지는 흐리게 가린 자리만 보여 줍니다.
  const accountChip = (x) => {
    if (x.account) {
      const chip = el('span', 'acct');
      chip.setAttribute('aria-label', `계정 ${x.account}로 시작`);
      chip.append(document.createTextNode(x.account), el('span', 'acct-blur', 'xxxxxxx'));
      chip.lastChild.setAttribute('aria-hidden', 'true');
      return chip;
    }
    const b = el('button', 'link acct-add', '계정 넣기');
    b.type = 'button';
    b.addEventListener('click', () => setAccount(x.tool));
    return b;
  };
  // 계정 넣기: 화면을 멈추는 window.prompt 대신 페이지 안 대화상자를 씁니다(잠글 때 함께 닫힘).
  let accountTool = null;
  const setAccount = (tool) => {
    if (busy || !state.key || !state.data) return;
    accountTool = tool;
    $('acct-tool').textContent = toolName(tool);
    $('acct-input').value = '';
    $('acct-err').textContent = '';
    const d = $('dlg-account');
    if (d.showModal) d.showModal(); else d.setAttribute('open', '');
    $('acct-input').focus();
  };
  const closeAccount = () => {
    const d = $('dlg-account');
    $('acct-input').value = '';
    accountTool = null;
    if (d.open) { if (d.close) d.close(); else d.removeAttribute('open'); }
  };
  $('acct-cancel').addEventListener('click', closeAccount);
  $('form-account').addEventListener('submit', async (e) => {
    e.preventDefault();
    const tool = accountTool;
    const shown = UsageParser.maskAccount($('acct-input').value);
    $('acct-input').value = '';
    if (!tool || busy || !state.key || !state.data) return closeAccount();
    if (!shown) { $('acct-err').textContent = '계정 이름을 적어 주세요.'; return; }
    const my = epoch, id = state.profile.id, key = state.key, rev = state.rev;
    const base = UsageParser.normalize(state.data);
    if (!base.tools[tool]) return closeAccount();
    const next = Object.assign({}, base, { tools: Object.assign({}, base.tools, { [tool]: Object.assign({}, base.tools[tool], { account: shown }) }) });
    setBusy(true);
    try {
      const sealed = await encrypt(key, id, next);
      if (!stillValid(my)) return;
      const p = await updateSealed(id, rev, sealed, () => stillValid(my));
      if (!stillValid(my)) return;
      state.profile = p; state.rev = p.rev; state.data = next; state.view = UsageParser.combine(next);
      closeAccount();
      render();
    } catch (ex) {
      if (!stillValid(my) || ex instanceof CancelledError) return;
      if (ex instanceof StaleError && ownChange(id)) $('acct-err').textContent = '실시간 반영과 겹쳐 저장하지 않았어요. 한 번 더 해 주세요.';
      else if (ex instanceof StaleError) lock('다른 탭에서 이 프로필이 바뀌어 잠갔어요. 다시 열어 주세요.');
      else $('acct-err').textContent = '계정을 저장하지 못했어요.';
    } finally {
      if (stillValid(my)) setBusy(false);
    }
  });
  const renderTools = (tools, T) => {
    const ul = $('tools');
    ul.textContent = '';
    const total = T.total || 1;
    for (const x of tools) {
      const li = el('li');
      li.dataset.tool = x.tool;
      const track = el('span', 'model-track');
      const fill = el('i', `t-${x.tool}`);
      fill.style.width = `${(x.total / total) * 100}%`;
      track.appendChild(fill);
      const name = el('span', 'model-name tool-name');
      name.append(el('i', `sw t-${x.tool}`), document.createTextNode(x.name));
      name.append(accountChip(x));
      li.append(
        name,
        el('span', 'model-share', pct(x.total / total)),
        track,
        meta([`${dot(x.first)} – ${dot(x.last)}`, `세션 ${int(x.sessions)}`, `메시지 ${int(x.prompts)}`, `출력 ${short(x.output)}`, `총 ${short(x.total)}`]),
      );
      // 어디서 썼는지(앱·CLI·IDE…)별 비중
      if (x.surfaces.length) {
        const via = meta(x.surfaces.map((v) => `${UsageParser.VIA_NAME[v.via] || v.via} ${pct(x.total ? v.total / x.total : 0)}`));
        via.classList.add('via');
        via.title = x.surfaces.map((v) => `${UsageParser.VIA_NAME[v.via] || v.via}: 세션 ${int(v.sessions)} · 호출 ${int(v.api_calls)} · 출력 ${short(v.output)}`).join('\n');
        li.append(via);
      }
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

  // o.stack: [{ key, name }] 이면 막대를 도구별로 나눠 쌓습니다. 각 행의 r.parts[key]가 그 도구의 값입니다.
  const barChart = (box, rows, o) => {
    box.textContent = '';
    const stack = o.stack && o.stack.length > 1 ? o.stack : null;
    if (stack) {
      const lg = el('ul', 'chart-legend');
      stack.forEach((sx) => { const li = el('li'); li.append(el('i', `sw t-${sx.key}`), document.createTextNode(sx.name)); lg.append(li); });
      box.append(lg);
    }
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
    const bw = Math.min(48, Math.max(1, step * (n > 40 ? 0.78 : 0.6))); // 날짜가 적어도 막대가 너무 넓어지지 않게
    const every = Math.max(1, Math.ceil(n / Math.max(1, Math.floor((W - ml) / o.minTick))));
    const peakIndex = values.indexOf(Math.max(...values));
    const gb = svgEl('g', {}, svg);
    // 위쪽 끝만 둥글게, 바닥은 기준선에 붙입니다.
    const barPath = (x0, yTop, h, round) => {
      if (h <= 0) return '';
      const rad = round ? Math.min(4, bw / 2, h) : 0;
      return `M${x0},${yTop + h}V${yTop + rad}Q${x0},${yTop} ${x0 + rad},${yTop}H${x0 + bw - rad}Q${x0 + bw},${yTop} ${x0 + bw},${yTop + rad}V${yTop + h}Z`;
    };
    const bars = rows.map((r, i) => {
      const v = values[i];
      const x0 = ml + i * step + (step - bw) / 2;
      if (!stack) {
        const h = Math.max(0, plotH * (v / top));
        return svgEl('path', { d: barPath(x0, y(v), h, true), class: i === peakIndex && v > 0 ? 'bar hi' : 'bar' }, gb);
      }
      // 도구별 조각을 아래부터 쌓고, 조각 사이에 2px 틈을 둡니다.
      const g = svgEl('g', { class: 'bar-stack' }, gb);
      const parts = stack.map((sx) => ({ key: sx.key, v: +(r.parts && r.parts[sx.key]) || 0 })).filter((x) => x.v > 0);
      let acc = 0;
      parts.forEach((pt, j) => {
        const yBottom = y(acc), yTop = y(acc + pt.v);
        const gap = j > 0 && yBottom - yTop > 3 ? 2 : 0;
        const h = Math.max(1, yBottom - yTop - gap); // 값이 있으면 아주 작아도 1px은 보이게
        if (h > 0) svgEl('path', { d: barPath(x0, yTop, h, j === parts.length - 1), class: `bar t-${pt.key}` }, g);
        acc += pt.v;
      });
      return g;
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
      const lines = o.tip(r);
      if (stack) {
        stack.forEach((sx) => {
          const v = +(r.parts && r.parts[sx.key]) || 0;
          const line = el('div', 'tip-r');
          const nm = el('span'); nm.append(el('i', `sw t-${sx.key}`), document.createTextNode(sx.name));
          line.append(nm, el('b', null, o.yfmt(v)));
          tip.appendChild(line);
        });
      }
      for (const [k, v] of lines) {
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
    api_calls: { label: 'AI 호출', fmt: int },
  };
  const drawCharts = () => {
    const d = state.view;
    if (!d) return;
    const metric = METRICS[state.metric];
    // 도구별로 나눠 쌓을 값: 저장된 도구별 날짜·시간대 기록에서 가져옵니다.
    const n = UsageParser.normalize(state.data) || { tools: {} };
    const stack = d.tools.map((t) => ({ key: t.tool, name: t.name }));
    const perDay = {}, perHour = {};
    for (const t of d.tools) {
      const src = n.tools[t.tool] || {};
      perDay[t.tool] = new Map((src.days || []).map((x) => [x.date, x]));
      perHour[t.tool] = Array.isArray(src.hours) ? src.hours : [];
    }
    const days = d.days.map((r) => Object.assign({}, r, { parts: Object.fromEntries(d.tools.map((t) => [t.tool, +((perDay[t.tool].get(r.date) || {})[state.metric]) || 0])) }));
    barChart($('chart-daily'), days, {
      x: 'date', y: state.metric, minTick: 46, stack,
      label: `날짜별 ${metric.label} 막대 차트`,
      xfmt: (v) => md(v),
      yfmt: metric.fmt,
      title: (r) => `${dot(r.date)} (${korDay(r.date)})`,
      tip: (r) => [
        ['총 토큰', short(r.total)], ['출력', short(r.output)], ['캐시 읽기', short(r.cache_read)],
        ['메시지', `${int(r.prompts)}개`], ['세션', `${int(r.sessions)}개`], ['호출', `${int(r.api_calls)}회`],
      ],
    });
    const hours = d.hours.map((v, h) => ({ hour: h, output: v, parts: Object.fromEntries(d.tools.map((t) => [t.tool, +perHour[t.tool][h] || 0])) }));
    barChart($('chart-hours'), hours, {
      x: 'hour', y: 'output', minTick: 20, every: false, height: 220, stack,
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

  // 실시간 갱신이 이 탭에서 먼저 저장한 경우인지 봅니다. 그때는 잠그지 않고 다시 해 달라고만 합니다.
  const ownChange = (id) => {
    const p = getProfile(id);
    return !!(p && state.profile && p.id === state.profile.id && (p.rev || 0) === state.rev && p.iv === state.profile.iv);
  };

  /* ---------- 실시간 반영 ---------- */
  const hhmm = (ms) => new Date(ms).toLocaleTimeString('ko-KR', { hour: '2-digit', minute: '2-digit' });
  const renderLive = () => {
    const btn = $('btn-live'), box = $('live');
    btn.hidden = !canLink || !state.key;
    btn.textContent = live ? '폴더 더 연결' : pendingRoots ? '실시간 다시 켜기' : '실시간 연결';
    btn.classList.toggle('attn', !live && !!pendingRoots);
    box.hidden = !live;
    if (!live) { $('live-text').textContent = ''; return; }
    const names = live.roots.map((r) => r.name).join(', ');
    $('live-text').textContent = live.error
      || (live.progress ? live.progress
        : `실시간 · ${names} · ${live.at ? `${hhmm(live.at)} 확인` : '확인 중'} · ${live.observer ? '기록이 바뀌면 바로 더해요' : '1분마다 새 기록을 더해요'}`
          + (live.unread && live.unread.size ? ` · 읽을 수 없는 파일 ${live.unread.size}개는 제외해요(경로가 너무 긴 파일일 수 있어요)` : ''));
    box.classList.toggle('paused', !!live.error);
  };
  // 파일이 바뀌었다는 알림(FileSystemObserver)을 받으면 곧바로 읽습니다. 알림을 못 받는 경우를 위해 1분마다도 확인합니다.
  const SOON_MS = 1500;
  const isLogName = (n) => /\.jsonl$/i.test(n) || /^cli\.log$/i.test(n);
  const soon = (L) => {
    if (live !== L) return;
    if (L.running) { L.again = true; return; }
    if (L.soon) return; // 이미 곧 읽기로 했으면 알림을 모아 한 번에 읽습니다.
    L.soon = true;
    clearTimeout(L.timer);
    L.timer = setTimeout(() => { L.soon = false; liveTick(); }, SOON_MS);
  };
  const watch = (L) => {
    if (typeof window.FileSystemObserver !== 'function') return;
    if (!L.observer) {
      try {
        L.observer = new FileSystemObserver((records) => {
          if (records.some((r) => r.type === 'errored')) L.rewatch = true; // 알림이 끊겼으면 다음 차례에 다시 등록
          if (records.some((r) => r.type === 'errored' || r.type === 'unknown'
            || isLogName((r.relativePathComponents || []).slice(-1)[0] || ''))) soon(L);
        });
      } catch (ex) { L.observer = null; return; }
      L.watched = new Set();
    }
    for (const root of L.roots) {
      if (L.watched.has(root)) continue;
      L.watched.add(root);
      L.observer.observe(root, { recursive: true }).catch(() => { L.watched.delete(root); });
    }
  };
  const unwatch = (L) => { if (L && L.observer) { try { L.observer.disconnect(); } catch (ex) { /* 무시 */ } L.observer = null; } };
  const schedule = () => {
    if (!live) return;
    clearTimeout(live.timer);
    live.soon = false;
    if (live.rewatch) { live.rewatch = false; unwatch(live); }
    watch(live);
    if (live.again) { live.again = false; live.timer = setTimeout(liveTick, SOON_MS); return; }
    live.timer = setTimeout(liveTick, LIVE_MS);
  };
  function stopLive() {
    if (live) { clearTimeout(live.timer); unwatch(live); }
    live = null;
    pendingRoots = null;
    renderLive();
  }
  function startLive(L) {
    stopLive();
    live = L;
    if (state.profile) saveRoots(state.profile.id, L.roots);
    L.at = Date.now();
    L.seenRoots = L.roots.length;
    renderLive();
    schedule();
  }
  // 기억해 둔 폴더로 실시간 연결을 다시 켭니다. 브라우저가 다시 허락을 물어야 하면(방문할 때마다 허용을 고르지 않은 경우)
  // 버튼을 눌러 허락하도록 "실시간 다시 켜기"를 보여 줍니다.
  async function resumeLive(ask) {
    if (!canLink || !state.profile || live) return;
    const my = epoch, id = state.profile.id;
    const same = () => stillValid(my) && !!state.key && !!state.profile && state.profile.id === id && !live;
    const roots = pendingRoots || await loadRoots(id);
    if (!same() || !Array.isArray(roots) || !roots.length) return;
    let ok = true, denied = false;
    for (const h of roots) {
      let perm = 'denied';
      try { perm = await h.queryPermission({ mode: 'read' }); } catch (ex) { /* 지원하지 않으면 아래에서 다시 묻기 */ }
      if (perm === 'prompt' && ask) { try { perm = await h.requestPermission({ mode: 'read' }); } catch (ex) { perm = 'prompt'; } }
      if (perm !== 'granted') { ok = false; if (perm === 'denied') { denied = true; break; } }
    }
    if (!same()) return;
    if (!ok && denied) {
      // 브라우저가 권한을 아예 거부했으면 기억한 폴더를 잊고, 실시간 연결로 다시 고르게 합니다.
      pendingRoots = null;
      forgetRoots(id);
      renderLive();
      notice('폴더를 읽을 권한이 없어 기억해 둔 연결을 지웠어요. 실시간 연결로 폴더를 다시 골라 주세요.');
      return;
    }
    if (!ok) {
      pendingRoots = roots;
      renderLive();
      return;
    }
    pendingRoots = null;
    live = newLive(roots);
    notice('');
    renderLive();
    liveTick();
  }
  const sameData = (a, b) => JSON.stringify(Object.assign({}, a, { generatedAt: 0 })) === JSON.stringify(Object.assign({}, b, { generatedAt: 0 }));
  async function liveTick() {
    const L = live;
    if (!L || L.running) return;
    // 다른 작업 중이거나 잠겨 있으면 다음 차례로 미룹니다.
    if (busy || !state.key || !state.profile) { schedule(); return; }
    const my = epoch, id = state.profile.id, key = state.key, rev = state.rev;
    const current = () => stillValid(my) && live === L;
    L.running = true;
    try {
      const first = L.files.size === 0 || L.roots.length !== L.seenRoots;
      const r = await scanLiveFully(L, (ratio) => {
        if (first) { L.progress = `새로 연결한 폴더를 읽는 중 ${Math.round(ratio * 100)}%`; renderLive(); }
      }, current);
      L.progress = '';
      if (!current() || !r) return;
      if (r.broken) { L.error = '읽지 못한 파일이 있어 이번에는 반영하지 않았어요. 1분 뒤 처음부터 다시 읽어요.'; return; }
      L.seenRoots = L.roots.length;
      L.at = Date.now();
      if (r.oversized > (L.okOversized || 0) || r.skipped > (L.okSkipped || 0)) {
        // 읽지 못한 줄이 생기면 숫자가 빠질 수 있으므로 스스로 저장하지 않습니다.
        L.error = '읽을 수 없는 기록이 있어 자동 반영을 멈췄어요. “다시 읽기”로 확인해 주세요.';
        return;
      }
      if (r.changed) L.dirty = true;
      // 바뀐 것을 저장하기 전까지는 dirty로 남겨, 다음 차례에 다시 저장해 봅니다.
      if (!L.dirty) { L.error = ''; return; }
      if (busy) return;
      const fresh = L.agg.finish();
      if (!fresh) { L.dirty = false; return; }
      const plan = UsageParser.mergePlan(state.data, fresh);
      if (plan.shrunk.length || plan.dropped.length) {
        // 기록이 줄어드는 경우는 스스로 바꾸지 않고, 직접 "기록 갱신"으로 확인하게 합니다.
        L.error = '연결한 폴더의 기록이 저장된 것보다 적어 자동 반영을 멈췄어요. “다시 읽기”로 확인해 주세요.';
        return;
      }
      if (sameData(state.data, plan.merged)) { L.dirty = false; L.error = ''; return; }
      const sealed = await encrypt(key, id, plan.merged);
      if (!current() || busy) return;
      const p = await updateSealed(id, rev, sealed, () => current() && !busy);
      if (!current()) return;
      L.dirty = false;
      L.error = '';
      state.profile = p;
      state.rev = p.rev;
      state.data = plan.merged;
      state.view = UsageParser.combine(plan.merged);
      render();
    } catch (ex) {
      if (!current() || ex instanceof CancelledError) return;
      if (ex instanceof StaleError) {
        if (!ownChange(id)) lock('다른 탭에서 이 프로필이 바뀌어 잠갔어요. 다시 열어 주세요.');
      } else if (ex && (ex.name === 'NotAllowedError' || ex.name === 'NotFoundError')) {
        L.error = '폴더 연결이 끊겼어요. “실시간 연결”로 다시 연결해 주세요.';
      } else {
        L.error = '새 기록을 저장하지 못했어요. 1분 뒤에 다시 시도해요.';
      }
    } finally {
      L.running = false;
      L.progress = '';
      if (live === L) { renderLive(); schedule(); }
    }
  }
  $('btn-live').addEventListener('click', async () => {
    if (!state.key || busy || !state.profile) return;
    if (pendingRoots && !live) { await resumeLive(true); return; }
    // 폴더를 고르는 사이 잠그거나 다른 프로필을 열었으면 연결하지 않습니다.
    const my = epoch, id = state.profile.id;
    const same = () => stillValid(my) && !!state.key && !!state.profile && state.profile.id === id;
    let h;
    try { h = await pickRoot(); } catch (ex) { if (same()) notice('이 창에서는 폴더를 연결할 수 없어요. 같은 주소를 Chrome이나 Edge에서 열어 주세요.'); return; }
    if (!h || !same()) return;
    const L = live || newLive();
    if (!(await addRoot(L.roots, h))) { notice('이미 연결한 폴더예요.'); return; }
    if (!same()) return;
    if (live !== L) { stopLive(); live = L; }
    saveRoots(id, L.roots);
    notice('');
    renderLive();
    clearTimeout(L.timer);
    liveTick();
  });
  $('btn-live-off').addEventListener('click', () => {
    if (!live) return;
    stopLive();
    if (state.profile) forgetRoots(state.profile.id);
    notice('실시간 연결을 껐어요. 다음에 열 때도 켜지지 않아요. 저장된 내용은 그대로예요.');
  });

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
      if (!result.data) { notice('이 폴더의 기록에서 사용량을 찾지 못했어요. 저장된 내용은 그대로예요.'); return; }
      const warn = partialWarning(result);
      if (warn && !(await askConfirm(`${warn}. 읽은 것만으로 지금 저장된 내용을 바꿀까요?`, '바꾸기'))) { if (stillValid(my)) notice(`${warn}. 저장된 내용은 그대로예요.`); return; }
      if (!stillValid(my)) return;
      // 이번에 읽은 도구만 바꾸고 나머지 도구는 그대로 둡니다.
      const plan = UsageParser.mergePlan(state.data, result.data);
      const asks = [];
      plan.shrunk.forEach((x) => asks.push(`${toolName(x.tool)} 호출 수가 ${int(x.before)}회에서 ${int(x.after)}회로 줄어들어요. 고른 폴더가 전체 기록 폴더가 맞는지 확인해 주세요.`));
      if (plan.dropped.length) asks.push(`이 컴퓨터의 시간대(${result.data.timeZone})가 저장할 때와 달라, ${plan.dropped.map(toolName).join(', ')} 기록은 빼고 저장해요. 그 도구 폴더도 다시 골라 주세요.`);
      if (asks.length && !(await askConfirm(`${asks.join('\n')}\n\n이대로 바꿀까요?`, '바꾸기'))) { if (stillValid(my)) notice('저장된 내용은 그대로예요.'); return; }
      if (!stillValid(my)) return;
      const merged = plan.merged;
      const replaced = Object.keys(result.data.tools).map(toolName).join(', ');
      const sealed = await encrypt(key, id, merged);
      if (!stillValid(my)) return;
      const p = await updateSealed(id, rev, sealed, () => stillValid(my));
      if (!stillValid(my)) return;
      state.profile = p;
      state.rev = p.rev;
      state.data = merged;
      state.view = UsageParser.combine(merged);
      render();
      // 직접 고른 폴더로 바꿨으니, 예전 연결로 덮어쓰지 않도록 실시간 연결을 끕니다.
      const wasLive = !!live;
      stopLive();
      notice(`${replaced} 기록을 새로 읽어 다시 잠가 두었어요.${wasLive ? ' 실시간 연결은 껐으니 필요하면 다시 연결해 주세요.' : ''}`);
    } catch (ex) {
      if (!stillValid(my)) return;
      if (ex instanceof CancelledError) return;
      if (ex instanceof StaleError && ownChange(id)) notice('실시간 반영과 겹쳐 저장하지 않았어요. 한 번 더 해 주세요.');
      else if (ex instanceof StaleError) lock('다른 탭에서 이 프로필이 바뀌어 잠갔어요. 다시 열어 주세요.');
      else notice('기록을 다시 읽지 못했어요. 저장된 내용은 그대로예요.');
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
    if (!p || (p.rev || 0) !== rev || p.iv !== state.profile.iv) return lock('다른 탭에서 이 프로필이 바뀌어 잠갔어요. 다시 열어 주세요.');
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
      const saved = await updateSealed(id, rev, Object.assign(fields, { fails: 0, lockUntil: 0 }), () => stillValid(my));
      if (!stillValid(my)) return;
      state.profile = saved;
      state.rev = saved.rev;
      state.key = key;
      closeDialog();
      notice('비밀번호를 바꿨어요.');
    } catch (ex) {
      if (!stillValid(my)) return;
      if (ex instanceof CancelledError) return;
      if (ex instanceof StaleError && ownChange(id)) err.textContent = '실시간 반영과 겹쳐 바꾸지 못했어요. 한 번 더 해 주세요.';
      else if (ex instanceof StaleError) lock('다른 탭에서 이 프로필이 바뀌어 잠갔어요. 다시 열어 주세요.');
      else err.textContent = '비밀번호를 바꾸지 못했어요.';
    } finally {
      if (stillValid(my)) setBusy(false);
    }
  });
  $('btn-delete').addEventListener('click', async () => {
    if (busy || !state.profile) return;
    const name = state.profile.name;
    const my = epoch, id = state.profile.id;
    if (!(await askConfirm(`“${name}” 프로필과 저장된 사용량을 지울까요? 되돌릴 수 없어요.`, '지우기'))) return;
    if (!stillValid(my) || !state.profile || state.profile.id !== id) return;
    await removeProfile(state.profile.id);
    closeDialog();
    lock(`“${name}” 프로필을 지웠어요.`);
  });

  /* ---------- 다른 탭에서 바뀐 경우 ---------- */
  window.addEventListener('storage', (e) => {
    if (e.key !== STORE_KEY && e.key !== null) return;
    if (state.profile) {
      const p = getProfile(state.profile.id);
      if (!p || (p.rev || 0) !== state.rev || p.iv !== state.profile.iv) lock('다른 탭에서 이 프로필이 바뀌어 잠갔어요. 다시 열어 주세요.');
    } else if (!$('screen-lock').hidden && !busy) {
      openLock();
    }
  });

  /* ---------- 자동 잠금 ---------- */
  // 마지막 사용 시각을 새로 적기 전에, 이미 시간이 지났는지 먼저 봅니다.
  const checkIdle = () => {
    if (state.data && Date.now() - state.lastActive > AUTO_LOCK_MS) {
      lock('10분 동안 쓰지 않아 자동으로 잠겼어요.');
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
    document.body.textContent = '이 페이지는 다른 페이지 안에서 열 수 없어요.';
    return;
  }
  // 다른 페이지가 window.open으로 연 창이면, 그 페이지가 이 창의 코드를 바꿔 끼울 수 있어 동작하지 않습니다.
  if (window.opener) {
    document.body.textContent = '다른 페이지에서 연 창에서는 작동하지 않아요. 주소를 직접 입력해 새 탭에서 열어 주세요.';
    return;
  }
  const missing = [];
  if (!window.isSecureContext || !window.crypto || !crypto.subtle || !crypto.getRandomValues) missing.push('암호화');
  if (!window.TextEncoder || !window.TextDecoder) missing.push('글자 변환');
  if (!navigator.locks || !navigator.locks.request) missing.push('탭 잠금');
  try { localStorage.getItem(STORE_KEY); } catch (e) { missing.push('브라우저 저장소'); }
  if (missing.length) {
    show('screen-lock');
    $('profile-list').textContent = '';
    $('btn-new').hidden = true;
    notice(`이 브라우저에서는 ${missing.join(', ')} 기능을 쓸 수 없어요. https 주소에서 최신 Chrome·Edge·Safari·Firefox로 열어 주세요.`);
    return;
  }
  if (!('webkitdirectory' in document.createElement('input'))) {
    $('drop-help').textContent = '이 브라우저는 폴더 고르기를 지원하지 않아요. 폴더를 끌어 놓거나 컴퓨터의 Chrome·Edge·Safari·Firefox를 써 주세요.';
  }
  openLock();
})();
