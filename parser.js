/*
 * AI 코딩 도구의 대화 기록(.jsonl)을 읽어 사용량을 집계합니다.
 *   Claude Code  ~/.claude/projects/**.jsonl
 *   Codex        ~/.codex/sessions/**\/rollout-*.jsonl
 *   Antigravity  ~/.gemini/antigravity-cli/brain/<대화>/.system_generated/logs/transcript_full.jsonl
 * 브라우저(window.UsageParser)와 Node(require) 양쪽에서 씁니다.
 * 기록 원문은 저장하지 않고, 숫자만 남깁니다.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.UsageParser = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const TOOLS = [
    ['claude', 'Claude Code'],
    ['codex', 'Codex'],
    ['antigravity', 'Antigravity'],
  ];
  const TOOL_NAME = Object.fromEntries(TOOLS);
  const TOP_SESSIONS = 50;
  // 어디서 썼는지: 같은 도구라도 터미널(CLI), 데스크톱 앱, 편집기(IDE)에서 쓸 수 있습니다.
  const VIA = [['app', '앱'], ['cli', '터미널'], ['ide', '편집기'], ['exec', '자동 실행'], ['sdk', 'SDK'], ['other', '기타']];
  const VIA_NAME = Object.fromEntries(VIA);
  const viaClaude = (ep) => {
    const e = str(ep).toLowerCase();
    if (!e) return 'other';
    if (e === 'cli') return 'cli';
    if (e.includes('desktop')) return 'app';
    if (/vscode|jetbrains|cursor|ide/.test(e)) return 'ide';
    if (e.startsWith('sdk')) return 'sdk';
    return 'other';
  };
  const viaCodex = (originator, source) => {
    const o = str(originator).toLowerCase(), src = typeof source === 'string' ? source.toLowerCase() : '';
    if (o.includes('desktop')) return 'app';
    if (/vscode|jetbrains|ide/.test(o) || src === 'vscode') return 'ide';
    if (o.includes('exec') || src === 'exec') return 'exec';
    if (o.includes('cli') || src === 'cli') return 'cli';
    return 'other';
  };
  const viaAntigravity = (path) => (/(?:^|\/)antigravity-cli\//i.test(path) ? 'cli'
    : /(?:^|\/)antigravity\//i.test(path) ? 'app' : 'other');

  // 계정 이름은 앞 몇 글자만 남기고 나머지는 버립니다. 버린 글자 수도 남기지 않습니다.
  const maskAccount = (v) => {
    const local = str(v).trim().split('@')[0].replace(/[^\p{L}\p{N}._-]/gu, '');
    if (!local) return '';
    return local.slice(0, Math.min(5, Math.max(1, Math.ceil(local.length / 2))));
  };
  // Antigravity CLI 로그에는 로그인한 계정이 적혀 있습니다. 가장 마지막 것을 씁니다.
  const ACCOUNT_RE = /(?:authenticated successfully as|applyAuthResult: email=)\s*([^\s,]+@[^\s,]+)/g;
  const isAccountLog = (p) => /(?:^|\/)antigravity[^/]*\/cli\.log$/i.test(p);

  // 사람이 직접 보낸 메시지가 아닌 것: 명령 출력·시스템 알림처럼 태그로 시작하는 글, 안내 문구
  const CLAUDE_GENERATED = [/^<[a-z][\w-]*[\s>]/i, /^Caveat:/, /^\[Request interrupted/];
  const CODEX_GENERATED = [/^# AGENTS\.md instructions/, /^<(environment_context|turn_aborted|user_instructions|permissions|user_shell_command)\b/];

  const pad = (n) => String(n).padStart(2, '0');
  const dayKey = (ms) => {
    const d = new Date(ms);
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  };
  const stamp = (ms) => {
    const d = new Date(ms);
    return `${dayKey(ms)} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  };
  const isScratch = (cwd) => cwd.includes('scratch-workspaces');
  const normDir = (cwd) => (cwd || '').replace(/[\\/]+$/, '');
  const segments = (cwd) => normDir(cwd).split(/[\\/]+/).filter(Boolean);
  const folderKey = (cwd) => (!cwd ? '?' : isScratch(cwd) ? 'scratch' : normDir(cwd));
  // 겹치는 폴더 이름은 상위 폴더까지 붙여 구분합니다.
  const folderLabels = (keys) => {
    const labels = new Map();
    const base = (k, depth) => {
      if (k === '?') return '(폴더 정보 없음)';
      if (k === 'scratch') return '폴더 없는 세션';
      const s = segments(k);
      return s.slice(Math.max(0, s.length - depth)).join('/') || k;
    };
    for (let depth = 1; depth <= 6; depth++) {
      const pending = keys.filter((k) => !labels.has(k));
      const counts = new Map();
      pending.forEach((k) => counts.set(base(k, depth), (counts.get(base(k, depth)) || 0) + 1));
      pending.forEach((k) => { const b = base(k, depth); if (counts.get(b) === 1 || depth === 6) labels.set(k, b); });
    }
    return labels;
  };
  const folderLabel = (cwd) => folderLabels([folderKey(cwd)]).get(folderKey(cwd));

  // 숫자가 아닌 값, 음수, 무한대는 0으로 봅니다.
  const tok = (v) => (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : 0);
  const zero = () => ({ in: 0, out: 0, cw: 0, cr: 0, calls: 0 });
  const add = (a, r) => {
    a.in += r.in; a.out += r.out; a.cw += r.cw; a.cr += r.cr; a.calls += (r.calls == null ? 1 : r.calls);
  };
  const sum = (x) => x.in + x.out + x.cw + x.cr;
  const tokens = (x) => ({
    input: x.in, output: x.out, cache_write: x.cw, cache_read: x.cr, total: sum(x), api_calls: x.calls,
  });
  const fromTokens = (t) => ({ in: t.input, out: t.output, cw: t.cache_write, cr: t.cache_read, calls: t.api_calls });
  const isObj = (x) => x && typeof x === 'object' && !Array.isArray(x);
  const str = (x) => (typeof x === 'string' ? x : '');
  const fin = (x) => (typeof x === 'number' && Number.isFinite(x) ? x : null);
  // Codex 기록에 함께 남는 사용 한도(rate_limits). 창 길이(분)·쓴 비율(%)·초기화 시각만 꺼냅니다.
  const limitsOf = (rl, t) => {
    if (!isObj(rl)) return null;
    const windows = [rl.primary, rl.secondary].filter(isObj).map((w) => ({
      minutes: fin(w.window_minutes), used: fin(w.used_percent), resets: fin(w.resets_at) != null ? w.resets_at * 1000 : null,
    })).filter((w) => w.minutes != null && w.used != null && w.used >= 0 && w.used <= 1000);
    return windows.length ? { t, plan: str(rl.plan_type).slice(0, 40), windows } : null;
  };
  // 저장된 한도 값을 검사합니다(화면에 그대로 쓰므로 숫자만 남김).
  const cleanLimits = (l) => {
    if (!isObj(l) || !Array.isArray(l.windows) || fin(l.t) == null) return null;
    const windows = l.windows.filter(isObj).map((w) => ({ minutes: fin(w.minutes), used: fin(w.used), resets: fin(w.resets) }))
      .filter((w) => w.minutes != null && w.used != null).slice(0, 4);
    return windows.length ? { t: l.t, plan: str(l.plan).slice(0, 40), windows } : null;
  };
  const textOf = (content, type) => (typeof content === 'string' ? content
    : Array.isArray(content) ? content.filter((x) => isObj(x) && (!type || type.includes(x.type))).map((x) => str(x.text)).join('\n')
      : '').trim();

  // 도구 하나의 기록 모음
  const bucket = () => ({ msgs: new Map(), prompts: new Map(), sessions: new Map(), fallback: new Map(), records: 0, account: '', limits: null });
  const TZ = () => Intl.DateTimeFormat().resolvedOptions().timeZone;

  function createAggregator() {
    const B = { claude: bucket(), codex: bucket(), antigravity: bucket() };
    const files = new Map(); // 파일 경로 -> Codex 세션 정보
    let skipped = 0;         // 기록처럼 보이지만 읽을 수 없었던 줄

    const touchSession = (b, sid, t, cwd, extra) => {
      const s = b.sessions.get(sid);
      if (!s) b.sessions.set(sid, Object.assign({ first: t, last: t, cwd: cwd || '' }, extra));
      else {
        if (t < s.first) s.first = t;
        if (t > s.last) s.last = t;
        if (cwd && !s.cwd) s.cwd = cwd;
        if (extra) Object.assign(s, extra);
      }
    };
    // 같은 응답이 여러 줄에 나뉘어 저장되면 출력이 가장 큰 것 하나만 남깁니다.
    const putMsg = (b, key, rec) => {
      const old = b.msgs.get(key);
      if (!old || rec.out >= old.out) b.msgs.set(key, rec);
    };

    function claude(r) {
      const b = B.claude;
      const sid = str(r.sessionId);
      const t = Date.parse(str(r.timestamp));
      if (!sid || Number.isNaN(t)) return;
      b.records++;
      touchSession(b, sid, t, str(r.cwd));
      const m = isObj(r.message) ? r.message : {};
      if (r.type === 'user' && !r.isSidechain && !r.isMeta) {
        const list = Array.isArray(m.content) ? m.content : null;
        const toolResult = list ? list.some((x) => isObj(x) && x.type === 'tool_result') : false;
        const text = textOf(m.content, ['text']);
        if (!toolResult && text && !CLAUDE_GENERATED.some((re) => re.test(text))) {
          b.prompts.set(str(r.uuid) || `line:${b.records}`, { t, sid });
        }
      }
      if (r.type === 'assistant' && isObj(m.usage)) {
        const model = str(m.model) || '?';
        if (model === '<synthetic>') return;
        const u = m.usage;
        const key = m.id ? `${m.id}|${str(r.requestId)}` : `uuid:${str(r.uuid) || b.records}`;
        putMsg(b, key, {
          t, sid, model, side: !!r.isSidechain, via: viaClaude(r.entrypoint),
          in: tok(u.input_tokens), out: tok(u.output_tokens),
          cw: tok(u.cache_creation_input_tokens), cr: tok(u.cache_read_input_tokens),
        });
      }
    }

    // Codex는 입력 토큰 안에 캐시 읽기가 들어 있으므로 빼서 셉니다.
    const codexRec = (u, base) => {
      const input = tok(u.input_tokens), cached = Math.min(tok(u.cached_input_tokens), input);
      return Object.assign(base, { in: input - cached, out: tok(u.output_tokens), cw: tok(u.cache_write_input_tokens), cr: cached });
    };
    function codex(r, path) {
      const b = B.codex;
      const p = r.payload;
      const t = Date.parse(str(r.timestamp));
      if (Number.isNaN(t)) return;
      const f = files.get(path) || {};
      if (r.type === 'session_meta') {
        const sid = str(p.id) || str(p.session_id) || path;
        const side = !!p.thread_source && p.thread_source !== 'user';
        f.sid = sid;
        files.set(path, f);
        b.records++;
        touchSession(b, sid, t, str(p.cwd), { side, via: viaCodex(p.originator, p.source) });
        return;
      }
      const sid = str(p.session_id) || f.sid || path;
      if (r.type === 'turn_context') {
        if (str(p.model)) f.model = p.model;
        files.set(path, f);
        touchSession(b, sid, t, str(p.cwd));
        return;
      }
      b.records++;
      touchSession(b, sid, t, '');
      if (r.type === 'event_msg' && p.type === 'token_count' && isObj(p.rate_limits)) {
        const l = limitsOf(p.rate_limits, t);
        if (l && (!b.limits || t >= b.limits.t)) b.limits = l; // 가장 최근 값만 남깁니다.
      }
      if (r.type === 'token_usage_record' && isObj(p.usage)) {
        const key = str(p.response_id) ? `r:${p.response_id}` : `o:${sid}:${r.ordinal != null ? r.ordinal : `${path}#${b.records}`}`;
        putMsg(b, key, codexRec(p.usage, { t, sid, model: str(p.model) || f.model || '?', side: false }));
      } else if (r.type === 'event_msg' && p.type === 'token_count' && isObj(p.info) && isObj(p.info.total_token_usage)) {
        // 예전 형식 기록: 세션 누적값을 모아 두었다가, 응답별 기록이 없는 세션에서만 늘어난 만큼 씁니다.
        if (!b.fallback.has(sid)) b.fallback.set(sid, []);
        b.fallback.get(sid).push({ t, model: f.model || '?', u: p.info.total_token_usage });
      } else if (r.type === 'response_item' && p.type === 'message' && p.role === 'user') {
        const text = textOf(p.content);
        if (text && !CODEX_GENERATED.some((re) => re.test(text))) {
          b.prompts.set(`${sid}:${r.ordinal != null ? r.ordinal : t}`, { t, sid });
        }
      }
    }

    function antigravity(r, path) {
      const b = B.antigravity;
      const t = Date.parse(str(r.created_at));
      if (Number.isNaN(t)) return;
      // 대화 id는 brain/<id>/ 폴더 이름. 그 아래 폴더를 골랐으면 logs 앞까지의 경로로 구분합니다.
      const m = /(?:^|\/)brain\/([^/]+)\//.exec(path);
      const sid = m ? m[1] : (path.replace(/(?:^|\/)(?:\.system_generated\/)?logs\/.*$/, '') || 'antigravity');
      b.records++;
      touchSession(b, sid, t, '');
      const key = `${sid}:${r.step_index}`;
      if (r.type === 'PLANNER_RESPONSE') {
        // Antigravity의 입력 토큰에는 캐시 읽기가 들어 있지 않습니다.
        putMsg(b, key, {
          t, sid, model: str(r.model) || '?', side: false, via: viaAntigravity(path),
          in: tok(r.input_tokens), out: tok(r.output_tokens), cw: 0, cr: tok(r.cache_read_tokens),
        });
      } else if (r.type === 'USER_INPUT') {
        const text = textOf(r.content).replace(/<[^>]+>/g, '').trim();
        if (text) b.prompts.set(key, { t, sid });
      }
    }

    function addLine(line, path) {
      if (line.indexOf('"timestamp"') === -1 && line.indexOf('"created_at"') === -1) {
        // 시각이 없는 줄은 읽지 않지만, JSON 모양이 아닌 줄(잘린 줄 등)은 건너뛴 줄로 셉니다.
        const s = line.trim();
        if (s && !(s[0] === '{' && s[s.length - 1] === '}')) skipped++;
        return;
      }
      let r;
      try { r = JSON.parse(line); } catch (e) { skipped++; return; }
      if (!isObj(r)) return;
      const where = str(path);
      if (typeof r.sessionId === 'string') claude(r);
      else if (isObj(r.payload) && typeof r.timestamp === 'string') codex(r, where);
      else if (r.step_index != null && typeof r.created_at === 'string') antigravity(r, where);
    }

    // 계정 로그는 여러 번 읽어도 마지막 계정 하나만 남습니다. 원래 주소는 저장하지 않습니다.
    function addAccountLog(text) {
      let last = '';
      for (const m of String(text).matchAll(ACCOUNT_RE)) last = m[1];
      const shown = maskAccount(last);
      if (shown) B.antigravity.account = shown;
    }

    function summarize(tool, b) {
      // 응답별 기록이 없는 Codex 세션만, 누적값이 늘어난 만큼을 한 번의 응답으로 셉니다.
      // 여러 번 불러도 같은 결과가 나오도록 원래 기록은 건드리지 않고 사본에 더합니다.
      const msgs = new Map(b.msgs);
      const withRecords = new Set([...b.msgs.values()].map((r) => r.sid));
      for (const [sid, unsorted] of b.fallback) {
        if (withRecords.has(sid)) continue;
        const list = unsorted.slice().sort((x, y) => x.t - y.t);
        // 지금까지의 최댓값보다 늘어난 만큼만 셉니다. 같은 누적값이 되풀이되거나 줄었다 다시 늘어도 두 번 세지 않습니다.
        let top = { in: 0, out: 0, cw: 0, cr: 0 };
        list.forEach((e, i) => {
          const cur = codexRec(e.u, {});
          const d = {};
          ['in', 'out', 'cw', 'cr'].forEach((k) => { d[k] = Math.max(0, cur[k] - top[k]); top[k] = Math.max(top[k], cur[k]); });
          if (d.in + d.out + d.cw + d.cr > 0) msgs.set(`f:${sid}:${i}`, Object.assign({ t: e.t, sid, model: e.model, side: false }, d));
        });
      }
      if (!msgs.size) return null;

      const day = new Map(), model = new Map(), proj = new Map(), sess = new Map(), via = new Map();
      const hours = new Array(24).fill(0);
      const total = zero();
      let subCalls = 0, first = Infinity, last = -Infinity;
      const dayOf = (k) => {
        if (!day.has(k)) day.set(k, Object.assign(zero(), { prompts: 0, sids: new Set() }));
        return day.get(k);
      };
      const keyOf = (sid) => folderKey((b.sessions.get(sid) || {}).cwd);

      for (const r of msgs.values()) {
        const p = keyOf(r.sid);
        const v = r.via || (b.sessions.get(r.sid) || {}).via || 'other';
        if (!via.has(v)) via.set(v, Object.assign(zero(), { sids: new Set() }));
        add(via.get(v), r);
        via.get(v).sids.add(r.sid);
        const D = dayOf(dayKey(r.t));
        if (!model.has(r.model)) model.set(r.model, zero());
        if (!proj.has(p)) proj.set(p, Object.assign(zero(), { sids: new Set() }));
        if (!sess.has(r.sid)) sess.set(r.sid, Object.assign(zero(), { sub: 0 }));
        const P = proj.get(p), S = sess.get(r.sid);
        [D, model.get(r.model), P, S, total].forEach((a) => add(a, r));
        D.sids.add(r.sid);
        P.sids.add(r.sid);
        if (r.side || (b.sessions.get(r.sid) || {}).side) { subCalls++; S.sub++; }
        hours[new Date(r.t).getHours()] += r.out;
        if (r.t < first) first = r.t;
        if (r.t > last) last = r.t;
      }
      // 메시지만 있고 응답이 아직 없는 날도 기간에 넣습니다.
      for (const { t } of b.prompts.values()) {
        dayOf(dayKey(t)).prompts++;
        if (t < first) first = t;
        if (t > last) last = t;
      }

      const labels = folderLabels([...new Set([...proj.keys(), ...[...sess.keys()].map(keyOf)])]);
      const sessionRows = [...sess.entries()].map(([sid, v]) => {
        const s = b.sessions.get(sid) || { first: 0, last: 0 };
        return Object.assign({
          tool, session: sid.slice(0, 8), folder: labels.get(keyOf(sid)), start: stamp(s.first), end: stamp(s.last),
          minutes: Math.round((s.last - s.first) / 60000), subagent_calls: v.sub,
        }, tokens(v));
      }).sort((a, c) => c.total - a.total);

      return {
        tool,
        timeZone: TZ(),
        first: stamp(first),
        last: stamp(last),
        sessions: sess.size,
        prompts: b.prompts.size,
        subagentCalls: subCalls,
        records: b.records,
        total: tokens(total),
        days: [...day.entries()].map(([k, v]) => Object.assign({ date: k }, tokens(v), { prompts: v.prompts, sessions: v.sids.size })),
        hours,
        models: [...model.entries()].map(([k, v]) => Object.assign({ tool, model: k }, tokens(v))),
        folders: [...proj.entries()].map(([k, v]) => Object.assign({ tool, folder: labels.get(k), sessions: v.sids.size }, tokens(v))),
        topSessions: sessionRows.slice(0, TOP_SESSIONS),
        surfaces: [...via.entries()].map(([k, v]) => Object.assign({ tool, via: k, sessions: v.sids.size }, tokens(v))).sort((a, c) => c.total - a.total),
        account: b.account,
        limits: b.limits,
      };
    }

    function finish() {
      const tools = {};
      for (const [tool] of TOOLS) {
        const s = summarize(tool, B[tool]);
        if (s) tools[tool] = s;
      }
      if (!Object.keys(tools).length) return null;
      return { version: 3, generatedAt: Date.now(), timeZone: TZ(), tools };
    }

    return { addLine, addAccountLog, finish, skippedLines: () => skipped };
  }

  // 도구별 집계를 화면에 쓸 하나의 묶음으로 합칩니다.
  // 예전(버전 2) 저장 데이터는 Claude Code 하나로 봅니다.
  function normalize(stored) {
    if (stored && stored.tools) return stored;
    if (stored && stored.total) {
      const c = Object.assign({}, stored, { tool: 'claude', timeZone: stored.timeZone });
      c.models = (c.models || []).map((m) => Object.assign({ tool: 'claude' }, m));
      c.folders = (c.folders || []).map((m) => Object.assign({ tool: 'claude' }, m));
      c.topSessions = (c.topSessions || []).map((m) => Object.assign({ tool: 'claude' }, m));
      return { version: 3, generatedAt: stored.generatedAt, timeZone: stored.timeZone, tools: { claude: c } };
    }
    return null;
  }

  function combine(stored) {
    const n = normalize(stored);
    if (!n) return null;
    const list = TOOLS.map(([k]) => n.tools[k]).filter(Boolean);
    const total = zero();
    const day = new Map();
    const hours = new Array(24).fill(0);
    let first = '', last = '', sessions = 0, prompts = 0, sub = 0, records = 0;
    for (const s of list) {
      add(total, fromTokens(s.total));
      for (const d of s.days) {
        if (!day.has(d.date)) day.set(d.date, Object.assign(zero(), { prompts: 0, sessions: 0 }));
        const D = day.get(d.date);
        add(D, fromTokens(d));
        D.prompts += d.prompts;
        D.sessions += d.sessions;
      }
      s.hours.forEach((v, h) => { hours[h] += v; });
      if (!first || s.first < first) first = s.first;
      if (!last || s.last > last) last = s.last;
      sessions += s.sessions; prompts += s.prompts; sub += s.subagentCalls; records += s.records;
    }
    // 첫 사용일부터 마지막 사용일까지 빈 날도 채웁니다.
    const days = [];
    const [y, mo, d] = first.slice(0, 10).split('-').map(Number);
    const cur = new Date(y, mo - 1, d);
    const endKey = last.slice(0, 10);
    for (let guard = 0; guard < 40000; guard++) {
      const k = dayKey(cur.getTime());
      const v = day.get(k);
      days.push(Object.assign({ date: k }, tokens(v || zero()), { prompts: v ? v.prompts : 0, sessions: v ? v.sessions : 0 }));
      if (k >= endKey) break;
      cur.setDate(cur.getDate() + 1);
    }
    const byOutput = (a, b) => b.output - a.output;
    const byTotal = (a, b) => b.total - a.total;
    return {
      generatedAt: n.generatedAt,
      timeZone: n.timeZone,
      first, last,
      spanDays: days.length,
      activeDays: days.filter((x) => x.api_calls > 0 || x.prompts > 0).length,
      sessions, prompts, subagentCalls: sub, records,
      total: tokens(total),
      days, hours,
      tools: list.map((s) => Object.assign({
        tool: s.tool, name: TOOL_NAME[s.tool], first: s.first, last: s.last, sessions: s.sessions, prompts: s.prompts,
        account: typeof s.account === 'string' ? s.account : '',
        surfaces: Array.isArray(s.surfaces) ? s.surfaces : [],
        limits: cleanLimits(s.limits),
      }, s.total)),
      models: [].concat(...list.map((s) => s.models)).sort(byOutput),
      folders: [].concat(...list.map((s) => s.folders)).sort(byTotal),
      topSessions: [].concat(...list.map((s) => s.topSessions)).sort(byTotal).slice(0, TOP_SESSIONS),
    };
  }

  // 새로 읽은 도구만 바꾸고, 이번에 읽지 않은 도구는 그대로 둡니다.
  // 시간대가 다른 컴퓨터에서 저장한 도구는 날짜·시간 칸이 어긋나므로 뺍니다.
  // 호출 수가 크게 줄어드는 도구는 알려 줍니다(일부 폴더만 고른 경우).
  function mergePlan(oldStored, fresh) {
    const o = normalize(oldStored) || { tools: {} };
    const tools = {}, dropped = [], shrunk = [];
    for (const [k, s] of Object.entries(o.tools)) {
      if (fresh.tools[k]) continue;
      if ((s.timeZone || o.timeZone) !== fresh.timeZone) dropped.push(k);
      else tools[k] = s;
    }
    for (const [k, s] of Object.entries(fresh.tools)) {
      const before = o.tools[k] && o.tools[k].total ? o.tools[k].total.api_calls : 0;
      if (before && s.total.api_calls < before) shrunk.push({ tool: k, before, after: s.total.api_calls });
      // 이번 기록에서 계정을 못 찾았으면 전에 찾았거나 직접 넣은 계정을 이어 씁니다.
      const keep = !s.account && o.tools[k] && o.tools[k].account && (o.tools[k].timeZone || o.timeZone) === fresh.timeZone;
      let next = keep ? Object.assign({}, s, { account: o.tools[k].account }) : s;
      // 사용 한도는 더 최근에 기록된 쪽을 씁니다(일부 폴더만 다시 읽어도 최신 값이 남도록).
      const ol = o.tools[k] && cleanLimits(o.tools[k].limits);
      if (ol && (!cleanLimits(next.limits) || ol.t > next.limits.t)) next = Object.assign({}, next, { limits: ol });
      tools[k] = next;
    }
    return { merged: { version: 3, generatedAt: fresh.generatedAt, timeZone: fresh.timeZone, tools }, dropped, shrunk };
  }
  const merge = (oldStored, fresh) => mergePlan(oldStored, fresh).merged;

  // 파일 경로로 어느 도구의 기록인지 짐작합니다. 고른 파일 안내와 읽을 파일 고르기에 씁니다.
  const toolOfPath = (p) => (/rollout-[^/]*\.jsonl$/i.test(p) ? 'codex'
    : /(?:^|\/)logs\/transcript(_full)?\.jsonl$/i.test(p) ? 'antigravity'
      : /\.jsonl$/i.test(p) ? 'claude' : null);
  // Antigravity는 같은 기록이 여러 파일에 겹쳐 있으므로 transcript_full 하나만 읽습니다.
  function pickLogs(entries) {
    const paths = new Set(entries.map((e) => e.path));
    return entries.filter((e) => {
      if (isAccountLog(e.path)) return true;
      const tool = toolOfPath(e.path);
      if (!tool) return false;
      if (/(?:^|\/)chunks\//i.test(e.path)) return false;
      if (tool === 'antigravity' && /transcript\.jsonl$/i.test(e.path)) {
        return !paths.has(e.path.replace(/transcript\.jsonl$/i, 'transcript_full.jsonl'));
      }
      return true;
    });
  }

  return { createAggregator, combine, merge, mergePlan, normalize, folderLabel, pickLogs, toolOfPath, isAccountLog, maskAccount, TOOLS, TOOL_NAME, VIA, VIA_NAME };
});
