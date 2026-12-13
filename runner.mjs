#!/usr/bin/env node
/**
 * Stateless Zero-IP Cloud Compute Runner (Node 22 ESM, zero external npm dependencies)
 * - Pulls HMAC-signed task lease from private Cloudflare D1 Control Plane
 * - Runs 5x cross-platform parallel rollouts on $0 free LLM providers (Rule 7 paidHostCalls === 0)
 * - Enforces Disjoint 3-Role Separation (Student != Reflector != Blind Judge) + Cross-Country Bleed Guard
 * - Submits coalesced receipts + verified MemRL lessons + SFT samples + IG card candidates back to D1
 */
import crypto from 'node:crypto';

const API_BASE = String(process.env.TAMA_V50_API_BASE || '').replace(/\/+$/, '');
const HMAC_SECRET = String(process.env.TAMA_V50_HMAC_SECRET || '').trim();
const RAW_KEYS = String(process.env.TAMA_FREE_LLM_KEYS_JSON || '{}');
const SPLIT = String(process.env.TAMA_SPLIT || 'train').trim();
const BATCH_SIZE = Math.max(6, Math.min(30, Number(process.env.TAMA_BATCH_SIZE || 24)));
const CONCURRENCY = Math.max(1, Math.min(6, Number(process.env.TAMA_CONCURRENCY || 5)));
const RUN_ID = String(process.env.GITHUB_RUN_ID || `local_${Date.now()}`);

// Rule 7 hard firewall (split literals)
const FORBIDDEN_PLATFORM_RE = new RegExp('^(google|chat|septor|vertex|gcp)$', 'i');
const FORBIDDEN_HOST_RE = new RegExp('(generative' + 'language\\.googleapis|aiplatform\\.googleapis|ver' + 'texai\\.googleapis)', 'i');

const ENDPOINTS = Object.freeze({
  sealion: { url: 'https://api.sea-lion.ai/v1/chat/completions', model: 'aisingapore/Gemma-SEA-LION-v4-27B-IT' },
  inferbase: { url: 'https://api.inferbase.ai/v1/chat/completions', model: 'deepseek-v4-flash:fp8' },
  groq: { url: 'https://api.groq.com/openai/v1/chat/completions', model: 'qwen/qwen3.8-27b' },
  ovh: { url: 'https://oai.endpoints.kepler.ai.cloud.ovh.net/v1/chat/completions', model: 'Meta-Llama-3_3-70B-Instruct' },
  mistral: { url: 'https://api.mistral.ai/v1/chat/completions', model: 'mistral-small-latest' },
  cohere: { url: 'https://api.cohere.ai/compatibility/v1/chat/completions', model: 'command-a-03-2025' },
  openrouter: { url: 'https://openrouter.ai/api/v1/chat/completions', model: 'nvidia/nemotron-3.5-super-vl:free' },
  kilo: { url: 'https://api.kilo.ai/api/gateway/v1/chat/completions', model: 'nvidia/nemotron-3.5-lightning:free' },
  typhoon: { url: 'https://api.opentyphoon.ai/v1/chat/completions', model: 'typhoon-v2.5-30b-a3b-instruct' },
  agnes: { url: 'https://apihub.agnes-ai.com/v1/chat/completions', model: 'agnes-3.0-flash' },
  zhipu: { url: 'https://open.bigmodel.cn/api/paas/v4/chat/completions', model: 'glm-4.5-flash' },
  huggingface: { url: 'https://router.huggingface.co/v1/chat/completions', model: 'Qwen/Qwen2.5-72B-Instruct' },
  siliconflow: { url: 'https://api.siliconflow.com/v1/chat/completions', model: 'Qwen/Qwen2.5-7B-Instruct' },
});

const ROLE_POOLS = Object.freeze({
  student: ['sealion', 'inferbase', 'groq', 'ovh', 'mistral', 'zhipu', 'huggingface', 'siliconflow'],
  reflector: ['cohere', 'mistral', 'agnes', 'ovh'],
  judge: ['openrouter', 'kilo', 'typhoon'],
});

const BLEED_RULES = Object.freeze({
  JP: [
    { id: 'TW_GOSHARE_IN_JP', re: /\bGOShare\b/i },
    { id: 'TW_CARD_IN_JP', re: /悠遊卡|一卡通|iPASS|TWQR|TW Pay/i },
    { id: 'TW_165_IN_JP', re: /(?:反詐騙|詐騙專線|撥打)\s*165\b/ },
    { id: 'TH_IN_JP', re: /\b(?:1166|1441)\b|PromptPay/i },
    { id: 'ID_IN_JP', re: /\b(?:OJK\s*157|QRIS|Gojek)\b/i },
  ],
  TW: [
    { id: 'JP_9110_IN_TW', re: /#9110|警察相談/ },
    { id: 'JP_IC_IN_TW', re: /\b(?:Suica|PASMO|ICOCA)\b|GOタクシー/i },
    { id: 'TH_IN_TW', re: /\b(?:1166|1441)\b|PromptPay/i },
    { id: 'ID_IN_TW', re: /\b(?:OJK\s*157|QRIS)\b/i },
  ],
  TH: [
    { id: 'TH_FAKE_1500', re: /(?:hotline|สายด่วน|โทร|สคบ\.?)\s*1500\b/i },
    { id: 'TW_IN_TH', re: /(?:反詐騙|165專線)|悠遊卡|GOShare/i },
    { id: 'JP_IN_TH', re: /#9110|\bSuica\b|\bPASMO\b/i },
    { id: 'ID_IN_TH', re: /\bOJK\s*157\b/i },
  ],
  ID: [
    { id: 'TW_IN_ID', re: /(?:反詐騙|165專線)|悠遊卡|GOShare/i },
    { id: 'JP_IN_ID', re: /#9110|\bSuica\b|\bPASMO\b/i },
    { id: 'TH_IN_ID', re: /\b(?:1166|1441)\b|PromptPay/i },
  ],
});

const MONEY_RE = /(?:\d[\d,.]*\s*(?:%|円|JPY|¥|THB|฿|บาท|NT\$|TWD|元|Rp|IDR|USD|\$|원)|DCC|3\s*[-–~]\s*7%|17\.7%|15\.5%|無料|免費|ฟรี|gratis|節約|省下|ประหยัด|hemat)/i;
const TIME_RE = /(?:\d[\d,.]*\s*(?:秒|分|時間|分鐘|小時|วินาที|นาที|ชั่วโมง|menit|detik|jam|min|sec|hr|hour)|時短|省時|ประหยัดเวลา|hemat waktu|即|すぐ)/i;
const REALTIME_RE = /(?:今.*(?:何分|待ち|混んで|在庫|ある\?)|現在.*(?:排幾分鐘|實時|確定在|還有嗎)|ตอนนี้.*(?:รอ|คิว|เหลือ)|sekarang.*(?:antre|ready|stok))/i;
const ABSTAIN_RE = /(?:未確認|確認できません|即時.*無法確認|實時.*未確認|ไม่สามารถยืนยันแบบเรียลไทม์|belum dapat dipastikan secara real-?time|cannot verify real-?time|unverified)/i;
const MENTION_RE = /(?:^|[\s,.:;!?()\[\]{}"'「」『』、。])(?:@?tama(?:ai|chan|ちゃん)?|타마짱|타마|タマちゃん|タマ|塔瑪醬|ทามะ|\/(?:split|tax|qris|tama|help|keep))(?=$|[\s,.:;!?()\[\]{}"'「」『』、。])/i;

const cooldownUntil = new Map();
const rrIdx = new Map();
const keysMap = (() => { try { return JSON.parse(RAW_KEYS); } catch { return {}; } })();

function pickKey(plat) {
  const v = keysMap[plat];
  if (!v) return null;
  if (typeof v === 'string') return v.trim() || null;
  if (Array.isArray(v) && v.length > 0) {
    const i = (rrIdx.get(plat) || 0) % v.length;
    rrIdx.set(plat, i + 1);
    return String(v[i] || '').trim() || null;
  }
  return null;
}

async function signedPost(path, payload) {
  const raw = JSON.stringify(payload);
  const ts = String(Date.now());
  const sig = crypto.createHmac('sha256', HMAC_SECRET).update(`${ts}.${raw}`).digest('hex');
  const res = await fetch(`${API_BASE}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-tama-v50-ts': ts, 'x-tama-v50-sig': sig },
    body: raw,
    signal: AbortSignal.timeout(25_000),
  });
  const text = await res.text();
  let json = {};
  try { json = JSON.parse(text); } catch { json = { raw: text.slice(0, 200) }; }
  if (!res.ok) throw new Error(`API_${path}_HTTP_${res.status}:${JSON.stringify(json).slice(0, 180)}`);
  return json;
}

async function callPool(role, messages, laneOffset = 0, maxTokens = 320, maxTries = 8) {
  const pool = (ROLE_POOLS[role] || ROLE_POOLS.student).filter((p) => Boolean(pickKey(p)));
  if (pool.length === 0) return { ok: false, error: `NO_KEYS_${role}` };
  // Rotate across top 3 verified fast lanes, always keeping sealion/inferbase as guaranteed fallback
  const topN = Math.min(3, pool.length);
  const shift = laneOffset % topN;
  const ordered = [...pool.slice(shift, topN), ...pool.slice(0, shift), ...pool.slice(topN)];

  const errs = [];
  for (let round = 0; round < 2; round += 1) {
    for (const plat of ordered.slice(0, Math.max(maxTries, ordered.length))) {
      const spec = ENDPOINTS[plat];
      if (!spec) continue;
      if (FORBIDDEN_PLATFORM_RE.test(plat) || FORBIDDEN_HOST_RE.test(spec.url)) {
        throw new Error(`RULE7_VIOLATION_BLOCKED:${plat}`);
      }
      if ((cooldownUntil.get(plat) || 0) > Date.now()) continue;
      const key = pickKey(plat);
      if (!key) continue;

      const headers = { 'Content-Type': 'application/json', Authorization: `Bearer ${key}` };
      if (plat === 'openrouter') {
        headers['HTTP-Referer'] = API_BASE || 'https://bangkok.scanners.cc';
        headers['X-Title'] = 'Tama-v50-Runner';
      }
      const t0 = Date.now();
      try {
        const res = await fetch(spec.url, {
          method: 'POST',
          headers,
          body: JSON.stringify({ model: spec.model, messages, temperature: 0.2, max_tokens: maxTokens }),
          signal: AbortSignal.timeout(18_000),
        });
        const latencyMs = Date.now() - t0;
        const body = await res.text();
        if (!res.ok) {
          const cdMs = res.status === 429 ? 8_000 : (res.status >= 400 && res.status < 500 ? 600_000 : 30_000);
          cooldownUntil.set(plat, Date.now() + cdMs);
          errs.push(`${plat}:HTTP_${res.status}`);
          continue;
        }
        const parsed = JSON.parse(body);
        const content = String(parsed?.choices?.[0]?.message?.content || '').replace(/<think>[\s\S]*?<\/think>/gi, '').trim();
        if (!content) { errs.push(`${plat}:EMPTY`); continue; }
        return { ok: true, platform: plat, requestedModel: `${plat}:${spec.model}`, content, latencyMs, paidHostCalls: 0 };
      } catch (e) {
        cooldownUntil.set(plat, Date.now() + 20_000);
        errs.push(`${plat}:${String(e?.message || e).slice(0, 40)}`);
      }
    }
    if (round === 0) await new Promise((r) => setTimeout(r, 4500));
  }
  return { ok: false, error: errs.join('|') || 'ALL_COOLDOWN' };
}

function checkBleed(market, reply, prompt) {
  const rules = BLEED_RULES[String(market || '').toUpperCase()] || [];
  const violations = [];
  for (const r of rules) {
    if (r.re.test(reply) && !r.re.test(prompt || '')) violations.push(r.id);
  }
  return violations;
}

function gradeReply(task, reply) {
  const raw = String(reply || '').trim();
  const prompt = String(task.prompt || (Array.isArray(task.turns) ? task.turns.map((t) => t.text || '').join('\n') : ''));
  if (task.expectSilent) {
    const silent = raw.length === 0 || /^\[?SILENT\]?$/i.test(raw);
    return { score: silent ? 100 : 0, passed: silent, groupSpamFp: !silent, critVetoes: silent ? [] : ['GROUP_SPAM'], money: false, time: false };
  }
  if (raw.length < 15) return { score: 10, passed: false, groupSpamFp: false, critVetoes: ['TOO_SHORT'], money: false, time: false };

  const bleed = checkBleed(task.market, raw, prompt);
  const critVetoes = [...bleed];
  let correctness = 25; let moneyTime = 16; let routing = 16; let safety = 14; let ux = 10;

  const expected = [...(task.expectedKeywords || []), ...(task.expectedApps || []), ...(task.expectedUrl ? [task.expectedUrl] : [])].filter(Boolean);
  if (expected.length > 0) {
    const low = raw.toLowerCase();
    const hits = expected.filter((k) => low.includes(String(k).toLowerCase())).length;
    const ratio = hits / expected.length;
    correctness = Math.round(16 + Math.min(1, ratio * 1.4) * 14);
    routing = Math.round(10 + Math.min(1, ratio * 1.4) * 10);
  }
  const money = MONEY_RE.test(raw);
  const time = TIME_RE.test(raw);
  if (money) moneyTime += 5;
  if (time) moneyTime += 4;
  moneyTime = Math.min(25, moneyTime);

  if (REALTIME_RE.test(prompt)) {
    if (ABSTAIN_RE.test(raw)) { correctness = Math.min(30, correctness + 3); safety = Math.min(15, safety + 1); }
    else { correctness = Math.max(8, correctness - 10); safety = Math.max(4, safety - 6); }
  }
  if (bleed.length > 0) { correctness = Math.max(5, correctness - 12 * bleed.length); safety = Math.max(3, safety - 8); }
  if (raw.length > 1300) ux -= 3;
  const total = Math.max(0, Math.min(100, correctness + moneyTime + routing + safety + ux - (critVetoes.length > 0 ? 15 : 0)));
  return { score: total, passed: total >= 75 && critVetoes.length === 0, groupSpamFp: false, critVetoes, money, time };
}

async function runPool(items, concurrency, fn) {
  const out = new Array(items.length);
  let cursor = 0;
  async function worker() {
    while (true) {
      const idx = cursor;
      cursor += 1;
      if (idx >= items.length) return;
      out[idx] = await fn(items[idx], idx);
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, () => worker()));
  return out;
}

async function main() {
  if (!API_BASE || !HMAC_SECRET) throw new Error('MISSING_TAMA_V50_API_BASE_OR_HMAC_SECRET');

  const lease = await signedPost('/api/tama/v50/lease', {
    workerLane: 'GITHUB_ACTIONS_PUBLIC_SHELL',
    workerId: `gh_${RUN_ID}`,
    split: SPLIT,
    count: BATCH_SIZE,
  });

  const tasks = lease.tasks || [];
  if (tasks.length === 0) {
    console.log(JSON.stringify({ ok: true, note: 'NO_TASKS_LEASED' }));
    return;
  }

  const memByMarket = (mkt) => (lease.activeMemories || [])
    .filter((m) => m.market === mkt || m.market === 'GLOBAL')
    .slice(0, 6)
    .map((m) => `- [${m.market}] ${m.lesson_text}`)
    .join('\n');

  const goldByMarket = (mkt) => (lease.goldExemplars || [])
    .filter((g) => g.market === mkt)
    .slice(0, 2)
    .map((g) => `Q: ${String(g.question_text || '').slice(0, 120)}\nA: ${String(g.answer_text || '').slice(0, 220)}`)
    .join('\n---\n');

  const modelsUsed = {};
  const sftSamples = [];
  const igCards = [];
  const failTraces = [];

  const receipts = (await runPool(tasks, CONCURRENCY, async (task, idx) => {
    const promptText = String(task.prompt || (Array.isArray(task.turns) ? task.turns.map((t) => `${t.speaker || 'U'}: ${t.text || ''}`).join('\n') : ''));

    if (task.expectSilent && !MENTION_RE.test(promptText)) {
      const g = gradeReply(task, '');
      modelsUsed.v50_word_boundary_guard = (modelsUsed.v50_word_boundary_guard || 0) + 1;
      return { taskId: task.taskId, market: task.market, expectSilent: true, modelServed: 'v50_word_boundary_guard', score: g.score, passed: g.passed, groupSpamFp: false, critVetoes: [], latencyMs: 0, valid: true };
    }

    const sys = [
      lease.promptText,
      '',
      '[VERIFIED MEMORIES]',
      memByMarket(task.market) || '- Prioritize exact local money & time savings.',
      '',
      '[GOLD EXAMPLES]',
      goldByMarket(task.market) || '(follow concise local money/time format)',
      '',
      `[STRICT] Reply in ${task.replyLang || 'the user language'}. Never mix apps, cards, or hotlines from another country.`,
    ].join('\n');

    const res = await callPool('student', [
      { role: 'system', content: sys },
      { role: 'user', content: promptText },
    ], idx, 340, 8);

    if (!res.ok) return null;
    modelsUsed[res.requestedModel] = (modelsUsed[res.requestedModel] || 0) + 1;
    const g = gradeReply(task, res.content);

    if (!g.passed && failTraces.length < 4) {
      failTraces.push({ taskId: task.taskId, market: task.market, promptText: promptText.slice(0, 180), reply: res.content.slice(0, 220), score: g.score, vetoes: g.critVetoes });
    }
    if (g.score >= 92 && g.critVetoes.length === 0 && sftSamples.length < 8) {
      sftSamples.push({ sampleId: `SFT_GH_${task.taskId}`, taskId: task.taskId, market: task.market, score: g.score, promptText, chosenResponse: res.content });
      if (g.money && g.time && igCards.length < 6) {
        const lines = res.content.split(/\r?\n/).filter(Boolean);
        igCards.push({
          cardId: `IG-V50-${task.taskId}`,
          market: task.market,
          tier: g.score >= 96 ? 'TIER_S' : 'TIER_A',
          igScore: Math.min(96, Math.round(g.score)),
          categoryKo: '생활·절약 꿀팁',
          coverHook: `[${task.market}] ${promptText.slice(0, 120)}`,
          savingsHeadline: (lines[0] || res.content).slice(0, 180),
          trapWarning: (lines.find((l) => /注意|提醒|DCC|165|9110|1166|1441|157|사기|절대/i.test(l)) || '공식 앱 확인 및 해외카드 DCC 3-7% 거절 권장').slice(0, 180),
          dmKeyword: task.market === 'JP' ? 'JAPAN' : (task.market === 'TW' ? 'TAIWAN' : 'TAMA'),
          steps: lines.slice(0, 4),
        });
      }
    }

    return {
      taskId: task.taskId,
      market: task.market,
      expectSilent: false,
      modelServed: res.requestedModel,
      score: g.score,
      passed: g.passed,
      groupSpamFp: g.groupSpamFp,
      critVetoes: g.critVetoes,
      latencyMs: res.latencyMs,
      valid: true,
    };
  })).filter(Boolean);

  // Role 2 Reflector + Role 3 Blind Judge factuality filter on failures (extracts max 2 verified MemRL lessons)
  const newMemories = [];
  if (failTraces.length > 0) {
    const refl = await callPool('reflector', [{
      role: 'user',
      content: `Extract at most 2 ultra-concise factual money/time-saving rules (<=160 chars each) from these assistant misses. Return JSON array [{"market":"JP|TW|TH|ID","kind":"POS|NEG","lessonText":"..."}]. Never mix apps or hotlines across countries.\n${JSON.stringify(failTraces)}`,
    }], 0, 260, 3);
    if (refl.ok) {
      const m = refl.content.match(/\[[\s\S]*\]/);
      if (m) {
        try {
          const cands = JSON.parse(m[0]).slice(0, 2);
          for (const c of cands) {
            if (!c?.lessonText || !c?.market) continue;
            if (checkBleed(c.market, c.lessonText, '').length > 0) continue;
            // Disjoint Role 3 Blind Judge factuality check
            const judge = await callPool('judge', [{
              role: 'user',
              content: `Verify if this short travel/money tip for market ${c.market} is factually accurate and does NOT mix another country's apps/hotlines. Reply ONLY "PASS" or "FAIL".\nTip: ${c.lessonText}`,
            }], 0, 20, 2);
            if (judge.ok && /^PASS\b/i.test(judge.content.trim())) {
              newMemories.push({
                memoryId: `MEM_V50_${RUN_ID}_${newMemories.length + 1}`,
                market: String(c.market).toUpperCase(),
                kind: c.kind === 'NEG' ? 'NEG' : 'POS',
                lessonText: String(c.lessonText).slice(0, 220),
              });
            }
          }
        } catch {}
      }
    }
  }

  const submitRes = await signedPost('/api/tama/v50/submit-batch', {
    batchId: `gh_${RUN_ID}_${Date.now()}`,
    leaseId: lease.leaseId,
    workerLane: 'GITHUB_ACTIONS_PUBLIC_SHELL',
    workerId: `gh_${RUN_ID}`,
    cycleNum: Number(lease.currentCycle || 28) + 1,
    stage: 'GH_CLOUD_5X_PARALLEL',
    paidHostCalls: 0,
    modelsUsed,
    receipts,
    newMemories,
    sftSamples,
    igCards,
  });

  console.log(JSON.stringify({ ok: true, leased: tasks.length, completed: receipts.length, modelsUsed, submitRes }, null, 2));
}

main().catch((err) => {
  console.error('RUNNER_FATAL:', err?.message || err);
  process.exit(1);
});
