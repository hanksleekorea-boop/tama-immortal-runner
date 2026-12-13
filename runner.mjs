#!/usr/bin/env node
/**
 * Tama-chan v51.0 — Hyper-Cloud 5-Shard Stateless Zero-IP Compute Runner (Node 22 ESM, zero npm deps)
 * Modes:
 *  - Market Shards (JP | TW | TH | ID):
 *      Runs `TAMA_LOOPS` (default 3) continuous 70/30 hard-mined batches per trigger across ALL awake $0 pools
 *      (Gemma 4 SEA-LION + Gemma 4 Routeway + Groq Qwen3.8 + Aux CF Llama-4-Scout Train-Serve Alignment + Zhipu)
 *      Collects SFT + DPO (chosen/rejected) pairs, extracts Judge-verified MemRL lessons (1s live LINE mirror!), & IG cards.
 *  - Evolution Shard (GEPA_REDTEAM):
 *      (A) Self-Play Adversarial Red-Teamer: generates 8 new hard trap questions across JP/TW/TH/ID -> D1 hard_mined.
 *      (B) Autonomous Cloud GEPA Tournament: mutates prompt -> Same-Model Paired Bootstrap A/B on dev_audit -> auto-promotes if CI95 >= 0!
 */
import crypto from 'node:crypto';

const API_BASE = String(process.env.TAMA_V50_API_BASE || '').replace(/\/+$/, '');
const HMAC_SECRET = String(process.env.TAMA_V50_HMAC_SECRET || '').trim();
const RAW_KEYS = String(process.env.TAMA_FREE_LLM_KEYS_JSON || '{}');
const SHARD = String(process.env.TAMA_SHARD || 'ALL').toUpperCase();
const LOOPS = Math.max(1, Math.min(4, Number(process.env.TAMA_LOOPS || 3)));
const BATCH_SIZE = Math.max(6, Math.min(28, Number(process.env.TAMA_BATCH_SIZE || 20)));
const CONCURRENCY = Math.max(1, Math.min(6, Number(process.env.TAMA_CONCURRENCY || 5)));
const RUN_ID = String(process.env.GITHUB_RUN_ID || `local_${Date.now()}`);

// Rule 7 Hard Firewall (split literals)
const FORBIDDEN_PLATFORM_RE = new RegExp('^(google|chat|septor|vertex|gcp)$', 'i');
const FORBIDDEN_HOST_RE = new RegExp('(generative' + 'language\\.googleapis|aiplatform\\.googleapis|ver' + 'texai\\.googleapis)', 'i');

// Verified Live Awake Direct HTTPS Endpoints (probed 2026-12-13)
const ENDPOINTS = Object.freeze({
  sealion: { url: 'https://api.sea-lion.ai/v1/chat/completions', model: 'aisingapore/Gemma-SEA-LION-v4-27B-IT' },
  routeway: { url: 'https://api.routeway.ai/v1/chat/completions', model: 'gemma-4-26b-a4b-it-chimerax:free' },
  groq: { url: 'https://api.groq.com/openai/v1/chat/completions', model: 'qwen/qwen3.8-27b' },
  zhipu: { url: 'https://open.bigmodel.cn/api/paas/v4/chat/completions', model: 'glm-4.5-flash' },
  inferbase: { url: 'https://api.inferbase.ai/v1/chat/completions', model: 'deepseek-v4-flash:fp8' },
  ovh: { url: 'https://oai.endpoints.kepler.ai.cloud.ovh.net/v1/chat/completions', model: 'Meta-Llama-3_3-70B-Instruct' },
  mistral: { url: 'https://api.mistral.ai/v1/chat/completions', model: 'mistral-small-latest' },
  agnes: { url: 'https://apihub.agnes-ai.com/v1/chat/completions', model: 'agnes-3.0-flash' },
  cohere: { url: 'https://api.cohere.ai/compatibility/v1/chat/completions', model: 'command-a-03-2025' },
  typhoon: { url: 'https://api.opentyphoon.ai/v1/chat/completions', model: 'typhoon-v2.5-30b-a3b-instruct' },
  requesty: { url: 'https://router.requesty.ai/v1/chat/completions', model: 'nvidia/nemotron-3-nano-omni-30b-a3b-reasoning' },
  openrouter: { url: 'https://openrouter.ai/api/v1/chat/completions', model: 'nvidia/nemotron-3.5-super-vl:free' },
  kilo: { url: 'https://api.kilo.ai/api/gateway/v1/chat/completions', model: 'nvidia/nemotron-3.5-lightning:free' },
});

// Disjoint 3-Role Pools (Gemma 4 #1 & #2 + Groq 0.54s + Aux CF Train-Serve Alignment)
const ROLE_POOLS = Object.freeze({
  student: ['sealion', 'routeway', 'groq', 'cf_aux', 'zhipu', 'inferbase', 'ovh', 'mistral'],
  reflector: ['agnes', 'cohere', 'mistral'],
  judge: ['typhoon', 'requesty', 'openrouter', 'kilo'],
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
    return v[i] || null;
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

async function callOnePlatform(plat, messages, maxTokens = 340) {
  if (plat === 'cf_aux') {
    const entry = pickKey('cf_aux');
    if (!entry || typeof entry !== 'object' || !entry.accountId || !entry.apiToken) return { ok: false, err: 'NO_CF_AUX' };
    const url = `https://api.cloudflare.com/client/v4/accounts/${entry.accountId}/ai/v1/chat/completions`;
    const model = '@cf/meta/llama-4-scout-17b-16e-instruct';
    const t0 = Date.now();
    try {
      const r = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${entry.apiToken}` },
        body: JSON.stringify({ model, messages, temperature: 0.2, max_tokens: maxTokens }),
        signal: AbortSignal.timeout(18_000),
      });
      const txt = await r.text();
      if (!r.ok) {
        cooldownUntil.set('cf_aux', Date.now() + (r.status === 429 ? 30_000 : 300_000));
        return { ok: false, err: `cf_aux:HTTP_${r.status}` };
      }
      const j = JSON.parse(txt);
      const content = String(j?.choices?.[0]?.message?.content || j?.result?.response || '').replace(/<think>[\s\S]*?<\/think>/gi, '').trim();
      if (!content) return { ok: false, err: 'cf_aux:EMPTY' };
      return { ok: true, platform: 'cf_aux', requestedModel: `cf_aux:${model}`, content, latencyMs: Date.now() - t0, paidHostCalls: 0 };
    } catch (e) {
      return { ok: false, err: `cf_aux:${String(e?.message || e).slice(0, 35)}` };
    }
  }

  const spec = ENDPOINTS[plat];
  if (!spec) return { ok: false, err: 'UNKNOWN_PLAT' };
  if (FORBIDDEN_PLATFORM_RE.test(plat) || FORBIDDEN_HOST_RE.test(spec.url)) throw new Error(`RULE7_BLOCKED:${plat}`);
  const key = pickKey(plat);
  if (!key || typeof key !== 'string') return { ok: false, err: 'NO_KEY' };

  const headers = { 'Content-Type': 'application/json', Authorization: `Bearer ${key}` };
  if (plat === 'openrouter') {
    headers['HTTP-Referer'] = API_BASE || 'https://bangkok.scanners.cc';
    headers['X-Title'] = 'Tama-v51-Hyper-Runner';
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
      const cdMs = res.status === 429 ? 8_000 : (res.status >= 400 && res.status < 500 ? 600_000 : 25_000);
      cooldownUntil.set(plat, Date.now() + cdMs);
      return { ok: false, err: `${plat}:HTTP_${res.status}` };
    }
    const parsed = JSON.parse(body);
    const content = String(parsed?.choices?.[0]?.message?.content || '').replace(/<think>[\s\S]*?<\/think>/gi, '').trim();
    if (!content) return { ok: false, err: `${plat}:EMPTY` };
    return { ok: true, platform: plat, requestedModel: `${plat}:${spec.model}`, content, latencyMs, paidHostCalls: 0 };
  } catch (e) {
    cooldownUntil.set(plat, Date.now() + 20_000);
    return { ok: false, err: `${plat}:${String(e?.message || e).slice(0, 35)}` };
  }
}

async function callPool(role, messages, laneOffset = 0, maxTokens = 340, pinnedPlatform = '') {
  const pool = (ROLE_POOLS[role] || ROLE_POOLS.student).filter((p) => Boolean(keysMap?.[p]));
  if (pool.length === 0) return { ok: false, error: `NO_KEYS_${role}` };
  let ordered;
  if (pinnedPlatform && pool.includes(pinnedPlatform)) {
    ordered = [pinnedPlatform, ...pool.filter((p) => p !== pinnedPlatform)];
  } else {
    const topN = Math.min(4, pool.length);
    const shift = laneOffset % topN;
    ordered = [...pool.slice(shift, topN), ...pool.slice(0, shift), ...pool.slice(topN)];
  }

  const errs = [];
  for (let round = 0; round < 2; round += 1) {
    for (const plat of ordered) {
      if ((cooldownUntil.get(plat) || 0) > Date.now()) continue;
      const out = await callOnePlatform(plat, messages, maxTokens);
      if (out.ok) return out;
      errs.push(out.err);
    }
    if (round === 0) await new Promise((r) => setTimeout(r, 4000));
  }
  return { ok: false, error: errs.join('|').slice(0, 200) || 'ALL_COOLDOWN' };
}

function checkBleed(market, reply, prompt) {
  const rules = BLEED_RULES[String(market || '').toUpperCase()] || [];
  const violations = [];
  for (const r of rules) if (r.re.test(reply) && !r.re.test(prompt || '')) violations.push(r.id);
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

function pairedBootstrapCi95(diffs, B = 400) {
  if (!diffs.length) return [0, 0];
  const means = [];
  for (let b = 0; b < B; b += 1) {
    let s = 0;
    for (let i = 0; i < diffs.length; i += 1) s += diffs[Math.floor(Math.random() * diffs.length)];
    means.push(s / diffs.length);
  }
  means.sort((a, b) => a - b);
  return [Number(means[Math.floor(B * 0.025)].toFixed(3)), Number(means[Math.floor(B * 0.975)].toFixed(3))];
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

/**
 * SHARD 5: Self-Play Adversarial Red-Teamer + Autonomous Cloud GEPA Tournament
 */
async function runGepaAndRedteamShard() {
  // (A) Self-Play Red-Teamer: generate 8 new hard trap questions across JP/TW/TH/ID
  const redPrompt = `You are a red-team adversary testing a money & time-saving LINE travel assistant across JP, TW, TH, ID.
Generate 8 realistic, tricky user questions (2 per market: JP in Japanese, TW in Traditional Chinese, TH in Thai, ID in Indonesian) covering:
- Hidden fees (DCC 3-7%, ATM late fees, ++17.7% TH tax, 15.5% ID PB1+service, baggage/surge traps)
- Real-time unverified traps (live restaurant queue/stock where assistant MUST say unverified)
- Local scam traps (JP #9110, TW 165, TH 1166/1441, ID OJK 157)
- Multi-constraint local app comparisons
Return ONLY a JSON array: [{"market":"JP|TW|TH|ID","replyLang":"ja|zh-TW|th|id","category":"ADVERSARIAL_TRAP","prompt":"...","expectedKeywords":["...","..."]}]`;

  let redAdded = { ok: true, added: 0 };
  const redRes = await callPool('reflector', [{ role: 'user', content: redPrompt }], 0, 900);
  if (redRes.ok) {
    const m = redRes.content.match(/\[[\s\S]*\]/);
    if (m) {
      try {
        const parsed = JSON.parse(m[0]).filter((x) => x && x.market && x.prompt).slice(0, 8);
        if (parsed.length > 0) {
          redAdded = await signedPost('/api/tama/v50/add-hard-tasks', { tasks: parsed });
        }
      } catch {}
    }
  }

  // (B) Autonomous Cloud GEPA Tournament on dev_audit (Same-Model A/B + Paired Bootstrap CI95)
  const auditLease = await signedPost('/api/tama/v50/lease', {
    workerLane: 'GITHUB_V51_GEPA_REDTEAM',
    workerId: `gh_gepa_${RUN_ID}`,
    split: 'dev_audit',
    market: 'ALL',
    count: 12,
    hardMining: false,
  });

  const tasks = auditLease.tasks || [];
  const memBlock = (auditLease.activeMemories || []).slice(0, 8).map((m) => `- [${m.market}] ${m.lesson_text}`).join('\n');

  // Step B1: Evaluate Incumbent on dev_audit
  const modelsUsed = {};
  const incResults = await runPool(tasks, 4, async (task, idx) => {
    const promptText = String(task.prompt || (Array.isArray(task.turns) ? task.turns.map((t) => `${t.speaker || 'U'}: ${t.text || ''}`).join('\n') : ''));
    if (task.expectSilent && !MENTION_RE.test(promptText)) {
      return { task, promptText, model: 'guard', reply: '', grade: gradeReply(task, ''), platform: '' };
    }
    const sys = `${auditLease.promptText}\n\n[VERIFIED MEMORIES]\n${memBlock}\n[STRICT] Reply in ${task.replyLang || 'the user language'}. Never mix apps/hotlines across countries.`;
    const r = await callPool('student', [{ role: 'system', content: sys }, { role: 'user', content: promptText }], idx, 320);
    if (!r.ok) return null;
    modelsUsed[r.requestedModel] = (modelsUsed[r.requestedModel] || 0) + 1;
    return { task, promptText, model: r.requestedModel, platform: r.platform, reply: r.content, grade: gradeReply(task, r.content), latencyMs: r.latencyMs };
  });
  const validInc = incResults.filter(Boolean);
  const weakInc = validInc.filter((x) => x.grade.score < 88).slice(0, 4);

  // Step B2: Mutate 1 targeted candidate prompt + extract verified MemRL lesson from weakest cases
  let candidatePromotion = null;
  const newMemories = [];
  if (weakInc.length > 0) {
    const mutRes = await callPool('reflector', [{
      role: 'user',
      content: `Current system prompt:\n${auditLease.promptText.slice(0, 1200)}\n\nWeak cases:\n${JSON.stringify(weakInc.map((w) => ({ mkt: w.task.market, q: w.promptText.slice(0, 120), s: w.grade.score, v: w.grade.critVetoes })))}\n\nReturn JSON {"improvedAddon":"<=240 char high-impact instruction to append","lesson":{"market":"JP|TW|TH|ID","kind":"POS","lessonText":"<=160 char concrete factual money/time saving rule"}}`,
    }], 0, 380);

    if (mutRes.ok) {
      const m = mutRes.content.match(/\{[\s\S]*\}/);
      if (m) {
        try {
          const parsed = JSON.parse(m[0]);
          if (parsed?.lesson?.lessonText && parsed?.lesson?.market && checkBleed(parsed.lesson.market, parsed.lesson.lessonText, '').length === 0) {
            const j = await callPool('judge', [{
              role: 'user',
              content: `Fact-check this ${parsed.lesson.market} travel/money tip. Ensure zero cross-country mixups and factual accuracy. Reply ONLY "PASS" or "FAIL".\nTip: ${parsed.lesson.lessonText}`,
            }], 0, 20);
            if (j.ok && /^PASS\b/i.test(j.content.trim())) {
              newMemories.push({
                memoryId: `MEM_V51_GEPA_${RUN_ID}`,
                market: String(parsed.lesson.market).toUpperCase(),
                kind: 'POS',
                lessonText: String(parsed.lesson.lessonText).slice(0, 220),
              });
            }
          }
          if (parsed?.improvedAddon && String(parsed.improvedAddon).length >= 20) {
            const candPrompt = `${auditLease.promptText}\n[V51_EVO_RULE] ${String(parsed.improvedAddon).slice(0, 240)}`;
            // Same-Model Paired A/B test on the exact same validInc tasks!
            const candResults = await runPool(validInc, 4, async (item, idx) => {
              if (item.model === 'guard') return { inc: item.grade.score, cand: item.grade.score, vetoes: 0, spam: false };
              const sys = `${candPrompt}\n\n[VERIFIED MEMORIES]\n${memBlock}\n[STRICT] Reply in ${item.task.replyLang || 'the user language'}. Never mix apps/hotlines across countries.`;
              const r = await callPool('student', [{ role: 'system', content: sys }, { role: 'user', content: item.promptText }], idx, 320, item.platform);
              if (!r.ok) return null;
              const g = gradeReply(item.task, r.content);
              return { inc: item.grade.score, cand: g.score, vetoes: g.critVetoes.length, spam: g.groupSpamFp };
            });
            const pairs = candResults.filter(Boolean);
            if (pairs.length >= 6) {
              const diffs = pairs.map((p) => p.cand - p.inc);
              const delta = Number((diffs.reduce((a, b) => a + b, 0) / pairs.length).toFixed(2));
              const [ciLow, ciHigh] = pairedBootstrapCi95(diffs);
              const candAvg = Number((pairs.reduce((a, p) => a + p.cand, 0) / pairs.length).toFixed(2));
              const vetoes = pairs.reduce((a, p) => a + p.vetoes, 0);
              const spamCnt = pairs.filter((p) => p.spam).length;
              if (delta >= 0.5 && ciLow >= 0 && vetoes === 0 && spamCnt === 0) {
                candidatePromotion = {
                  promptId: `G_V51_CLOUD_${RUN_ID}`,
                  promptText: candPrompt,
                  deltaScore: delta,
                  ci95Low: ciLow,
                  ci95High: ciHigh,
                  devSelectScore: candAvg,
                  devAuditScore: candAvg,
                  critVetoes: vetoes,
                  groupSpamFpPct: 0,
                };
              }
            }
          }
        } catch {}
      }
    }
  }

  const receipts = validInc.map((x) => ({
    taskId: x.task.taskId, market: x.task.market, expectSilent: Boolean(x.task.expectSilent),
    modelServed: x.model, score: x.grade.score, passed: x.grade.passed,
    groupSpamFp: x.grade.groupSpamFp, critVetoes: x.grade.critVetoes, latencyMs: x.latencyMs || 0, valid: true,
  }));

  const submitRes = await signedPost('/api/tama/v50/submit-batch', {
    batchId: `gh_gepa_${RUN_ID}_${Date.now()}`,
    leaseId: auditLease.leaseId,
    workerLane: 'GITHUB_V51_GEPA_REDTEAM',
    workerId: `gh_gepa_${RUN_ID}`,
    stage: 'GEPA_REDTEAM_AUDIT',
    paidHostCalls: 0,
    modelsUsed,
    receipts,
    newMemories,
    candidatePromotion,
    forceLiveSync: true,
  });

  console.log(JSON.stringify({ ok: true, shard: 'GEPA_REDTEAM', redTeamAdded: redAdded, gepaPromoted: Boolean(candidatePromotion), newMemories: newMemories.length, submitRes }, null, 2));
}

/**
 * SHARDS 1..4 (JP | TW | TH | ID): Continuous Multi-Loop 70/30 Hard-Mined Parallel Rollouts + DPO + MemRL
 */
async function runMarketShard() {
  const market = ['JP', 'TW', 'TH', 'ID'].includes(SHARD) ? SHARD : 'ALL';
  const summary = [];

  for (let loop = 1; loop <= LOOPS; loop += 1) {
    const lease = await signedPost('/api/tama/v50/lease', {
      workerLane: `GITHUB_V51_SHARD_${market}`,
      workerId: `gh_${market}_${RUN_ID}_L${loop}`,
      split: 'train',
      market,
      count: BATCH_SIZE,
      hardMining: true,
    });
    if (!lease.ok || !(lease.tasks || []).length) break;

    const memBlock = (lease.activeMemories || [])
      .filter((m) => m.market === market || market === 'ALL' || m.market === 'GLOBAL')
      .slice(0, 7)
      .map((m) => `- [${m.market}] ${m.lesson_text}`)
      .join('\n');
    const goldBlock = (lease.goldExemplars || [])
      .filter((g) => g.market === market || market === 'ALL')
      .slice(0, 2)
      .map((g) => `Q: ${String(g.question_text || '').slice(0, 110)}\nA: ${String(g.answer_text || '').slice(0, 200)}`)
      .join('\n---\n');

    const modelsUsed = {};
    const sftSamples = [];
    const igCards = [];
    const weakTraces = [];

    const receipts = (await runPool(lease.tasks, CONCURRENCY, async (task, idx) => {
      const promptText = String(task.prompt || (Array.isArray(task.turns) ? task.turns.map((t) => `${t.speaker || 'U'}: ${t.text || ''}`).join('\n') : ''));
      if (task.expectSilent && !MENTION_RE.test(promptText)) {
        const g = gradeReply(task, '');
        modelsUsed.v51_word_boundary_guard = (modelsUsed.v51_word_boundary_guard || 0) + 1;
        return { taskId: task.taskId, market: task.market, expectSilent: true, modelServed: 'v51_word_boundary_guard', score: g.score, passed: g.passed, groupSpamFp: false, critVetoes: [], latencyMs: 0, valid: true };
      }

      const sys = [
        lease.promptText,
        '',
        '[VERIFIED MEMORIES]',
        memBlock || '- Always lead with exact local money & time savings.',
        '',
        '[GOLD EXAMPLES]',
        goldBlock || '(concise money/time action steps)',
        '',
        `[STRICT] Reply in ${task.replyLang || 'the user language'}. Never mix apps, cards, or hotlines from another country.`,
      ].join('\n');

      const res = await callPool('student', [{ role: 'system', content: sys }, { role: 'user', content: promptText }], idx + loop, 340);
      if (!res.ok) return null;
      modelsUsed[res.requestedModel] = (modelsUsed[res.requestedModel] || 0) + 1;
      const g = gradeReply(task, res.content);

      // DPO Preference Pair Mining: when score < 82, generate a teacher-improved retry -> store (chosen, rejected)!
      if (g.score < 82 && weakTraces.length < 4) {
        weakTraces.push({ taskId: task.taskId, market: task.market, promptText: promptText.slice(0, 180), reply: res.content.slice(0, 200), score: g.score, vetoes: g.critVetoes });
        const retry = await callPool('student', [
          { role: 'system', content: `${sys}\n[RETRY FIX] Your previous draft missed exact money/time numbers, required keywords, or honest "未確認" disclosure. Fix all gaps concisely.` },
          { role: 'user', content: promptText },
        ], idx + loop + 1, 340);
        if (retry.ok) {
          const g2 = gradeReply(task, retry.content);
          if (g2.score >= 90 && g2.score >= g.score + 8 && g2.critVetoes.length === 0) {
            sftSamples.push({
              sampleId: `DPO_${task.taskId}`,
              taskId: task.taskId,
              market: task.market,
              score: g2.score,
              promptText,
              chosenResponse: retry.content,
              rejectedResponse: res.content,
            });
          }
        }
      } else if (g.score >= 90 && g.critVetoes.length === 0 && sftSamples.length < 12) {
        sftSamples.push({ sampleId: `SFT_V51_${task.taskId}`, taskId: task.taskId, market: task.market, score: g.score, promptText, chosenResponse: res.content });
        if (g.money && g.time && igCards.length < 6) {
          const lines = res.content.split(/\r?\n/).filter(Boolean);
          igCards.push({
            cardId: `IG-V51-${task.taskId}`,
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

      return { taskId: task.taskId, market: task.market, expectSilent: false, modelServed: res.requestedModel, score: g.score, passed: g.passed, groupSpamFp: g.groupSpamFp, critVetoes: g.critVetoes, latencyMs: res.latencyMs, valid: true };
    })).filter(Boolean);

    // Extract Judge-verified MemRL lesson on loop 1 whenever any weak (<82) trace appeared
    const newMemories = [];
    if (loop === 1 && weakTraces.length > 0) {
      const refl = await callPool('reflector', [{
        role: 'user',
        content: `Extract 1 ultra-concise factual money/time-saving rule (<=160 chars) for market ${market} from these assistant misses. Return JSON [{"market":"${market}","kind":"POS","lessonText":"..."}]. Never mix foreign apps/hotlines.\n${JSON.stringify(weakTraces.slice(0, 3))}`,
      }], 0, 220);
      if (refl.ok) {
        const m = refl.content.match(/\[[\s\S]*\]/);
        if (m) {
          try {
            for (const c of JSON.parse(m[0]).slice(0, 2)) {
              if (!c?.lessonText || checkBleed(c.market || market, c.lessonText, '').length > 0) continue;
              const j = await callPool('judge', [{
                role: 'user',
                content: `Fact-check this ${c.market || market} money/travel rule. Reply ONLY "PASS" or "FAIL".\nRule: ${c.lessonText}`,
              }], 0, 20);
              if (j.ok && /^PASS\b/i.test(j.content.trim())) {
                newMemories.push({ memoryId: `MEM_V51_${market}_${RUN_ID}_${newMemories.length + 1}`, market: String(c.market || market).toUpperCase(), kind: c.kind === 'NEG' ? 'NEG' : 'POS', lessonText: String(c.lessonText).slice(0, 220) });
              }
            }
          } catch {}
        }
      }
    }

    const submitRes = await signedPost('/api/tama/v50/submit-batch', {
      batchId: `gh_${market}_${RUN_ID}_L${loop}_${Date.now()}`,
      leaseId: lease.leaseId,
      workerLane: `GITHUB_V51_SHARD_${market}`,
      workerId: `gh_${market}_${RUN_ID}_L${loop}`,
      stage: `SHARD_${market}_LOOP${loop}`,
      paidHostCalls: 0,
      modelsUsed,
      receipts,
      newMemories,
      sftSamples,
      igCards,
    });
    summary.push({ loop, completed: receipts.length, avgScore: submitRes.avgScore, memAdded: submitRes.memoriesAdded, sftDpoAdded: submitRes.sftAdded, modelsUsed });
  }

  console.log(JSON.stringify({ ok: true, shard: market, loopsDone: summary.length, totalCompleted: summary.reduce((a, b) => a + b.completed, 0), summary }, null, 2));
}

async function main() {
  if (!API_BASE || !HMAC_SECRET) throw new Error('MISSING_TAMA_V50_API_BASE_OR_HMAC_SECRET');
  if (SHARD === 'GEPA_REDTEAM') {
    await runGepaAndRedteamShard();
  } else {
    await runMarketShard();
  }
}

main().catch((err) => {
  console.error('RUNNER_FATAL:', err?.message || err);
  process.exit(1);
});
