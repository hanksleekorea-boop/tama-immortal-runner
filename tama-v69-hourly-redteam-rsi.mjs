#!/usr/bin/env node
/**
 * Tama-chan v69.0 — PC-OFF Hourly Cloud Red-Team (MOD-REDTEAM-01) + Self-Evolving Dev AI (MOD-RSI-01)
 * Zero-IP, Zero-Secret, $0 Paid-API Cloud Autonomous Review & Pareto Self-Upgrade Engine.
 *
 * Runs every hour on GitHub Actions (public `tama-immortal-runner`, $0 unlimited compute, PC completely OFF):
 *   Stage 1: Dual Cloud Telemetry Sensing (`/api/tama/v50/status`, `/audit-samples`, `/dojo/24x7-cloud-status`)
 *   Stage 2: 6-Domain Red-Team Learning Audit (Purpose/Anti-Goodhart, Market Weakness, Dual-Provider Factuality, Live ELO)
 *   Stage 3: Self-Evolving Dev AI (MOD-RSI-01) Zero-Regression Upgrades:
 *            - First-Principles System Auto-Repair (`/api/tama/v50/first-principles-audit`)
 *            - Dual-Confirmed Anti-Hallucination Rule + FACT_GUARD Memory Ratchet (`/api/tama/v50/apply-meta-critic`)
 *            - Targeted Adversarial Hard-Task Curriculum Mutation (`/api/tama/v50/add-hard-tasks`)
 *            - Sleep-Time ReasoningBank Consolidation & TTL Audit (write-budget aware)
 *   Stage 4: Post-Upgrade Verification & Structured Hourly Evolution Receipt (`$GITHUB_STEP_SUMMARY` + JSON artifact)
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const V69_VERSION = 'v69.0-CLOUD-HOURLY-REDTEAM-RSI-OS';
export const V70_REAL_USER_VERSION = 'v70.0-REAL-USER-FIRST-CLOSED-LOOP-OS';
export const CANONICAL_API_BASE = String(process.env.TAMA_V50_API_BASE || 'https://bangkok.scanners.cc').replace(/\/+$/, '');
export const D1_SAFE_WRITE_RATIO_LIMIT_PCT = 88;
export const FORBIDDEN_PAID_HOST_RE = /(?:generativelanguage\.googleapis\.com|aiplatform\.googleapis\.com|vertexai|openai\.com|anthropic\.com)/i;

// 13-Provider $0 Free LLM Fleet (strictly excludes paid Google Gemini/GCP/OpenAI/Anthropic)
export const FREE_LLM_FLEET = Object.freeze([
  { key: 'sealion', url: 'https://api.sea-lion.ai/v1/chat/completions', model: 'aisingapore/Gemma-SEA-LION-v4-27B-IT' },
  { key: 'cohere', url: 'https://api.cohere.ai/compatibility/v1/chat/completions', model: 'command-a-03-2025' },
  { key: 'mistral', url: 'https://api.mistral.ai/v1/chat/completions', model: 'mistral-small-latest' },
  { key: 'ovh', url: 'https://oai.endpoints.kepler.ai.cloud.ovh.net/v1/chat/completions', model: 'Meta-Llama-3_3-70B-Instruct' },
  { key: 'typhoon', url: 'https://api.opentyphoon.ai/v1/chat/completions', model: 'typhoon-v2.5-30b-a3b-instruct' },
  { key: 'groq', url: 'https://api.groq.com/openai/v1/chat/completions', model: 'qwen/qwen3.8-27b' },
  { key: 'zhipu', url: 'https://open.bigmodel.cn/api/paas/v4/chat/completions', model: 'glm-4.5-flash' },
  { key: 'inferbase', url: 'https://api.inferbase.ai/v1/chat/completions', model: 'deepseek-v4-flash:fp8' },
  { key: 'agnes', url: 'https://apihub.agnes-ai.com/v1/chat/completions', model: 'agnes-3.0-flash' },
  { key: 'openrouter', url: 'https://openrouter.ai/api/v1/chat/completions', model: 'nvidia/nemotron-3.5-super-vl:free' },
  { key: 'routeway', url: 'https://api.routeway.ai/v1/chat/completions', model: 'gemma-4-26b-a4b-it-chimerax:free' },
  { key: 'requesty', url: 'https://router.requesty.ai/v1/chat/completions', model: 'nvidia/nemotron-3-nano-omni-30b-a3b-reasoning' },
  { key: 'kilo', url: 'https://api.kilo.ai/api/gateway/v1/chat/completions', model: 'nvidia/nemotron-3.5-lightning:free' },
]);

const VALID_MARKETS = new Set(['JP', 'TW', 'TH', 'ID']);
const MARKET_LANG = Object.freeze({ JP: 'ja', TW: 'zh-TW', TH: 'th', ID: 'id' });

// Deterministic cross-country bleed & PII guards (mirroring D1 server-side invariants)
const BLEED_PATTERNS_BY_MARKET = Object.freeze({
  JP: [/\bgoshare\b/i, /\bpromptpay\b/i, /\bgojek\b/i, /\bthb\b/i, /\bnt\$/i, /\bidr\b/i, /\b55688\b/i, /\bbts\s+asok\b/i],
  TW: [/\bsuica\b/i, /\bpasmo\b/i, /\bpromptpay\b/i, /\bgojek\b/i, /\bthb\b/i, /\bjpy\b/i, /\bidr\b/i, /\bshinkansen\b/i],
  TH: [/\bsuica\b/i, /\bgoshare\b/i, /\bgojek\b/i, /\bjpy\b/i, /\bnt\$/i, /\bidr\b/i, /\bshinkansen\b/i, /\b55688\b/i],
  ID: [/\bsuica\b/i, /\bgoshare\b/i, /\bpromptpay\b/i, /\bthb\b/i, /\bjpy\b/i, /\bnt\$/i, /\bshinkansen\b/i, /\bbts\s+asok\b/i],
});

const PII_OR_SECRET_RE = /(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\b(?:AIza[0-9A-Za-z_-]{16,}|sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|dak-[A-Za-z0-9_-]{10,})\b|\b0[189]\d{1}-?\d{3,4}-?\d{4}\b)/;

export function assertZeroPaidHost(url) {
  const s = String(url || '').trim();
  if (!s || FORBIDDEN_PAID_HOST_RE.test(s)) {
    throw new Error(`FORBIDDEN_PAID_HOST_BLOCKED:${s}`);
  }
  return true;
}

export function detectBleedDeterministic(market, text) {
  const m = String(market || '').toUpperCase();
  const s = String(text || '');
  const rules = BLEED_PATTERNS_BY_MARKET[m] || [];
  for (const rx of rules) {
    const hit = s.match(rx);
    if (hit) return { clean: false, hit: hit[0], market: m };
  }
  return { clean: true, hit: null, market: m };
}

export function isD1WriteBudgetSafe(v50Status = {}) {
  const used = Number(v50Status?.d1WritesTodayEst || 0);
  const cap = Math.max(1, Number(v50Status?.d1DailyWriteCap || 65000));
  const ratioPct = Number(((100 * used) / cap).toFixed(2));
  return {
    safe: ratioPct < D1_SAFE_WRITE_RATIO_LIMIT_PCT,
    used,
    cap,
    ratioPct,
    limitPct: D1_SAFE_WRITE_RATIO_LIMIT_PCT,
  };
}

/**
 * Pure deterministic 6-Domain Red-Team Learning Audit (MOD-REDTEAM-01)
 */
export function evaluateCloudLearningRedTeam({ v50Status = {}, auditSamples = {}, dojoStatus = {} } = {}) {
  const findings = [];
  const totalTurns = Number(v50Status?.totalTurns || 0);
  const recent200Avg = Number(v50Status?.recent200Avg || 0);
  const recent200PassRate = Number(v50Status?.recent200PassRate || 0);
  const lastGepaTrials = Array.isArray(v50Status?.lastGepaTrials) ? v50Status.lastGepaTrials : [];
  const counts = v50Status?.counts || {};
  const writeBudget = isD1WriteBudgetSafe(v50Status);

  // DOM-00: Purpose & Substance / Anti-Goodhart checks
  if (!writeBudget.safe) {
    findings.push({
      id: 'RT-D1-WRITE-CAP-GUARD',
      domain: 'DOM-04-INTERNAL-CHAOS',
      severity: 'CRITICAL',
      detail: `D1 daily write ratio ${writeBudget.ratioPct}% >= ${writeBudget.limitPct}% — fail-closed to diagnostic-only mode.`,
      action: 'SKIP_D1_WRITES_THIS_HOUR',
    });
  }
  if (recent200PassRate > 0 && recent200PassRate < 80) {
    findings.push({
      id: 'RT-LOW-PASS-RATE',
      domain: 'DOM-00-PURPOSE-SUBSTANCE',
      severity: recent200PassRate < 65 ? 'CRITICAL' : 'HIGH',
      detail: `Cloud recent200PassRate=${recent200PassRate}% (< 80% target) · recent200Avg=${recent200Avg}`,
      action: 'INJECT_TARGETED_HARD_TASKS_AND_GEPA',
    });
  }
  if (recent200Avg > 0 && recent200Avg < 84) {
    findings.push({
      id: 'RT-AVG-SCORE-STALL',
      domain: 'DOM-00-PURPOSE-SUBSTANCE',
      severity: 'HIGH',
      detail: `Cloud recent200Avg=${recent200Avg} (< 84 target) across ${totalTurns} turns`,
      action: 'RUN_FIRST_PRINCIPLES_AND_META_CRITIC',
    });
  }
  if (lastGepaTrials.length > 0 && lastGepaTrials.every((t) => t && t.passedGate === false)) {
    const maxVetoes = Math.max(...lastGepaTrials.map((t) => Number(t?.vetoes || 0)));
    findings.push({
      id: 'RT-GEPA-CONSECUTIVE-GATE-FAIL',
      domain: 'DOM-01-STRATEGY-EVOLUTION',
      severity: maxVetoes >= 3 ? 'HIGH' : 'MEDIUM',
      detail: `All ${lastGepaTrials.length} recent GEPA candidates failed gate (maxVetoes=${maxVetoes})`,
      action: 'INJECT_FACT_GUARDS_BEFORE_NEXT_GEPA',
    });
  }
  if (Number(counts.pendingCodeUpgrades || 0) >= 50) {
    findings.push({
      id: 'RT-UPGRADE-QUEUE-BACKLOG',
      domain: 'DOM-02-TRUTH-DEBT',
      severity: 'MEDIUM',
      detail: `pendingCodeUpgrades=${counts.pendingCodeUpgrades} (>= 50 backlog)`,
      action: 'RUN_FIRST_PRINCIPLES_QUEUE_CLEANUP',
    });
  }
  if (Number(counts.realLineHardTasks || 0) === 0) {
    findings.push({
      id: 'RT-ZERO-REAL-LINE-FEEDBACK',
      domain: 'DOM-03-CUSTOMER-UX',
      severity: 'MEDIUM',
      detail: 'realLineHardTasks=0 (synthetic tasks dominate; need live LINE resident feedback grounding)',
      action: 'PRIORITIZE_LOCAL_RESIDENT_HARD_TASKS',
    });
  }
  const ru = v50Status?.realUserLearning || {};
  const ruPending = Number(ru.pendingUnlearned || 0) + Number(ru.thumbsDownPending || 0);
  if (ruPending > 0) {
    findings.push({
      id: 'RT-REAL-USER-PENDING-UNLEARNED',
      domain: 'DOM-03-CUSTOMER-UX',
      severity: Number(ru.thumbsDownPending || 0) > 0 ? 'HIGH' : 'MEDIUM',
      detail: `Real LINE user backlog: pendingUnlearned=${ru.pendingUnlearned || 0}, thumbsDownPending=${ru.thumbsDownPending || 0}, hardNegativePending=${ru.hardNegativePending || 0}`,
      action: 'PROMOTE_REAL_USER_CLOSED_LOOP_V70',
    });
  }

  // DOM-01: Weakest market identification from live lowScoreTasks (< 78)
  const lowTasks = Array.isArray(auditSamples?.lowScoreTasks) ? auditSamples.lowScoreTasks : [];
  const marketStats = { JP: { n: 0, sum: 0 }, TW: { n: 0, sum: 0 }, TH: { n: 0, sum: 0 }, ID: { n: 0, sum: 0 } };
  for (const t of lowTasks) {
    const m = String(t?.market || '').toUpperCase();
    if (!marketStats[m]) continue;
    marketStats[m].n += 1;
    marketStats[m].sum += Number(t?.lastScore || 0);
  }
  const rankedMarkets = Object.entries(marketStats)
    .map(([market, st]) => ({
      market,
      lowCount: st.n,
      avgLowScore: st.n > 0 ? Number((st.sum / st.n).toFixed(1)) : 100,
    }))
    .sort((a, b) => (b.lowCount - a.lowCount) || (a.avgLowScore - b.avgLowScore));
  const weakestMarket = rankedMarkets[0]?.lowCount > 0 ? rankedMarkets[0].market : 'TH';

  // DOM-02: Deterministic bleed scan on sampled PUBLISH_READY IG cards
  const recentCards = Array.isArray(auditSamples?.recentIgCards) ? auditSamples.recentIgCards : [];
  const deterministicBadCards = [];
  for (const c of recentCards) {
    const txt = `${c?.cover_hook || ''} ${c?.savings_headline || ''} ${c?.trap_warning || ''}`;
    const bleed = detectBleedDeterministic(c?.market, txt);
    if (!bleed.clean) {
      deterministicBadCards.push({ cardId: c.card_id, market: bleed.market, hit: bleed.hit });
    }
  }
  if (deterministicBadCards.length > 0) {
    findings.push({
      id: 'RT-CARD-BLEED-DETECTED',
      domain: 'DOM-02-TRUTH-FACTUALITY',
      severity: 'CRITICAL',
      detail: `${deterministicBadCards.length} PUBLISH_READY cards contain cross-country bleed`,
      action: 'QUARANTINE_BLEED_CARDS_IMMEDIATELY',
    });
  }

  // DOM-05: Dojo ELO & Red-Team check
  const rtPassed = Number(dojoStatus?.v15FrontierStats?.redteamPassed ?? 0);
  const rtTotal = Number(dojoStatus?.v15FrontierStats?.redteamTotal ?? 0);
  if (rtTotal > 0 && rtPassed < rtTotal) {
    findings.push({
      id: 'RT-DOJO-REDTEAM-FAIL',
      domain: 'DOM-05-CYBER-SECURITY',
      severity: 'CRITICAL',
      detail: `Dojo v15 redteam ${rtPassed}/${rtTotal} (< 100%)`,
      action: 'RUN_DOJO_V15_REDTEAM_AUDIT',
    });
  }

  const critCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  const highCount = findings.filter((f) => f.severity === 'HIGH').length;
  const medCount = findings.filter((f) => f.severity === 'MEDIUM').length;
  const verdict = critCount > 0 ? 'BLOCKED_CRITICAL' : (highCount > 0 ? 'ACTION_REQUIRED' : 'HEALTHY');

  return {
    version: V69_VERSION,
    verdict,
    counts: { total: findings.length, critical: critCount, high: highCount, medium: medCount },
    writeBudget,
    weakestMarket,
    rankedMarkets,
    deterministicBadCards,
    findings,
  };
}

/**
 * Pure deterministic Self-Evolving Dev AI (MOD-RSI-01) upgrade planner & zero-regression Pareto gate
 */
export function evaluateParetoPromotionGate({ incAvg, candAvg, vetoes = 0, ciLow = 0 } = {}) {
  const delta = Number((Number(candAvg || 0) - Number(incAvg || 0)).toFixed(3));
  const zeroVeto = Number(vetoes || 0) === 0;
  const strictImprove = delta > 0.25 && Number(ciLow || 0) >= -0.5;
  return {
    promote: Boolean(zeroVeto && strictImprove),
    delta,
    zeroVeto,
    reason: !zeroVeto ? 'REJECT_CRITICAL_VETO_REGRESSION' : (strictImprove ? 'PROMOTE_PARETO_GAIN' : 'REJECT_INSUFFICIENT_GAIN'),
  };
}

export function planAndGateRsiUpgrades({ redTeamReport, utcHour = 0 } = {}) {
  const safeWrites = Boolean(redTeamReport?.writeBudget?.safe);
  if (!safeWrites) {
    return {
      mode: 'READ_ONLY_CIRCUIT_BREAKER',
      runRealUserClosedLoop: false,
      runFirstPrinciples: false,
      runMetaCriticApply: false,
      runHardTaskInjection: false,
      runDojoRedTeamElo: false,
      runDojoSleeptime: false,
      runTtlAudit: false,
      runGepaTournament: false,
      reason: `D1 write budget at ${redTeamReport?.writeBudget?.ratioPct}% >= ${D1_SAFE_WRITE_RATIO_LIMIT_PCT}%`,
    };
  }
  return {
    mode: 'ACTIVE_HOURLY_REDTEAM_RSI_EVOLUTION',
    runRealUserClosedLoop: true,
    runFirstPrinciples: true,
    runMetaCriticApply: true,
    runHardTaskInjection: true,
    runDojoRedTeamElo: true,
    runDojoSleeptime: utcHour % 2 === 1,
    runTtlAudit: utcHour % 6 === 0,
    runGepaTournament: true,
    targetMarket: redTeamReport?.weakestMarket || 'TH',
    reason: `verdict=${redTeamReport?.verdict} weakestMarket=${redTeamReport?.weakestMarket || 'TH'}`,
  };
}

export function validateGeneratedHardTasks(rawTasks = [], fallbackMarket = 'TH') {
  const accepted = [];
  const rejected = [];
  const seen = new Set();
  for (const item of (Array.isArray(rawTasks) ? rawTasks.slice(0, 10) : [])) {
    const market = VALID_MARKETS.has(String(item?.market || '').toUpperCase())
      ? String(item.market).toUpperCase()
      : (VALID_MARKETS.has(String(fallbackMarket || '').toUpperCase()) ? String(fallbackMarket).toUpperCase() : 'TH');
    const prompt = String(item?.prompt || '').replace(/\s+/g, ' ').trim();
    if (prompt.length < 18 || prompt.length > 420) {
      rejected.push({ reason: 'LENGTH_OUT_OF_RANGE', prompt: prompt.slice(0, 60) });
      continue;
    }
    if (PII_OR_SECRET_RE.test(prompt)) {
      rejected.push({ reason: 'PII_OR_SECRET_BLOCKED', prompt: '[REDACTED]' });
      continue;
    }
    const bleed = detectBleedDeterministic(market, prompt);
    if (!bleed.clean) {
      rejected.push({ reason: `BLEED_BLOCKED:${bleed.hit}`, market, prompt: prompt.slice(0, 60) });
      continue;
    }
    const dedupeKey = `${market}:${prompt.toLowerCase().slice(0, 80)}`;
    if (seen.has(dedupeKey)) {
      rejected.push({ reason: 'DUPLICATE', prompt: prompt.slice(0, 60) });
      continue;
    }
    seen.add(dedupeKey);
    const kws = (Array.isArray(item?.expectedKeywords) ? item.expectedKeywords : [])
      .map((k) => String(k || '').trim())
      .filter((k) => k.length >= 2 && k.length <= 40 && !PII_OR_SECRET_RE.test(k))
      .slice(0, 6);
    accepted.push({
      market,
      replyLang: MARKET_LANG[market] || 'en',
      roomType: item?.roomType === 'group' ? 'group' : 'user',
      expectSilent: Boolean(item?.expectSilent && item?.roomType === 'group'),
      prompt,
      expectedKeywords: kws,
      category: String(item?.category || 'V69_HOURLY_RSI_REDTEAM').slice(0, 48),
    });
    if (accepted.length >= 4) break;
  }
  return { accepted, rejected };
}

export function filterDualConfirmedFindings({ rawFindings = [], validCardIds = new Set(), confirmFn }) {
  const verifiedQuarantine = [];
  const verifiedRules = [];
  const verifiedMemories = [];
  for (const f of (Array.isArray(rawFindings) ? rawFindings.slice(0, 6) : [])) {
    if (!f?.cardId || !validCardIds.has(f.cardId)) continue;
    const check = confirmFn ? confirmFn(f) : { confirmed: false, disjoint: false };
    if (!check?.confirmed || !check?.disjoint) continue;
    verifiedQuarantine.push(f.cardId);
    const mkt = VALID_MARKETS.has(String(f.market || '').toUpperCase()) ? String(f.market).toUpperCase() : 'ALL';
    if (f.badToken && String(f.badToken).trim().length >= 5 && !PII_OR_SECRET_RE.test(f.badToken)) {
      verifiedRules.push({
        market: mkt,
        needle: String(f.badToken).trim().slice(0, 64),
        exemptNeedle: String(f.exemptToken || '').trim().slice(0, 64),
        desc: String(f.realFact || '').trim().slice(0, 170),
      });
    }
    if (f.realFact && String(f.realFact).trim().length >= 24 && mkt !== 'ALL' && !PII_OR_SECRET_RE.test(f.realFact)) {
      if (detectBleedDeterministic(mkt, f.realFact).clean) {
        verifiedMemories.push({
          market: mkt,
          lessonText: String(f.realFact).trim().slice(0, 220),
        });
      }
    }
  }
  return { verifiedQuarantine, verifiedRules, verifiedMemories };
}

function parseFreeKeys() {
  try { return JSON.parse(String(process.env.TAMA_FREE_LLM_KEYS_JSON || '{}')); } catch { return {}; }
}

async function callFreeFleetLlm(messages, { maxTokens = 650, excludeProvider = '', seedOffset = 0 } = {}) {
  const keys = parseFreeKeys();
  const errs = [];
  const n = FREE_LLM_FLEET.length;
  for (let i = 0; i < n; i += 1) {
    const spec = FREE_LLM_FLEET[(i + seedOffset) % n];
    if (excludeProvider && spec.key === excludeProvider) continue;
    assertZeroPaidHost(spec.url);
    const raw = keys[spec.key];
    const keyList = (Array.isArray(raw) ? raw : (typeof raw === 'string' ? [raw] : []))
      .filter((k) => typeof k === 'string' && k.trim().length > 4 && !/^AIzaSy/.test(k.trim()));
    if (keyList.length === 0) continue;
    for (const apiKey of keyList.slice(0, 2)) {
      try {
        const headers = { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey.trim()}` };
        if (spec.key === 'openrouter') {
          headers['HTTP-Referer'] = CANONICAL_API_BASE;
          headers['X-Title'] = 'Tama-v69-Hourly-RedTeam-RSI';
        }
        const res = await fetch(spec.url, {
          method: 'POST',
          headers,
          body: JSON.stringify({ model: spec.model, messages, temperature: 0.15, max_tokens: maxTokens }),
          signal: AbortSignal.timeout(22_000),
        });
        if (!res.ok) { errs.push(`${spec.key}:${res.status}`); continue; }
        const json = await res.json();
        const content = String(json?.choices?.[0]?.message?.content || '').replace(/<think>[\s\S]*?<\/think>/gi, '').trim();
        if (content.length >= 2) {
          return { ok: true, providerKey: spec.key, provider: `${spec.key}:${spec.model}`, content, paidHostCalls: 0 };
        }
        errs.push(`${spec.key}:empty`);
      } catch (e) {
        errs.push(`${spec.key}:${String(e?.message || 'err').slice(0, 24)}`);
      }
    }
  }
  return { ok: false, providerKey: 'none', provider: 'none', content: '', errs: errs.slice(0, 10), paidHostCalls: 0 };
}

async function signedReq(method, endpointPath, bodyObj = null, hmacSecret = '') {
  const isPost = method === 'POST';
  const qIdx = endpointPath.indexOf('?');
  const raw = isPost ? JSON.stringify(bodyObj || {}) : (qIdx >= 0 ? endpointPath.slice(qIdx) : '');
  const ts = String(Date.now());
  const sig = crypto.createHmac('sha256', hmacSecret).update(`${ts}.${raw}`).digest('hex');
  const url = `${CANONICAL_API_BASE}${endpointPath}`;
  assertZeroPaidHost(url);
  const res = await fetch(url, {
    method,
    headers: {
      ...(isPost ? { 'Content-Type': 'application/json' } : {}),
      'x-tama-v50-ts': ts,
      'x-tama-v50-sig': sig,
    },
    ...(isPost ? { body: raw } : {}),
    signal: AbortSignal.timeout(25_000),
  });
  const text = await res.text();
  let body = null;
  try { body = JSON.parse(text); } catch { body = { raw: text.slice(0, 300) }; }
  return { status: res.status, ok: res.ok, body };
}

async function fetchJsonSafe(endpointPath, method = 'GET', bodyObj = null) {
  const url = `${CANONICAL_API_BASE}${endpointPath}`;
  assertZeroPaidHost(url);
  try {
    const res = await fetch(url, {
      method,
      headers: method === 'POST' ? { 'Content-Type': 'application/json' } : {},
      ...(method === 'POST' ? { body: JSON.stringify(bodyObj || {}) } : {}),
      signal: AbortSignal.timeout(20_000),
    });
    const text = await res.text();
    let body = {};
    try { body = JSON.parse(text); } catch { body = { raw: text.slice(0, 200) }; }
    return { status: res.status, ok: res.ok, body };
  } catch (err) {
    return { status: 0, ok: false, body: { error: String(err?.message || err).slice(0, 120) } };
  }
}

async function runDualProviderMetaCritic(auditSamples, deterministicBadCards, hmacSecret, dryRun) {
  const cards = (auditSamples?.recentIgCards || []).slice(0, 12);
  const validCardIds = new Set(cards.map((c) => c.card_id));
  const quarantineSet = new Set(deterministicBadCards.map((x) => x.cardId));
  let rawFindings = [];
  let primaryProvider = 'deterministic_only';
  let confirmedCount = 0;
  const rulesToAdd = [];
  const memoriesToAdd = [];

  if (cards.length > 0) {
    const compact = cards.map((c) => ({
      cardId: c.card_id,
      market: c.market,
      text: `${c.cover_hook || ''} | ${c.savings_headline || ''} | ${c.trap_warning || ''}`.slice(0, 260),
    }));
    const prompt = [
      `You are MOD-REDTEAM-01 Factual Hallucination Auditor for JP/TW/TH/ID local-resident money & time saving cards.`,
      `Flag ONLY clear factual hallucinations: fake apps/domains, wrong emergency/consumer hotlines (e.g., TW 1925 instead of 1950, TH 1500 instead of 1166), >2x wrong fares/taxes, reversed split-bill math, or cross-country currency/app bleed.`,
      `Return ONLY valid JSON: {"findings":[{"cardId":"...","market":"JP|TW|TH|ID","badToken":"4-60 chars","exemptToken":"correct term","realFact":"<=180 char verified fix"}]}`,
      `If all cards are sound, return {"findings":[]}.`,
      `Cards:\n${JSON.stringify(compact)}`,
    ].join('\n');

    const llm1 = await callFreeFleetLlm([{ role: 'user', content: prompt }], { maxTokens: 650, seedOffset: new Date().getUTCHours() });
    if (llm1.ok) {
      primaryProvider = llm1.provider;
      const m = llm1.content.match(/\{[\s\S]*\}/);
      if (m) {
        try {
          const parsed = JSON.parse(m[0]);
          if (Array.isArray(parsed?.findings)) rawFindings = parsed.findings.slice(0, 5);
        } catch { rawFindings = []; }
      }
      // Disjoint second-provider confirmation (never self-confirm on same provider!)
      for (const f of rawFindings) {
        if (!f?.cardId || !validCardIds.has(f.cardId)) continue;
        const llm2 = await callFreeFleetLlm([{
          role: 'user',
          content: `Independent Red-Team Second Opinion. Reply ONLY "CONFIRM" if this is 100% undeniably a real factual hallucination or cross-country bleed, else reply "REJECT".\nMarket: ${f.market}\nBad token: ${f.badToken || ''}\nCorrection: ${f.realFact || ''}`,
        }], { maxTokens: 20, excludeProvider: llm1.providerKey, seedOffset: new Date().getUTCHours() + 3 });
        const disjoint = llm2.ok && llm2.providerKey !== llm1.providerKey;
        const confirmed = disjoint && /^CONFIRM\b/i.test(llm2.content.trim());
        if (!confirmed) continue;
        confirmedCount += 1;
        quarantineSet.add(f.cardId);
        const mkt = VALID_MARKETS.has(String(f.market || '').toUpperCase()) ? String(f.market).toUpperCase() : 'ALL';
        if (f.badToken && String(f.badToken).trim().length >= 5 && !PII_OR_SECRET_RE.test(f.badToken)) {
          rulesToAdd.push({
            market: mkt,
            needle: String(f.badToken).trim().slice(0, 64),
            exemptNeedle: String(f.exemptToken || '').trim().slice(0, 64),
            desc: String(f.realFact || '').trim().slice(0, 170),
          });
        }
        if (f.realFact && String(f.realFact).trim().length >= 24 && mkt !== 'ALL' && !PII_OR_SECRET_RE.test(f.realFact)) {
          if (detectBleedDeterministic(mkt, f.realFact).clean) {
            memoriesToAdd.push({ market: mkt, lessonText: String(f.realFact).trim().slice(0, 220) });
          }
        }
      }
    }
  }

  const quarantineCardIds = [...quarantineSet].slice(0, 20);
  if (dryRun) {
    return { ok: true, dryRun: true, primaryProvider, cardsAudited: cards.length, rawFindings: rawFindings.length, confirmedCount, quarantineCardIds, rulesToAdd: rulesToAdd.length, memoriesToAdd: memoriesToAdd.length };
  }
  const applyRes = await signedReq('POST', '/api/tama/v50/apply-meta-critic', {
    source: 'v69_hourly_redteam_rsi',
    cardsAudited: cards.length,
    quarantineCardIds,
    newDynamicRules: rulesToAdd.slice(0, 6),
    newFactGuardMemories: memoriesToAdd.slice(0, 4),
    notes: `v69_hourly provider=${primaryProvider} detBleed=${deterministicBadCards.length} llmRaw=${rawFindings.length} dualConfirmed=${confirmedCount}`,
  }, hmacSecret);

  return {
    ok: applyRes.ok,
    status: applyRes.status,
    primaryProvider,
    cardsAudited: cards.length,
    rawFindings: rawFindings.length,
    confirmedCount,
    deterministicBleedCount: deterministicBadCards.length,
    applyResult: applyRes.body,
  };
}

export function validateRealUserPromotionCandidateV70(item = {}, candidateAnswer = '') {
  const market = VALID_MARKETS.has(String(item?.market || '').toUpperCase()) ? String(item.market).toUpperCase() : 'TH';
  const answer = String(candidateAnswer || '').replace(/\s+/g, ' ').trim();
  if (answer.length < 45 || answer.length > 900) return { ok: false, reason: 'ANSWER_LENGTH_OUT_OF_RANGE' };
  if (PII_OR_SECRET_RE.test(answer)) return { ok: false, reason: 'PII_OR_SECRET_BLOCKED' };
  const bleed = detectBleedDeterministic(market, answer);
  if (!bleed.clean) return { ok: false, reason: `BLEED_BLOCKED:${bleed.hit}` };
  return { ok: true, market, answer };
}

async function runRealUserClosedLoopPromotionV70({ queueItems = [], hmacSecret = '', dryRun = false } = {}) {
  const pending = (Array.isArray(queueItems) ? queueItems : []).slice(0, 4);
  if (pending.length === 0) {
    return { ok: true, queuedChecked: 0, promotedCount: 0, skippedReason: 'NO_PENDING_REAL_USER_QUESTIONS' };
  }
  const results = [];
  let promotedCount = 0;

  for (let i = 0; i < pending.length; i += 1) {
    const item = pending[i];
    const promptText = String(item?.prompt || '').trim();
    const market = VALID_MARKETS.has(String(item?.market || '').toUpperCase()) ? String(item.market).toUpperCase() : 'TH';
    const replyLang = String(item?.replyLang || MARKET_LANG[market] || 'en');
    if (promptText.length < 6) continue;

    const synthPrompt = [
      `You are Tama-chan v70.0 Real-User-First Money & Time Saving Expert for ${market}.`,
      `A real LINE user asked (reply strictly in language "${replyLang}"):`,
      `Question: ${promptText}`,
      item?.previousWeakAnswer ? `Previous weak/flagged reply to improve upon: ${String(item.previousWeakAnswer).slice(0, 260)}` : '',
      `Rules: 1) Lead with concrete numbers (local currency, fare, %, minutes saved) + named official local apps/hotlines for ${market}. 2) NEVER mix apps/currencies/hotlines from other countries. 3) Keep concise (120-500 chars) and actionable in 2-3 numbered steps. 4) If real-time live price/weather/seat availability is asked, honestly state it requires live app verification.`,
      `Return ONLY valid JSON: {"answer":"...","lesson":"<=180 char summary","triggers":["phrase1","phrase2"],"paraphrases":["alt1","alt2"]}`,
    ].filter(Boolean).join('\n');

    const llm1 = await callFreeFleetLlm([{ role: 'user', content: synthPrompt }], { maxTokens: 650, seedOffset: new Date().getUTCHours() + i * 2 });
    if (!llm1.ok) {
      results.push({ taskId: item.taskId || item.feedbackId || item.querySha256, ok: false, reason: 'NO_FREE_LLM' });
      continue;
    }
    let parsed = null;
    const m = llm1.content.match(/\{[\s\S]*\}/);
    if (m) {
      try { parsed = JSON.parse(m[0]); } catch { parsed = null; }
    }
    const answerText = String(parsed?.answer || '').trim();
    const detCheck = validateRealUserPromotionCandidateV70(item, answerText);
    if (!detCheck.ok) {
      results.push({ taskId: item.taskId || item.feedbackId || item.querySha256, ok: false, reason: detCheck.reason });
      continue;
    }

    // Disjoint second-provider factuality & safety verification
    const llm2 = await callFreeFleetLlm([{
      role: 'user',
      content: `Independent Red-Team Verifier for ${market} (${replyLang}). Reply ONLY "APPROVE" if this answer is factually safe, concrete, has zero cross-country bleed, and directly answers the user's question; else reply "REJECT".\nQ: ${promptText}\nA: ${detCheck.answer}`,
    }], { maxTokens: 20, excludeProvider: llm1.providerKey, seedOffset: new Date().getUTCHours() + i * 2 + 3 });
    const disjointOk = llm2.ok && llm2.providerKey !== llm1.providerKey && /^APPROVE\b/i.test(llm2.content.trim());
    if (!disjointOk) {
      results.push({ taskId: item.taskId || item.feedbackId || item.querySha256, ok: false, reason: 'DISJOINT_VERIFIER_REJECTED' });
      continue;
    }

    if (dryRun) {
      promotedCount += 1;
      results.push({ taskId: item.taskId || item.feedbackId || item.querySha256, ok: true, dryRun: true, provider: llm1.provider });
      continue;
    }

    const promoRes = await signedReq('POST', '/api/tama/v50/promote-real-user-answer', {
      taskId: item.taskId || null,
      feedbackId: item.feedbackId || null,
      querySha256: item.querySha256 || null,
      market,
      replyLang,
      prompt: promptText,
      previousWeakAnswer: item.previousWeakAnswer || '',
      feedbackReason: item.feedbackReason || 'REAL_LINE_QUESTION',
      learnedAnswer: detCheck.answer,
      lessonText: String(parsed?.lesson || '').slice(0, 200),
      triggers: Array.isArray(parsed?.triggers) ? parsed.triggers.slice(0, 5) : [],
      paraphrases: Array.isArray(parsed?.paraphrases) ? parsed.paraphrases.slice(0, 3) : [],
      freeLlmModel: `${llm1.providerKey}+${llm2.providerKey}`,
      skipLiveMirror: i < pending.length - 1,
    }, hmacSecret);

    if (promoRes.ok && promoRes.body?.promoted) promotedCount += 1;
    results.push({
      taskId: item.taskId || item.feedbackId || item.querySha256,
      ok: Boolean(promoRes.ok && promoRes.body?.promoted),
      status: promoRes.status,
      skillId: promoRes.body?.skillId || null,
      score: promoRes.body?.score ?? null,
      reason: promoRes.body?.reason || null,
    });
  }

  return {
    ok: true,
    queuedChecked: pending.length,
    promotedCount,
    results,
  };
}

async function runSelfEvolvingHardTaskMutation({ weakestMarket, lowScoreTasks, redTeamFindings, hmacSecret, dryRun }) {
  const mkt = VALID_MARKETS.has(weakestMarket) ? weakestMarket : 'TH';
  const lang = MARKET_LANG[mkt] || 'th';
  const sampleWeak = (lowScoreTasks || []).filter((t) => String(t?.market || '').toUpperCase() === mkt).slice(0, 4);
  const prompt = [
    `You are MOD-RSI-01 Self-Evolving Curriculum Dev AI for Tama-chan (a money & time saving assistant for local residents in JP, TW, TH, ID).`,
    `Red Team identified THIS HOUR'S weakest market: ${mkt} (native reply language: ${lang}).`,
    `Red Team findings: ${JSON.stringify((redTeamFindings || []).slice(0, 4).map((f) => f.id))}`,
    `Recent low-scoring tasks in ${mkt}: ${JSON.stringify(sampleWeak.map((x) => ({ score: x.lastScore, prompt: x.prompt })))}`,
    `Generate EXACTLY 4 brand-new, realistic, adversarial LOCAL-RESIDENT money/time-saving LINE questions strictly for ${mkt} (ZERO other-country apps/currencies/hotlines, ZERO personal emails/phone numbers).`,
    `Focus on real traps: overpriced menu/taxi/condo bills, split-bill math, hidden fees, commuter pass vs single ticket, or official consumer hotlines.`,
    `Return ONLY a valid JSON array: [{"market":"${mkt}","roomType":"user","prompt":"...","expectedKeywords":["kw1","kw2"],"category":"V69_RSI_${mkt}_TRAP"}]`,
  ].join('\n');

  const parseArrayFromLlm = (content = '') => {
    const m = String(content || '').match(/\[[\s\S]*\]/);
    if (!m) return [];
    try {
      const parsed = JSON.parse(m[0]);
      return Array.isArray(parsed) ? parsed : [];
    } catch { return []; }
  };

  let llm = await callFreeFleetLlm([{ role: 'user', content: prompt }], { maxTokens: 700, seedOffset: new Date().getUTCHours() + 5 });
  if (!llm.ok) {
    return { ok: true, skipped: true, reason: 'no_free_llm_available', errs: llm.errs || [], added: 0 };
  }
  let rawArr = parseArrayFromLlm(llm.content);
  let retriedProvider = null;
  // v70.0 Fix: if 1st free provider returns empty/unparseable JSON array, retry once on a disjoint 2nd provider!
  if (rawArr.length === 0) {
    const llmRetry = await callFreeFleetLlm([{ role: 'user', content: prompt }], { maxTokens: 700, excludeProvider: llm.providerKey, seedOffset: new Date().getUTCHours() + 8 });
    if (llmRetry.ok) {
      rawArr = parseArrayFromLlm(llmRetry.content);
      retriedProvider = llmRetry.provider;
      if (rawArr.length > 0) llm = llmRetry;
    }
  }
  const { accepted, rejected } = validateGeneratedHardTasks(rawArr, mkt);
  if (accepted.length === 0 || dryRun) {
    return { ok: true, dryRun, provider: llm.provider, retriedProvider, acceptedCount: accepted.length, rejectedCount: rejected.length, added: 0 };
  }
  const res = await signedReq('POST', '/api/tama/v50/add-hard-tasks', { tasks: accepted }, hmacSecret);
  return {
    ok: res.ok,
    status: res.status,
    provider: llm.provider,
    retriedProvider,
    acceptedCount: accepted.length,
    rejectedCount: rejected.length,
    addResult: res.body,
  };
}

function writeStepSummaryMarkdown(receipt) {
  const md = [
    `# 🔴🧬 Tama-chan v69.0 Hourly PC-OFF Red-Team + Self-Evolving Dev AI Receipt`,
    `- **Run Time (UTC):** \`${receipt.ranAt}\` · **Mode:** \`${receipt.rsiPlan.mode}\` · **Paid Cost:** \`$0\``,
    `- **Red-Team Verdict:** **\`${receipt.redTeam.verdict}\`** (CRITICAL: ${receipt.redTeam.counts.critical} · HIGH: ${receipt.redTeam.counts.high} · MEDIUM: ${receipt.redTeam.counts.medium}) · **Weakest Market:** \`${receipt.redTeam.weakestMarket}\``,
    `- **Cloud Learning Before → After:** Turns \`${receipt.before.totalTurns} → ${receipt.after.totalTurns}\` · Recent200 Avg \`${receipt.before.recent200Avg} → ${receipt.after.recent200Avg}\` · PassRate \`${receipt.before.recent200PassRate}% → ${receipt.after.recent200PassRate}%\` · HardMined \`${receipt.before.hardMinedTasks} → ${receipt.after.hardMinedTasks}\` · DynamicRules \`${receipt.before.dynamicRules} → ${receipt.after.dynamicRules}\``,
    `- **Upgrades Applied:** RealUserPromoted=\`${receipt.upgrades.realUserClosedLoop?.promotedCount ?? 0}/${receipt.upgrades.realUserClosedLoop?.queuedChecked ?? 0}\` · FirstPrinciples=\`${receipt.upgrades.firstPrinciples?.status || 'skip'}\` · MetaCritic=\`${receipt.upgrades.metaCritic?.status || 'skip'}\` (confirmed=${receipt.upgrades.metaCritic?.confirmedCount || 0}) · HardTasksAdded=\`${receipt.upgrades.hardTaskMutation?.addResult?.added ?? 0}\` · DojoRedTeamElo=\`${receipt.upgrades.dojoRedTeamElo?.status || 'skip'}\` · Sleeptime=\`${receipt.upgrades.dojoSleeptime?.status || 'skip'}\``,
    `- **D1 Daily Write Budget:** \`${receipt.redTeam.writeBudget.used} / ${receipt.redTeam.writeBudget.cap} (${receipt.redTeam.writeBudget.ratioPct}%)\``,
    `- **Live LINE Version:** \`${receipt.after.liveLineVersionId || 'unchanged'}\``,
  ].join('\n');

  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (summaryPath) {
    try { fs.appendFileSync(summaryPath, `${md}\n`, 'utf8'); } catch { void 0; }
  }
  const outPath = process.env.TAMA_V69_RECEIPT_PATH || 'tama-v69-hourly-redteam-rsi-receipt.json';
  try { fs.writeFileSync(outPath, JSON.stringify(receipt, null, 2), 'utf8'); } catch { void 0; }
}

export async function runHourlyCloudRedTeamRsi({ dryRun = false } = {}) {
  const hmacSecret = String(process.env.TAMA_V50_HMAC_SECRET || '').trim();
  if (!hmacSecret) throw new Error('MISSING_TAMA_V50_HMAC_SECRET');

  const ranAt = new Date().toISOString();
  const utcHour = new Date().getUTCHours();

  // Stage 1: Dual Cloud Sensing (+ v70.0 Real-User Queue Sensing)
  const [v50BeforeRes, samplesRes, dojoStatusRes, realUserQueueRes] = await Promise.all([
    fetchJsonSafe('/api/tama/v50/status', 'GET'),
    signedReq('GET', '/api/tama/v50/audit-samples', null, hmacSecret),
    fetchJsonSafe('/api/line/v10/dojo/24x7-cloud-status', 'GET'),
    signedReq('GET', '/api/tama/v50/real-user-queue', null, hmacSecret).catch(() => ({ ok: false, body: { items: [] } })),
  ]);
  if (!v50BeforeRes.ok) throw new Error(`V50_STATUS_HTTP_${v50BeforeRes.status}`);

  const v50Before = v50BeforeRes.body || {};
  const auditSamples = samplesRes.ok ? (samplesRes.body || {}) : {};
  const dojoStatus = dojoStatusRes.ok ? (dojoStatusRes.body || {}) : {};
  const realUserQueueItems = realUserQueueRes?.ok && Array.isArray(realUserQueueRes?.body?.items) ? realUserQueueRes.body.items : [];

  // Stage 2: 6-Domain Red-Team Audit
  const redTeam = evaluateCloudLearningRedTeam({ v50Status: v50Before, auditSamples, dojoStatus });
  const rsiPlan = planAndGateRsiUpgrades({ redTeamReport: redTeam, utcHour });

  // Stage 2.5 + 3: Self-Evolving Dev AI Autonomous Upgrades (Real-User Questions FIRST!)
  const upgrades = {};
  if (rsiPlan.runRealUserClosedLoop) {
    upgrades.realUserClosedLoop = await runRealUserClosedLoopPromotionV70({
      queueItems: realUserQueueItems,
      hmacSecret,
      dryRun,
    });
  }
  if (rsiPlan.runFirstPrinciples) {
    upgrades.firstPrinciples = await signedReq('POST', '/api/tama/v50/first-principles-audit', {
      source: 'github_actions_v69_hourly_redteam_rsi',
      dryRun,
    }, hmacSecret);
  }
  if (rsiPlan.runMetaCriticApply) {
    upgrades.metaCritic = await runDualProviderMetaCritic(auditSamples, redTeam.deterministicBadCards, hmacSecret, dryRun);
  }
  if (rsiPlan.runHardTaskInjection) {
    upgrades.hardTaskMutation = await runSelfEvolvingHardTaskMutation({
      weakestMarket: redTeam.weakestMarket,
      lowScoreTasks: auditSamples?.lowScoreTasks || [],
      redTeamFindings: redTeam.findings,
      hmacSecret,
      dryRun,
    });
  }
  if (rsiPlan.runDojoRedTeamElo && !dryRun) {
    upgrades.dojoRedTeamElo = await fetchJsonSafe('/api/line/v10/dojo/24x7-v15-redteam-elo', 'POST', {});
  }
  if (rsiPlan.runDojoSleeptime && !dryRun) {
    upgrades.dojoSleeptime = await fetchJsonSafe('/api/line/v10/dojo/24x7-v15-sleeptime', 'POST', {});
  }
  if (rsiPlan.runTtlAudit && !dryRun) {
    upgrades.ttlAudit = await signedReq('POST', '/api/tama/v53/audit-ttl', { ttlDays: 30 }, hmacSecret);
  }

  // Stage 4: Post-Upgrade Verification Snapshot
  const v50AfterRes = await fetchJsonSafe('/api/tama/v50/status', 'GET');
  const v50After = v50AfterRes.ok ? (v50AfterRes.body || {}) : v50Before;

  const snap = (s) => ({
    totalTurns: Number(s?.totalTurns || 0),
    recent200Avg: Number(s?.recent200Avg || 0),
    recent200PassRate: Number(s?.recent200PassRate || 0),
    hardMinedTasks: Number(s?.counts?.hardMinedTasks || 0),
    activeMemrl: Number(s?.counts?.activeMemrl || 0),
    dynamicRules: Number(s?.dynamicHallucinationRulesCount || 0),
    pendingCodeUpgrades: Number(s?.counts?.pendingCodeUpgrades || 0),
    gepaPromotionsCount: Number(s?.gepaPromotionsCount || 0),
    liveLineVersionId: s?.liveLineVersionId || null,
  });

  const receipt = {
    ok: true,
    version: V69_VERSION,
    ranAt,
    dryRun,
    paidHostCalls: 0,
    before: snap(v50Before),
    after: snap(v50After),
    redTeam,
    rsiPlan,
    upgrades: {
      realUserClosedLoop: upgrades.realUserClosedLoop || null,
      firstPrinciples: upgrades.firstPrinciples ? { ok: upgrades.firstPrinciples.ok, status: upgrades.firstPrinciples.status, weakestMarket: upgrades.firstPrinciples.body?.directionPillar?.weakestMarket, weakTasksBoosted: upgrades.firstPrinciples.body?.directionPillar?.weakTasksBoosted, quarantinedIg: upgrades.firstPrinciples.body?.systemPillar?.igCardsQuarantinedCount, memrlDeactivated: upgrades.firstPrinciples.body?.systemPillar?.memrlDeactivatedCount } : null,
      metaCritic: upgrades.metaCritic || null,
      hardTaskMutation: upgrades.hardTaskMutation || null,
      dojoRedTeamElo: upgrades.dojoRedTeamElo ? { ok: upgrades.dojoRedTeamElo.ok, status: upgrades.dojoRedTeamElo.status, latestElo: upgrades.dojoRedTeamElo.body?.latestElo ?? null } : null,
      dojoSleeptime: upgrades.dojoSleeptime ? { ok: upgrades.dojoSleeptime.ok, status: upgrades.dojoSleeptime.status } : null,
      ttlAudit: upgrades.ttlAudit ? { ok: upgrades.ttlAudit.ok, status: upgrades.ttlAudit.status } : null,
    },
  };

  writeStepSummaryMarkdown(receipt);
  return receipt;
}

const isMain = Boolean(
  import.meta.url.startsWith('file://') &&
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))
);

if (isMain) {
  const dryRun = process.argv.includes('--dry-run') || String(process.env.TAMA_DRY_RUN || '').toLowerCase() === 'true';
  runHourlyCloudRedTeamRsi({ dryRun })
    .then((res) => {
      console.log(JSON.stringify(res, null, 2));
      if (!res.ok) process.exit(1);
    })
    .catch((err) => {
      console.error('[v69-hourly-redteam-rsi] fatal:', err?.message || err);
      process.exit(1);
    });
}
