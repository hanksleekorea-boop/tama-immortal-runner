#!/usr/bin/env node
// Tama-chan v61.1 Cloud-Immortal Twice-Daily First-Principles Audit + 13-Provider Autonomous Meta-Critic ($0 paid APIs)
import crypto from 'node:crypto';

const CANONICAL_API_BASE = 'https://bangkok.scanners.cc';
const HMAC_SECRET = String(process.env.TAMA_V50_HMAC_SECRET || '').trim();
const RAW_KEYS = String(process.env.TAMA_FREE_LLM_KEYS_JSON || '{}');
if (!HMAC_SECRET) {
  console.error('[v61.1-cloud] Missing TAMA_V50_HMAC_SECRET');
  process.exit(1);
}

const FORBIDDEN_HOST_RE = /(?:generativelanguage\.googleapis\.com|aiplatform\.googleapis\.com|vertexai|openai\.com|anthropic\.com)/i;

// Exact working 13-provider free fleet mirrored from runner.mjs ($0 paid APIs)
const FREE_SPECS = [
  { key: 'cohere', url: 'https://api.cohere.ai/compatibility/v1/chat/completions', model: 'command-a-03-2025' },
  { key: 'mistral', url: 'https://api.mistral.ai/v1/chat/completions', model: 'mistral-small-latest' },
  { key: 'ovh', url: 'https://oai.endpoints.kepler.ai.cloud.ovh.net/v1/chat/completions', model: 'Meta-Llama-3_3-70B-Instruct' },
  { key: 'sealion', url: 'https://api.sea-lion.ai/v1/chat/completions', model: 'aisingapore/Gemma-SEA-LION-v4-27B-IT' },
  { key: 'typhoon', url: 'https://api.opentyphoon.ai/v1/chat/completions', model: 'typhoon-v2.5-30b-a3b-instruct' },
  { key: 'groq', url: 'https://api.groq.com/openai/v1/chat/completions', model: 'qwen/qwen3.8-27b' },
  { key: 'zhipu', url: 'https://open.bigmodel.cn/api/paas/v4/chat/completions', model: 'glm-4.5-flash' },
  { key: 'inferbase', url: 'https://api.inferbase.ai/v1/chat/completions', model: 'deepseek-v4-flash:fp8' },
  { key: 'agnes', url: 'https://apihub.agnes-ai.com/v1/chat/completions', model: 'agnes-3.0-flash' },
  { key: 'openrouter', url: 'https://openrouter.ai/api/v1/chat/completions', model: 'nvidia/nemotron-3.5-super-vl:free' },
  { key: 'routeway', url: 'https://api.routeway.ai/v1/chat/completions', model: 'gemma-4-26b-a4b-it-chimerax:free' },
  { key: 'requesty', url: 'https://router.requesty.ai/v1/chat/completions', model: 'nvidia/nemotron-3-nano-omni-30b-a3b-reasoning' },
  { key: 'kilo', url: 'https://api.kilo.ai/api/gateway/v1/chat/completions', model: 'nvidia/nemotron-3.5-lightning:free' },
];

function parseKeys() {
  try { return JSON.parse(RAW_KEYS); } catch { return {}; }
}

async function callFreeMetaLlm(messages, maxTokens = 550, excludeProvider = '') {
  const keys = parseKeys();
  const errs = [];
  for (const spec of FREE_SPECS) {
    if (excludeProvider && spec.key === excludeProvider) continue;
    if (FORBIDDEN_HOST_RE.test(spec.url)) continue;
    const raw = keys[spec.key];
    const keyList = (Array.isArray(raw) ? raw : (typeof raw === 'string' ? [raw] : [])).filter((k) => typeof k === 'string' && k.trim().length > 4);
    if (keyList.length === 0) continue;
    for (const apiKey of keyList.slice(0, 2)) {
      try {
        const headers = { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey.trim()}` };
        if (spec.key === 'openrouter') {
          headers['HTTP-Referer'] = CANONICAL_API_BASE;
          headers['X-Title'] = 'Tama-v61.1-Meta-Critic';
        }
        const res = await fetch(spec.url, {
          method: 'POST',
          headers,
          body: JSON.stringify({ model: spec.model, messages, temperature: 0.1, max_tokens: maxTokens }),
          signal: AbortSignal.timeout(22_000),
        });
        if (!res.ok) { errs.push(`${spec.key}:${res.status}`); continue; }
        const json = await res.json();
        const content = String(json?.choices?.[0]?.message?.content || '').replace(/<think>[\s\S]*?<\/think>/gi, '').trim();
        if (content.length >= 2) return { ok: true, provider: `${spec.key}:${spec.model}`, content };
        errs.push(`${spec.key}:empty`);
      } catch (e) {
        errs.push(`${spec.key}:${String(e?.message || 'err').slice(0, 24)}`);
      }
    }
  }
  return { ok: false, provider: 'none', content: '', errs: errs.slice(0, 10) };
}

async function signedReq(method, endpointPath, bodyObj = null) {
  const isPost = method === 'POST';
  const raw = isPost ? JSON.stringify(bodyObj || {}) : '';
  const ts = String(Date.now());
  const sig = crypto.createHmac('sha256', HMAC_SECRET).update(`${ts}.${raw}`).digest('hex');
  const res = await fetch(`${CANONICAL_API_BASE}${endpointPath}`, {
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
  let json = null;
  try { json = JSON.parse(text); } catch { json = { raw: text.slice(0, 300) }; }
  return { status: res.status, ok: res.ok, body: json };
}

async function runCloudMetaCriticV61() {
  const samplesRes = await signedReq('GET', '/api/tama/v50/audit-samples');
  if (!samplesRes.ok || !samplesRes.body?.ok) {
    return { ok: false, skipped: true, reason: `samples_http_${samplesRes.status}` };
  }
  const cards = (samplesRes.body.recentIgCards || []).slice(0, 12);
  if (cards.length === 0) return { ok: true, cardsAudited: 0, findings: 0 };

  const compact = cards.map((c) => ({
    cardId: c.card_id,
    market: c.market,
    text: `${c.cover_hook || ''} | ${c.savings_headline || ''} | ${c.trap_warning || ''}`.slice(0, 260),
  }));

  const auditPrompt = `You are a strict factual hallucination auditor for a JP/TW/TH/ID travel & money-saving assistant.
Inspect these ${compact.length} cards ONLY for CLEAR, UNDENIABLE factual hallucinations:
- Invented/non-existent app names or fake official domains (e.g. rakuten-travel.co.jp, KospaNet)
- Wrong emergency/consumer hotlines (e.g. TW 1925 instead of 1950, TH 1500 instead of 1166)
- Wildly inaccurate (>2x off) official fares/taxes or reversed split-bill math (top payer paying money out instead of receiving).
Do NOT flag normal phrasing or valid local apps (Grab, Gojek, HungryHub, Eatigo, Ferizy, SmartEX, Vieshow, LINE GO, 55688, SeaBank, Jenius, Tabelog, HotPepper).
Return ONLY valid JSON: {"findings":[{"cardId":"...","market":"JP|TW|TH|ID","badToken":"exact hallucinated token 4-60 chars or empty","exemptToken":"correct real term","realFact":"<=180 char verified correction"}]}
If all cards are factually sound, return {"findings":[]}.
Cards:\n${JSON.stringify(compact)}`;

  const llm = await callFreeMetaLlm([{ role: 'user', content: auditPrompt }], 650);
  if (!llm.ok) return { ok: true, skipped: true, reason: 'no_free_llm_available', errs: llm.errs || [], cardsAudited: cards.length };

  let findings = [];
  const m = llm.content.match(/\{[\s\S]*\}/);
  if (m) {
    try {
      const parsed = JSON.parse(m[0]);
      if (Array.isArray(parsed?.findings)) findings = parsed.findings.slice(0, 5);
    } catch { findings = []; }
  }

  const validCardIds = new Set(cards.map((c) => c.card_id));
  const verifiedQuarantine = [];
  const verifiedRules = [];
  const verifiedMemories = [];
  const primaryProviderKey = String(llm.provider || '').split(':')[0];

  for (const f of findings) {
    if (!f?.cardId || !validCardIds.has(f.cardId)) continue;
    // Disjoint second-opinion check using a DIFFERENT free provider when available!
    let verify = await callFreeMetaLlm([{
      role: 'user',
      content: `Double-check this factual error claim. Reply ONLY "CONFIRM" if it is 100% undeniably a real factual error (fake app/domain/hotline, reversed split-bill math, or >2x wrong official fare), otherwise reply "REJECT".\nMarket: ${f.market}\nBad token: ${f.badToken || ''}\nCorrection: ${f.realFact || ''}`,
    }], 20, primaryProviderKey);
    if (!verify.ok) {
      verify = await callFreeMetaLlm([{
        role: 'user',
        content: `Double-check this factual error claim. Reply ONLY "CONFIRM" if it is 100% undeniably a real factual error, otherwise reply "REJECT".\nMarket: ${f.market}\nBad token: ${f.badToken || ''}\nCorrection: ${f.realFact || ''}`,
      }], 20);
    }
    if (!verify.ok || !/^CONFIRM\b/i.test(verify.content.trim())) continue;
    verifiedQuarantine.push(f.cardId);
    if (f.badToken && String(f.badToken).trim().length >= 5) {
      verifiedRules.push({
        market: String(f.market || 'ALL').toUpperCase(),
        needle: String(f.badToken).trim().slice(0, 64),
        exemptNeedle: String(f.exemptToken || '').trim().slice(0, 64),
        desc: String(f.realFact || '').slice(0, 170),
      });
    }
    if (f.realFact && String(f.realFact).trim().length >= 24) {
      verifiedMemories.push({
        market: String(f.market || 'TH').toUpperCase(),
        lessonText: String(f.realFact).trim().slice(0, 220),
      });
    }
  }

  const applyRes = await signedReq('POST', '/api/tama/v50/apply-meta-critic', {
    source: 'github_actions_v61_meta_critic',
    cardsAudited: cards.length,
    quarantineCardIds: verifiedQuarantine,
    newDynamicRules: verifiedRules,
    newFactGuardMemories: verifiedMemories,
    notes: `provider=${llm.provider} rawFindings=${findings.length} confirmed=${verifiedQuarantine.length}`,
  });
  return { ok: applyRes.ok, provider: llm.provider, cardsAudited: cards.length, rawFindings: findings.length, confirmed: verifiedQuarantine.length, applyResult: applyRes.body };
}

async function main() {
  const audit = await signedReq('POST', '/api/tama/v50/first-principles-audit', {
    source: 'github_actions_twice_daily_v61',
    dryRun: false,
  });
  if (!audit.ok) {
    console.error('[v61-cloud] first-principles-audit failed:', audit.status, JSON.stringify(audit.body).slice(0, 300));
    process.exit(1);
  }
  const metaCritic = await runCloudMetaCriticV61();
  const ttl = await signedReq('POST', '/api/tama/v53/audit-ttl', { ttlDays: 30 });
  const menus = await signedReq('POST', '/api/tama/v53/seed-bangkok-menus', { limit: 16 });
  const statusRes = await fetch(`${CANONICAL_API_BASE}/api/tama/v50/status`, { signal: AbortSignal.timeout(15_000) });
  const statusJson = await statusRes.json().catch(() => ({}));

  console.log(JSON.stringify({
    ok: true,
    ranAt: new Date().toISOString(),
    auditHttp: audit.status,
    metaCritic,
    ttlHttp: ttl.status,
    menusHttp: menus.status,
    liveTurns: statusJson?.totalTurns ?? null,
    sftCount: statusJson?.counts?.sftCount ?? null,
    dynamicRules: statusJson?.dynamicHallucinationRulesCount ?? 0,
    pendingUpgrades: statusJson?.counts?.pendingCodeUpgrades ?? null,
  }, null, 2));
}

main().catch((err) => {
  console.error('[v61-cloud] fatal:', err?.message || err);
  process.exit(1);
});