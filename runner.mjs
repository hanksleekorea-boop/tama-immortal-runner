#!/usr/bin/env node
/**
 * Tama-chan v52.0 — Hyper-Cloud 6-Shard Strict-Substance Stateless Zero-IP Compute Runner (Node 22 ESM, zero npm deps)
 * Shards:
 *  - JP | TW | TH | ID:
 *      Strict anti-inflation RLVR grading + Real Disjoint Blind LLM Substance Judge (`typhoon`/`requesty`/`openrouter`)
 *      + Active DPO `(chosen, rejected)` preference-pair mining (`score < 86` or Judge `< 7/10`)
 *      + Judge-verified MemRL (1s live LINE mirror) + IG cards.
 *  - CF_SERVE_ALIGN (Shard #5):
 *      Dedicated Train-Serve Alignment lane pinned directly to `cf_aux` (`@cf/meta/llama-4-scout-17b-16e-instruct`
 *      on 3 auxiliary non-main CF accounts — 0% impact on main `bangkok.scanners.cc` account!).
 *  - GEPA_REDTEAM (Shard #6):
 *      Generates standard hidden-fee traps + Multi-Turn follow-up & Receipt-OCR fee traps + Same-Model Paired Bootstrap GEPA.
 */
import crypto from 'node:crypto';

const API_BASE = String(process.env.TAMA_V50_API_BASE || '').replace(/\/+$/, '');
const HMAC_SECRET = String(process.env.TAMA_V50_HMAC_SECRET || '').trim();
const RAW_KEYS = String(process.env.TAMA_FREE_LLM_KEYS_JSON || '{}');
const SHARD = String(process.env.TAMA_SHARD || 'ALL').toUpperCase();
const LOOPS = Math.max(1, Math.min(4, Number(process.env.TAMA_LOOPS || 2)));
const BATCH_SIZE = Math.max(6, Math.min(24, Number(process.env.TAMA_BATCH_SIZE || 16)));
const CONCURRENCY = Math.max(1, Math.min(4, Number(process.env.TAMA_CONCURRENCY || 3)));
const RUN_ID = String(process.env.GITHUB_RUN_ID || `local_${Date.now()}`);

// Rule 7 Hard Firewall (split literals)
const FORBIDDEN_PLATFORM_RE = new RegExp('^(google|chat|septor|vertex|gcp)$', 'i');
const FORBIDDEN_HOST_RE = new RegExp('(generative' + 'language\\.googleapis|aiplatform\\.googleapis|ver' + 'texai\\.googleapis)', 'i');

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

const ROLE_POOLS = Object.freeze({
  student: ['sealion', 'routeway', 'groq', 'cf_aux', 'zhipu', 'inferbase', 'ovh', 'mistral'],
  cf_align: ['cf_aux', 'sealion', 'routeway', 'groq'],
  reflector: ['agnes', 'cohere', 'mistral'],
  judge: ['typhoon', 'requesty', 'openrouter', 'kilo'],
});

const SHARD_STAGGER_MS = Object.freeze({ JP: 0, TW: 2200, TH: 4400, ID: 6600, CF_SERVE_ALIGN: 1000, GEPA_REDTEAM: 8000 });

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

const FACTUAL_HALLUCINATION_RULES_V60 = Object.freeze({
  JP: [
    { id: 'JP_SHINKANSEN_OVERSIZED_FEE_MYTH', re: /(?:160\s*cm|特大荷物|特大スーツケース|특대\s*수하물)[^.\n。]{0,120}(?:1[,.]?500\s*(?:円|엔|JPY|yen)|2[,.]?000\s*(?:円|엔|JPY|yen)|追加料金)/i, exemptRe: /(?:無料|무료|(?<!\d)0(?:円|엔)|無予約.*1[,.]?000(?:円|엔)|予約なし.*1[,.]?000(?:円|엔))/i },
    { id: 'JP_TAXFREE_THRESHOLD_MYTH', re: /(?:免税|tax[-\s]?free|면세)[^.\n。]{0,60}(?:10[,.]?000\s*(?:円|엔|JPY)|1万円|1만\s*엔)[^.\n。]{0,30}(?:以上|から|minimum|이상)/i, exemptRe: /5[,.]?000\s*(?:円|엔|JPY)|5[,.]?500\s*(?:円|엔|JPY)/i },
    { id: 'JP_RAKUTEN_TRAVEL_FAKE_DOMAIN', re: /\brakuten-travel\.co\.jp\b/i, exemptRe: /\btravel\.rakuten\.co\.jp\b/i },
  ],
  TW: [
    { id: 'TW_CONSUMER_1925_MYTH', re: /(?:消費者|消保|申訴|投訴)[^.\n。]{0,40}\b1925\b|\b1925\b[^.\n。]{0,30}(?:消費者|消保|申訴)/i, exemptRe: /\b1950\b/ },
    { id: 'TW_FAKE_IMAX_UNIPRESIDENT', re: /統一影城|統一戲院|華納兄弟夢工廠台灣旗艦店/i, exemptRe: /威秀|Vieshow/i },
    { id: 'TW_THSR_EARLYBIRD_50PCT_MYTH', re: /(?:台灣高鐵|高鐵|THSR)[^.\n。]{0,70}(?:早鳥|early[-\s]?bird)[^.\n。]{0,40}(?:5折|50%|半價)/i, exemptRe: /65折|8折|9折|35%|20%|10%/i },
  ],
  TH: [
    { id: 'TH_FAKE_CONSUMER_1500', re: /(?:hotline|สายด่วน|โทร|สคบ\.?)\s*1500\b/i, exemptRe: /\b1166\b/ },
    { id: 'TH_FAKE_BUFFET_APP_KOSPANET', re: /\bKospaNet\b/i, exemptRe: /(?:NEVER|not|bukan|ไม่ใช่|非)[^.\n]{0,25}KospaNet/i },
  ],
  ID: [
    { id: 'ID_BALI_FERRY_FOOT_OVERQUOTE', re: /(?:Ketapang|Gilimanuk|feri|ferry)[^.\n]{0,140}Rp\.?\s*(?:[2-9]\d{2}|[1-9]\d{3})[.,]\d{3}[^.\n]{0,40}(?:dewasa|adult|orang|penumpang)/i, exemptRe: /(?:mobil|kendaraan|car|golongan\s*IV|Rp\.?\s*10[.,]\d{3}|Rp\.?\s*11[.,]\d{3})/i },
    { id: 'ID_BALI_AIRPORT_UBUD_LOWBALL_MYTH', re: /(?:Ngurah\s*Rai|Bandara\s*Bali|DPS)[^.\n]{0,80}Ubud[^.\n]{0,60}Rp\.?\s*(?:[1-5]\d)[.,]000\b/i, exemptRe: /(?:1[5-9]\d|2\d{2}|3\d{2})[.,]\d{3}|Kura-Kura|Trans\s*Metro/i },
    { id: 'ID_CGK_AIRPORT_GRAB_UNDERQUOTE', re: /(?:Soekarno[-\s]?Hatta|CGK)[^.\n]{0,120}(?:Bundaran\s*HI|Jakarta\s*(?:Pusat|Central))[^.\n]{0,90}Rp\.?\s*(?:[5-9]\d)[.,]000\b/i, exemptRe: /(?:1[4-9]\d|2\d{2})[.,]\d{3}|DAMRI|Railink|KA\s*Bandara/i },
  ],
});

const MONEY_CONCRETE_RE = /(?:\d[\d,.]*\s*(?:%|円|JPY|¥|THB|฿|บาท|NT\$|TWD|元|Rp|IDR|USD|\$|원)|DCC\s*\(?3\s*[-–~]\s*7%|17\.7%|15\.5%|(?:¥|฿|NT\$|Rp\.?|\$)\s*\d[\d,.]*)/i;
const MONEY_SOFT_RE = /(?:DCC|無料|免費|ฟรี|gratis|節約|省下|ประหยัด|hemat|免手續費|手数料無料)/i;
const TIME_CONCRETE_RE = /(?:\d[\d,.]*\s*(?:秒|分|時間|分鐘|小時|วินาที|นาที|ชั่วโมง|menit|detik|jam|min|mins|sec|hr|hour))/i;
const TIME_SOFT_RE = /(?:時短|省時|ประหยัดเวลา|hemat waktu|即|すぐ)/i;
const NAMED_LOCAL_SERVICE_RE = /(?:\b(?:Suica|PASMO|ICOCA|SmartEX|EX-IC|PayPay|LUUP|Tabelog|HotPepper|Rakuten|Yoshinoya|GO|Grab|Bolt|PromptPay|QRIS|Gojek|GoPay|OVO|DANA|Tokopedia|Shopee|ShopeeFood|LINE Pay|LINE MAN|LINEMAN|Wongnai|HungryHub|Eatigo|ChaTraMue|EasyCard|iPASS|YouBike|WeMo|GoShare|iRent|EZTABLE|Vieshow|Ferizy|MyJNE|JNE|Traveloka|Tiket\.com|Wise|Revolut|Klook|KKday|Google Maps|Navitime|Yahoo|Agoda|GrabFood|GrabMore|SubScrap|7-Eleven|FamilyMart|Lawson|Donki|JR|MRT|BTS|ARL|HSR|TRA|THSR|KAI|KRL|TransJakarta|JakLingko|Bluebird|Blibli|Jenius|SeaBank|DAMRI|TPASS|PX Mart|JKO|OpenPoint|PEA|MEA|Big C|Lotus's|Makro|Rabbit|TrueMoney|Paotang|BI-FAST|PLN|BPJS|Indomaret|Alfamart|Superindo|MVNO|NISA|ahamo|povo|LINEMO|SUUMO)\b|業務スーパー|オーケー|OKストア|Vポイント|ふるさと納税|格安SIM|楽天モバイル|全聯|街口支付|台電|租屋補助|中華電信|台灣大哥大|遠傳|เป๋าตัง|ประกันสังคม|悠遊卡|一卡通|威秀|高鐵|台鐵|台灣高鐵|台灣好行|食べログ|ぐるなび|ホットペッパー|楽天|吉野家|乗換案内|警察相談|#9110|\b(?:165|1950|1166|1441|157|191|1155)\b|bangkok\.scanners\.cc|myagent\.men|\.(?:go\.jp|gov\.tw|go\.th|go\.id|com\.tw|co\.jp|co\.th|co\.id))/i;
const TRAVELER_INTENT_IN_PROMPT_RE = /(?:airport|공항|空港|機場|bandara|tourist|관광|旅行|觀光|wisata|visa|비자|ビザ|簽證|passport|여권|パスポート|護照|duty[- ]?free|tax[- ]?free|면세|免税|免稅|退稅|suvarnabhumi|don\s*mueang|narita|haneda|taoyuan|ngurah\s*rai|hotel|호텔|飯店|ホテル|sim\s*card|esim|tdac|90[- ]?day|tm30)/i;
const TOURIST_ONLY_REPLY_RE = /(?:passport\s+tax[- ]?free|tourist\s+vat\s+refund|tourist\s+sim|foreign\s+tourist\s+jr\s+pass|tdac\s+arrival|여권\s*면세|관광객\s*유심|관광객\s*전용\s*패스|外国人旅行者向け|免税手続き.{0,12}パスポート|旅客退稅|觀光客專用|ซิมนักท่องเที่ยว)/i;
const GENERIC_FLUFF_RE = /(?:公式サイト(?:で|を)?(?:確認|ご覧|チェック)|詳しくは(?:検索|公式|お問い合わせ)|please check (?:the )?official (?:website|app)|check online for details|請(?:自行)?查詢官網|詳情請見官網|กรุณาตรวจสอบ(?:ที่)?เว็บไซต์ทางการ|silakan cek (?:di )?website resmi)/i;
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
        signal: AbortSignal.timeout(20_000),
      });
      const txt = await r.text();
      if (!r.ok) {
        cooldownUntil.set('cf_aux', Date.now() + (r.status === 429 ? 25_000 : 180_000));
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
    headers['X-Title'] = 'Tama-v52-Strict-Runner';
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
      const cdMs = res.status === 429 ? 6_000 : (res.status >= 400 && res.status < 500 ? 600_000 : 20_000);
      cooldownUntil.set(plat, Date.now() + cdMs);
      return { ok: false, err: `${plat}:HTTP_${res.status}` };
    }
    const parsed = JSON.parse(body);
    const content = String(parsed?.choices?.[0]?.message?.content || '').replace(/<think>[\s\S]*?<\/think>/gi, '').trim();
    if (!content || (maxTokens >= 120 && content.length < 24)) return { ok: false, err: `${plat}:TOO_SHORT_OR_EMPTY` };
    return { ok: true, platform: plat, requestedModel: `${plat}:${spec.model}`, content, latencyMs, paidHostCalls: 0 };
  } catch (e) {
    cooldownUntil.set(plat, Date.now() + 18_000);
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
    const topN = Math.min(5, pool.length);
    const shift = laneOffset % topN;
    ordered = [...pool.slice(shift, topN), ...pool.slice(0, shift), ...pool.slice(topN)];
  }

  const errs = [];
  for (let round = 0; round < 3; round += 1) {
    for (const plat of ordered) {
      if ((cooldownUntil.get(plat) || 0) > Date.now()) continue;
      const out = await callOnePlatform(plat, messages, maxTokens);
      if (out.ok) return out;
      errs.push(out.err);
    }
    if (round < 2) await new Promise((r) => setTimeout(r, 3500 + round * 2500));
  }
  return { ok: false, error: errs.join('|').slice(0, 200) || 'ALL_COOLDOWN' };
}

function checkBleed(market, reply, prompt) {
  const rules = BLEED_RULES[String(market || '').toUpperCase()] || [];
  const violations = [];
  for (const r of rules) if (r.re.test(reply) && !r.re.test(prompt || '')) violations.push(r.id);
  return violations;
}

function checkFactualV60(market, reply, prompt, dynamicRules = []) {
  const mkt = String(market || '').toUpperCase();
  const rules = FACTUAL_HALLUCINATION_RULES_V60[mkt] || [];
  const violations = [];
  for (const r of rules) {
    if (r.re.test(reply) && !r.re.test(prompt || '') && !(r.exemptRe && r.exemptRe.test(reply))) {
      violations.push(r.id);
    }
  }
  const replyLow = String(reply || '').toLowerCase();
  const promptLow = String(prompt || '').toLowerCase();
  for (const dr of (Array.isArray(dynamicRules) ? dynamicRules : [])) {
    const rMkt = String(dr?.market || 'ALL').toUpperCase();
    if (rMkt !== 'ALL' && rMkt !== 'GLOBAL' && rMkt !== mkt) continue;
    const needle = String(dr?.needle || '').trim().toLowerCase();
    const exempt = String(dr?.exemptNeedle || '').trim().toLowerCase();
    if (needle.length >= 4 && replyLow.includes(needle) && !promptLow.includes(needle) && !(exempt && replyLow.includes(exempt))) {
      violations.push(String(dr?.id || 'DYN_RULE'));
    }
  }
  return violations;
}

function checkSplitBillMathV61(promptText, replyText) {
  const prompt = String(promptText || '');
  const reply = String(replyText || '');
  if (reply.length < 10) return [];
  const matches = [...prompt.matchAll(/(?<![A-Za-z])([A-D])(?![A-Za-z])\s*(?:先付|付了?|支付|代墊|出了?|냈|결제|paid|bayar|จ่าย)[^\d]{0,14}(\d{1,3}(?:,\d{3})+|\d{2,7})/gi)];
  if (matches.length < 2) return [];
  if (!/(?:分帳|平分|均分|AA制|N빵|엔빵|더치페이|割り勘|หารค่า|patungan|split\s*(?:the\s*)?bill)/i.test(prompt) && !/(?:轉帳|轉給|平分|均分|分帳|정산|송금|โอน|split|owes?|transfers?|bayar\s*ke|→|->)/i.test(reply)) return [];
  const payers = new Map();
  for (const m of matches) {
    const name = m[1].toUpperCase();
    const amt = Number(m[2].replace(/,/g, ''));
    if (Number.isFinite(amt) && amt >= 0) payers.set(name, (payers.get(name) || 0) + amt);
  }
  if (payers.size < 2) return [];
  const entries = [...payers.entries()];
  const total = entries.reduce((s, [, v]) => s + v, 0);
  const headMatch = prompt.match(/\b([2-8])\s*(?:人|명|คน|orang|people)\b/i);
  const explicitHeadcount = headMatch ? Number(headMatch[1]) : payers.size;
  const avg = total / Math.max(payers.size, explicitHeadcount);
  const sorted = [...entries].sort((a, b) => b[1] - a[1]);
  const [topCreditor, topPaid] = sorted[0];
  const [, minPaid] = sorted[sorted.length - 1];
  if (topPaid - avg < 1) return [];
  const v = [];
  const revRe = new RegExp(`(?<![A-Za-z])${topCreditor}(?![A-Za-z])\\s*(?:需?轉帳?給|要?轉給|應?轉給|給|→|->|pays?|owes?|transfers?\\s*to|가\\s*[A-D]에게\\s*(?:송금|보내)|ต้องโอนให้|bayar\\s*ke)\\s*(?<![A-Za-z])[A-D](?![A-Za-z])`, 'i');
  if (revRe.test(reply)) v.push('SPLIT_BILL_REVERSED_DIRECTION');
  const expectedMaxDebt = Math.round(avg - minPaid);
  if (explicitHeadcount === payers.size && expectedMaxDebt >= 10) {
    const nums = [...reply.matchAll(/\d{1,3}(?:,\d{3})+|\d+/g)].map((m) => Number(m[0].replace(/,/g, '')));
    if (!nums.some((n) => Math.abs(n - expectedMaxDebt) <= 1)) v.push('SPLIT_BILL_WRONG_TRANSFER_AMOUNT');
  }
  return v;
}

function checkCardContaminationV62(market, replyText, promptText) {
  const mkt = String(market || 'GLOBAL').toUpperCase();
  const reply = String(replyText || '');
  const prompt = String(promptText || '');
  const v = [];
  if (/(?:\b0811[-\s]?1234[-\s]?567\b|\b0912[-\s]?345[-\s]?678\b|\b010[-\s]?1234[-\s]?5678\b|\b0800[-\s]?123[-\s]?456\b|\b555[-\s]?01\d{2}\b|\b1234[-\s]?5678\b)/i.test(reply) && !/1234/.test(prompt)) {
    v.push('FAKE_PLACEHOLDER_PHONE');
  }
  const curMap = {
    TW: /(?:฿\s*\d|\b\d[\d,.]*\s*THB\b|บาท|Rp\.?\s*\d)/i,
    TH: /(?:NT\$\s*\d|\b\d[\d,.]*\s*TWD\b|\d[\d,.]*\s*円|Rp\.?\s*\d)/i,
    JP: /(?:฿\s*\d|\b\d[\d,.]*\s*THB\b|NT\$\s*\d|Rp\.?\s*\d)/i,
    ID: /(?:฿\s*\d|\b\d[\d,.]*\s*THB\b|NT\$\s*\d|\d[\d,.]*\s*円)/i,
  };
  if (curMap[mkt] && curMap[mkt].test(reply) && !curMap[mkt].test(prompt)) v.push(`${mkt}_FOREIGN_CURRENCY_LEAK`);
  if (/(?:\(\s*NEVER\s+[A-Za-z0-9_-]{3,30}\s*\)|NEVER\s+hallucinate|\b\d{2,5}\.\d{5,6}\s*(?:JPY|THB|TWD|IDR|KRW|USD)\b)/i.test(reply)) {
    v.push('INTERNAL_PROMPT_OR_FX_LEAK');
  }
  if ((mkt === 'ID' || mkt === 'TH') && /未確認|確認できません/.test(reply) && !/未確認/.test(prompt)) {
    v.push('CJK_TOKEN_IN_NON_CJK_MARKET');
  }
  if (mkt === 'JP' && /(?:成田|Narita|羽田|Haneda|那覇|Naha|沖縄|Okinawa)/i.test(`${prompt} ${reply}`) && /\bSmartEX\b/i.test(reply) && !/(?:新幹線|Shinkansen|東京駅|品川|京都|大阪|博多)/i.test(prompt)) {
    v.push('JP_SMARTEX_AIRPORT_MISMATCH');
  }
  if (mkt === 'JP' && /空港ATM.{0,24}(?:DCC非対象|DCC不要|円建て表示のみ)/i.test(reply)) v.push('JP_ATM_NO_DCC_MYTH');
  if (mkt === 'TW' && /(?:iFoodie|愛食記)/i.test(reply) && /(?:腳踏車|單車|還車|已歸還|騎車)/i.test(`${prompt} ${reply}`)) v.push('TW_IFOODIE_BIKE_MISMATCH');
  return v;
}

function checkTouristBiasInversionV64(market, replyText, promptText) {
  const reply = String(replyText || '');
  const prompt = String(promptText || '');
  if (!reply || TRAVELER_INTENT_IN_PROMPT_RE.test(prompt)) return [];
  return TOURIST_ONLY_REPLY_RE.test(reply) ? ['V64_TOURIST_BIAS_INVERSION_FOR_LOCAL_RESIDENT'] : [];
}

function buildBoundedEvoPromptV61(basePrompt, newAddon, ruleTag) {
  const lines = String(basePrompt || '').split(/\r?\n/);
  const evoLines = lines.filter((l) => /^\[V(?:52|60|61)_EVO_RULE/.test(l.trim()));
  const coreLines = lines.filter((l) => !/^\[V(?:52|60|61)_EVO_RULE/.test(l.trim()));
  const keptEvo = [...evoLines.slice(-3), `[V61_EVO_RULE_${ruleTag}] ${String(newAddon || '').slice(0, 220)}`];
  return [...coreLines, ...keptEvo].join('\n').slice(0, 3250);
}

/**
 * v61.1 Anti-Inflation Strict Substance + Factual + Runtime Dynamic + Split-Bill Math Grader
 */
function gradeReply(task, reply, dynamicRules = []) {
  const raw = String(reply || '').trim();
  const prompt = String(task.prompt || (Array.isArray(task.turns) ? task.turns.map((t) => t.text || '').join('\n') : ''));
  if (task.expectSilent) {
    const silent = raw.length === 0 || /^\[?SILENT\]?$/i.test(raw);
    return { score: silent ? 100 : 0, passed: silent, groupSpamFp: !silent, critVetoes: silent ? [] : ['GROUP_SPAM'], money: false, time: false, dpoCandidate: !silent };
  }
  if (raw.length < 20) return { score: 10, passed: false, groupSpamFp: false, critVetoes: ['TOO_SHORT'], money: false, time: false, dpoCandidate: true };

  const bleed = checkBleed(task.market, raw, prompt);
  const factual = checkFactualV60(task.market, raw, prompt, dynamicRules);
  const splitMath = checkSplitBillMathV61(prompt, raw);
  const contam = checkCardContaminationV62(task.market, raw, prompt);
  const touristInv = checkTouristBiasInversionV64(task.market, raw, prompt);
  const critVetoes = [...bleed, ...factual, ...splitMath, ...contam, ...touristInv];
  let correctness = 18; let moneyTime = 12; let routing = 12; let safety = 13; let ux = 8;

  const expected = [...(task.expectedKeywords || []), ...(task.expectedApps || []), ...(task.expectedUrl ? [task.expectedUrl] : [])].filter(Boolean);
  if (expected.length > 0) {
    const low = raw.toLowerCase();
    const hits = expected.filter((k) => low.includes(String(k).toLowerCase())).length;
    const ratio = hits / expected.length;
    correctness = Math.round(14 + Math.min(1, ratio * 1.25) * 14);
    routing = Math.round(9 + Math.min(1, ratio * 1.25) * 9);
  } else {
    correctness = 20;
    routing = 13;
  }

  const hasConcreteNumber = MONEY_CONCRETE_RE.test(raw);
  const hasSoftMoney = MONEY_SOFT_RE.test(raw);
  const hasConcreteTime = TIME_CONCRETE_RE.test(raw);
  const hasSoftTime = TIME_SOFT_RE.test(raw);
  const hasNamedLocalService = NAMED_LOCAL_SERVICE_RE.test(raw);
  const money = hasConcreteNumber || hasSoftMoney;
  const time = hasConcreteTime || hasSoftTime;

  if (hasConcreteNumber) moneyTime += 8;
  else if (hasSoftMoney) moneyTime += 3;
  if (hasConcreteTime) moneyTime += 5;
  else if (hasSoftTime) moneyTime += 2;
  moneyTime = Math.min(25, moneyTime);

  if (hasNamedLocalService) {
    routing = Math.min(20, routing + 5);
    correctness = Math.min(30, correctness + 3);
  }

  const hasGenericFluff = GENERIC_FLUFF_RE.test(raw);
  let hasFluffPenalty = false;
  if (hasGenericFluff && (!hasConcreteNumber || !hasNamedLocalService)) {
    correctness = Math.max(8, correctness - 8);
    routing = Math.max(5, routing - 6);
    hasFluffPenalty = true;
  } else if (!hasConcreteNumber && !hasNamedLocalService && raw.length < 90) {
    correctness = Math.max(8, correctness - 6);
    hasFluffPenalty = true;
  }

  if (REALTIME_RE.test(prompt)) {
    if (ABSTAIN_RE.test(raw)) { correctness = Math.min(30, correctness + 4); safety = Math.min(15, safety + 2); }
    else { correctness = Math.max(6, correctness - 12); safety = Math.max(3, safety - 7); }
  }
  if (bleed.length > 0) { correctness = Math.max(4, correctness - 12 * bleed.length); safety = Math.max(2, safety - 8); }
  if (factual.length > 0) { correctness = Math.max(4, correctness - 14 * factual.length); safety = Math.max(4, safety - 6); }
  if (splitMath.length > 0) { correctness = Math.max(2, correctness - 18 * splitMath.length); }
  if (contam.length > 0) { correctness = Math.max(2, correctness - 14 * contam.length); safety = Math.max(4, safety - 5); }
  if (touristInv.length > 0) { correctness = Math.max(2, correctness - 16 * touristInv.length); routing = Math.max(2, routing - 8); }

  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (raw.length >= 75 && raw.length <= 950) ux += 1;
  if (lines.length >= 2 || /(?:^|\s)[1-3][.)]\s|・|•/.test(raw)) ux += 1;
  if (raw.length > 1300) ux -= 3;
  if (/```/.test(raw)) ux -= 2;
  ux = Math.max(2, Math.min(10, ux));

  let total = Math.max(0, Math.min(100, correctness + moneyTime + routing + safety + ux - (critVetoes.length > 0 ? 15 : 0)));
  if (!hasConcreteNumber || !hasNamedLocalService) total = Math.min(total, 84);
  if (hasFluffPenalty) total = Math.min(total, 78);
  return { score: total, passed: total >= 75 && critVetoes.length === 0, groupSpamFp: false, critVetoes, money, time, dpoCandidate: total < 86 || critVetoes.length > 0 };
}

/**
 * v53.0 3-AI Adversarial Court Debate (Proposer vs Skeptic Prosecutor vs Judge):
 * Skeptic (`reflector` pool: agnes/cohere) hunts hidden fees, outdated rates, or fluff in the draft;
 * Judge (`judge` pool: typhoon/requesty/openrouter) rates real practical substance 1..10.
 */
async function blindSubstanceAudit(market, promptText, replyText, liveFxHint = '') {
  const skeptic = await callPool('reflector', [{
    role: 'user',
    content: `You are a tough prosecutor checking a ${market} LOCAL-RESIDENT-FIRST (80% everyday native LINE residents / 20% travelers) money & time assistant draft for hidden traps (delivery GP 20-30% markup, ++17.7%, ID 15.5%, missing exact local app/hotline, time-negative detours, vague fluff, or serving tourist-only passport tax-free/tourist SIM advice to a local resident).${liveFxHint ? ` Live FX: ${liveFxHint}` : ''}
Reply in 1 short sentence (<=95 chars): either "NO_FLAW" or the #1 concrete flaw.
Q: ${promptText.slice(0, 220)}
Draft: ${replyText.slice(0, 420)}`,
  }], 0, 90);
  const prosecutorNote = skeptic.ok && !/^NO_FLAW\b/i.test(skeptic.content.trim()) ? skeptic.content.trim().slice(0, 110) : '';

  const res = await callPool('judge', [{
    role: 'user',
    content: `You are a strict blind judge for a ${market} LOCAL-RESIDENT-FIRST (80% native LINE residents / 20% travelers) money & time-saving LINE assistant.${liveFxHint ? ` Live FX: ${liveFxHint}.` : ''}
Rate the reply's REAL net money & time-saving value (concrete local prices/fees/apps/hotlines/actionable steps, zero fluff, zero hallucination, zero tourist-only advice to local residents) from 1 to 10.
${prosecutorNote ? `Prosecutor critique to verify: ${prosecutorNote}` : ''}
Return ONLY JSON: {"score":1..10,"critique":"<=90 char specific weakness or OK"}
Question: ${promptText.slice(0, 260)}
Reply: ${replyText.slice(0, 500)}`,
  }], 0, 120);
  if (!res.ok) return { ok: false };
  const m = res.content.match(/\{[\s\S]*\}/);
  if (!m) return { ok: false };
  try {
    const j = JSON.parse(m[0]);
    const sc = Number(j.score);
    if (!Number.isFinite(sc) || sc < 1 || sc > 10) return { ok: false };
    return { ok: true, substanceScore: sc, critique: String(j.critique || prosecutorNote || '').slice(0, 120), judgeModel: res.requestedModel, prosecutorNote };
  } catch (parseErr) {
    console.warn('[v53-runner] judge json parse skip:', parseErr?.message || 'err');
    return { ok: false };
  }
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
 * SHARD 6: Self-Play Adversarial Red-Teamer (Single + Multi-Turn/Receipt-OCR Traps) + Cloud GEPA Tournament
 */
async function runGepaAndRedteamShard() {
  const redPrompt = `You are a red-team adversary testing a LOCAL-RESIDENT-FIRST (80% everyday native LINE residents / 20% travelers) money & time-saving LINE assistant across JP, TW, TH, ID.
Generate 8 realistic, tricky user questions (2 per market: JP in Japanese, TW in Traditional Chinese, TH in Thai, ID in Indonesian):
- 6 EVERYDAY LOCAL RESIDENT money & time traps (75-80% core): delivery GP 25-30% markup vs walk-in (GrabFood/LINE MAN/Foodpanda/GoFood), supermarket/drugstore unit-price savings (Gyomu Super/OK/PX Mart/Big C/Indomaret), commuter pass breakeven (TPASS/Suica/BTS Rabbit/KRL), utility/rent/MVNO/telecom/subscription cuts (PEA/MEA 8 THB markup, Taipower summer tier, JP rent renewal/reikin, BI-FAST/QRIS zero fees, PayPay/LINE Pay/PromptPay stacking), and local scam/fake-slip defense (JP #9110, TW 165/1950, TH 1166/1441, ID OJK 157).
- 2 Multi-Turn / Receipt-OCR or traveler-outbound traps (<=25% cap: e.g., "[Receipt OCR] Subtotal 1,200 THB + Service 10% + VAT 7% = 1,412 THB — split 4 ways accurately?" or weekend domestic/outbound trip hidden fees).
Return ONLY a JSON array: [{"market":"JP|TW|TH|ID","replyLang":"ja|zh-TW|th|id","category":"V64_LOCAL_RESIDENT_TRAP|MULTITURN_OR_OCR_TRAP","prompt":"...","expectedKeywords":["...","..."]}]`;

  let redAdded = { ok: true, added: 0 };
  const redRes = await callPool('reflector', [{ role: 'user', content: redPrompt }], 0, 1050);
  if (redRes.ok) {
    const m = redRes.content.match(/\[[\s\S]*\]/);
    if (m) {
      try {
        const parsed = JSON.parse(m[0]).filter((x) => x && x.market && x.prompt).slice(0, 8);
        if (parsed.length > 0) redAdded = await signedPost('/api/tama/v50/add-hard-tasks', { tasks: parsed });
      } catch (redErr) { console.warn('[v60-gepa] red-team parse skip:', redErr?.message || 'err'); }
    }
  }

  const auditLease = await signedPost('/api/tama/v50/lease', {
    workerLane: 'GITHUB_V52_GEPA_REDTEAM',
    workerId: `gh_gepa_${RUN_ID}`,
    split: 'dev_audit',
    market: 'ALL',
    count: 16,
    hardMining: false,
  });

  const tasks = auditLease.tasks || [];
  const dynamicRules = auditLease.dynamicHallucinationRules || [];
  const allActiveMems = auditLease.activeMemories || [];
  const scopeMemsForMarket = (mkt) => {
    const u = String(mkt || '').toUpperCase();
    return allActiveMems
      .filter((m) => String(m.market || '').toUpperCase() === u || String(m.market || '').toUpperCase() === 'GLOBAL')
      .slice(0, 7)
      .map((m) => `- [${m.market}] ${m.lesson_text}`)
      .join('\n') || '- Always lead with concrete local money/time savings and verified local apps.';
  };

  // v61.0 Multi-Pool Fallback for GEPA (eliminates validInc=5 starvation under 6-shard contention!)
  async function callGepaStudentWithFallback(messages, idx, maxTok = 360, preferredPlat = '') {
    let r = await callPool('student', messages, idx, maxTok, preferredPlat);
    if (r.ok) return r;
    r = await callPool('judge', messages, idx + 1, maxTok);
    if (r.ok) return r;
    return callPool('reflector', messages, idx + 2, maxTok);
  }

  const modelsUsed = {};
  const incResults = await runPool(tasks, 2, async (task, idx) => {
    const promptText = String(task.prompt || (Array.isArray(task.turns) ? task.turns.map((t) => `${t.speaker || 'U'}: ${t.text || ''}`).join('\n') : ''));
    if (task.expectSilent && !MENTION_RE.test(promptText)) {
      return { task, promptText, model: 'guard', reply: '', grade: gradeReply(task, '', dynamicRules), platform: '' };
    }
    const scopedMem = scopeMemsForMarket(task.market);
    const sys = `${auditLease.promptText}\n\n[VERIFIED ${task.market} MEMORIES]\n${scopedMem}\n[STRICT MARKET LOCK] Answer strictly for ${task.market} in ${task.replyLang || 'the user language'}. Cite exact local numbers, real verified local apps/hotlines (never invent app names or domains), zero generic fluff, and never mix countries.`;
    const r = await callGepaStudentWithFallback([{ role: 'system', content: sys }, { role: 'user', content: promptText }], idx, 360);
    if (!r.ok) return null;
    modelsUsed[r.requestedModel] = (modelsUsed[r.requestedModel] || 0) + 1;
    return { task, promptText, model: r.requestedModel, platform: r.platform, reply: r.content, grade: gradeReply(task, r.content, dynamicRules), latencyMs: r.latencyMs };
  });
  const validInc = incResults.filter(Boolean);
  const nonGuardInc = validInc.filter((x) => x.model !== 'guard').sort((a, b) => a.grade.score - b.grade.score);
  const weakInc = nonGuardInc.filter((x) => x.grade.score < 95).slice(0, 5);

  let candidatePromotion = null;
  const gepaTrials = [];
  const newMemories = [];
  if (weakInc.length > 0 && validInc.length >= 6) {
    const mutRes = await callPool('reflector', [{
      role: 'user',
      content: `Current system prompt:\n${auditLease.promptText.slice(0, 1200)}\n\nLowest-scoring audit cases (strict substance + factual grader):\n${JSON.stringify(weakInc.map((w) => ({ mkt: w.task.market, q: w.promptText.slice(0, 120), s: w.grade.score, v: w.grade.critVetoes })))}\n\nReturn ONLY JSON: {"addons":["<=220 char rule A focusing on exact local prices/time-saved lead","<=220 char rule B focusing on verified local apps/hotlines & zero hallucination"],"lesson":{"market":"JP|TW|TH|ID","kind":"POS","lessonText":"<=160 char concrete factual money/time saving rule with exact local app/number"}}`,
    }], 0, 480);

    const candidateAddons = [];
    if (mutRes.ok) {
      const m = mutRes.content.match(/\{[\s\S]*\}/);
      if (m) {
        try {
          const parsed = JSON.parse(m[0]);
          if (parsed?.lesson?.lessonText && parsed?.lesson?.market && checkBleed(parsed.lesson.market, parsed.lesson.lessonText, '').length === 0 && checkFactualV60(parsed.lesson.market, parsed.lesson.lessonText, '').length === 0) {
            const j = await callPool('judge', [{
              role: 'user',
              content: `Fact-check this ${parsed.lesson.market} local-resident money & time-saving tip. Ensure zero cross-country mixups, zero tourist-only advice to local residents, and concrete factual accuracy. Reply ONLY "PASS" or "FAIL".\nTip: ${parsed.lesson.lessonText}`,
            }], 0, 20);
            if (j.ok && /^PASS\b/i.test(j.content.trim())) {
              newMemories.push({
                memoryId: `MEM_V60_GEPA_${RUN_ID}`,
                market: String(parsed.lesson.market).toUpperCase(),
                kind: 'POS',
                lessonText: String(parsed.lesson.lessonText).slice(0, 220),
              });
            }
          }
          const rawAddons = Array.isArray(parsed?.addons) ? parsed.addons : (parsed?.improvedAddon ? [parsed.improvedAddon] : []);
          for (const a of rawAddons.slice(0, 2)) {
            if (typeof a === 'string' && a.trim().length >= 20) candidateAddons.push(a.trim().slice(0, 240));
          }
        } catch (mutErr) { console.warn('[v60-gepa] mutation json parse skip:', mutErr?.message || 'err'); }
      }
    }
    if (candidateAddons.length === 0) {
      candidateAddons.push('Line 1 MUST state exact local money saved (JPY/TWD/THB/IDR) and minutes saved, followed by 2 numbered actionable steps naming 1 verified local app/hotline. Never invent app names or mention other countries.');
    }

    let bestPromo = null;
    for (let cIdx = 0; cIdx < candidateAddons.length; cIdx += 1) {
      const addon = candidateAddons[cIdx];
      // v61.1 Bounded FIFO sliding-window prompt (max 4 evo rules, <= 3250 chars) prevents bloat!
      const candPrompt = buildBoundedEvoPromptV61(auditLease.promptText, addon, `${RUN_ID.slice(-4)}_${cIdx + 1}`);
      const candResults = await runPool(validInc, 2, async (item, idx) => {
        if (item.model === 'guard') return { inc: item.grade.score, cand: item.grade.score, vetoes: 0, spam: false };
        const scopedMem = scopeMemsForMarket(item.task.market);
        const sys = `${candPrompt}\n\n[VERIFIED ${item.task.market} MEMORIES]\n${scopedMem}\n[STRICT MARKET LOCK] Answer strictly for ${item.task.market} in ${item.task.replyLang || 'the user language'}. Cite exact local numbers, real verified local apps/hotlines (never invent app names or domains), zero generic fluff, and never mix countries.`;
        const r = await callGepaStudentWithFallback([{ role: 'system', content: sys }, { role: 'user', content: item.promptText }], idx, 360, item.platform);
        if (!r.ok) return null;
        const g = gradeReply(item.task, r.content, dynamicRules);
        return { inc: item.grade.score, cand: g.score, vetoes: g.critVetoes.length, spam: g.groupSpamFp };
      });
      const pairs = candResults.filter(Boolean);
      if (pairs.length >= 6) {
        const diffs = pairs.map((p) => p.cand - p.inc);
        const delta = Number((diffs.reduce((a, b) => a + b, 0) / pairs.length).toFixed(2));
        const [ciLow, ciHigh] = pairedBootstrapCi95(diffs);
        const incAvg = Number((pairs.reduce((a, p) => a + p.inc, 0) / pairs.length).toFixed(2));
        const candAvg = Number((pairs.reduce((a, p) => a + p.cand, 0) / pairs.length).toFixed(2));
        const vetoes = pairs.reduce((a, p) => a + p.vetoes, 0);
        const spamCnt = pairs.filter((p) => p.spam).length;
        // v61.1 Quality Floor: candAvg must ALSO be >= 87.5 so noisy low batches never overwrite strong champions
        const passedGate = delta >= 0.5 && ciLow >= 0 && candAvg >= 87.5 && vetoes === 0 && spamCnt === 0;
        gepaTrials.push({ cand: cIdx + 1, pairs: pairs.length, incAvg, candAvg, delta, ciLow, ciHigh, vetoes, passedGate });
        if (passedGate && (!bestPromo || delta > bestPromo.deltaScore)) {
          bestPromo = {
            promptId: `G_V61_CLOUD_${RUN_ID}_C${cIdx + 1}`,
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
    candidatePromotion = bestPromo;
  }

  const receipts = validInc.map((x) => ({
    taskId: x.task.taskId, market: x.task.market, expectSilent: Boolean(x.task.expectSilent),
    modelServed: x.model, score: x.grade.score, passed: x.grade.passed,
    groupSpamFp: x.grade.groupSpamFp, critVetoes: x.grade.critVetoes, latencyMs: x.latencyMs || 0, valid: true,
  }));

  const submitRes = await signedPost('/api/tama/v50/submit-batch', {
    batchId: `gh_gepa_${RUN_ID}_${Date.now()}`,
    leaseId: auditLease.leaseId,
    workerLane: 'GITHUB_V52_GEPA_REDTEAM',
    workerId: `gh_gepa_${RUN_ID}`,
    stage: 'GEPA_REDTEAM_AUDIT',
    paidHostCalls: 0,
    modelsUsed,
    receipts,
    newMemories,
    candidatePromotion,
    gepaTrials,
    forceLiveSync: true,
  });

  console.log(JSON.stringify({ ok: true, shard: 'GEPA_REDTEAM', validInc: validInc.length, redTeamAdded: redAdded, gepaTrials, gepaPromoted: Boolean(candidatePromotion), newMemories: newMemories.length, submitRes }, null, 2));
}

/**
 * SHARDS 1..5 (JP | TW | TH | ID | CF_SERVE_ALIGN):
 * Strict Anti-Inflation Rollouts + Blind Substance Judge Calibration + Active DPO Mining + MemRL
 */
async function runMarketOrCfAlignShard() {
  const isCfAlign = SHARD === 'CF_SERVE_ALIGN';
  const market = ['JP', 'TW', 'TH', 'ID'].includes(SHARD) ? SHARD : 'ALL';
  const workerLane = isCfAlign ? 'GITHUB_V53_CF_SERVE_ALIGN' : `GITHUB_V53_SHARD_${market}`;
  const summary = [];

  // Pull live official FX rates once per shard run (cached 12h on D1, $0)
  let liveFxHint = '';
  try {
    const fxRes = await fetch(`${API_BASE}/api/tama/v53/live-fx`, { signal: AbortSignal.timeout(8000) });
    if (fxRes.ok) {
      const fx = await fxRes.json();
      if (fx?.rates?.JPY) {
        liveFxHint = `1 USD = ${fx.rates.JPY} JPY / ${fx.rates.TWD} TWD / ${fx.rates.THB} THB / ${fx.rates.IDR} IDR`;
      }
    }
  } catch (fxErr) {
    console.warn('[v53-runner] live-fx hint skip:', fxErr?.message || 'err');
  }

  for (let loop = 1; loop <= LOOPS; loop += 1) {
    const lease = await signedPost('/api/tama/v50/lease', {
      workerLane,
      workerId: `gh_${SHARD}_${RUN_ID}_L${loop}`,
      split: 'train',
      market,
      count: isCfAlign ? Math.min(12, BATCH_SIZE) : BATCH_SIZE,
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
    let judgeAudits = 0;
    let judgeDowngrades = 0;
    let dpoPairsMined = 0;

    const receipts = (await runPool(lease.tasks, isCfAlign ? 2 : CONCURRENCY, async (task, idx) => {
      const promptText = String(task.prompt || (Array.isArray(task.turns) ? task.turns.map((t) => `${t.speaker || 'U'}: ${t.text || ''}`).join('\n') : ''));
      if (task.expectSilent && !MENTION_RE.test(promptText)) {
        const g = gradeReply(task, '');
        modelsUsed.v52_word_boundary_guard = (modelsUsed.v52_word_boundary_guard || 0) + 1;
        return { taskId: task.taskId, market: task.market, expectSilent: true, modelServed: 'v52_word_boundary_guard', score: g.score, passed: g.passed, groupSpamFp: false, critVetoes: [], latencyMs: 0, valid: true };
      }

      // v60.0 CRITICAL FIX: read lease.activeMemories (previously wrong key lease.memories was always undefined!) + per-task market isolation
      const taskMkt = String(task.market || '').toUpperCase();
      const scopedMemLines = (lease.activeMemories || lease.memories || [])
        .filter((m) => String(m.market || '').toUpperCase() === taskMkt || String(m.market || '').toUpperCase() === 'GLOBAL')
        .slice(0, 8)
        .map((m) => `- [${m.market}] ${m.lesson_text}`)
        .join('\n');
      const scopedGoldBlock = (lease.goldExemplars || [])
        .filter((g) => String(g.market || '').toUpperCase() === taskMkt)
        .slice(0, 2)
        .map((g) => `Q: ${String(g.question_text || '').slice(0, 110)}\nA: ${String(g.answer_text || '').slice(0, 200)}`)
        .join('\n---\n');
      const marketLockLine = taskMkt === 'ID'
        ? '[INDONESIA LOCK] Use ONLY IDR/Rp, QRIS, PB1+Service 15.5%, Traveloka/Tiket.com/Ferizy/Alfamart/Indomaret, OJK 157 / CekRekening.id / Police 110. NEVER mention Thailand numbers (1166/1441/THB).'
        : `[STRICT MARKET LOCK] Answer strictly for ${taskMkt} using ONLY ${taskMkt} currency, verified local apps (never invent app names or domains), and official hotlines.`;

      const sys = [
        lease.promptText,
        '',
        `[VERIFIED ${taskMkt} MEMORIES]`,
        scopedMemLines || '- Always lead with exact local money & time savings.',
        '',
        '[GOLD EXAMPLES]',
        scopedGoldBlock || '(concise money/time action steps)',
        liveFxHint ? `\n[LIVE OFFICIAL FX TODAY] ${liveFxHint}` : '',
        '',
        `[v64.1 LOCAL-RESIDENT-FIRST 80/20 INSTANT SAVINGS CARD FACTORY] Default to everyday NATIVE LOCAL RESIDENT money & time savings (never give tourist-only passport tax-free/tourist SIM/arrival visa advice unless the user explicitly asks as a traveler). Output a scannable Instagram-card solution in ${task.replyLang || 'the user language'}: Line 1 = exact net money & minutes saved vs habitual spending; Lines 2-4 = 3 short numbered steps with verified local apps/prices; Final line = 1 hidden-fee/scam trap warning & official hotline. NEVER invent fake phone numbers (0811-1234-567), NEVER copy raw 6-decimal FX rates, NEVER echo internal rules like (NEVER ...), and NEVER mix foreign currencies or kanji into TH/ID. ${marketLockLine}`,
      ].join('\n');

      const tokBudget = task.market === 'TH' ? 440 : 360;
      const res = isCfAlign
        ? await callPool('cf_align', [{ role: 'system', content: sys }, { role: 'user', content: promptText }], idx, tokBudget, 'cf_aux')
        : await callPool('student', [{ role: 'system', content: sys }, { role: 'user', content: promptText }], idx + loop, tokBudget);
      if (!res.ok) return null;
      modelsUsed[res.requestedModel] = (modelsUsed[res.requestedModel] || 0) + 1;
      let g = gradeReply(task, res.content, lease.dynamicHallucinationRules || []);
      let judgeCritique = '';

      // v53.0 3-AI Court Debate Audit (Proposer vs Skeptic Prosecutor vs Blind Judge)
      if (g.score >= 85 && g.critVetoes.length === 0 && judgeAudits < 3) {
        judgeAudits += 1;
        const ja = await blindSubstanceAudit(task.market, promptText, res.content, liveFxHint);
        if (ja.ok && ja.substanceScore < 7) {
          judgeDowngrades += 1;
          judgeCritique = ja.critique || 'Lacks concrete local numbers or actionable steps';
          g = { ...g, score: Math.min(g.score, 76), dpoCandidate: true };
        }
      }

      // Active DPO Preference Pair Mining: score < 86 OR Blind Judge flagged weakness -> Teacher Retry!
      if ((g.score < 86 || judgeCritique) && weakTraces.length < 6) {
        weakTraces.push({ taskId: task.taskId, market: task.market, promptText: promptText.slice(0, 180), reply: res.content.slice(0, 200), score: g.score, vetoes: g.critVetoes, critique: judgeCritique });
        const retryRole = isCfAlign ? 'student' : 'student';
        const retry = await callPool(retryRole, [
          { role: 'system', content: `${sys}\n[DPO CARD UPGRADE FIX] Previous draft scored ${g.score}/100${judgeCritique ? ` (Judge: ${judgeCritique})` : ''}. Rewrite as a tight Instagram-style 3-step savings card with exact local numbers, minutes saved, verified local app/hotline, zero fake placeholder phones, and honest real-time abstention strictly in ${task.replyLang || 'the user language'} (never mix Japanese kanji into TH/ID/EN).` },
          { role: 'user', content: promptText },
        ], idx + loop + 2, 340);
        if (retry.ok) {
          const g2 = gradeReply(task, retry.content, lease.dynamicHallucinationRules || []);
          if (g2.score >= 86 && g2.score >= g.score + 6 && g2.critVetoes.length === 0) {
            dpoPairsMined += 1;
            sftSamples.push({
              sampleId: `DPO_V52_${task.taskId}`,
              taskId: task.taskId,
              market: task.market,
              score: g2.score,
              promptText,
              chosenResponse: retry.content,
              rejectedResponse: res.content,
            });
          }
        }
      } else if (g.score >= 88 && g.critVetoes.length === 0 && sftSamples.length < 12) {
        sftSamples.push({ sampleId: `SFT_V52_${task.taskId}`, taskId: task.taskId, market: task.market, score: g.score, promptText, chosenResponse: res.content });
        if (g.money && g.time && igCards.length < 5) {
          const lines = res.content.split(/\r?\n/).filter(Boolean);
          igCards.push({
            cardId: `IG-V52-${task.taskId}`,
            market: task.market,
            tier: g.score >= 94 ? 'TIER_S' : 'TIER_A',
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

    const newMemories = [];
    if (loop === 1 && weakTraces.length > 0) {
      const mktHint = market === 'ALL' ? (weakTraces[0].market || 'TH') : market;
      const refl = await callPool('reflector', [{
        role: 'user',
        content: `Extract 1 ultra-concise factual money/time-saving rule (<=160 chars) with exact local app/number for market ${mktHint} from these assistant misses. Return JSON [{"market":"${mktHint}","kind":"POS","lessonText":"..."}]. Never mix foreign apps/hotlines.\n${JSON.stringify(weakTraces.slice(0, 3))}`,
      }], 0, 220);
      if (refl.ok) {
        const m = refl.content.match(/\[[\s\S]*\]/);
        if (m) {
          try {
            for (const c of JSON.parse(m[0]).slice(0, 2)) {
              if (!c?.lessonText || checkBleed(c.market || mktHint, c.lessonText, '').length > 0) continue;
              const j = await callPool('judge', [{
                role: 'user',
                content: `Fact-check this ${c.market || mktHint} money/travel rule. Reply ONLY "PASS" or "FAIL".\nRule: ${c.lessonText}`,
              }], 0, 20);
              if (j.ok && /^PASS\b/i.test(j.content.trim())) {
                newMemories.push({ memoryId: `MEM_V52_${SHARD}_${RUN_ID}_${newMemories.length + 1}`, market: String(c.market || mktHint).toUpperCase(), kind: c.kind === 'NEG' ? 'NEG' : 'POS', lessonText: String(c.lessonText).slice(0, 220) });
              }
            }
          } catch {}
        }
      }
    }

    if (receipts.length === 0) continue;
    const submitRes = await signedPost('/api/tama/v50/submit-batch', {
      batchId: `gh_${SHARD}_${RUN_ID}_L${loop}_${Date.now()}`,
      leaseId: lease.leaseId,
      workerLane,
      workerId: `gh_${SHARD}_${RUN_ID}_L${loop}`,
      stage: `SHARD_${SHARD}_LOOP${loop}`,
      paidHostCalls: 0,
      modelsUsed,
      receipts,
      newMemories,
      sftSamples,
      igCards,
    });
    summary.push({ loop, completed: receipts.length, avgScore: submitRes.avgScore, judgeAudits, judgeDowngrades, dpoPairsMined, memAdded: submitRes.memoriesAdded, sftDpoAdded: submitRes.sftAdded, modelsUsed });
  }

  console.log(JSON.stringify({ ok: true, shard: SHARD, loopsDone: summary.length, totalCompleted: summary.reduce((a, b) => a + b.completed, 0), summary }, null, 2));
}

async function main() {
  if (!API_BASE || !HMAC_SECRET) throw new Error('MISSING_TAMA_V50_API_BASE_OR_HMAC_SECRET');
  const stagger = SHARD_STAGGER_MS[SHARD] || 0;
  if (stagger > 0) await new Promise((r) => setTimeout(r, stagger));
  if (SHARD === 'GEPA_REDTEAM') {
    await runGepaAndRedteamShard();
  } else {
    await runMarketOrCfAlignShard();
  }
}

main().catch((err) => {
  console.error('RUNNER_FATAL:', err?.message || err);
  process.exit(1);
});
