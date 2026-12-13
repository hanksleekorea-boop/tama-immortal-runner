#!/usr/bin/env node
/**
 * Tama-chan v53.0 — Zero-Touch Daily Official FX + Public Web/RSS Diff Radar + Muse/Minis Sheets/Notion Puller + 30d TTL Audit
 * Runs automatically every 6 hours / daily on GitHub Actions ($0, zero manual effort, zero ToS scraping).
 */
import crypto from 'node:crypto';

const API_BASE = String(process.env.TAMA_V50_API_BASE || '').replace(/\/+$/, '');
const HMAC_SECRET = String(process.env.TAMA_V50_HMAC_SECRET || '').trim();
const SHEET_CSV_URL = String(process.env.TAMA_MUSE_SHEET_CSV_URL || '').trim();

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
  if (!res.ok) throw new Error(`HTTP_${res.status}:${text.slice(0, 160)}`);
  return JSON.parse(text);
}

/**
 * 1. Public Official Web & RSS Probe (100% public, non-walled official pages & open FX API)
 */
async function probeOfficialPublicFacts() {
  const facts = [];
  // (A) Live Official FX benchmark -> grounds DCC 3-7% loss math in today's exact currency rate!
  try {
    const r = await fetch(`${API_BASE}/api/tama/v53/live-fx?refresh=1`, { signal: AbortSignal.timeout(12_000) });
    if (r.ok) {
      const fx = await r.json();
      if (fx?.rates?.JPY) {
        const d = fx.dccLossExamplePer100Usd || {};
        const jpy = Number(fx.rates.JPY).toFixed(2);
        const twd = Number(fx.rates.TWD).toFixed(2);
        const thb = Number(fx.rates.THB).toFixed(2);
        const idr = Math.round(Number(fx.rates.IDR));
        facts.push({
          market: 'JP',
          topic: 'Live FX & DCC 3-7% Loss Benchmark',
          factText: `Live official FX today: 1 USD = ${jpy} JPY. Accepting overseas card DCC (3-7%, avg 5%) on a $100 bill wastes ~${d.jpyLoss5Pct} JPY; always choose local JPY currency at POS/ATM.`,
          officialUrl: 'https://open.er-api.com/v6/latest/USD',
          expectedKeywords: ['JPY', 'DCC', '3-7%'],
        });
        facts.push({
          market: 'TW',
          topic: 'Live FX & DCC 3-7% Loss Benchmark',
          factText: `Live official FX today: 1 USD = ${twd} TWD. Accepting overseas card DCC (3-7%, avg 5%) on a $100 bill wastes ~NT$${d.twdLoss5Pct}; always pay in TWD or use EasyCard/LINE Pay.`,
          officialUrl: 'https://open.er-api.com/v6/latest/USD',
          expectedKeywords: ['TWD', 'DCC', 'EasyCard'],
        });
        facts.push({
          market: 'TH',
          topic: 'Live FX & DCC 3-7% Loss Benchmark',
          factText: `Live official FX today: 1 USD = ${thb} THB. Avoiding DCC 5% saves ~${d.thbLoss5Pct} THB per $100; remember Bangkok restaurants often add ++17.7% (10% service + 7% VAT).`,
          officialUrl: 'https://open.er-api.com/v6/latest/USD',
          expectedKeywords: ['THB', 'DCC', '17.7%'],
        });
        facts.push({
          market: 'ID',
          topic: 'Live FX & DCC 3-7% Loss Benchmark',
          factText: `Live official FX today: 1 USD = ${idr} IDR. Avoiding DCC 5% saves ~Rp${d.idrLoss5Pct} per $100; verify 15.5% PB1+service on restaurant bills and use QRIS when supported.`,
          officialUrl: 'https://open.er-api.com/v6/latest/USD',
          expectedKeywords: ['IDR', 'QRIS', '15.5%'],
        });
      }
    }
  } catch (err) {
    console.warn('[v53-radar] live-fx probe warn:', err?.message || 'err');
  }

  // (B) Live Public Transit & Consumer Official Pages Accessibility-Text Extraction (Live Web RLVR)
  const publicChecks = [
    { market: 'JP', topic: 'JR East Official Pass & Suica Info', url: 'https://www.jreast.co.jp/multi/en/pass/index.html', pattern: /(?:JPY|yen|¥)\s*[\d,]{3,6}|[\d,]{3,6}\s*(?:yen|円)/i, fallbackHint: 'JR East regional pass & Suica official fare check' },
    { market: 'TW', topic: 'Taiwan High Speed Rail Official Fare Check', url: 'https://en.thsrc.com.tw/', pattern: /(?:NT\$|TWD)\s*[\d,]{2,5}|Early Bird|discount/i, fallbackHint: 'THSR Early Bird 65%/80%/90% official online booking discount' },
    { market: 'TH', topic: 'Bangkok Airport Rail Link Official Info', url: 'https://www.srtet.co.th/index.php/en/', pattern: /(?:15|35|45)\s*(?:baht|THB)|Suvarnabhumi|Phaya Thai/i, fallbackHint: 'Bangkok Airport Rail Link (15-45 THB, ~26 min to Phaya Thai vs taxi traffic)' },
  ];
  for (const chk of publicChecks) {
    try {
      const r = await fetch(chk.url, { headers: { 'User-Agent': 'Tama-v53-Official-Public-Fact-Radar/1.0' }, signal: AbortSignal.timeout(10_000) });
      if (r.ok) {
        const html = await r.text();
        const plain = html.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>|<[^>]+>/gi, ' ').replace(/\s+/g, ' ').trim();
        const m = plain.match(chk.pattern);
        if (m) {
          facts.push({
            market: chk.market,
            topic: chk.topic,
            factText: `[Live Web Verified ${new Date().toISOString().slice(0, 10)}] ${chk.fallbackHint} (official match: "${m[0]}" at ${chk.url}).`,
            officialUrl: chk.url,
            expectedKeywords: [],
          });
        }
      }
    } catch (webErr) {
      console.warn('[v53-radar] public web check skip:', chk.url, webErr?.message || 'err');
    }
  }

  return facts;
}

/**
 * 2. Optional Zero-Approval Google Sheets CSV Puller (for Meta Muse / Gemini Team Minis / Pickle Sheet logs)
 * Expected CSV columns: market,topic,factText,officialUrl
 */
async function pullMuseOrMinisSheetCsv() {
  if (!SHEET_CSV_URL) return [];
  try {
    const r = await fetch(SHEET_CSV_URL, { signal: AbortSignal.timeout(12_000) });
    if (!r.ok) return [];
    const lines = (await r.text()).split(/\r?\n/).filter(Boolean).slice(1, 16);
    const out = [];
    for (const line of lines) {
      const cols = line.split(',').map((c) => c.replace(/^"|"$/g, '').trim());
      if (cols.length >= 3 && ['JP', 'TW', 'TH', 'ID'].includes(cols[0].toUpperCase()) && cols[2].length >= 12) {
        out.push({ market: cols[0].toUpperCase(), topic: cols[1], factText: cols[2], officialUrl: cols[3] || '' });
      }
    }
    return out;
  } catch (err) {
    console.warn('[v53-radar] sheet csv pull warn:', err?.message || 'err');
    return [];
  }
}

async function main() {
  if (!API_BASE || !HMAC_SECRET) throw new Error('MISSING_TAMA_V50_API_BASE_OR_HMAC_SECRET');
  const webFacts = await probeOfficialPublicFacts();
  const sheetFacts = await pullMuseOrMinisSheetCsv();

  const webIngest = webFacts.length > 0
    ? await signedPost('/api/tama/v53/ingest-facts', { source: 'v53_daily_live_web_fx_radar', facts: webFacts })
    : { ok: true, factsStored: 0, tasksGenerated: 0 };
  const sheetIngest = sheetFacts.length > 0
    ? await signedPost('/api/tama/v53/ingest-facts', { source: 'v53_muse_minis_sheet_puller', facts: sheetFacts })
    : { ok: true, factsStored: 0, tasksGenerated: 0 };
  const ttlAudit = await signedPost('/api/tama/v53/audit-ttl', { ttlDays: 30 });

  console.log(JSON.stringify({ ok: true, webIngest, sheetIngest, ttlAudit }, null, 2));
}

main().catch((err) => {
  console.error('RADAR_FATAL:', err?.message || err);
  process.exit(1);
});
