#!/usr/bin/env node
// Tama-chan v59.0 Cloud-Immortal Twice-Daily First-Principles Audit & Self-Healing Runner ($0 paid APIs)
import crypto from 'node:crypto';

const API_BASE = String(process.env.TAMA_V50_API_BASE || 'https://bangkok.scanners.cc').replace(/\/+$/, '');
const HMAC_SECRET = String(process.env.TAMA_V50_HMAC_SECRET || '').trim();
if (!HMAC_SECRET) {
  console.error('[v59-cloud] Missing TAMA_V50_HMAC_SECRET');
  process.exit(1);
}

async function signedPost(endpointPath, bodyObj = {}) {
  const raw = JSON.stringify(bodyObj);
  const ts = String(Math.floor(Date.now() / 1000));
  const sig = crypto.createHmac('sha256', HMAC_SECRET).update(`${ts}.${raw}`).digest('hex');
  const res = await fetch(`${API_BASE}${endpointPath}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-tama-ts': ts,
      'x-tama-sig': sig,
    },
    body: raw,
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { json = { raw: text.slice(0, 300) }; }
  return { status: res.status, ok: res.ok, body: json };
}

async function main() {
  const audit = await signedPost('/api/tama/v50/first-principles-audit', {
    source: 'github_actions_twice_daily_v59',
    triggeredAt: new Date().toISOString(),
  });
  if (!audit.ok) {
    console.error('[v59-cloud] first-principles-audit failed:', audit.status, JSON.stringify(audit.body).slice(0, 300));
    process.exit(1);
  }
  const ttl = await signedPost('/api/tama/v53/audit-ttl', {});
  const menus = await signedPost('/api/tama/v53/seed-bangkok-menus', { batchSize: 15, rotate: true });
  const statusRes = await fetch(`${API_BASE}/api/tama/v50/status`);
  const statusJson = await statusRes.json().catch(() => ({}));

  const summary = {
    ok: true,
    ranAt: new Date().toISOString(),
    auditHttp: audit.status,
    auditResult: audit.body?.audit || audit.body,
    ttlHttp: ttl.status,
    menusHttp: menus.status,
    liveTurns: statusJson?.totals?.totalTurns ?? null,
    cloudTurns: statusJson?.totals?.cloudTurns ?? null,
    sftRows: statusJson?.sft?.totalRows ?? null,
    pendingUpgrades: statusJson?.pendingCodeUpgrades ?? null,
  };
  console.log(JSON.stringify(summary, null, 2));
}

main().catch((err) => {
  console.error('[v59-cloud] fatal:', err?.message || err);
  process.exit(1);
});