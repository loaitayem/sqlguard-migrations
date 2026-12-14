'use strict';

/**
 * SQLGuard Polar.sh license client (fail-closed).
 *
 * One endpoint: POST https://api.polar.sh/v1/customer-portal/license-keys/validate
 * Request body: { key, organization_id } plus benefit_id once the SQLGuard benefit is configured.
 *
 * Free mode never imports a network path: nothing in this module runs unless a license
 * key is entered or already stored. A granted key is cached for a 30-day offline grace window
 * in an HMAC-signed record (tamper-evident, bound to machine + organization).
 */

const crypto = require('crypto');
const os = require('os');
const http = require('http');
const https = require('https');

const DEFAULT_API_BASE_URL = 'https://api.polar.sh';
const VALIDATE_PATH = '/v1/customer-portal/license-keys/validate';
const DEFAULT_ORGANIZATION_ID = 'POLAR_ORG_ID_PLACEHOLDER';
const DEFAULT_CHECKOUT_URL = 'https://polar.sh/checkout/POLAR_CHECKOUT_PLACEHOLDER';
const DEFAULT_BENEFIT_ID = 'POLAR_BENEFIT_ID_PLACEHOLDER';
const RETRY_AFTER_MS = 60 * 60 * 1000;
const OFFLINE_GRACE_MS = 30 * 24 * 60 * 60 * 1000;
const REFRESH_AFTER_MS = 24 * 60 * 60 * 1000;
const NEAR_EXPIRY_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_BACKWARDS_SKEW_MS = 24 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 1024 * 1024;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const FREE_FEATURES = Object.freeze(['auditActive', 'hover', 'diagnostics']);
const PRO_FEATURES = Object.freeze(['auditWorkspace', 'exportReport', 'previewFixDiff', 'safetyScore']);

function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input), 'utf8').digest('hex');
}

function isValidUuid(value) {
  return typeof value === 'string' && UUID_RE.test(value.trim());
}

function redactKey(key) {
  const k = String(key);
  return k.length <= 8 ? '****' : `${k.slice(0, 4)}...${k.slice(-4)}`;
}

function defaultFingerprint() {
  let user = 'unknown';
  try {
    user = os.userInfo().username || 'unknown';
  } catch {
    // ignore
  }
  return sha256Hex(`${os.hostname()}|${os.platform()}|${os.arch()}|${user}`);
}

function parseExpiry(raw) {
  if (raw === null || raw === undefined || raw === '') return { ok: true, ms: null };
  const ms = typeof raw === 'number' ? raw : Date.parse(String(raw));
  return Number.isFinite(ms) ? { ok: true, ms } : { ok: false, ms: NaN };
}

function canonical(r) {
  return JSON.stringify([r.version, r.keyHash, r.redactedKey, r.organizationId, r.benefitId, r.licenseId, r.status, r.tier, r.validatedAt, r.graceUntil, r.expiresAt, r.machineFingerprint]);
}

function sign(record) {
  const secret = sha256Hex(`sqlguard-polar-cache-v1|${record.machineFingerprint}|${record.organizationId}`);
  return crypto.createHmac('sha256', secret).update(canonical(record), 'utf8').digest('hex');
}

function verifySignature(record) {
  if (!record || typeof record !== 'object' || typeof record.hmac !== 'string') return false;
  const a = Buffer.from(record.hmac, 'utf8');
  const b = Buffer.from(sign(record), 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function isLoopback(host) {
  return host === '127.0.0.1' || host === 'localhost' || host === '[::1]' || host === '::1';
}

/** JSON POST with Node built-ins. Resolves { statusCode, json, rawBody }; json is null for non-JSON bodies. */
function postJson(urlString, body, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    let u;
    try {
      u = new URL(urlString);
    } catch (err) {
      reject(new Error(`Invalid license API URL: ${err.message}`));
      return;
    }
    if (u.protocol !== 'https:' && !(u.protocol === 'http:' && isLoopback(u.hostname))) {
      reject(new Error('License API must use https:.'));
      return;
    }
    const payload = JSON.stringify(body);
    const transport = u.protocol === 'http:' ? http : https;
    const req = transport.request(
      {
        hostname: u.hostname.replace(/^\[|\]$/g, ''),
        port: u.port || (u.protocol === 'http:' ? 80 : 443),
        path: `${u.pathname}${u.search}`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'Content-Length': Buffer.byteLength(payload),
          'User-Agent': 'SQLGuard-VSCode/1.0.0',
        },
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        let size = 0;
        res.on('data', (c) => {
          size += c.length;
          if (size > MAX_BODY_BYTES) req.destroy(new Error('License API response too large'));
          else chunks.push(c);
        });
        res.on('end', () => {
          const rawBody = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = rawBody ? JSON.parse(rawBody) : null;
          } catch {
            json = null;
          }
          resolve({ statusCode: res.statusCode || 0, json, rawBody });
        });
        res.on('error', reject);
      }
    );
    req.on('timeout', () => req.destroy(new Error('License request timed out')));
    req.on('error', reject);
    req.write(payload);
    req.end();
  });
}

/** Is this state usable right now? Re-checks expiry, clock skew and grace on every call. */
function isLicenseStateActive(state, now = Date.now()) {
  if (!state || state.valid !== true || state.tier !== 'pro' || (state.status !== 'granted' && state.status !== 'offline_grace')) {
    return { active: false, reason: 'This feature requires a SQLGuard Pro license key.' };
  }
  if (state.expiresAt !== null && state.expiresAt !== undefined && (!Number.isFinite(state.expiresAt) || now >= state.expiresAt)) {
    return { active: false, reason: 'Your SQLGuard Pro license has expired.' };
  }
  if (typeof state.validatedAt !== 'number' || now < state.validatedAt - MAX_BACKWARDS_SKEW_MS) {
    return { active: false, reason: 'System clock skew detected. Please revalidate your license.' };
  }
  if (typeof state.graceUntil !== 'number' || now > state.graceUntil) {
    return { active: false, reason: 'The 30-day offline grace period has ended. Please reconnect to revalidate.' };
  }
  return { active: true, reason: '' };
}

function checkFeatureAccess(feature, state, now = Date.now()) {
  if (FREE_FEATURES.includes(feature)) return { allowed: true, tier: 'free', reason: 'Included in SQLGuard Free.' };
  if (!PRO_FEATURES.includes(feature)) return { allowed: false, tier: 'free', reason: `Unknown feature "${feature}".` };
  const a = isLicenseStateActive(state, now);
  return a.active ? { allowed: true, tier: 'pro', reason: 'Unlocked by an active Polar.sh Pro license.' } : { allowed: false, tier: 'free', reason: a.reason };
}

function memoryStorage() {
  let rec = null;
  return { read: () => rec, write: (r) => { rec = r; }, clear: () => { rec = null; } };
}

function invalid(status, message, extra) {
  return Object.assign({ valid: false, tier: 'free', status, offline: false, message }, extra || {});
}

class PolarLicenseClient {
  constructor(options = {}) {
    this.organizationId = typeof options.organizationId === 'string' ? options.organizationId.trim() : DEFAULT_ORGANIZATION_ID;
    // optional product entitlement: when set, only a key of this Polar benefit unlocks Pro
    this.benefitId = typeof options.benefitId === 'string' ? options.benefitId.trim().toLowerCase() : null;
    this.apiBaseUrl = (options.apiBaseUrl || DEFAULT_API_BASE_URL).replace(/\/+$/, '');
    this.storage = options.storage || memoryStorage();
    this.machineFingerprint = options.machineFingerprint || defaultFingerprint();
    this.graceMs = typeof options.graceMs === 'number' ? options.graceMs : OFFLINE_GRACE_MS;
    this.timeoutMs = typeof options.timeoutMs === 'number' ? options.timeoutMs : 10000;
    this.nowFn = typeof options.nowFn === 'function' ? options.nowFn : () => Date.now();
    this.post = typeof options.post === 'function' ? options.post : postJson;
  }

  _configError() {
    if (!isValidUuid(this.organizationId) || this.organizationId.includes('PLACEHOLDER')) {
      return invalid('misconfigured', 'Polar organization ID is not configured. Replace DEFAULT_ORGANIZATION_ID in src/core/license.js before publishing.');
    }
    if (this.benefitId !== null && !isValidUuid(this.benefitId)) {
      return invalid('misconfigured', 'Polar benefit ID is not configured. Replace DEFAULT_BENEFIT_ID in src/core/license.js before publishing.');
    }
    return null;
  }

  readCache() {
    let rec;
    try {
      rec = this.storage.read();
    } catch {
      return null;
    }
    if (!rec || typeof rec !== 'object') return null;
    if (rec.organizationId !== this.organizationId || rec.machineFingerprint !== this.machineFingerprint || (rec.benefitId || null) !== this.benefitId) return null;
    return verifySignature(rec) ? rec : null;
  }

  clear() {
    try {
      this.storage.clear();
    } catch {
      // ignore
    }
  }

  getCachedState(key) {
    const rec = this.readCache();
    if (!rec) return invalid('unlicensed', 'No valid license cached.');
    if (key && sha256Hex(String(key).trim()) !== rec.keyHash) return invalid('key_mismatch', 'Provided key does not match the cached license.');
    const now = this.nowFn();
    if (rec.status !== 'granted' || rec.tier !== 'pro') return invalid(rec.status || 'invalid', 'Cached license is not granted.');
    if (rec.expiresAt !== null && rec.expiresAt !== undefined && (!Number.isFinite(rec.expiresAt) || now >= rec.expiresAt)) {
      return invalid('expired', 'License has expired.');
    }
    if (typeof rec.validatedAt !== 'number' || now < rec.validatedAt - MAX_BACKWARDS_SKEW_MS) {
      return invalid('clock_skew', 'System clock is behind the last validation time; revalidate online.', { offline: true });
    }
    if (typeof rec.graceUntil !== 'number' || now > rec.graceUntil) {
      return invalid('grace_expired', 'The 30-day offline grace period has ended. Please reconnect to revalidate.', { offline: true });
    }
    return {
      valid: true, tier: 'pro', status: 'offline_grace', offline: true, licenseId: rec.licenseId, redactedKey: rec.redactedKey,
      validatedAt: rec.validatedAt, graceUntil: rec.graceUntil, expiresAt: rec.expiresAt, refreshAt: this._refreshAt(rec),
      message: 'Pro active from the signed 30-day offline cache.',
    };
  }

  /** When the grant should next be revalidated: a day after validation, or a week before expiry. */
  _refreshAt(rec) {
    const due = rec.validatedAt + REFRESH_AFTER_MS;
    return typeof rec.expiresAt === 'number' ? Math.min(due, rec.expiresAt - NEAR_EXPIRY_MS) : due;
  }

  _fallback(key, why) {
    const cached = this.getCachedState(key);
    if (cached.valid) return Object.assign({}, cached, { networkError: why, refreshAt: this.nowFn() + RETRY_AFTER_MS });
    return invalid('network_error', `Could not complete license validation: ${why}`, { offline: true });
  }

  _grant(trimmed, data, now) {
    if (String(data.status || '').toLowerCase() !== 'granted' || data.disabled === true) {
      this.clear();
      const label = data.disabled === true ? 'disabled' : String(data.status || 'revoked').toLowerCase();
      return invalid(label, `License key status is "${label}".`);
    }
    if (data.organization_id !== this.organizationId) {
      this.clear();
      return invalid('org_mismatch', 'License key belongs to a different organization.');
    }
    if (this.benefitId !== null && String(data.benefit_id || '').toLowerCase() !== this.benefitId) {
      this.clear();
      return invalid('benefit_mismatch', 'License key does not belong to the SQLGuard Pro benefit.');
    }
    const exp = parseExpiry(data.expires_at);
    if (!exp.ok) {
      this.clear();
      return invalid('invalid_expiry', 'Polar returned an unparseable license expiration.');
    }
    if (exp.ms !== null && now >= exp.ms) {
      this.clear();
      return invalid('expired', 'License key has expired.');
    }
    const rec = {
      version: 2, keyHash: sha256Hex(trimmed), redactedKey: redactKey(trimmed), organizationId: this.organizationId, benefitId: this.benefitId,
      licenseId: data.id || null, status: 'granted', tier: 'pro', validatedAt: now, graceUntil: now + this.graceMs,
      expiresAt: exp.ms, machineFingerprint: this.machineFingerprint,
    };
    rec.hmac = sign(rec);
    try {
      this.storage.write(rec);
    } catch {
      // cache is best-effort; the grant itself is still valid for this session
    }
    return {
      valid: true, tier: 'pro', status: 'granted', offline: false, licenseId: rec.licenseId, redactedKey: rec.redactedKey,
      validatedAt: rec.validatedAt, graceUntil: rec.graceUntil, expiresAt: rec.expiresAt, refreshAt: this._refreshAt(rec), message: 'SQLGuard Pro license is active.',
    };
  }

  /** Validate a key online. Never throws; unknown outcomes are NOT granted. */
  async validate(licenseKey) {
    const trimmed = typeof licenseKey === 'string' ? licenseKey.trim() : '';
    if (trimmed.length < 6) return invalid('invalid', 'License key is empty or too short.');
    const cfg = this._configError();
    if (cfg) return cfg;

    let res;
    try {
      res = await this.post(`${this.apiBaseUrl}${VALIDATE_PATH}`, Object.assign({ key: trimmed, organization_id: this.organizationId }, this.benefitId ? { benefit_id: this.benefitId } : {}), this.timeoutMs);
    } catch (err) {
      return this._fallback(trimmed, err && err.message ? err.message : 'network error');
    }
    const now = this.nowFn();
    const code = res && res.statusCode;
    const json = res && res.json && typeof res.json === 'object' && !Array.isArray(res.json) ? res.json : null;

    if (code >= 500 || code === 429) return this._fallback(trimmed, `Polar.sh responded with HTTP ${code}`);
    if (code === 200 || code === 201) {
      if (!json) return this._fallback(trimmed, 'Polar.sh returned a non-JSON response');
      return this._grant(trimmed, json, now);
    }
    if (code === 422 && res.json && Array.isArray(res.json.detail)) {
      const first = res.json.detail[0] || {};
      const loc = Array.isArray(first.loc) ? first.loc.join('.') : '';
      return invalid(/organization_id/i.test(loc) ? 'misconfigured' : 'validation_error', first.msg || 'Polar.sh rejected the request (HTTP 422).', { httpStatus: 422 });
    }
    if (code === 404 || code === 422 || code === 403 || code === 400 || code === 401) {
      this.clear(); // fail closed: any 4xx denial, parseable or not, drops the offline grant
      const detail = json && typeof json.detail === 'string' ? json.detail : 'License key was not found, expired, or revoked.';
      return invalid(code === 404 ? 'invalid' : 'revoked', detail, { httpStatus: code });
    }
    return invalid('error', `Unexpected Polar.sh response (HTTP ${code}).`, { httpStatus: code });
  }

  /** Use the cache when it is fresh; otherwise revalidate (daily, or within 7 days of expiry). */
  async ensureFresh(licenseKey) {
    const trimmed = typeof licenseKey === 'string' ? licenseKey.trim() : '';
    const rec = this.readCache();
    if (rec && trimmed && sha256Hex(trimmed) === rec.keyHash) {
      const now = this.nowFn();
      const stale = now - rec.validatedAt >= REFRESH_AFTER_MS || now < rec.validatedAt;
      const nearExpiry = rec.expiresAt !== null && rec.expiresAt !== undefined && rec.expiresAt - now <= NEAR_EXPIRY_MS;
      if (!stale && !nearExpiry) return this.getCachedState(trimmed);
    }
    return this.validate(trimmed);
  }
}

module.exports = {
  DEFAULT_API_BASE_URL,
  VALIDATE_PATH,
  DEFAULT_ORGANIZATION_ID,
  DEFAULT_CHECKOUT_URL,
  DEFAULT_BENEFIT_ID,
  OFFLINE_GRACE_MS,
  REFRESH_AFTER_MS,
  NEAR_EXPIRY_MS,
  MAX_BACKWARDS_SKEW_MS,
  FREE_FEATURES,
  PRO_FEATURES,
  isValidUuid,
  PolarLicenseClient,
  checkFeatureAccess,
  isLicenseStateActive,
  signRecord: sign,
  verifySignature,
  postJson,
  memoryStorage,
};
