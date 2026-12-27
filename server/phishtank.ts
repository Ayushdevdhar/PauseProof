import type { ExtractedUrlInfo } from '../shared/domainVerifier.ts';
import type { PhishTankLookupStatus } from '../shared/schemas.ts';

const PHISHTANK_ENDPOINT = 'https://checkurl.phishtank.com/checkurl/';
const REQUEST_TIMEOUT_MS = 7_000;
const MAX_URL_LOOKUPS = 3;

type JsonRecord = Record<string, unknown>;

export interface PhishTankCheck {
  hostname: string;
  status: PhishTankLookupStatus;
  explanation: string;
  phishId: number | null;
  verifiedAt: string | null;
  detailUrl: string | null;
}

export interface PhishTankAnalysis {
  integrationState: 'not_applicable' | 'not_configured' | 'checked';
  summary: string;
  checks: PhishTankCheck[];
}

function asRecord(value: unknown): JsonRecord | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as JsonRecord)
    : null;
}

function isTruthyApiValue(value: unknown): boolean {
  return value === true || value === 'true' || value === 'y' || value === 'yes' || value === 1;
}

function getResultsRecord(payload: unknown): JsonRecord | null {
  const root = asRecord(payload);
  if (!root) return null;

  const results = root.results;
  const direct = asRecord(results);
  if (direct) return direct;

  if (Array.isArray(results) && results.length > 0) {
    return asRecord(results[0]);
  }

  return null;
}

/** Converts PhishTank's documented JSON response into a cautious, typed verdict. */
export function interpretPhishTankResponse(payload: unknown): {
  status: PhishTankLookupStatus;
  phishId: number | null;
  verifiedAt: string | null;
} {
  const record = getResultsRecord(payload);
  if (!record) {
    return { status: 'unavailable', phishId: null, verifiedAt: null };
  }

  if (!isTruthyApiValue(record.in_database)) {
    return { status: 'not_listed', phishId: null, verifiedAt: null };
  }

  const phishIdValue = Number(record.phish_id);
  const phishId = Number.isInteger(phishIdValue) && phishIdValue > 0 ? phishIdValue : null;
  const verified = isTruthyApiValue(record.verified);
  const valid = isTruthyApiValue(record.valid);
  const verifiedAt = typeof record.verified_at === 'string' ? record.verified_at : null;

  if (verified && valid) {
    return { status: 'known_phishing', phishId, verifiedAt };
  }

  if (verified && !valid) {
    return { status: 'reported_inactive', phishId, verifiedAt };
  }

  // An unverified entry is not treated as a confirmed phishing verdict.
  return { status: 'unavailable', phishId, verifiedAt };
}

function normalizeUrlForLookup(rawUrl: string): string | null {
  const cleaned = rawUrl.trim().replace(/[.,;:!?)]+$/, '');
  if (!cleaned) return null;

  try {
    const candidate = /^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`;
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (!parsed.hostname || !parsed.hostname.includes('.')) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

async function checkOneUrl(
  urlInfo: ExtractedUrlInfo,
  appKey?: string
): Promise<PhishTankCheck> {
  const normalizedUrl = normalizeUrlForLookup(urlInfo.rawUrl);
  if (!normalizedUrl) {
    return {
      hostname: urlInfo.hostname,
      status: 'unavailable',
      explanation: 'This URL could not be normalized for a PhishTank lookup.',
      phishId: null,
      verifiedAt: null,
      detailUrl: null,
    };
  }

  const body = new URLSearchParams({
    url: normalizedUrl,
    format: 'json',
  });
  if (appKey) body.set('app_key', appKey);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const response = await fetch(PHISHTANK_ENDPOINT, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
        'User-Agent': 'PauseProof/1.0 (PhishTank URL reputation lookup)',
      },
      body,
      signal: controller.signal,
    });

    if (!response.ok) {
      return {
        hostname: urlInfo.hostname,
        status: 'unavailable',
        explanation:
          response.status === 509
            ? 'PhishTank rate limit reached. Try again later.'
            : `PhishTank could not complete this lookup (HTTP ${response.status}).`,
        phishId: null,
        verifiedAt: null,
        detailUrl: null,
      };
    }

    const payload: unknown = await response.json();
    const verdict = interpretPhishTankResponse(payload);

    const explanation =
      verdict.status === 'known_phishing'
        ? 'PhishTank reports this URL as a community-verified, currently valid phishing entry.'
        : verdict.status === 'reported_inactive'
          ? 'PhishTank has a verified report for this URL, but it is not currently marked valid/online.'
          : verdict.status === 'not_listed'
            ? 'This URL was not found in PhishTank. That does not prove the website is safe.'
            : 'PhishTank returned a response that could not support a reliable verdict.';

    return {
      hostname: urlInfo.hostname,
      ...verdict,
      explanation,
      detailUrl: verdict.phishId
        ? `https://phishtank.org/phish_detail.php?phish_id=${verdict.phishId}`
        : null,
    };
  } catch (error) {
    const timedOut = error instanceof Error && error.name === 'AbortError';
    return {
      hostname: urlInfo.hostname,
      status: 'unavailable',
      explanation: timedOut
        ? 'The PhishTank lookup timed out. Other PauseProof checks can still be used.'
        : 'PhishTank could not be reached. Other PauseProof checks can still be used.',
      phishId: null,
      verifiedAt: null,
      detailUrl: null,
    };
  } finally {
    clearTimeout(timeout);
  }
}

/**
 * Performs optional server-side URL lookups. No message text is sent—only extracted URLs.
 * Failures are non-fatal so the main PauseProof analysis remains available.
 */
export async function checkUrlsWithPhishTank(
  extractedUrls: ExtractedUrlInfo[]
): Promise<PhishTankAnalysis> {
  if (extractedUrls.length === 0) {
    return {
      integrationState: 'not_applicable',
      summary: 'No URL was found in the submitted text, so PhishTank was not queried.',
      checks: [],
    };
  }

  // PhishTank accepts lookups without an app key, but applies lower rate limits.
  // Keep PHISHTANK_APP_KEY optional so a small demo can still use the integration.
  const appKey = process.env.PHISHTANK_APP_KEY?.trim() || undefined;
  const selectedUrls = extractedUrls.slice(0, MAX_URL_LOOKUPS);
  const checks = await Promise.all(selectedUrls.map((url) => checkOneUrl(url, appKey)));
  const hasConfirmed = checks.some((check) => check.status === 'known_phishing');
  const hasUnlisted = checks.some((check) => check.status === 'not_listed');
  const hasUnavailable = checks.some((check) => check.status === 'unavailable');

  let summary = appKey
    ? 'PhishTank URL reputation checks completed using the configured application key.'
    : 'PhishTank URL reputation checks completed without an application key; lower rate limits apply.';
  if (hasConfirmed) {
    summary = 'At least one submitted URL matched a verified, currently valid PhishTank phishing entry.';
  } else if (hasUnlisted && !hasUnavailable) {
    summary = 'No submitted URL was listed in PhishTank. This is not a guarantee that the URLs are safe.';
  } else if (hasUnavailable) {
    summary = 'PhishTank could not provide a complete verdict for every URL. Treat unavailable results as unknown.';
  }

  return { integrationState: 'checked', summary, checks };
}
