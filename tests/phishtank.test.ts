import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { interpretPhishTankResponse } from '../server/phishtank.ts';

describe('PhishTank response interpretation', () => {
  it('marks a verified, currently valid database entry as known phishing', () => {
    const result = interpretPhishTankResponse({
      results: {
        url: 'https://example.invalid/login',
        in_database: true,
        phish_id: 12345,
        verified: 'y',
        valid: 'y',
        verified_at: '2026-12-20T10:00:00+00:00',
      },
    });

    assert.equal(result.status, 'known_phishing');
    assert.equal(result.phishId, 12345);
    assert.equal(result.verifiedAt, '2026-12-20T10:00:00+00:00');
  });

  it('does not treat a URL missing from the database as safe', () => {
    const result = interpretPhishTankResponse({
      results: { url: 'https://example.invalid', in_database: false },
    });

    assert.equal(result.status, 'not_listed');
  });

  it('identifies verified reports that are no longer marked valid', () => {
    const result = interpretPhishTankResponse({
      results: {
        url: 'https://example.invalid',
        in_database: true,
        phish_id: 987,
        verified: 'y',
        valid: 'n',
      },
    });

    assert.equal(result.status, 'reported_inactive');
  });

  it('does not treat an unverified database entry as a confirmed phishing URL', () => {
    const result = interpretPhishTankResponse({
      results: {
        url: 'https://example.invalid',
        in_database: true,
        phish_id: 987,
        verified: 'n',
        valid: 'y',
      },
    });

    assert.equal(result.status, 'unavailable');
  });

  it('fails closed for an unexpected API response shape', () => {
    const result = interpretPhishTankResponse({ error: 'unexpected' });
    assert.equal(result.status, 'unavailable');
  });
});
