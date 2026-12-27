import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decideSignal, runRules } from '../shared/detection.ts';

test('A/G: confirmed match wins', () => assert.equal(decideSignal('detected', true, true).score, 100));
test('B: rules only', () => assert.equal(decideSignal('clear', true, false).score, 60));
test('C: AI only has no score', () => assert.equal(decideSignal('clear', false, true).score, null));
test('D: all clear', () => assert.equal(decideSignal('clear', false, false).score, 0));
test('E: outage is never safe', () => assert.equal(decideSignal('unavailable', false, false).state, 'incomplete'));
test('AI outage is incomplete', () => assert.equal(decideSignal('clear', false, null).state, 'incomplete'));
test('F: ordinary words are not flagged', () => {
  for (const m of ['Your OTP is 4321. Do not share your OTP.', 'Payment received, thank you.', 'Urgent: call mum.'])
    assert.equal(runRules(m).detected, false, m);
});
test('advance fee with deadline is flagged', () => assert.equal(runRules('Pay a refundable fee of Rs 1,499 in 15 minutes.').detected, true));

test('a mismatched bank link alone is flagged', async () => {
  const { verifyDomains } = await import('../shared/domainVerifier.ts');
  const m = 'SBI: https://sbi-kyc-check.example';
  assert.equal(runRules(m, verifyDomains(m).checks).detected, true);
});
