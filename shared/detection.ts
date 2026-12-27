import type { DomainCheckItem } from './domainVerifier.ts';

/** Layer 2: each rule is independent of Gemini. Add or tune rules here. */
const RULES = [
  { id: 'secret', weight: 2, category: 'sensitive_info', title: 'Asks for secret details', re: /\b(share|send|enter|reply with|confirm|submit|update|verify)\b[^.!?\n]{0,40}\b(otp|upi pin|pin|password|cvv|aadhaar|pan|kyc|card (details|number))\b/i },
  { id: 'fee', weight: 2, category: 'financial_request', title: 'Asks for an advance fee', re: /\bpay\b[^.!?\n]{0,50}\b(refundable|processing|registration|verification|redelivery|release)\b[^.!?\n]{0,30}|\b(processing|registration|verification|redelivery) (fee|charge)\b[^.!?\n]{0,30}\bpay\b/i },
  { id: 'prize', weight: 2, category: 'financial_request', title: 'Unexpected prize or reward', re: /\b(you('ve| have)? won|winner|lottery|lucky draw|claim (your )?(prize|reward|cashback)|awarded|prize|free entry|selected to (receive|win)|claim code)\b/i },
  { id: 'number', weight: 2, category: 'financial_request', title: 'Asks you to call or text an unfamiliar number', re: /\b(call|txt|text|reply|send)\b[^!?\n]{0,50}?\b(0[789]\d{8,10}|[5-9]\d{4})\b/i },
  { id: 'free', weight: 1, category: 'financial_request', title: 'Free offer', re: /\bfree\b/i },
  { id: 'urgency', weight: 1, category: 'urgency', title: 'Time pressure', re: /\b(urgent(ly)?|immediately|within \d+ ?(min(ute)?s?|hours?|hrs?)|in \d+ minutes|before midnight|last chance)\b/i },
  { id: 'threat', weight: 1, category: 'urgency', title: 'Threat to your service', re: /\b(account|sim|card|number|connection|power)\b[^.!?\n]{0,40}\b(block(ed)?|suspend(ed)?|disconnect(ed)?|deactivat(ed|e)|frozen)\b/i },
  { id: 'push', weight: 1, category: 'suspicious_link', title: 'Pushes you to open a link', re: /\b(click|tap|visit|open|log ?in|verify|claim)\b[^.\n]{0,40}(https?:\/\/|www\.|\b[a-z0-9-]+\.[a-z]{2,}\/?)\S*/i },
] as const;

export interface RuleHit { id: string; category: 'urgency' | 'suspicious_link' | 'financial_request' | 'sensitive_info'; title: string; evidence: string; weight: number }

export function runRules(message: string, checks: DomainCheckItem[] = []) {
  // Drop safety advice such as "do not share your OTP" before matching.
  const text = message.replace(/\b(do not|don't|never)\s+(share|send|enter|disclose|pay)\b[^.!?\n]*/gi, ' ');
  const hits: RuleHit[] = [];
  for (const r of RULES) {
    const m = text.match(r.re);
    if (m) hits.push({ id: r.id, category: r.category, title: r.title, weight: r.weight, evidence: m[0].slice(0, 200) });
  }
  for (const c of checks) {
    const strong = c.status === 'mismatch' || c.flags.isIpLiteral || c.flags.hasUserinfoTrick || c.flags.containsBrandLookalike;
    if (strong || c.flags.isShortened || c.flags.hasSuspiciousTld) {
      hits.push({ id: 'link', category: 'suspicious_link', title: 'Suspicious web address', weight: strong ? 2 : 1, evidence: c.submittedDomain });
      break;
    }
  }
  // Never one word on its own. A clearly deceptive address is enough; otherwise need two signals.
  return { hits, detected: hits.some((h) => h.id === 'link' && h.weight === 2) || (hits.length >= 2 && hits.reduce((n, h) => n + h.weight, 0) >= 3) };
}

export type LayerStatus = 'detected' | 'clear' | 'unavailable' | 'not_applicable';
export type SignalState = 'confirmed' | 'suspicious' | 'ai_suspicion' | 'none' | 'incomplete';

export const SIGNAL_LABELS: Record<SignalState, string> = {
  confirmed: 'High Risk',
  suspicious: 'Suspicious',
  ai_suspicion: 'AI Suspicion – Not Independently Confirmed',
  none: 'No known threat indicators found',
  incomplete: 'Verification incomplete',
};

export function decideSignal(intel: LayerStatus, rules: boolean, ai: boolean | null) {
  const state: SignalState =
    intel === 'detected' ? 'confirmed'
    : rules ? 'suspicious'
    : ai ? 'ai_suspicion'
    : intel === 'unavailable' || ai === null ? 'incomplete'
    : 'none';
  const score = state === 'confirmed' ? 100 : state === 'suspicious' ? 60 : state === 'none' ? 0 : null;
  const status = (v: boolean | null): LayerStatus => (v === null ? 'unavailable' : v ? 'detected' : 'clear');
  return {
    state, score,
    layers: [
      { name: 'Known threats (PhishTank)', status: intel },
      { name: 'Rule checks', status: status(rules) },
      { name: 'AI analysis (Gemini)', status: status(ai) },
    ],
  };
}
