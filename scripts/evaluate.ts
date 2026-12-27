// Usage: node scripts/evaluate.ts path/to/SMSSpamCollection   (rules layer only; nothing is sent anywhere)
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { runRules } from '../shared/detection.ts';
import { verifyDomains } from '../shared/domainVerifier.ts';

const rows = new Map<string, boolean>();
for (const line of fs.readFileSync(process.argv[2], 'utf8').split(/\r?\n/)) {
  const [label, text] = line.split('\t');
  if (text && (label === 'ham' || label === 'spam')) rows.set(text.trim().replace(/\s+/g, ' '), label === 'spam');
}
// Fixed split after removing duplicates: about 70% for tuning rules, 30% held out.
const isTest = (t: string) => createHash('sha1').update(t.toLowerCase()).digest()[0] >= 179;
for (const part of ['train', 'test']) {
  let tp = 0, fp = 0, fn = 0, tn = 0;
  const missed: string[] = [];
  for (const [text, spam] of rows) {
    if (isTest(text) !== (part === 'test')) continue;
    const flagged = runRules(text, verifyDomains(text).checks).detected;
    if (flagged) spam ? tp++ : fp++; else if (spam) { fn++; missed.push(text); } else tn++;
  }
  const p = tp / (tp + fp || 1), r = tp / (tp + fn || 1);
  console.log(part, JSON.stringify({ n: tp + fp + fn + tn, tp, fp, fn, tn, precision: +p.toFixed(3), recall: +r.toFixed(3), f1: +((2 * p * r) / (p + r || 1)).toFixed(3), accuracy: +((tp + tn) / (tp + fp + fn + tn)).toFixed(3) }));
  if (part === 'train' && process.argv[3] === '--show-misses') console.log(missed.slice(0, 25).join('\n'));
}
