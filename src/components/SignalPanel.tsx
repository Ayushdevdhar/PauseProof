import type { AnalyzeResponse } from '../../shared/schemas';

const WORDS = { detected: 'Found something', clear: 'No match', unavailable: 'Could not complete', not_applicable: 'No link to check' };

// Measured on 1,561 held-out UCI SMS messages (see EVALUATION.md). Update these if the rules change.
const TESTED = [['Accuracy', 91.4], ['Precision (flags that were spam)', 86.3], ['Recall (spam caught)', 35.9]] as const;

export function SignalPanel({ detection }: { detection: AnalyzeResponse['detection'] }) {
  const { score, state, layers } = detection;
  const needed = layers.filter((l) => l.status !== 'not_applicable');
  const done = needed.filter((l) => l.status !== 'unavailable').length;
  return (
    <div className="flex flex-col gap-3">
      {score === null ? (
        <div className="rounded-xl border-2 border-dashed border-amber-500 bg-amber-50 p-4 text-sm font-semibold text-amber-900">
          {state === 'ai_suspicion' ? 'Unconfirmed: only the AI raised a concern, so there is no score.' : 'Incomplete: a check did not finish, so this is not a safe result.'}
        </div>
      ) : (
        <div>
          <div className="flex items-baseline justify-between text-sm font-semibold text-light-primary">
            <span>Threat Signal Score</span><span className="text-3xl tabular-nums">{score}%</span>
          </div>
          <div role="meter" aria-label="Threat Signal Score" aria-valuemin={0} aria-valuemax={100} aria-valuenow={score}
            className="relative mt-2 h-3 rounded-full bg-linear-to-r from-green-500 via-yellow-400 to-red-600">
            <span className="absolute inset-y-0 right-0 rounded-r-full bg-slate-200 transition-all duration-700 motion-reduce:transition-none" style={{ width: `${100 - score}%` }} />
            <span className="absolute -top-1 h-5 w-2 -translate-x-1/2 rounded bg-slate-900 ring-2 ring-white transition-all duration-700 motion-reduce:transition-none"
              style={{ left: `${score}%` }} />
          </div>
        </div>
      )}
      <div className="text-xs text-light-primary">
        <p className="font-semibold">Checks completed for this input: {done} of {needed.length}</p>
        <div className="mt-1 flex gap-1" aria-hidden="true">
          {needed.map((l, i) => <span key={l.name} className={`h-2 flex-1 rounded-full ${i < done ? 'bg-teal-600' : 'bg-slate-200'}`} />)}
        </div>
      </div>
      <ul className="grid gap-2 sm:grid-cols-3">
        {layers.map((l) => (
          <li key={l.name} className="rounded-lg border border-light-outline-variant p-3 text-xs">
            <span className="block text-light-on-surface-variant">{l.name}</span>
            <strong className="text-light-primary">{WORDS[l.status]}</strong>
          </li>
        ))}
      </ul>
      <details className="rounded-lg border border-light-outline-variant p-3 text-xs text-light-primary">
        <summary className="cursor-pointer font-semibold">Rule checks: test results (not a rating of this input)</summary>
        <div className="mt-2 flex flex-col gap-2">
        {TESTED.map(([name, value]) => (
          <div key={name}>
            <div className="flex justify-between"><span>{name}</span><span className="tabular-nums">{value}%</span></div>
            <div className="h-1.5 rounded-full bg-slate-200"><div className="h-full rounded-full bg-slate-600" style={{ width: `${value}%` }} /></div>
          </div>
        ))}
        <p className="text-light-on-surface-variant">Tested on older SMS spam only, not on links, phishing or AI results. Calling every message safe would score about 87.7% accuracy.</p>
      </div>
      </details>
      <p className="text-xs text-light-on-surface-variant">This is a detection level, not a probability of fraud. No result guarantees safety.</p>
    </div>
  );
}
