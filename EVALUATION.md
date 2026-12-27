# Rule-layer evaluation (UCI SMS Spam Collection v.1)
Credit: T. A. Almeida and J. M. Gómez Hidalgo. The dataset is not bundled here; see its readme for terms.
Run: npx tsx scripts/evaluate.ts path/to/SMSSpamCollection
Duplicates removed; fixed hash split (about 70% train, 30% test). Rules were tuned from train misses only.

Before tuning: test {"n":1561,"tp":16,"fp":11,"fn":176,"tn":1358,"precision":0.593,"recall":0.083,"f1":0.146,"accuracy":0.88}
After tuning:  test {"n":1561,"tp":69,"fp":11,"fn":123,"tn":1358,"precision":0.863,"recall":0.359,"f1":0.507,"accuracy":0.914}

Spam is not the same as phishing. This measures the rules only, not PhishTank or Gemini.
