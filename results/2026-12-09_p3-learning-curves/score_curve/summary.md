# Learning curve (P3 captures, view level)

valid_for_claims: **True**; verdict: no ranking

design: {'bootstrap_b': 2000, 'draws': 5, 'epochs': 25, 'fractions': [0.1, 0.25, 0.5, 1.0], 'full_inits': 15, 'hidden': 64, 'inits': 3, 'layers': 2, 'threads': 2}; counts: {'train': 72437, 'val': 67377, 'eval': 223137}; evaluation attack entities 2100 (C2, C3a, C3b@M1, C3b@M2, C3b@M3)

frozen selection sha256 93af41490adc553fa89832571d8adcb5215ca818d4060aca4a6dc663d75ae499, split sha256 90d4c2a2e513034e2abe3d32b20b9faa71437a6118ec2b6b555b9562ca9874f6

| model | fraction | recall (mean over fits) | 95 % CI | fits |
|---|---|---|---|---|
| gru | 0.1 | 0.7819 | [0.7526, 0.8097] | 15 |
| gru | 0.25 | 0.8616 | [0.8335, 0.8882] | 15 |
| gru | 0.5 | 0.8873 | [0.8678, 0.9067] | 15 |
| gru | 1.0 | 0.8984 | [0.8765, 0.9186] | 15 |
| hgb | 0.1 | 0.9226 | [0.9043, 0.9399] | 15 |
| hgb | 0.25 | 0.9624 | [0.9514, 0.9727] | 15 |
| hgb | 0.5 | 0.9624 | [0.9521, 0.9719] | 15 |
| hgb | 1.0 | 0.9219 | [0.9081, 0.9362] | 15 |
| lr | 0.1 | 0.823 | [0.8003, 0.8463] | 15 |
| lr | 0.25 | 0.8516 | [0.8322, 0.8715] | 15 |
| lr | 0.5 | 0.8356 | [0.8156, 0.8547] | 15 |
| lr | 1.0 | 0.8014 | [0.7828, 0.82] | 15 |
| gru_shuffled | 0.1 | 0.5837 | [0.5384, 0.6309] | 15 |
| gru_shuffled | 0.25 | 0.6697 | [0.613, 0.7224] | 15 |
| gru_shuffled | 0.5 | 0.6768 | [0.6219, 0.728] | 15 |
| gru_shuffled | 1.0 | 0.7235 | [0.6883, 0.7589] | 15 |

score wall 1926.5 s
