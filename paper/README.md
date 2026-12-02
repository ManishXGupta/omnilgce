# Reproducing the paper

All scripts run on a laptop or free Google Colab with public data. Each `.py` file is commented step by step so it can be followed as a tutorial.

| Script | Paper section | Produces |
|---|---|---|
| `download_adult.sh` | Study design | `data/adult.csv` (UCI Adult, CC BY 4.0) |
| `tradeoff_lab.py` | Measurement 1: phone, age, ZIP | phone techniques, five age/ZIP options, best recipe per recipient |
| `lgce_lab.py` | Measurement 2: ten attributes, four recipients | uniform policies vs the procedure, evidence JSON, phone brute-force test |
| `summarize.py` | Tables with mean ± 95% CI | `results/summary_ci.csv` |
| `threshold_check.py` | Professional threshold check | records over IPC Ontario / EMA limits and utility after suppression |
| `attacker_levels.py` | Attacker strength | average risk when the attacker knows 3, 6 or 10 attributes |
| `run_all.sh` | everything | all of the above, 10 seeds (Measurement 2) and 5 seeds (Measurement 1) |

```bash
cd paper/scripts
bash download_adult.sh
bash run_all.sh
```

The HMAC keys in these scripts are demo values. In production, keys come from a vault (see `docs/ADOPTION.md`).
