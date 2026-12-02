#!/bin/bash
# Reproduces every number in the paper. About 60-90 minutes on 2 CPU cores.
set -e
pip install -q pandas numpy scikit-learn scipy matplotlib
# Measurement 2: 10 seeds (seed 42 also runs the phone-hash test)
python3 lgce_lab.py data/adult.csv > log_m2_42.txt 2>&1
for s in 1 2 3 4 5 6 7 8 9; do
  LGCE_SEED=$s LGCE_OUT=results/seed_$s SKIP_PHONE=1 python3 lgce_lab.py data/adult.csv > log_m2_$s.txt 2>&1
done
# Measurement 1: 5 seeds
for s in 42 1 2 3 4; do
  TR_SEED=$s TR_OUT=exp1_seed_$s python3 tradeoff_lab.py data/adult.csv > log_m1_$s.txt 2>&1
done
python3 summarize.py          > results/summary.txt
python3 threshold_check.py    > results/threshold_check.txt   # IPC Ontario / EMA maximum-risk check
python3 attacker_levels.py    > results/attacker_levels.txt   # attacker knows 3, 6 or 10 attributes
echo "Done. See results/"
