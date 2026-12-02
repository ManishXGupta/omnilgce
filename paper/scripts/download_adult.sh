#!/bin/bash
# UCI Adult (Becker & Kohavi, 1996), CC BY 4.0, doi:10.24432/C5XW20
set -e
mkdir -p data
curl -fsSL https://archive.ics.uci.edu/ml/machine-learning-databases/adult/adult.data -o data/adult.csv \
  || curl -fsSL https://raw.githubusercontent.com/jbrownlee/Datasets/master/adult-all.csv -o data/adult.csv
wc -l data/adult.csv
