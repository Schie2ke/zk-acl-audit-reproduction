# Figures 3–6

The plotting command uses the original measurements retained in measurements.json and the MoJ counts and Git timestamps in moj.json. It uses Matplotlib 3.10.8 and writes vector SVG and PDF figures plus PNG previews. The data reproduce the paper values. Typography and canvas dimensions can differ from the embedded manuscript figures.

```sh
python -m pip install -r experiments/figures/requirements.txt
python -B experiments/figures/draw.py ../paper-figures
```

To cross-check the data against a fresh reconstruction of the six archives, pass the CSV output folder.

```sh
python -B verify_all.py ../evidence --out ../recomputed-tables
python -B experiments/figures/draw.py ../paper-figures --replayed ../recomputed-tables
```

The command checks equality before drawing. The source mapping is as follows.

| Figure | Source |
| --- | --- |
| 3(a) | histories/results/summary.csv, paired speedup_total for Lock |
| 3(b) | histories/results/thresholds.csv, first_possible_any_subset and first_all_subsets_and_trials for total_s |
| 4(a) | MoJ Stage A inbound ACL counts at 59ef9fccefa072c5d6eb0fef3f1ea56188e600af |
| 4(b) | Git author timestamps for c45212d8d36b0c80c32538f480ff03a210250344, dcc438deff5294a68f8958d9986ad01e4f8f61db and merge commit 208dc7edbe54eb61c61772d2be6503318b9b1512 |
| 5 | moj/S9.csv, the first three paired differences |
| 6 | tor/crossover.csv, lock_wins and paired_pct |

Figure 4(b) uses elapsed Git commit time from 11:29:54 UTC on May 1, 2024. The correction is 1,067 seconds later and the merge commit is 1,323 seconds later, yielding 17.8 and 22.1 minutes. The GitHub merged_at event is 11:52:47 UTC. That later event is not the timestamp used by the paper.

Figure 7 has a separate script at ../tor_long/figure.py.
