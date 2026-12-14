"""Run the exact reference-model settings reported in Table S3."""
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from run_checkpoint2 import (
    run_suite1_oracle_crosscheck,
    run_suite2_regression_counterexamples,
    run_suite3_adversarial_fuzz
)
assert __debug__, "Run without -O"
oracle = run_suite1_oracle_crosscheck(num_trials=500)
regression = run_suite2_regression_counterexamples()
fuzz = run_suite3_adversarial_fuzz(num_chains=250,rounds_per_chain=20)
assert regression["all_passed"]
assert fuzz["false_accepts"] == 0
assert fuzz["counts"]["total_transitions"] == 5000
assert fuzz["forgeries_attempted"] == fuzz["forgeries_rejected"] == 904
Path(sys.argv[1]).write_text(json.dumps({"oracle":oracle,"regression":regression,"fuzz":fuzz},indent=2)+"\n")
print("PASS: 500 oracle trials, nine regressions, 5,000 transitions and 904/904 forged inputs rejected.")
