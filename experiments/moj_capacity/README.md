# Paired MoJ edit-capacity study

This is the code for Table S14. The archive `ACL_Capacity_Evidence.zip` contains 1,840 records and the individual trial logs. The design has two ACLs, 20 conditions and ten paired runs per condition. Report the median within-trial difference for each ACL, then the median of those two ACL medians. Positive values in the generated `paired_summary.csv` favor Lock. These repetitions do not represent 200 different cloud deployments.

Use the [release guide](../release/) to check all archives. To inspect this study alone, extract it outside the repository and run the following from its root with Python 3.12.

```sh
python -B integrity.py
python -B summarize.py
```

The checks compare stored file digests and regenerate four result tables from the raw log. The archive README describes signature checks, the Terraform replay and the fresh-key workflow using [the original MoJ source](../moj/). When using this checkout, set `MOJ_WORK` to a separate MoJ run folder containing data, evidence and results. Set `ZKREPO` to this checkout and `MOJ` to the original public source. Use the extracted original MoJ folder for `archived.py` and `checks.py`, which check the original log hashes. The source [license notice](../moj/LICENSE) applies to the corresponding material.
