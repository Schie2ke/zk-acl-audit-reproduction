"""Rebuild the S3 and S15 controls in a separate, disposable workspace."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys

root = Path(__file__).resolve().parents[2]
sources = Path(__file__).resolve().parent
modules = Path(os.environ.get("ZKFW_NODE_MODULES",root/"node_modules")).resolve()
env = dict(os.environ, ZKFW_NODE_MODULES=str(modules), ZKFW_WORKERS="4")
work = None
cir = None
node = ["node","--max-old-space-size=8192","--require",str(root/"experiments/table_s7/threads.cjs")]

def run(args, cwd=cir):
    sp.run(args, env=env, cwd=cwd, check=True)

def build():
    work.mkdir(parents=True,exist_ok=True)
    for folder in ["circom","moj_pilot"]:
        shutil.copytree(root/folder,work/folder,dirs_exist_ok=True)
    shutil.copytree(sources/"inputs",work,dirs_exist_ok=True)
    bench = work / ("benchkey.exe" if os.name=="nt" else "benchkey")
    run(["go","build","-mod=readonly","-o",bench,"."],root/"experiments/histories/srs")
    profiles = list(sorted((cir/"circuits").glob("*N16*_*b0*.circom")))
    profiles += list(sorted((cir/"circuits").glob("fw_delta*N16*_k4.circom")))
    profiles += list(sorted((cir/"circuits").glob("*N64_*.circom")))
    profiles += list(sorted((cir/"circuits").glob("*freeze_N256_*.circom")))
    profiles += list(sorted((cir/"circuits_n128").glob("*.circom")))
    profiles += list((cir/"shared").glob("fw_replace1_*.circom"))
    compiler = [*node,sources/"compiler.cjs"]
    if env.get("CIRCOM_NATIVE"):
        compiler = [env["CIRCOM_NATIVE"]]
        if "2.2.3" not in sp.check_output([*compiler,"--version"],text=True):
            raise ValueError("Expected Circom 2.2.3")
    for p in profiles:
        name = p.stem
        dest = {"circuits":"build","circuits_n128":"build_n128","shared":"m12-build"}[p.parent.name]
        d = Path(dest)/name
        (cir/d).mkdir(parents=True,exist_ok=True)
        if (cir/d/"ready").exists():
            continue
        print("Building", name, flush=True)
        run([*compiler,p.relative_to(cir).as_posix(),"-l","circuits","-l","circomlib",
             "--O2","--wasm","--sym","--r1cs","-o",d.as_posix()])
        if "_N16_" in name or "_N128_" in name or "pure_lookup_N64_Q2_b2_K12" in name:
            key = d/(name+".zkey")
            run([bench,"setup",d/(name+".r1cs"),key])
            run([*node,modules/"snarkjs/build/cli.cjs","zkey","export","verificationkey",key,d/"verification_key.json"])
        (cir/d/"ready").touch()
    for folder in ["circuits","circomlib"]:
        shutil.copytree(cir/folder,cir/"m12-build"/folder,dirs_exist_ok=True)

def execute():
    env["ZKFW_BUILD_N128"] = str(cir/"build_n128")
    run([*node,cir/"m12_replacement/test_witnesses.cjs",cir/"m12-build"])
    tests = ["run_m4_correctness", "run_m4_inheritance_checks", "run_m4_lookup_lock_check",
             "run_m5b_security_evidence", "run_m5b_formal_r1cs_upgrade",
             "run_m6_correctness", "run_m9_protocol_v2", "run_m10_hybrid_fl",
             "m11_overlap/run_overlap_groth16", "m11_overlap/check_production_r1cs",
             "m12_replacement/checks"]
    for name in tests:
        print("Running", name, flush=True)
        run([*node,cir/(name+".cjs")])
    run([sys.executable,sources/"reference.py",work/"reference.json"],root)
    verify_results()

def verify_results():
    def read(name):
        return json.loads((cir/name).read_bytes())
    matrix = read("m5b_supplements/negative_layer_matrix.json")
    assert matrix["total_negative_cases"] == 23
    assert sorted(matrix["counts_by_rejection_layer"].values()) == [4,4,6,9]
    pure = read("m5b_supplements/pure_anchor_negative.json")
    assert len(pure["cases"]) == 3
    frozen = read("m6_spectrum/correctness_freeze.json")
    assert len(frozen["positive"]) == 6 and len(frozen["negative"]) == 10
    protocol = read("m9_protocol_v2/exp_a_liveness_and_negatives.json")
    assert protocol["all_passed"]
    overlap = read("m11_overlap/negative/production_r1cs_check.json")
    assert overlap["positive_control_satisfied"] and not overlap["malicious_witness_satisfied"]
    replace = read("m12-output/tests/checks.json")
    assert len(replace["cases"]) == 17
    reference = json.loads((work/"reference.json").read_bytes())
    assert reference["regression"]["all_passed"] and reference["fuzz"]["forgeries_rejected"] == 904
    (work/"PASS.json").write_text(json.dumps({
        "S3": "All checks passed",
        "S15": "Recovery, projection, freshness and anchor checks passed",
        "node":sp.check_output(["node","--version"],text=True).strip(),
        "source_sha256": __import__("hashlib").sha256((root/"SHA256SUMS").read_bytes()).hexdigest(),
        "benchmark_timings_rerun": False
    },indent=2)+"\n")
    print("PASS: Table S3 and Table S15 controls. Performance benchmarks were not rerun.")

if __name__=="__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("workspace",type=Path)
    cli.add_argument("--tests-only",action="store_true",help="use the build already prepared in this workspace")
    cli.add_argument("--build-only",action="store_true")
    cli.add_argument("--check-results",action="store_true",help="validate retained outputs without executing tests")
    args=cli.parse_args()
    work=args.workspace.resolve()
    cir=work/"circom"
    if work==root or root in work.parents or work in root.parents:
        cli.error("choose a separate workspace outside the source checkout")
    if args.check_results:
        verify_results()
        raise SystemExit(0)
    if not args.tests_only:
        build()
    if not args.build_only:
        execute()
