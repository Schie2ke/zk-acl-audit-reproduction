"""Stage either Tor experiment with its shared scripts outside the checkout."""
import argparse
import shutil
from pathlib import Path
from paper import HERE, stage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("study", choices=["slots", "long"])
    parser.add_argument("evidence", type=Path)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    work = args.directory.resolve()
    if work.is_relative_to(HERE.parents[1]):
        parser.error("choose an unused directory outside the checkout")
    work.mkdir(parents=True)
    for name in ("threads.cjs", "core.cjs", "layout.cjs"):
        shutil.copyfile(HERE / name, work / name)
    stage(args.evidence, work, args.study)
    (work / "source").mkdir(exist_ok=True)
    for name in ("source", "slots" if args.study == "slots" else "."):
        folder = HERE / name
        target = work / "source" if name == "source" else work
        for src in folder.glob("*"):
            if src.is_file() and src.suffix in (".py", ".cjs"):
                shutil.copyfile(src, target / src.name)
        if name == "slots":
            shutil.copytree(folder / "source", work / "source", dirs_exist_ok=True)
    if args.study == "long":
        for name in ("sensitivity_model", "sensitivity_windows", "sensitivity_capacity"):
            shutil.copytree(HERE / name, work / name)
    print(work)


if __name__ == "__main__":
    main()
