"""GNATprove sensitivity checks. Run from the pinned tools/env.ps1 environment."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Mutation:
    name: str
    unit: str
    subprogram: str
    original: str
    replacement: str
    # GNATprove reports contract failures at the relevant spec or body.
    obligation: str


CASES = [
    Mutation("inner-before-outer", "sodium_provider", "Verify_And_Decrypt",
             "      Check_This_Frame;\n      if", "      Decrypt_This_Frame;\n      Check_This_Frame;\n      if",
             r"sodium_provider\.adb:.*precondition might fail"),
    Mutation("forget-success-witness", "sodium_provider", "Check_This_Frame",
             "Checked := RC = 0;", "Checked := False;",
             r"sodium_provider\.adb:.*postcondition might fail"),
    Mutation("accept-inner-error", "records", "Open_Private",
             "if RC = 0 and then N = Length (L.Count) then", "if N = Length (L.Count) then",
             r"records\.ads:.*postcondition might fail"),
    Mutation("skip-private-wipe", "records", "Open_Private",
             "      Erase (Work);", "      null;",
             r"records\.ads:.*postcondition might fail"),
    Mutation("skip-public-scratch-wipe", "records", "Open_Record",
             "      Erase (Scratch);", "      null;",
             r"records\.ads:.*postcondition might fail"),
    Mutation("release-wrong-byte", "records", "Open_Record",
             "Output (1 .. Written) := Scratch (1 .. Written);",
             "Output (1 .. Written) := (others => 0);",
             r"records\.ads:.*postcondition might fail"),
    Mutation("seal-wrong-version", "records", "Seal_Record",
             "Wire (1) := Version;", "Wire (1) := 0;",
             r"records\.ads:.*postcondition might fail"),
    Mutation("seal-size-off-by-one", "records", "Seal_Record",
             "Written := Size;", "Written := Size - 1;",
             r"records\.ads:.*postcondition might fail"),
    Mutation("admit-short-destination", "records", "Seal_Record",
             "Wire'Length < Overhead + Message'Length", "Wire'Length < Overhead + Message'Length - 1",
             r"records\.adb:.*(index|range|length) check might fail"),
    Mutation("shift-outer-field", "rspa_format", "Fields",
             "Outer_First => Size - MAC_Tag'Length + 1", "Outer_First => Size - MAC_Tag'Length",
             r"rspa_format\.ads:.*postcondition might fail"),
    Mutation("skip-stream-index", "stream_frames", "Advance",
             "Index := Index + 1;", "Index := Index;",
             r"stream_frames\.ads:.*postcondition might fail"),
    Mutation("drop-previous-tag", "stream_frames", "Advance",
             "Chain_Bytes (9 .. 40) := Wire (Wire'Last - MAC_Tag'Length + 1 .. Wire'Last);", "Chain_Bytes (9 .. 40) := (others => 0);",
             r"stream_frames\.ads:.*postcondition might fail"),
    Mutation("nonzero-stream-padding", "stream_frames", "Encode",
             "Payload := (others => 0);", "Payload := (others => 1);",
             r"stream_frames\.ads:.*postcondition might fail"),
    Mutation("ignore-final-marker", "stream_frames", "Inspect",
             "return ((if Payload (1) = 1 then Complete else Reading), Used (Payload));",
             "return (Reading, Used (Payload));",
             r"stream_frames\.ads:.*postcondition might fail"),
    Mutation("overlap-at-adjacent-end", "memory_extents", "Overlap",
             "return B.Base - A.Base < A.Count;", "return B.Base - A.Base <= A.Count;",
             r"memory_extents\.ads:.*postcondition might fail"),
]


def prove(copy, arguments):
    env = os.environ.copy()
    env.update(RSPA_ADA_OBJ=str(copy / "obj"), RSPA_ADA_LIB=str(copy / "lib"))
    return subprocess.run(["gnatprove", "-P", str(copy / "ada" / "rspa.gpr"),
                           "--mode=all", "--level=2", "--timeout=30", "--checks-as-errors=on",
                           "--warnings=error", "--proof-warnings=on", "--assumptions",
                           "--report=fail", *arguments], env=env, cwd=copy,
                          capture_output=True, text=True, errors="replace")


def copy_sources(dest, origin):
    for directory in ("ada", "native"):
        (dest / directory).mkdir()
        for item in (origin / directory).iterdir():
            if item.is_file():
                shutil.copy2(item, dest / directory / item.name)


def run(case, receipt, snapshot):
    with tempfile.TemporaryDirectory(dir=receipt, prefix="m-") as work:
        work = Path(work)
        copy_sources(work, snapshot)
        unit = work / "ada" / f"{case.unit}.adb"
        source = unit.read_text()
        if source.count(case.original) != 1:
            raise ValueError(f"{case.name}: original must occur exactly once")
        source = source.replace(case.original, case.replacement)
        unit.write_text(source)
        declaration = re.search(r"^ +(?:function|procedure) " + case.subprogram + r"\b", source, re.M)
        line = source.count("\n", 0, declaration.start()) + 1
        result = prove(work, ["-u", unit.name, f"--limit-subp={unit.name}:{line}", "-j1"])
        log = result.stdout + result.stderr
        (receipt / f"{case.name}.log").write_text(log)
        diagnostic = re.search(r"^.*" + case.obligation + r".*$", log, re.M | re.I)
        if result.returncode == 0 or diagnostic is None:
            return f"FAIL {case.name} (expected {case.obligation})"
        return f"PASS {case.name}  {diagnostic.group().strip()}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--output-dir", type=Path, help="retain baseline, case logs and results in this directory")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    if args.output_dir is None:
        parent = ROOT / "target" / "proof-mutations"
        parent.mkdir(parents=True, exist_ok=True)
        receipt = Path(tempfile.mkdtemp(dir=parent, prefix="run-"))
    else:
        receipt = args.output_dir.resolve()
        receipt.mkdir(parents=True, exist_ok=True)
    (receipt / "results.txt").write_text("PENDING\n")
    print(f"Logs: {receipt}", flush=True)
    with tempfile.TemporaryDirectory(dir=receipt, prefix="base-") as work:
        work = Path(work)
        copy_sources(work, ROOT)
        result = prove(work, ["-U", "-j4"])
        log = result.stdout + result.stderr
        (receipt / "baseline.log").write_text(log)
        if result.returncode:
            raise SystemExit("Clean baseline failed. See baseline.log.")
        shutil.copy2(work / "obj" / "gnatprove" / "gnatprove.out", receipt / "baseline.out")
        with ThreadPoolExecutor(max_workers=args.jobs) as workers:
            futures = [workers.submit(run, case, receipt, work) for case in CASES]
            statuses = []
            for future in futures:
                status = future.result()
                print(status, flush=True)
                statuses.append(status)
    (receipt / "results.txt").write_text("\n".join(statuses) + "\n")
    return int(any(line.startswith("FAIL") for line in statuses))


if __name__ == "__main__":
    raise SystemExit(main())
