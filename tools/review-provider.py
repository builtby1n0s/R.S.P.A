"""Join a Windows LLD link map with build-provider.ps1's compiler dependencies."""
import argparse
import collections
import csv
import hashlib
import json
import re
import subprocess
from pathlib import Path


OLD = "7d5d9204e515ce37cce6d5e5015a1f94d1d92492"
NEW = "77e1ce5d6dee871c49ef211222ba18ef0c486bda"
ARCHIVE = "703c380fa91b05f49c914ea2bb37614859ce97d3a535765f0e6a7dba645fde98"


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args])


def blobs(repo, revision):
    table = {}
    for entry in git(repo, "ls-tree", "-rz", revision).decode().split("\0"):
        if entry:
            meta, path = entry.split("\t", 1)
            table[path] = meta.split()[2]
    return table


def review(args):
    if hashlib.sha256((args.objects / "libsodium.a").read_bytes()).hexdigest() != ARCHIVE:
        raise ValueError("Dependency recording produced a different provider archive")
    dependencies = json.loads((args.objects / "dependencies.json").read_bytes())
    linked = set()
    rows = re.compile(r"^\s*[\da-fA-F]+\s+([\da-fA-F]+)\s+\d+\s+(\d{3}-[\w-]+\.o):\(")
    for line in args.link_map.read_text(encoding="utf-8").splitlines():
        match = rows.match(line)
        if match and int(match[1], 16):
            linked.add(match[2])
    if not linked or not linked.issubset(dependencies):
        raise ValueError("Unrecognized link map or provider object")
    by_source = collections.defaultdict(list)
    for obj in sorted(linked):
        for path in dependencies[obj]:
            by_source[path].append(obj)
    before, after = blobs(args.repo, OLD), blobs(args.repo, NEW)
    renames = {}
    for line in git(args.repo, "diff", "--name-status", "--find-renames", OLD, NEW).decode().splitlines():
        fields = line.split("\t")
        if fields[0].startswith("R"):
            renames[fields[2]] = fields[1]
    with args.output.open("x", encoding="utf-8", newline="") as out:
        table = csv.writer(out, delimiter="\t", lineterminator="\n")
        table.writerow(("source", "delta", "baseline_path", "baseline_blob", "release_sha256", "linked_objects"))
        for path, objects in sorted(by_source.items()):
            data = (args.source / path).read_bytes()
            blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
            if blob != after.get(path):
                raise ValueError(f"Signed source differs from release revision: {path}")
            old_path = renames.get(path, path)
            old_hash = before.get(old_path)
            delta = "added" if not old_hash else "unchanged" if blob == old_hash else "changed"
            table.writerow((path, delta, old_path if old_hash else "-", old_hash or "-",
                            hashlib.sha256(data).hexdigest(), ",".join(objects)))
    print(f"{len(linked)} linked objects, {len(by_source)} compiler dependencies")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--link-map", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True, help="setup's signed provider-src-1022 tree")
    parser.add_argument("--objects", type=Path, required=True, help="build-provider.ps1 -RecordDependencies output")
    parser.add_argument("--repo", type=Path, required=True, help="upstream Git checkout containing both tagged commits")
    parser.add_argument("--output", type=Path, required=True)
    review(parser.parse_args())
