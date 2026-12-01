#!/usr/bin/env python3
"""Rename, re-hash and zip a task folder for upload. Python 3.9+, standard library only.

    python3 tools/relock.py <task_folder>                      # re-hash after any edit
    python3 tools/relock.py <task_folder> --problem-id my_task # rename the task first
    python3 tools/relock.py <task_folder> --zip                # and write <problem_id>.zip

Every file in the task folder is hashed into `upstream.lock.json`, and the two
dataset files are hashed into `policy.json`. An upload whose hashes do not match
its files is refused, so run this after EVERY edit, as the last step before you
zip. `--zip` puts the task folder and `task-metadata.toml` (from beside the
folder) at the top of the zip, which is the layout the upload expects.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
import zipfile
from pathlib import Path

POLICY_SCHEMA = "frontier.frontiersmith-task-policy/v1"
LOCK_SCHEMA = "frontier.frontiersmith-task-lock/v1"
PROBLEM_ID = re.compile(r"^[a-z][a-z0-9_]*$")
REQUIRED = (
    "policy.json",
    "agent-base/Dockerfile",
    "agent-base/frontier/task/README.md",
    "verifier/Dockerfile",
    "verifier/verify.py",
    "verifier/fcs2_verifier.py",
    "verifier/beat_spec_feedback.py",
    "datasets/train.json",
    "datasets/eval.json",
    "judge/config.yaml",
    "judge/evaluator.py",
    "judge/readme",
    "judge/reference.patch",
    "judge/beat_spec.json",
)
REPO_DIR = "agent-base/frontier/task/repo"
# Never part of a task: editor and OS debris, caches, version control.
JUNK_NAMES = {".DS_Store", "Thumbs.db", "__pycache__", ".pytest_cache", ".mypy_cache", ".git"}
# Files whose text names the task, rewritten by --problem-id.
NAMED_FILES = ("agent-base/Dockerfile", "verifier/Dockerfile", "verifier/verify.py",
               "datasets/train.json", "datasets/eval.json")
METADATA_FILE = "task-metadata.toml"


def sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def fail(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)
    sys.exit(1)


def remove_junk(task: Path) -> None:
    for path in sorted(task.rglob("*"), reverse=True):
        if path.name in JUNK_NAMES:
            print(f"removing {path.relative_to(task)}")
            shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()


def rename(task: Path, new_id: str) -> Path:
    if not PROBLEM_ID.fullmatch(new_id):
        fail("the problem id must be lowercase letters, digits and underscores, starting with a letter")
    policy = json.loads((task / "policy.json").read_text())
    old_id = policy["problem_id"]
    if old_id == new_id:
        return task
    target = task.with_name(new_id)
    if target.exists():
        fail(f"{target} already exists")
    policy["problem_id"] = new_id
    (task / "policy.json").write_text(json.dumps(policy, indent=2, sort_keys=True) + "\n")
    for rel in NAMED_FILES:
        path = task / rel
        if path.is_file():
            path.write_text(path.read_text().replace(old_id, new_id))
    task.rename(target)
    print(f"renamed {old_id} -> {new_id}")
    return target


def check(task: Path) -> dict:
    missing = [rel for rel in REQUIRED if not (task / rel).is_file()]
    if not (task / REPO_DIR).is_dir():
        missing.append(REPO_DIR + "/")
    if missing:
        fail("missing " + ", ".join(missing))
    for path in task.rglob("*"):
        if path.is_symlink():
            fail(f"{path.relative_to(task)} is a symlink; only regular files are allowed")
    policy = json.loads((task / "policy.json").read_text())
    if policy.get("schema_version") != POLICY_SCHEMA:
        fail(f"policy.json schema_version must be {POLICY_SCHEMA}")
    if policy.get("problem_id") != task.name:
        fail(f"the folder is named {task.name!r} but policy.json says {policy.get('problem_id')!r}")
    if not PROBLEM_ID.fullmatch(task.name):
        fail("the problem id must be lowercase letters, digits and underscores, starting with a letter")
    for rel in policy["metadata"]["runtime"]["allowed_paths"]:
        if not (task / REPO_DIR / rel).is_file():
            fail(f"allowed path {rel} is not a file in {REPO_DIR}/")
    config = (task / "judge/config.yaml").read_text()
    for rel in policy["metadata"]["runtime"]["allowed_paths"]:
        if rel not in config:
            fail(f"allowed path {rel} is in policy.json but not in judge/config.yaml allow_paths")
    if (task / "judge/readme").read_bytes() != (task / REPO_DIR / "README.md").read_bytes():
        print("warning: judge/readme and the repo's README.md differ; the solver reads both")
    return policy


def relock(task: Path) -> None:
    policy = check(task)
    for split in ("train", "eval"):
        data = (task / "datasets" / f"{split}.json").read_bytes()
        policy["metadata"]["datasets"][split].update(
            {"bytes": len(data), "path": f"datasets/{split}.json", "version": sha256(data)})
    policy["metadata"]["evaluation"]["beat_spec_sha256"] = sha256((task / "judge/beat_spec.json").read_bytes())
    (task / "policy.json").write_text(json.dumps(policy, indent=2, sort_keys=True) + "\n")
    files = sorted(
        p for p in task.rglob("*") if p.is_file() and p.name != "upstream.lock.json"
    )
    lock = {
        "datasets": policy["metadata"]["datasets"],
        "file_count": len(files),
        "files": [
            {"bytes": p.stat().st_size, "path": p.relative_to(task).as_posix(), "sha256": sha256(p.read_bytes())}
            for p in files
        ],
        "problem_id": task.name,
        "schema_version": LOCK_SCHEMA,
    }
    (task / "upstream.lock.json").write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")
    print(f"locked {len(files)} files")


def write_zip(task: Path) -> Path:
    dest = task.parent / f"{task.name}.zip"
    metadata = task.parent / METADATA_FILE
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(task.rglob("*")):
            if path.is_file():
                zf.write(path, (Path(task.name) / path.relative_to(task)).as_posix())
        if metadata.is_file():
            zf.write(metadata, METADATA_FILE)
        else:
            print(f"warning: no {METADATA_FILE} beside the task folder; the zip has none")
    print(f"wrote {dest}")
    return dest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("task", type=Path, help="the task folder (the one holding policy.json)")
    parser.add_argument("--problem-id", help="rename the task (folder, policy.json and labels) first")
    parser.add_argument("--zip", action="store_true", help="write <problem_id>.zip beside the folder")
    args = parser.parse_args()
    task = args.task.resolve()
    if not (task / "policy.json").is_file():
        fail(f"{task} has no policy.json")
    remove_junk(task)
    if args.problem_id:
        task = rename(task, args.problem_id)
    relock(task)
    if args.zip:
        write_zip(task)


if __name__ == "__main__":
    main()
