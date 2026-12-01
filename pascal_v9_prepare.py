#!/usr/bin/env python3
"""Build an audited public-SDK-only base, then repin a private task archive.
Run only in an authorized Linux Docker CI environment. No task content is added to the base.
"""
import argparse, hashlib, json, os, pathlib, re, shutil, subprocess, tarfile, tempfile, zipfile, xml.etree.ElementTree as ET
from pathlib import Path
LIMIT=4*1024*1024
SOURCE='mcr.microsoft.com/dotnet/sdk:9.0@sha256:a7fb5b71681767dd094e6ddddb37a17bceaf08db27e6033a9945ef071afc5a76'
LOCAL='dotnet-sdk9-clean:ci'
OLD=SOURCE

def run(*args, **kw):
    return subprocess.run(list(args),check=True,text=True,**kw)

def sdk_clean(report_path):
    report={'source':SOURCE,'limit_bytes':LIMIT,'removed_xml_docs':[],'removed_unused_headers':[],'large_binary_files':[],'unresolved_large_text':[],'status':'started'}
    try:
        run('docker','pull','--platform','linux/amd64',SOURCE)
        cfg=json.loads(run('docker','image','inspect',SOURCE,capture_output=True).stdout)[0]['Config']
        with tempfile.TemporaryDirectory(prefix='sdk-clean-') as td:
            td=Path(td); original=td/'original.tar'; clean=td/'clean.tar'
            cid=run('docker','create','--platform','linux/amd64',SOURCE,capture_output=True).stdout.strip()
            try: run('docker','export','-o',str(original),cid)
            finally: run('docker','rm',cid)
            with tarfile.open(original,'r:') as src, tarfile.open(clean,'w:',format=tarfile.PAX_FORMAT) as dst:
                for entry in src:
                    if not entry.isfile():
                        dst.addfile(entry); continue
                    f=src.extractfile(entry)
                    if entry.size<=LIMIT:
                        dst.addfile(entry,f); continue
                    data=f.read(); path=entry.name.removeprefix('./').lstrip('/')
                    probe=td/'probe'; probe.write_bytes(data)
                    mime=run('file','-b','--mime-type',str(probe),capture_output=True).stdout.strip()
                    enc=run('file','-b','--mime-encoding',str(probe),capture_output=True).stdout.strip()
                    istext=mime.startswith('text/') or mime in ('application/xml','application/json','application/javascript') or enc!='binary'
                    if not istext:
                        report['large_binary_files'].append({'path':path,'bytes':entry.size,'mime':mime}); dst.addfile(entry,src.extractfile(entry)); continue
                    # Only optional SDK API XML documentation may be deleted. Preserve licenses, source and build inputs.
                    is_sdk_doc=path.startswith('usr/share/dotnet/') and path.endswith('.xml')
                    if is_sdk_doc:
                        try: is_sdk_doc=ET.fromstring(data).tag=='doc'
                        except ET.ParseError: is_sdk_doc=False
                    if is_sdk_doc:
                        report['removed_xml_docs'].append({'path':path,'bytes':entry.size,'sha256':hashlib.sha256(data).hexdigest()}); continue
                    # Generated Perl C development header, not needed by Perl runtime or F#/.NET builds.
                    # Exact path and digest-independent content classification; other large text still fails closed.
                    if path == 'usr/lib/x86_64-linux-gnu/perl/5.36.0/CORE/charclass_invlists.h' and mime == 'text/plain' and enc == 'us-ascii':
                        report['removed_unused_headers'].append({'path':path,'bytes':entry.size,'sha256':hashlib.sha256(data).hexdigest()}); continue
                    report['unresolved_large_text'].append({'path':path,'bytes':entry.size,'mime':mime,'encoding':enc})
                    dst.addfile(entry,src.extractfile(entry))
            if report['unresolved_large_text']: raise RuntimeError('Unrecognized large text file; no image will be imported or published')
            # New single layer genuinely excludes the removed documents, including from inherited layers.
            changes=[]
            for env in cfg.get('Env') or []:
                key,value=env.split('=',1); changes+=['--change',f'ENV {key}={json.dumps(value)}']
            for k in ('Cmd','Entrypoint'):
                if cfg.get(k): changes+=['--change',k.upper()+' '+json.dumps(cfg[k])]
            if cfg.get('WorkingDir'): changes+=['--change','WORKDIR '+cfg['WorkingDir']]
            if cfg.get('User'): changes+=['--change','USER '+cfg['User']]
            run('docker','import','--platform','linux/amd64',*changes,str(clean),LOCAL)
        info=json.loads(run('docker','image','inspect',LOCAL,capture_output=True).stdout)[0]
        assert info['Architecture']=='amd64' and len(info['RootFS']['Layers'])==1
        sdk=run('docker','run','--rm','--network','none','--entrypoint','dotnet',LOCAL,'--version',capture_output=True).stdout.strip()
        assert sdk.startswith('9.0.'),sdk
        # Generic offline F# smoke build, independent of task source.
        run('docker','run','--rm','--network','none','--entrypoint','sh',LOCAL,'-ec',
            'mkdir /tmp/smoke; cd /tmp/smoke; dotnet new console -lang F# --framework net9.0 --no-restore; printf \'<configuration><packageSources><clear/></packageSources></configuration>\' > NuGet.Config; dotnet build -c Release -p:NuGetAudit=false; dotnet bin/Release/net9.0/smoke.dll')
        run('docker','run','--rm','--network','none','--entrypoint','perl',LOCAL,'-e','print qq(Perl runtime OK\\n)')
        report.update(status='passed',sdk=sdk,layers=info['RootFS']['Layers'])
    except Exception as exc:
        report.update(status='failed',error=str(exc)); raise
    finally: Path(report_path).write_text(json.dumps(report,indent=2)+'\n')

def package(source, image, out):
    if not re.fullmatch(r'ghcr\.io/[a-z0-9][a-z0-9_.-]*/dotnet-sdk9-clean@sha256:[a-f0-9]{64}', image): raise ValueError('Expected an immutable GHCR SDK-only image reference')
    source=Path(source).resolve(); out=Path(out).resolve()
    with tempfile.TemporaryDirectory(prefix='pascal-v9-') as td:
        root=Path(td)
        with zipfile.ZipFile(source) as z:
            assert z.testzip() is None
            for n in z.namelist():
                p=pathlib.PurePosixPath(n)
                if p.is_absolute() or '..' in p.parts: raise ValueError('Unsafe ZIP path')
            z.extractall(root)
        task=root/'secure_pattern_matching'
        lock=json.loads((task/'upstream.lock.json').read_text())
        for f in lock['files']:
            data=(task/f['path']).read_bytes()
            assert len(data)==f['bytes'] and 'sha256:'+hashlib.sha256(data).hexdigest()==f['sha256'],f['path']
        changed=[]
        for p in [task/'judge/config.yaml',task/'agent-base/Dockerfile',task/'verifier/Dockerfile']:
            text=p.read_text(); assert text.count(OLD)==1,p
            p.write_text(text.replace(OLD,image)); changed.append(str(p.relative_to(task)))
        # Original skeleton relock.py is embedded verbatim below.
        relock=root/'relock.py'; relock.write_text(RELOCK)
        run('python3',str(relock),str(task),'--zip')
        shutil.copy2(root/'secure_pattern_matching.zip',out)
        with zipfile.ZipFile(out) as z:
            assert z.testzip() is None
            newlock=json.loads(z.read('secure_pattern_matching/upstream.lock.json'))
            for f in newlock['files']:
                data=z.read('secure_pattern_matching/'+f['path'])
                assert len(data)==f['bytes'] and 'sha256:'+hashlib.sha256(data).hexdigest()==f['sha256'],f['path']
        print(json.dumps({'output':str(out),'changed':changed,'locked_files':newlock['file_count'],'sha256':hashlib.sha256(out.read_bytes()).hexdigest()},indent=2))

RELOCK = '#!/usr/bin/env python3\n"""Rename, re-hash and zip a task folder for upload. Python 3.9+, standard library only.\n\n    python3 tools/relock.py <task_folder>                      # re-hash after any edit\n    python3 tools/relock.py <task_folder> --problem-id my_task # rename the task first\n    python3 tools/relock.py <task_folder> --zip                # and write <problem_id>.zip\n\nEvery file in the task folder is hashed into `upstream.lock.json`, and the two\ndataset files are hashed into `policy.json`. An upload whose hashes do not match\nits files is refused, so run this after EVERY edit, as the last step before you\nzip. `--zip` puts the task folder and `task-metadata.toml` (from beside the\nfolder) at the top of the zip, which is the layout the upload expects.\n"""\nfrom __future__ import annotations\n\nimport argparse\nimport hashlib\nimport json\nimport re\nimport shutil\nimport sys\nimport zipfile\nfrom pathlib import Path\n\nPOLICY_SCHEMA = "frontier.frontiersmith-task-policy/v1"\nLOCK_SCHEMA = "frontier.frontiersmith-task-lock/v1"\nPROBLEM_ID = re.compile(r"^[a-z][a-z0-9_]*$")\nREQUIRED = (\n    "policy.json",\n    "agent-base/Dockerfile",\n    "agent-base/frontier/task/README.md",\n    "verifier/Dockerfile",\n    "verifier/verify.py",\n    "verifier/fcs2_verifier.py",\n    "verifier/beat_spec_feedback.py",\n    "datasets/train.json",\n    "datasets/eval.json",\n    "judge/config.yaml",\n    "judge/evaluator.py",\n    "judge/readme",\n    "judge/reference.patch",\n    "judge/beat_spec.json",\n)\nREPO_DIR = "agent-base/frontier/task/repo"\n# Never part of a task: editor and OS debris, caches, version control.\nJUNK_NAMES = {".DS_Store", "Thumbs.db", "__pycache__", ".pytest_cache", ".mypy_cache", ".git"}\n# Files whose text names the task, rewritten by --problem-id.\nNAMED_FILES = ("agent-base/Dockerfile", "verifier/Dockerfile", "verifier/verify.py",\n               "datasets/train.json", "datasets/eval.json")\nMETADATA_FILE = "task-metadata.toml"\n\n\ndef sha256(data: bytes) -> str:\n    return "sha256:" + hashlib.sha256(data).hexdigest()\n\n\ndef fail(message: str) -> None:\n    print(f"error: {message}", file=sys.stderr)\n    sys.exit(1)\n\n\ndef remove_junk(task: Path) -> None:\n    for path in sorted(task.rglob("*"), reverse=True):\n        if path.name in JUNK_NAMES:\n            print(f"removing {path.relative_to(task)}")\n            shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()\n\n\ndef rename(task: Path, new_id: str) -> Path:\n    if not PROBLEM_ID.fullmatch(new_id):\n        fail("the problem id must be lowercase letters, digits and underscores, starting with a letter")\n    policy = json.loads((task / "policy.json").read_text())\n    old_id = policy["problem_id"]\n    if old_id == new_id:\n        return task\n    target = task.with_name(new_id)\n    if target.exists():\n        fail(f"{target} already exists")\n    policy["problem_id"] = new_id\n    (task / "policy.json").write_text(json.dumps(policy, indent=2, sort_keys=True) + "\\n")\n    for rel in NAMED_FILES:\n        path = task / rel\n        if path.is_file():\n            path.write_text(path.read_text().replace(old_id, new_id))\n    task.rename(target)\n    print(f"renamed {old_id} -> {new_id}")\n    return target\n\n\ndef check(task: Path) -> dict:\n    missing = [rel for rel in REQUIRED if not (task / rel).is_file()]\n    if not (task / REPO_DIR).is_dir():\n        missing.append(REPO_DIR + "/")\n    if missing:\n        fail("missing " + ", ".join(missing))\n    for path in task.rglob("*"):\n        if path.is_symlink():\n            fail(f"{path.relative_to(task)} is a symlink; only regular files are allowed")\n    policy = json.loads((task / "policy.json").read_text())\n    if policy.get("schema_version") != POLICY_SCHEMA:\n        fail(f"policy.json schema_version must be {POLICY_SCHEMA}")\n    if policy.get("problem_id") != task.name:\n        fail(f"the folder is named {task.name!r} but policy.json says {policy.get(\'problem_id\')!r}")\n    if not PROBLEM_ID.fullmatch(task.name):\n        fail("the problem id must be lowercase letters, digits and underscores, starting with a letter")\n    for rel in policy["metadata"]["runtime"]["allowed_paths"]:\n        if not (task / REPO_DIR / rel).is_file():\n            fail(f"allowed path {rel} is not a file in {REPO_DIR}/")\n    config = (task / "judge/config.yaml").read_text()\n    for rel in policy["metadata"]["runtime"]["allowed_paths"]:\n        if rel not in config:\n            fail(f"allowed path {rel} is in policy.json but not in judge/config.yaml allow_paths")\n    if (task / "judge/readme").read_bytes() != (task / REPO_DIR / "README.md").read_bytes():\n        print("warning: judge/readme and the repo\'s README.md differ; the solver reads both")\n    return policy\n\n\ndef relock(task: Path) -> None:\n    policy = check(task)\n    for split in ("train", "eval"):\n        data = (task / "datasets" / f"{split}.json").read_bytes()\n        policy["metadata"]["datasets"][split].update(\n            {"bytes": len(data), "path": f"datasets/{split}.json", "version": sha256(data)})\n    policy["metadata"]["evaluation"]["beat_spec_sha256"] = sha256((task / "judge/beat_spec.json").read_bytes())\n    (task / "policy.json").write_text(json.dumps(policy, indent=2, sort_keys=True) + "\\n")\n    files = sorted(\n        p for p in task.rglob("*") if p.is_file() and p.name != "upstream.lock.json"\n    )\n    lock = {\n        "datasets": policy["metadata"]["datasets"],\n        "file_count": len(files),\n        "files": [\n            {"bytes": p.stat().st_size, "path": p.relative_to(task).as_posix(), "sha256": sha256(p.read_bytes())}\n            for p in files\n        ],\n        "problem_id": task.name,\n        "schema_version": LOCK_SCHEMA,\n    }\n    (task / "upstream.lock.json").write_text(json.dumps(lock, indent=2, sort_keys=True) + "\\n")\n    print(f"locked {len(files)} files")\n\n\ndef write_zip(task: Path) -> Path:\n    dest = task.parent / f"{task.name}.zip"\n    metadata = task.parent / METADATA_FILE\n    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:\n        for path in sorted(task.rglob("*")):\n            if path.is_file():\n                zf.write(path, (Path(task.name) / path.relative_to(task)).as_posix())\n        if metadata.is_file():\n            zf.write(metadata, METADATA_FILE)\n        else:\n            print(f"warning: no {METADATA_FILE} beside the task folder; the zip has none")\n    print(f"wrote {dest}")\n    return dest\n\n\ndef main() -> None:\n    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)\n    parser.add_argument("task", type=Path, help="the task folder (the one holding policy.json)")\n    parser.add_argument("--problem-id", help="rename the task (folder, policy.json and labels) first")\n    parser.add_argument("--zip", action="store_true", help="write <problem_id>.zip beside the folder")\n    args = parser.parse_args()\n    task = args.task.resolve()\n    if not (task / "policy.json").is_file():\n        fail(f"{task} has no policy.json")\n    remove_junk(task)\n    if args.problem_id:\n        task = rename(task, args.problem_id)\n    relock(task)\n    if args.zip:\n        write_zip(task)\n\n\nif __name__ == "__main__":\n    main()\n'

if __name__=='__main__':
    ap=argparse.ArgumentParser(); sub=ap.add_subparsers(dest='cmd',required=True)
    p=sub.add_parser('clean'); p.add_argument('--report',default='sdk-base-audit.json')
    p=sub.add_parser('package'); p.add_argument('--source',default='secure_pattern_matching_v8.zip'); p.add_argument('--image',required=True); p.add_argument('--out',default='secure_pattern_matching_v9.zip')
    a=ap.parse_args()
    if a.cmd=='clean': sdk_clean(a.report)
    else: package(a.source,a.image,a.out)
