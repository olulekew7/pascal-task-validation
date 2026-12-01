#!/usr/bin/env python3
"""Package the approved system-package provisioning variant; no task files go into its base image."""
import argparse, hashlib, json, pathlib, re, tempfile, zipfile, subprocess, ast, shutil
P=pathlib.Path
SDK='dotnet-sdk-9.0=9.0.321-1'
OLD='ghcr.io/olulekew7/dotnet-sdk9-clean@sha256:d11cec1e3cb5971d67a20b4e1dfc9b39859089fe0f4683249139d18640e2eecc'
STRICT='''def strict_patch(path):
    # Only ordinary textual modifications to the explicitly allowed existing files.
    try:
        raw=Path(path).read_bytes()
        if len(raw)>CONFIG['submission']['max_patch_bytes']: return False
        txt=raw.decode('utf-8')
    except (OSError,UnicodeError): return False
    allowed=set(CONFIG['submission']['allow_paths'])
    limit=CONFIG['submission']['max_changed_files']
    lines=txt.splitlines()
    forbidden=('old mode ','new mode ','new file mode ','deleted file mode ','rename from ','rename to ','copy from ','copy to ','similarity index ','dissimilarity index ','GIT binary patch','Binary files ')
    if any(l.startswith(forbidden) for l in lines): return False
    blocks=[]
    for line in lines:
        if line.startswith('diff --git '): blocks.append([line])
        elif blocks: blocks[-1].append(line)
        else: return False
    if not 1<=len(blocks)<=limit: return False
    seen=set()
    for block in blocks:
        header=block[0]
        paths=[p for p in allowed if header==f'diff --git a/{p} b/{p}']
        if len(paths)!=1 or paths[0] in seen: return False
        target=paths[0]; seen.add(target)
        if [l for l in block if l.startswith('--- ')] != [f'--- a/{target}']: return False
        if [l for l in block if l.startswith('+++ ')] != [f'+++ b/{target}']: return False
        if not any(l.startswith('@@ ') for l in block): return False
    return True
'''
def package(source, image, output, relock):
    if not re.fullmatch(r'ghcr\.io/[a-z0-9_.-]+/dotnet9-apt-base@sha256:[0-9a-f]{64}',image): raise ValueError('Require actual GHCR manifest digest of the repository-only base')
    with tempfile.TemporaryDirectory() as d:
        root=P(d)
        with zipfile.ZipFile(source) as z:
            assert z.testzip() is None
            z.extractall(root)
        task=root/'secure_pattern_matching'
        for rel in ('judge/config.yaml','agent-base/Dockerfile','verifier/Dockerfile'):
            p=task/rel; t=p.read_text(); assert t.count(OLD)==1, rel
            t=t.replace(OLD,image)
            if rel.endswith('.yaml'):
                t=t.replace('    - bubblewrap\n','    - bubblewrap\n    - '+SDK+'\n')
                assert t.count(SDK)==2
            else:
                t=t.replace(' bubblewrap \\\n',' bubblewrap '+SDK+' \\\n')
                assert t.count(SDK)==1
                t=t.replace('Linux AMD64 SDK manifest retrieved from the authorized CI registry inspection.','Debian base with Microsoft signed APT feed; SDK is installed as a declared system dependency.')
            p.write_text(t)
        p=task/'judge/evaluator.py'; t=p.read_text(); a=t.index('def strict_patch(path):'); b=t.index('\ndef evaluate(',a); t=t[:a]+STRICT+t[b:]; ast.parse(t); p.write_text(t)
        # Exercise the exact strict policy in isolation, including the real private patch.
        tree=ast.parse(t); config=next(n for n in tree.body if isinstance(n,ast.Assign) and any(isinstance(x,ast.Name) and x.id=='CONFIG' for x in n.targets)); fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='strict_patch'); scope={'Path':P}; exec(compile(ast.Module(body=[config,fn],type_ignores=[]),'policy','exec'),scope)
        check=scope['strict_patch']; assert check(task/'judge/reference.patch')
        bad=root/'bad.patch'; bad.write_text('diff --git a/runner/Program.cs b/runner/Program.cs\n--- a/runner/Program.cs\n+++ b/runner/Program.cs\n@@ -1 +1 @@\n-a\n+b\n'); assert not check(bad)
        repo=task/'agent-base/frontier/task/repo'; subprocess.run(['git','-C',str(repo),'apply','--check',str(task/'judge/reference.patch')],check=True)
        subprocess.run(['python3',str(P(relock).resolve()),str(task),'--zip'],check=True)
        shutil.copyfile(root/'secure_pattern_matching.zip',output)
        with zipfile.ZipFile(output) as z:
            assert z.testzip() is None
            lock=json.loads(z.read('secure_pattern_matching/upstream.lock.json'))
            for f in lock['files']:
                content=z.read('secure_pattern_matching/'+f['path']); assert len(content)==f['bytes'] and 'sha256:'+hashlib.sha256(content).hexdigest()==f['sha256']
        print('Verified locked files:',lock['file_count'])
if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--source',default='secure_pattern_matching_v11.zip'); p.add_argument('--image',required=True); p.add_argument('--output',default='secure_pattern_matching_v12.zip'); p.add_argument('--relock',default='pascal_relock.py'); a=p.parse_args(); package(a.source,a.image,a.output,a.relock)
