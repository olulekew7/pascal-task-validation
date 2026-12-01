#!/usr/bin/env python3
"""Authorized private CI. Runs trusted reference and negative patch tests only.
Do not use to execute unreviewed third-party submissions. No privileged fallback. Optional CI-only namespace compatibility mode for trusted tests.
"""
import hashlib,json,os,platform,statistics,subprocess,sys,tempfile,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent
ARCHIVE=ROOT/'secure_pattern_matching_v5_CANDIDATE.zip'
REPORT=ROOT/'pascal-linux-v5-report.json'
report={'archive':ARCHIVE.name,'status':'started','platform':platform.platform(),'runs':[],'checks':{},'limitations':['GitHub runner is not necessarily the Pascal grading CPU.','Reference self-comparison is not a complete adversarial sandbox audit.','Subsequent research competitiveness must be established separately.']}
def save(): REPORT.write_text(json.dumps(report,indent=2)+'\n')
def run(args,timeout=1800):
    p=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
    if p.returncode:
        raise RuntimeError('command failed: '+str(args)+'\n'+p.stderr[-4000:]+'\n'+p.stdout[-4000:])
    return p.stdout

def main():
    report['archive_sha256']=hashlib.sha256(ARCHIVE.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix='pascal-ci-') as td:
        root=Path(td)
        with zipfile.ZipFile(ARCHIVE) as z:
            assert z.testzip() is None
            for name in z.namelist():
                assert (root/name).resolve().is_relative_to(root.resolve())
            z.extractall(root)
        task=root/'secure_pattern_matching'
        lock=json.loads((task/'upstream.lock.json').read_text())
        for e in lock['files']:
            b=(task/e['path']).read_bytes()
            assert len(b)==e['bytes'] and 'sha256:'+hashlib.sha256(b).hexdigest()==e['sha256'], e['path']
        report['checks']['verified_file_hashes']=len(lock['files']); save()
        for name,df in [('agent','agent-base/Dockerfile'),('judge','verifier/Dockerfile')]:
            print('Building '+name,flush=True)
            run(['docker','build','--platform','linux/amd64','-f',str(task/df),'-t','pascal-v5-'+name,str(task)])
            report['checks'][name+'_image_build']=True; save()
        docker=['docker','run','--rm','--network','none','--cpus','1','--memory','4g','--pids-limit','512']
        if os.environ.get('PASCAL_TRUSTED_CI_NAMESPACE_TEST') == '1':
            docker += ['--security-opt','seccomp=unconfined','--security-opt','apparmor=unconfined']
            report['limitations'].append('CI-only relaxed outer Docker security profile; results do not certify default Docker or Pascal isolation. Trusted fixtures only.')
            report['checks']['ci_relaxed_outer_profile']=True
        image='pascal-v5-judge'
        report['sdk']=run(docker+['--entrypoint','dotnet',image,'--list-sdks']).strip();save()
        # Test namespace isolation. No extra caps, privileged mode or host mounts.
        probe="import sys,subprocess,pathlib; sys.path.insert(0,'/opt/frontier/task'); import evaluator as e; p=pathlib.Path('/tmp'); a=e.sandbox(p,False); r=subprocess.run(a+['/bin/sh','-c','test ! -e /opt/frontier/task/reference.patch && test ! -e /opt/frontier/task/evaluator.py && test ! -e /opt/frontier/task/harbor/app && test -z \"$FRONTIER_SUBMISSION_ROLE\"'],capture_output=True,text=True); print(r.stderr); sys.exit(r.returncode)"
        run(docker+['--entrypoint','python3',image,'-c',probe]);report['checks']['sandbox_smoke']=True;save()
        evaluator='/opt/frontier/task/evaluator.py'
        for role,n in [('development',1),('final',5)]:
            for i in range(n):
                print(f'Evaluating reference: {role} {i+1}/{n}',flush=True)
                result=json.loads(run(docker+['-e','FRONTIER_SUBMISSION_ROLE='+role,'--entrypoint','python3',image,evaluator]))
                report['runs'].append({'role':role,'iteration':i+1,'result':result});save()
                assert result['score']>0, 'reference score not positive'
                assert result['metrics']['beats_reference']==0, 'reference beat itself'
                assert all(x['metrics']['exact_matches'] for x in result['metrics']['beat_spec_workload_passes']), 'incorrect reference results'
        # Empty and invalid patches are supplied by a trusted command; no arbitrary candidate code.
        neg="import sys,json,pathlib; sys.path.insert(0,'/opt/frontier/task'); import evaluator as e; p=pathlib.Path('/tmp/test.patch'); results=[];\nfor text in ['', 'not a patch']:\n p.write_text(text); s,u,m,d=e.evaluate(p); results.append({'score':s,'message':m}); assert s==0\nprint(json.dumps(results))"
        report['negative_tests']=json.loads(run(docker+['--entrypoint','python3',image,'-c',neg]));save()
        ratios=[float(w['values']['faster_than_reference']) for r in report['runs'] if r['role']=='final' for w in r['result']['metrics']['beat_spec_workload_passes']]
        noise=max(abs(x-1) for x in ratios)
        report['checks']['max_final_paired_estimator_deviation']=noise
        report['checks']['provisional_15_percent_margin_at_least_twice_observed_paired_noise']=2*noise<=.15
        report['status']='completed_ci_preliminary' if 2*noise<=.15 else 'needs_timing_calibration'
if __name__=='__main__':
    try: main()
    except Exception as exc: report['status']='failed';report['error']=str(exc)
    finally: save(); print('Report:',report['status'],flush=True)
    sys.exit(0 if report['status']=='completed_ci_preliminary' else 1)
