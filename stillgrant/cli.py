"""CLI entry point. No mutation of remote services."""
import argparse,json,sys
from pathlib import Path
from . import __version__
from .core import validate_policy,compare,require,stamp
from .collectors import collect
from .evidence import load,write,bundle,verify,public_report,runner_details
from .demo import run_demo,benchmark


def main(argv=None):
    parser=argparse.ArgumentParser(prog='stillgrant'); parser.add_argument('--version',action='version',version=__version__)
    sub=parser.add_subparsers(dest='cmd',required=True)
    d=sub.add_parser('demo'); d.add_argument('--out',required=True)
    c=sub.add_parser('collect'); c.add_argument('--policy',required=True); c.add_argument('--out',required=True); c.add_argument('--runner',action='store_true')
    v=sub.add_parser('verify'); v.add_argument('bundle')
    x=sub.add_parser('compare'); x.add_argument('before'); x.add_argument('after'); x.add_argument('--out')
    p=sub.add_parser('publish'); p.add_argument('bundle'); p.add_argument('--out',required=True); p.add_argument('--public-lab',action='store_true',required=True)
    b=sub.add_parser('benchmark'); b.add_argument('--out',required=True)
    a=parser.parse_args(argv)
    try:
        if a.cmd=='demo':
            old,new=run_demo(a.out); result=compare(old,new); write(Path(a.out)/'comparison.json',result)
        elif a.cmd=='collect':
            policy=validate_policy(load(a.policy)); result=bundle(a.out,policy,collect(policy,a.runner))['counts']
        elif a.cmd=='verify':
            report,_=verify(a.bundle); result={'integrity':'verified','counts':report['counts'],'mode':report['mode']}
        elif a.cmd=='compare':
            old,p1=verify(a.before); new,p2=verify(a.after); require(p1==p2,'Policy changed; comparison refused')
            # A later report timestamp alone is insufficient. Refuse reused successful observations.
            before_snapshot=load(Path(a.before)/'snapshot.json'); after_snapshot=load(Path(a.after)/'snapshot.json')
            for kind in ('github','keycloak','endpoint'):
                entries=[after_snapshot.get(kind)] if kind=='endpoint' else after_snapshot.get(kind,{}).values()
                for obs in entries:
                    if isinstance(obs,dict) and obs.get('status')=='ok':
                        require(stamp(obs['collected_at'])>stamp(before_snapshot['evaluated_at']),'After observation is not fresh relative to before run')
            result=compare(old,new)
            if a.out: write(a.out,result)
        elif a.cmd=='publish':
            report,_=verify(a.bundle); result=public_report(report)
            if report['mode']=='runner':
                result.update(runner_details(report,load(Path(a.bundle)/'snapshot.json')))
            write(a.out,result); result={'published':a.out,'mode':report['mode'],'counts':report['counts']}
        else:
            result=benchmark(); write(a.out,result); result={k:v for k,v in result.items() if k!='rows'}
        print(json.dumps(result,indent=2)); return 0
    except (OSError,ValueError,KeyError,TypeError,AttributeError) as exc:
        print('Stillgrant: '+str(exc),file=sys.stderr); return 1
