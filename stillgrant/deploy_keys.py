"""Read-only verification of two explicitly scoped repository credentials."""
import argparse
import os
import re
from urllib.error import HTTPError, URLError
from .collectors import get, safe_error
from .core import now, stamp
from .evidence import load, write


def capture(repo, retired, retained, token, fetch=get):
    if not re.fullmatch(r'[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+', repo) or repo.split('/')[1] in ('.', '..'):
        raise ValueError('Invalid repository')
    if any(type(i) is not int or i <= 0 for i in (retired, retained)) or retired == retained:
        raise ValueError('Two distinct positive key IDs required')
    result = {'mode': 'live', 'repository': repo, 'key_ids': [retired, retained],
              'status': 'UNKNOWN', 'observed': None}
    try:
        if not token:
            raise ValueError('Missing GITHUB_TOKEN')
        base = 'https://api.github.com/repos/' + repo
        metadata, _ = fetch(base, token, True)
        if metadata.get('private') is not True or metadata.get('permissions', {}).get('admin') is not True:
            raise ValueError('Private repository and administrator visibility required')
        keys = {}
        for page in range(1, 101):
            rows, headers = fetch(base + f'/keys?per_page=100&page={page}', token, True)
            if not isinstance(rows, list) or len(rows) > 100:
                raise ValueError('Invalid key page')
            for row in rows:
                key_id = row['id']
                if type(key_id) is not int or key_id <= 0 or key_id in keys or type(row['read_only']) is not bool:
                    raise ValueError('Invalid or duplicate key')
                keys[key_id] = row['read_only']
            if 'rel="next"' not in headers.get('Link', ''):
                break
        else:
            raise ValueError('Incomplete pagination')
        result['observed'] = {name: {'present': key_id in keys, 'read_only': keys.get(key_id)}
                              for name, key_id in zip(('retired', 'retained'), (retired, retained))}
        result['status'] = 'FAIL' if retired in keys or keys.get(retained) is not True else 'PASS'
    except (HTTPError, URLError, OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        result['reason'] = safe_error(exc)
    result['evaluated_at'] = now()
    return result


def compare(before, after):
    if any(r.get('mode') != 'live' for r in (before, after)):
        raise ValueError('Live evidence required')
    if any(before[k] != after[k] for k in ('repository', 'key_ids')) or stamp(after['evaluated_at']) <= stamp(before['evaluated_at']):
        raise ValueError('Scope or chronology differs')
    expected_before = {'retired': {'present': True, 'read_only': True}, 'retained': {'present': True, 'read_only': True}}
    expected_after = {'retired': {'present': False, 'read_only': None}, 'retained': {'present': True, 'read_only': True}}
    if before['status'] != 'FAIL' or after['status'] != 'PASS' or before['observed'] != expected_before or after['observed'] != expected_after:
        raise ValueError('Expected revocation and retained control not verified')
    return {'schema': 1, 'mode': 'live', 'redacted': True, 'environment': 'private GitHub repository lab',
            'scope': 'Repository deploy key registration only', 'source': 'GitHub REST API: list deploy keys',
            'before': {'evaluated_at': before['evaluated_at'], 'observed': before['observed'], 'status': before['status']},
            'after': {'evaluated_at': after['evaluated_at'], 'observed': after['observed'], 'status': after['status']},
            'resolved_findings': 1, 'retained_control_preserved': True,
            'limitations': 'Controlled credentials; no SSH authentication, human collaborator permissions, or cross-system identity linkage tested.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    scan = sub.add_parser('capture')
    scan.add_argument('repo'); scan.add_argument('retired', type=int); scan.add_argument('retained', type=int)
    scan.add_argument('--out', required=True)
    comp = sub.add_parser('compare')
    comp.add_argument('before'); comp.add_argument('after'); comp.add_argument('--out', required=True)
    args = parser.parse_args()
    if args.action == 'capture':
        result = capture(args.repo, args.retired, args.retained, os.getenv('GITHUB_TOKEN'))
        write(args.out, result)
        print(result['status'])
        return 1 if result['status'] == 'UNKNOWN' else 0
    try:
        result = compare(load(args.before), load(args.after))
    except (ValueError, KeyError, TypeError) as exc:
        parser.exit(1, f'Comparison rejected: {exc}\n')
    write(args.out, result)
    print('Revocation verified; retained key preserved')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
