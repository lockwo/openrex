#!/usr/bin/env python3
"""Local-only check. Report counts, never marker values, file contents or paths."""
import argparse
from collections import Counter
import getpass
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile


def git(*args):
    result = subprocess.run(['git', *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)
    if result.returncode and not (args[0] == 'config' and result.returncode == 1):
        raise RuntimeError('local Git metadata could not be checked')
    return result.stdout


def markers():
    values = {'local path': [str(Path.home()), str(Path.cwd()), tempfile.gettempdir(), os.getenv('USERPROFILE', '')],
              'account': [getpass.getuser(), git('config', '--get', 'user.name').decode(errors='replace').strip()],
              'contact': [git('config', '--get', 'user.email').decode(errors='replace').strip()],
              'host': [socket.gethostname(), socket.gethostname().split('.')[0]],
              # Links into the tools a change was developed with mean nothing to
              # a reader of the source. Built here so this file doesn't hold them.
              'tooling link': [scheme + ':/' + '/' for scheme in ('history', 'agent', 'local', 'skill', 'proc')]}
    generic = {'localhost', 'localhost.localdomain', 'root', 'runner', 'administrator', 'user', 'nobody', '/tmp', '/private/tmp'}
    needles = {}
    for category, candidates in values.items():
        for value in candidates:
            if len(value) < 5 or value.lower() in generic:
                continue
            for form in {value, value.lower(), value.upper(), value.replace('\\', '/')}:
                for encoding in ('utf-8', 'utf-16-le', 'utf-16-be'):
                    needles[form.encode(encoding)] = category
    return needles


PRIVATE_NAMES = {'.git', '.DS_Store', 'xcuserdata', 'tailscaled.state', 'token', 'resume.json', 'layout.json', 'hosts.json', '.env', '.netrc', 'embedded.provisionprofile'}
PRIVATE_SUFFIXES = ('.pdb', '.dsym', '.xcresult', '.mobileprovision', '.provisionprofile', '.pfx', '.p12', '.xcuserstate', '.user', '.log')


def scan(stream, needles):
    seen = set()
    overlap = max((len(n) for n in needles), default=1) - 1
    tail = b''
    while chunk := stream.read(1 << 20):
        data = tail + chunk
        for needle, category in needles.items():
            if category not in seen and needle in data:
                seen.add(category)
        tail = data[-overlap:] if overlap else b''
    return seen


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sources', action='store_true', help='scan non-ignored project files without traversing .git')
    parser.add_argument('payload', nargs='*', help='additional unpacked release files or directories')
    args = parser.parse_args()
    if not args.sources and not args.payload:
        parser.error('select sources or an unpacked payload')
    files = {}
    if args.sources:
        if git('rev-parse', '--is-inside-work-tree').strip() != b'true':
            raise ValueError('not a repository')
        for entry in git('ls-files', '--cached', '--others', '--exclude-standard', '-z').split(b'\0'):
            if entry:
                path = Path(os.fsdecode(entry))
                # A tracked file deleted in the worktree won't be published.
                if path.exists() or path.is_symlink():
                    files[path] = path
    for name in args.payload:
        path = Path(name)
        if not path.exists():
            raise OSError('missing payload')
        if path.is_dir() and not path.is_symlink():
            files.update((p, p.relative_to(path)) for p in path.rglob('*'))
        else:
            files[path] = Path(path.name)
    counts = Counter()
    needles = markers()
    scanned = 0
    for path, relative in files.items():
        if any(n in os.fsencode(relative) for n in needles):
            counts['identifying filename'] += 1
        if any(p in PRIVATE_NAMES or p.lower().endswith(PRIVATE_SUFFIXES) for p in path.parts) or path.is_symlink():
            counts['excluded metadata or link'] += 1
            continue
        if path.is_dir():
            continue
        with path.open('rb') as f:
            counts.update(scan(f, needles))
        scanned += 1
    print(f'Scanned {scanned} files; findings: {sum(counts.values())}.')
    for category, count in sorted(counts.items()):
        print(f'{category}: {count}')
    return int(bool(counts))


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError) as error:
        print(f'Audit did not complete ({type(error).__name__}).', file=sys.stderr)
        sys.exit(2)
