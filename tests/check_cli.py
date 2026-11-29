"""Exercise the unified programs' selection, exit codes and KAT failure reports."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile


def run(program, arguments, status=0, contains=None):
    result = subprocess.run([str(program), *arguments], capture_output=True, text=True, timeout=60)
    output = result.stdout + result.stderr
    if result.returncode != status or (contains and contains not in output):
        raise AssertionError(f'{program.name} {arguments}: status {result.returncode}, expected {status}\n{output}')
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--test', type=Path, required=True)
    parser.add_argument('--bench', type=Path)
    parser.add_argument('--vectors', type=Path)
    parser.add_argument('--backend', choices=('sm3', 'fips202'))
    args = parser.parse_args()
    for program in filter(None, (args.test, args.bench)):
        run(program, ['--help'], contains='Usage:')
        run(program, ['--alg', 'does-not-exist'], 2, 'no matching')
        run(program, ['--param', 'does-not-exist'], 2, 'no matching')
        run(program, ['--alg'], 2, 'missing value')
        run(program, ['--unknown', 'value'], 2, 'unknown option')
        run(program, ['--list', '--alg', 'does-not-exist'], 2, 'unknown algorithm')
    run(args.test, ['--kind', 'does-not-exist'], 2, 'unknown test kind')
    run(args.test, ['--case', 'does-not-exist'], 2, 'unknown test case')
    if args.bench:
        for value in ('0', '-1', 'abc', '1000001'):
            run(args.bench, ['--iterations', value], 2, 'iterations must be')
    listing = run(args.test, ['--list'])
    if 'ml-kem ' in listing and args.vectors:
        parameters = run(args.test, ['--list', '--alg', 'ML_KEM']).splitlines()[1:]
        parameter = parameters[0].strip()
        selection = ['--alg', 'ML-KEM', '--param', parameter, '--kind', 'kat']
        run(args.test, selection, contains='1 passed, 0 failed')
        relative = f'ml-kem/{args.backend}-{parameter}.txt'
        original = (args.vectors / relative).read_bytes()
        manifest = (args.vectors / 'SHA256SUMS').read_text()
        with tempfile.TemporaryDirectory(prefix='pqmagic-cli-') as directory:
            root = Path(directory)
            vector = root / relative
            vector.parent.mkdir(parents=True)
            vector.write_bytes(original + b'changed')
            (root / 'SHA256SUMS').write_text(manifest)
            arguments = selection + ['--vectors', str(root)]
            run(args.test, arguments, 1, 'saved fixture changed')
            vector.unlink()
            run(args.test, arguments, 1, 'cannot read')
            # A valid fixture checksum must not substitute for comparing the
            # algorithm's actual output against the expected public key.
            text = original.decode('ascii')
            match = re.search(r'(?m)^(pk\s*=\s*)([0-9A-Fa-f])', text)
            assert match is not None
            position = match.start(2)
            changed = (text[:position] + ('1' if text[position] == '0' else '0') + text[position+1:]).encode('ascii')
            vector.write_bytes(changed)
            old_digest = hashlib.sha256(original).hexdigest()
            new_digest = hashlib.sha256(changed).hexdigest()
            (root / 'SHA256SUMS').write_text(manifest.replace(f'{old_digest}  {relative}', f'{new_digest}  {relative}'))
            run(args.test, arguments, 1, 'public key mismatch')
        if args.bench:
            output = run(args.bench, ['--alg', 'ml-kem', '--param', parameter, '--iterations', '2'], contains='1 parameter set completed, 0 failed')
            assert all(operation in output for operation in ('keygen', 'encaps', 'decaps'))
    print('PASS CLI selection, exit codes and failure reporting')


if __name__ == '__main__':
    main()
