# Copyright (c) 2017-2026 PQMagic Dev Team
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Exercise the unified programs' selection, exit codes and KAT failure reports."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import tempfile
import time


def run(program, arguments, status=0, contains=None):
    result = subprocess.run([str(program), *arguments], capture_output=True, text=True, timeout=60)
    output = result.stdout + result.stderr
    if result.returncode != status or (contains and contains not in output):
        raise AssertionError(f'{program.name} {arguments}: status {result.returncode}, expected {status}\n{output}')
    return output


def check_benchmark(program, parameter):
    selection = ['--alg', 'ml-kem', '--param', parameter]
    row_pattern = r'(keygen|encaps|decaps)\s+(\d+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+|N/A)'
    for arguments, seconds, iterations in (([], 3, None), (['--duration', '0.05'], 0.05, None),
                                           (['--iterations', '2'], None, 2)):
        start = time.monotonic()
        output = run(program, selection + arguments, contains='1 parameter set completed, 0 failed')
        elapsed = time.monotonic() - start
        assert 'cycles/op' in output and 'cycles:' in output, output
        rows = re.findall(row_pattern, output)
        assert [row[0] for row in rows] == ['keygen', 'encaps', 'decaps'], output
        if seconds is not None:
            assert f'{seconds:g} s/operation' in output, output
            assert elapsed >= 3 * seconds, (elapsed, seconds)
        for operation, count, microseconds, rate, cycles in rows:
            count, microseconds, rate = int(count), float(microseconds), float(rate)
            assert count > 0 and microseconds > 0 and rate > 0, output
            assert cycles == 'N/A' or float(cycles) > 0, output
            assert abs(microseconds * rate / 1e6 - 1) < 0.01, output
            if iterations is not None:
                assert count == iterations, output
            else:
                # Allow for the displayed average being rounded to 0.001 us.
                assert count * (microseconds + 0.0005) / 1e6 >= seconds, (operation, output)


def check_pqmagic_kat(program, vectors, family, parameter):
    selection = ['--alg', family, '--param', parameter, '--kind', 'kat']
    output = run(program, selection, contains='1 passed, 0 failed')
    assert output.splitlines()[1].split() == ['ALGORITHM', 'CORRECT', 'KAT', 'RESULT'], output
    relative = f'{family}/pqmagic-{parameter}.txt'
    original = (vectors / relative).read_bytes()
    changed = re.sub(rb'(?m)^(pk_sha256 = )([0-9a-f])',
                     lambda m: m[1] + (b'1' if m[2] == b'0' else b'0'), original, count=1)
    assert changed != original
    # A checksum-valid file with the wrong answer must still fail the KAT.
    manifest = (vectors / 'SHA256SUMS').read_text().replace(
        f'{hashlib.sha256(original).hexdigest()}  {relative}',
        f'{hashlib.sha256(changed).hexdigest()}  {relative}')
    with tempfile.TemporaryDirectory(prefix='pqmagic kat-') as directory:
        root = Path(directory)
        vector = root / relative
        vector.parent.mkdir(parents=True)
        vector.write_bytes(changed)
        (root / 'SHA256SUMS').write_text(manifest)
        run(program, selection + ['--vectors', str(root)], 1, 'PQMagic KAT public key mismatch')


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
    for kind in ('does-not-exist', 'security', 'compatibility'):
        run(args.test, ['--kind', kind], 2, 'unknown test kind')
    run(args.test, ['--case', 'does-not-exist'], 2, 'unknown test case')
    if args.bench:
        for value in ('0', '-1', 'abc', '1000001'):
            run(args.bench, ['--iterations', value], 2, 'iterations must be')
        for value in ('', '0', '-1', 'abc', 'nan', 'inf', '1e309', '1s'):
            run(args.bench, ['--duration', value], 2, 'duration must be')
        run(args.bench, ['--duration'], 2, 'missing value')
        for flags in (['--duration', '0.05', '--iterations', '2'], ['--iterations', '2', '--duration', '0.05']):
            run(args.bench, flags, 2, 'cannot be combined')
    listing = run(args.test, ['--list'])
    if args.vectors:
        for family in ('slh-dsa', 'sphincs-a'):
            if family in listing:
                parameters = run(args.test, ['--list', '--alg', family])
                if '  sm3-128f-simple\n' in parameters:
                    check_pqmagic_kat(args.test, args.vectors, family, 'sm3-128f-simple')
    if 'ml-kem ' in listing and args.vectors:
        parameters = run(args.test, ['--list', '--alg', 'ML_KEM']).splitlines()[1:]
        parameter = parameters[0].strip()
        selection = ['--alg', 'ML-KEM', '--param', parameter, '--kind', 'kat']
        run(args.test, selection, contains='1 passed, 0 failed')
        relative = f'ml-kem/{args.backend}-{parameter}.txt'
        original = (args.vectors / relative).read_bytes()
        manifest = (args.vectors / 'SHA256SUMS').read_text()
        with tempfile.TemporaryDirectory(prefix='pqmagic cli-') as directory:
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
            check_benchmark(args.bench, parameter)
    print('PASS CLI selection, exit codes and failure reporting')


if __name__ == '__main__':
    main()
