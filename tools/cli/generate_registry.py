"""Generate typed CLI registries from the algorithms actually enabled by CMake."""
import argparse
import hashlib
import json
from pathlib import Path
import re

FAMILIES = ('aigis_enc_plus', 'aigis_sig_plus', 'resolved_alpha', 'qimen_pike',
            'nev_ake', 'ml_kem', 'ml_dsa', 'aigis_enc', 'aigis_sig', 'slh_dsa',
            'sphincs_a', 'dilithium', 'kyber', 'nev')
PRIVATE_SYMBOLS = '''get_random_number init_random_number drng_algorithm
kem_dec kem_enc kem_get_ct_len_bytes kem_get_pk_len_bytes kem_get_sk_len_bytes
kem_get_ss_len_bytes kem_keygen kdf_init kdf_squeezeblocks
kex_derive_ss_a kex_derive_ss_b kex_generate_pass1_msg_a kex_generate_pass2_msg_b
kex_generate_pass3_msg_a kex_get_passes_num kex_get_pk_len_bytes kex_get_sk_len_bytes
kex_get_ss_len_bytes kex_get_sta_len_bytes kex_get_stb_len_bytes kex_get_total_msg_len_bytes
kex_init_a kex_init_b sig_get_pk_len_bytes sig_get_sk_len_bytes sig_get_sn_len_bytes
sig_keygen sig_sign sig_verify multi_random_msg_correctness random_ml_kem_test
pseudoXOF pseudohash sm3hash'''.split()


def write_generated(path, content):
    if not path.exists() or path.read_text() != content:
        path.write_text(content)


def identify(name):
    for family in FAMILIES:
        if name.startswith(family + '_'):
            mode = name[len(family) + 1:]
            return family, mode
    raise ValueError(f'Unknown algorithm target: {name}')


def metadata(name):
    family, mode = identify(name)
    parameter = str(int(mode) * 256) if family == 'kyber' else mode
    return family.replace('_', '-'), parameter.replace('_', '-')


def algorithm_code(target):
    name = target.replace('_objects_', '_').removesuffix('_objects')
    family, mode = identify(name)
    public_family, parameter = metadata(name)
    prefix = 'pqmagic_' + family + '_' + mode + '_std_'
    macro = (family + '_' + mode).upper()
    kem = family in ('ml_kem', 'kyber', 'aigis_enc', 'aigis_enc_plus', 'nev', 'qimen_pike')
    hash_sig = family in ('slh_dsa', 'sphincs_a')
    legacy = family in ('ml_kem', 'kyber', 'aigis_enc', 'ml_dsa', 'dilithium', 'aigis_sig')
    if family == 'kyber':
        mode = str(int(mode) * 256)
    if family in ('kyber', 'dilithium', 'aigis_sig'):
        prefix = 'pqmagic_' + family + mode + '_std_'
        macro = family.upper() + mode
    if not legacy and not hash_sig:
        macro = 'PQMAGIC_' + macro
    declarations, wrappers = [], []
    values = {'family': json.dumps(public_family), 'parameter': json.dumps(parameter),
              'fixture_name': json.dumps(f'{family}_{mode}')}

    def adapt(field, arguments, code):
        symbol = f'cli_{name}_{field}'
        wrappers.append(f'static int {symbol}({arguments}) {{ {code} }}')
        values[field] = symbol

    if hash_sig:
        hash_name, security, thash = mode.split('_')
        macro = family.upper() + '_' + hash_name.upper() + '_' + security
        prefix += 'sign_'
        declarations.append(f'int {prefix}seed_keypair(Byte*, Byte*, const Byte*);')
        # The general header exposes simple variants; declare robust symbols too.
        if thash == 'robust':
            declarations += [f'int {prefix}keypair(Byte*, Byte*);',
                f'int {prefix}signature(Byte*, size_t*, const Byte*, size_t, const Byte*);',
                f'int {prefix}verify(const Byte*, size_t, const Byte*, size_t, const Byte*);',
                f'int {prefix}signature_internal(Byte*, size_t*, const Byte*, size_t, const Byte*, const Byte*);',
                f'int {prefix}verify_internal(const Byte*, size_t, const Byte*, size_t, const Byte*);',
                f'int {prefix}signature_ctx(Byte*, size_t*, const Byte*, size_t, const Byte*, size_t, const Byte*);',
                f'int {prefix}verify_ctx(const Byte*, size_t, const Byte*, size_t, const Byte*, size_t, const Byte*);',
                f'int {prefix}ctx(Byte*, unsigned long long*, const Byte*, unsigned long long, const Byte*, size_t, const Byte*);',
                f'int {prefix}open_ctx(Byte*, unsigned long long*, const Byte*, unsigned long long, const Byte*, size_t, const Byte*);']
    if family == 'resolved_alpha':
        values.update(public_bytes=f'{prefix}sig_get_pk_len_bytes()', secret_bytes=f'{prefix}sig_get_sk_len_bytes()',
                      output_bytes=f'{prefix}sig_get_sn_len_bytes()')
    else:
        values.update(public_bytes=f'{macro}_PUBLICKEYBYTES', secret_bytes=f'{macro}_SECRETKEYBYTES')
        if family == 'nev_ake':
            values.update(shared_bytes=f'{macro}_BYTES', message1_bytes=f'{macro}_M1_BYTES',
                          message2_bytes=f'{macro}_M2_BYTES', state_bytes=f'{macro}_STATE_BYTES',
                          ake_keypair=f'{prefix}ake_keygen', ake_init=f'{prefix}ake_init',
                          ake_response=f'{prefix}ake_der_response', ake_derive=f'{prefix}ake_der_init')
        else:
            values['output_bytes'] = f'{macro}_{"CIPHERTEXTBYTES" if kem else "SIGBYTES"}'
            if kem:
                values['shared_bytes'] = f'{macro}_{"SSBYTES" if legacy else "BYTES"}'
    sign_args = 'Byte* sig, size_t* n, Byte* m, size_t len, Byte* sk'
    verify_args = 'Byte* sig, size_t n, Byte* m, size_t len, Byte* pk'
    if family == 'nev_ake':
        pass
    elif family == 'qimen_pike':
        adapt('keypair', 'Byte* pk, Byte* sk', f'unsigned long long pn=0, sn=0; return {prefix}kem_keygen(pk, &pn, sk, &sn);')
        adapt('encapsulate', 'Byte* ct, Byte* ss, Byte* pk', f'unsigned long long cn=0, sn=0; return {prefix}kem_enc(pk, {macro}_PUBLICKEYBYTES, ss, &sn, ct, &cn);')
        adapt('decapsulate', 'Byte* ss, Byte* ct, Byte* sk', f'unsigned long long n=0; return {prefix}kem_dec(sk, {macro}_SECRETKEYBYTES, ct, {macro}_CIPHERTEXTBYTES, ss, &n);')
    elif family == 'resolved_alpha':
        adapt('keypair', 'Byte* pk, Byte* sk', f'unsigned long long pn=0, sn=0; return {prefix}sig_keygen(pk, &pn, sk, &sn);')
        adapt('sign', sign_args, f'unsigned long long out=0; int status={prefix}sig_sign(sk, {prefix}sig_get_sk_len_bytes(), m, len, sig, &out); *n=(size_t)out; return status;')
        adapt('verify', verify_args, f'return {prefix}sig_verify(pk, {prefix}sig_get_pk_len_bytes(), sig, n, m, len);')
    elif family == 'aigis_sig_plus':
        values['keypair'] = f'{prefix}msig_keygen'
        adapt('sign', sign_args, f'unsigned long long out=0; int status={prefix}msig_sign(sk, m, len, sig, &out); *n=(size_t)out; return status;')
        adapt('verify', verify_args, f'return {prefix}msig_verf(pk, sig, n, m, len);')
    elif family == 'aigis_enc_plus':
        values['keypair'] = f'{prefix}mkem_keygen'
        adapt('encapsulate', 'Byte* ct, Byte* ss, Byte* pk', f'return {prefix}mkem_enc(pk, ss, ct);')
        adapt('decapsulate', 'Byte* ss, Byte* ct, Byte* sk', f'return {prefix}mkem_dec(sk, ct, ss);')
    elif family == 'nev':
        values['keypair'] = f'{prefix}kem_cca_keygen'
        adapt('encapsulate', 'Byte* ct, Byte* ss, Byte* pk', f'return {prefix}kem_cca_enc(ss, ct, pk);')
        values['decapsulate'] = f'{prefix}kem_cca_dec'
    else:
        values['keypair'] = f'{prefix}keypair'
        if kem:
            adapt('encapsulate', 'Byte* ct, Byte* ss, Byte* pk', f'return {prefix}enc(ct, ss, pk);')
            adapt('decapsulate', 'Byte* ss, Byte* ct, Byte* sk', f'return {prefix}dec(ss, ct, sk);')
            adapt('seeded_encapsulate', 'Byte* ct, Byte* ss, Byte* pk, Byte* coins', f'return {prefix}enc_internal(ct, ss, pk, coins);')
        else:
            context = ', NULL, 0' if family in ('ml_dsa', 'aigis_sig') else ''
            adapt('sign', sign_args, f'return {prefix}signature(sig, n, m, len{context}, sk);')
            adapt('verify', verify_args, f'return {prefix}verify(sig, n, m, len{context}, pk);')
        keygen = 'keypair_internal' if legacy else 'seed_keypair'
        adapt('seeded_keypair', 'Byte* pk, Byte* sk, Byte* seed', f'return {prefix}{keygen}(pk, sk, seed);')
        if not kem:
            args = 'Byte* sig, size_t* n, Byte* m, size_t len, Byte* coins, Byte* sk'
            if hash_sig:
                adapt('seeded_sign', args, f'return {prefix}signature_internal(sig, n, m, len, sk, coins);')
                values.update(sign_ctx=f'{prefix}signature_ctx', verify_ctx=f'{prefix}verify_ctx',
                              sign_message=f'{prefix}ctx', open_message=f'{prefix}open_ctx')
            else:
                coins = '' if family == 'aigis_sig' else ', coins'
                adapt('seeded_sign', args, f'(void)coins; return {prefix}signature_internal(sig, n, m, len{coins}, sk);')
            verify = 'verify' if family == 'dilithium' else 'verify_internal'
            adapt('verify_core', verify_args, f'return {prefix}{verify}(sig, n, m, len, pk);')
    initializer = ',\n'.join(f'    .{field} = {value}' for field, value in values.items())
    return declarations + wrappers, '(Algorithm){\n' + initializer + '\n}'


def generate(args):
    output = args.output
    entries = [line.split('|') for line in args.config.read_text().splitlines()]
    declarations, algorithms = [], []
    for kind, target in entries:
        if kind == 'algorithm':
            decl, code = algorithm_code(target)
            declarations += decl
            algorithms.append(code)
    source = '#include "cli.h"\n#include "pqmagic_api.h"\n' + '\n'.join(declarations)
    source += f'\nAlgorithm *cli_algorithms(size_t *count) {{\n    static Algorithm values[{len(algorithms)}];\n'
    source += '\n'.join(f'    values[{i}] = {code};' for i, code in enumerate(algorithms))
    source += f'\n    *count = {len(algorithms)};\n    return values;\n}}\n'
    write_generated(output / 'algorithms.c', source)
    manifest = {}
    if args.kat == 'ON':
        for line in (args.source / 'test_vectors/ngcc/manifest.tsv').read_text().splitlines():
            if line and not line.startswith('#'):
                target, path, digest = line.split('|')
                manifest[target] = path
    declarations, native, ctest = [], [], []

    def add_case(identifier, family, parameter, kind, entry, fixture='NULL', case_type='TEST_NATIVE'):
        native.append(f'{{"{identifier}", "{family}", "{parameter}", "{kind}", {case_type}, {entry}, {fixture}, NULL}}')
        ctest.append(f'add_test(NAME {identifier} COMMAND pqmagic_test --case {identifier})\n'
                     f'set_tests_properties({identifier} PROPERTIES LABELS {kind} TIMEOUT 1800)')

    for kind, target in entries:
        if kind != 'module':
            continue
        header = ''.join(f'#ifndef {name}\n#define {name} pqcli_{target}_{name}\n#endif\n' for name in PRIVATE_SYMBOLS)
        header += 'const char* pqmagic_vector_file(const char* relative);\n'
        arguments = 'int argc, char** argv' if target == 'test_iccs' else 'void'
        header += f'int pqcli_{target}({arguments});\n'
        write_generated(output / (target + '.h'), header)
        entry = 'pqcli_' + target
        if target == 'test_iccs':
            declarations += [f'int {entry}(int, char**);',
                f'static int run_iccs(void) {{ return {entry}(1, NULL); }}',
                f'static int run_iccs_long(void) {{ return {entry}(2, NULL); }}']
            add_case(target, 'common', 'iccs', 'security', 'run_iccs')
            add_case('test_iccs_long', 'common', 'iccs-long', 'security', 'run_iccs_long')
            continue
        declarations.append(f'int {entry}(void);')
        if target == 'test_ternary_sampler':
            add_case(target, 'common', 'ternary-sampler', 'security', entry)
            continue
        name = re.sub(r'^(test|kat)_', '', target).replace('_iccs_', '_')
        family, parameter = metadata(name)
        category = 'kat' if target.startswith('kat_') else ('security' if '_iccs_' in target else 'correctness')
        fixture, case_type = 'NULL', 'TEST_NATIVE'
        if target in manifest:
            fixture, case_type = json.dumps(manifest[target]), 'TEST_NGCC'
        if target.startswith('kat_qimen_pike_'):
            fixture = json.dumps(f'ngcc/qimen-pike/KAT_KEM_NGCC-{name[-1]}.txt')
        add_case(target, family, parameter, category, entry, fixture, case_type)
    source = '#include "cli.h"\n' + '\n'.join(declarations)
    source += '\nconst TestCase *cli_native_tests(size_t *count) {\n    static const TestCase values[] = {\n'
    source += ',\n'.join(native) if native else '{0}'
    source += f'\n    }};\n    *count = {len(native)};\n    return values;\n}}\n'
    write_generated(output / 'native_tests.c', source)
    if args.kat == 'ON':
        ctest += ['add_test(NAME kat_fixture_integrity COMMAND pqmagic_test --case kat_fixture_integrity)\nset_tests_properties(kat_fixture_integrity PROPERTIES LABELS kat)']
        for kind, target in entries:
            if kind != 'algorithm':
                continue
            name = target.replace('_objects_', '_').removesuffix('_objects')
            family, parameter = metadata(name)
            internal_family, mode = identify(name)
            if internal_family in ('ml_kem', 'kyber', 'aigis_enc', 'ml_dsa', 'dilithium', 'aigis_sig'):
                label = 'kat'
            elif internal_family in ('slh_dsa', 'sphincs_a'):
                label = 'compatibility' if '_sm3_' in name or name.endswith('_robust') else 'kat'
                identifier = 'context_' + name
                ctest.append(f'add_test(NAME {identifier} COMMAND pqmagic_test --case {identifier})\nset_tests_properties({identifier} PROPERTIES LABELS security TIMEOUT 1800)')
            else:
                continue
            identifier = 'saved_' + name
            ctest.append(f'add_test(NAME {identifier} COMMAND pqmagic_test --case {identifier})\nset_tests_properties({identifier} PROPERTIES LABELS {label} TIMEOUT 1800)')
        regression = args.source / 'tests/regression'
        baseline = (regression / 'hash-signatures.json').read_bytes()
        expected_digest, filename = (regression / 'SHA256SUMS').read_text().split()
        if filename != 'hash-signatures.json' or hashlib.sha256(baseline).hexdigest() != expected_digest:
            raise ValueError('Regression fixture changed: tests/regression/hash-signatures.json')
        values = []
        for case in json.loads(baseline)['cases']:
            expected = case['expected']
            fields = [case[k] for k in ('variant', 'seed', 'randomness', 'message')]
            fields += [expected[k] for k in ('pk_sha256', 'sk_sha256', 'signature_sha256')]
            values.append('{' + ', '.join(json.dumps(x) for x in fields) + ', ' + str(expected['signature_length']) + '}')
        write_generated(output / 'baselines.c', '#include "cli.h"\nconst Baseline cli_baselines[] = {\n' + ',\n'.join(values) + '\n};\nconst size_t cli_baseline_count = sizeof(cli_baselines) / sizeof(cli_baselines[0]);\n')
    write_generated(output / 'ctest.cmake', '\n'.join(ctest) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('config', 'output', 'source'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--kat', choices=('ON', 'OFF'), required=True)
    generate(parser.parse_args())


if __name__ == '__main__':
    main()
