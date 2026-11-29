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
    declarations = []
    lines = [f'Algorithm a; a.family = "{public_family}"; a.parameter = "{parameter}";',
             f'a.fixture_name = "{family}_{mode}";']
    if hash_sig:
        hash_name, security, thash = mode.split('_')
        macro = family.upper() + '_' + hash_name.upper() + '_' + security
        prefix += 'sign_'
        declarations += [f'int {prefix}keypair(Byte*, Byte*);',
                         f'int {prefix}seed_keypair(Byte*, Byte*, const Byte*);',
                         f'int {prefix}signature(Byte*, size_t*, const Byte*, size_t, const Byte*);',
                         f'int {prefix}verify(const Byte*, size_t, const Byte*, size_t, const Byte*);']
    if family == 'resolved_alpha':
        lines += [f'a.public_bytes = {prefix}sig_get_pk_len_bytes();',
                  f'a.secret_bytes = {prefix}sig_get_sk_len_bytes();',
                  f'a.output_bytes = {prefix}sig_get_sn_len_bytes();']
    else:
        lines += [f'a.public_bytes = {macro}_PUBLICKEYBYTES; a.secret_bytes = {macro}_SECRETKEYBYTES;']
        if family == 'nev_ake':
            lines += [f'a.shared_bytes = {macro}_BYTES;']
        else:
            lines += [f'a.output_bytes = {macro}_{"CIPHERTEXTBYTES" if kem else "SIGBYTES"};']
            if kem:
                lines += [f'a.shared_bytes = {macro}_{"SSBYTES" if legacy else "BYTES"};']
    if family == 'nev_ake':
        lines += [f'''a.exchange_bench = [](size_t iterations) {{
            Bytes pki({macro}_PUBLICKEYBYTES), ski({macro}_SECRETKEYBYTES), pkj(pki.size()), skj(ski.size());
            Bytes m1({macro}_M1_BYTES), m2({macro}_M2_BYTES), state({macro}_STATE_BYTES);
            Bytes ki({macro}_BYTES), kj(ki.size()), idi(ki.size(), 1), idj(ki.size(), 2);
            std::vector<Measurement> result;
            result.push_back(measure("keygen-pair", iterations, [&] {{ {prefix}ake_keygen(pki.data(), ski.data(), pkj.data(), skj.data()); return 0; }}));
            result.push_back(measure("init", iterations, [&] {{ {prefix}ake_init(m1.data(), state.data(), ski.data(), pkj.data()); return 0; }}));
            result.push_back(measure("response", iterations, [&] {{ {prefix}ake_der_response(m2.data(), kj.data(), idi.data(), idj.data(), skj.data(), pki.data(), m1.data()); return 0; }}));
            result.push_back(measure("derive", iterations, [&] {{ {prefix}ake_der_init(ki.data(), idi.data(), idj.data(), ski.data(), pkj.data(), state.data(), m2.data()); return 0; }}));
            require(ki == kj, "AKE shared secrets differ");
            return result;
        }};''']
    elif family == 'qimen_pike':
        lines += [f'''a.keypair = [](Byte* pk, Byte* sk) {{ unsigned long long pn=0, sn=0; return {prefix}kem_keygen(pk, &pn, sk, &sn); }};
        a.encapsulate = [](Byte* ct, Byte* ss, Byte* pk) {{ unsigned long long cn=0, sn=0; return {prefix}kem_enc(pk, {macro}_PUBLICKEYBYTES, ss, &sn, ct, &cn); }};
        a.decapsulate = [](Byte* ss, Byte* ct, Byte* sk) {{ unsigned long long n=0; return {prefix}kem_dec(sk, {macro}_SECRETKEYBYTES, ct, {macro}_CIPHERTEXTBYTES, ss, &n); }};''']
    elif family == 'resolved_alpha':
        lines += [f'''a.keypair = [](Byte* pk, Byte* sk) {{ unsigned long long pn=0, sn=0; return {prefix}sig_keygen(pk, &pn, sk, &sn); }};
        a.sign = [](Byte* sig, size_t* n, Byte* m, size_t len, Byte* sk) {{ unsigned long long out=0; int status={prefix}sig_sign(sk, {prefix}sig_get_sk_len_bytes(), m, len, sig, &out); *n=out; return status; }};
        a.verify = [](Byte* sig, size_t n, Byte* m, size_t len, Byte* pk) {{ return {prefix}sig_verify(pk, {prefix}sig_get_pk_len_bytes(), sig, n, m, len); }};''']
    elif family == 'aigis_sig_plus':
        lines += [f'''a.keypair = {prefix}msig_keygen;
        a.sign = [](Byte* sig, size_t* n, Byte* m, size_t len, Byte* sk) {{ unsigned long long out=0; int status={prefix}msig_sign(sk, m, len, sig, &out); *n=out; return status; }};
        a.verify = [](Byte* sig, size_t n, Byte* m, size_t len, Byte* pk) {{ return {prefix}msig_verf(pk, sig, n, m, len); }};''']
    elif family == 'aigis_enc_plus':
        lines += [f'''a.keypair = {prefix}mkem_keygen;
        a.encapsulate = [](Byte* ct, Byte* ss, Byte* pk) {{ return {prefix}mkem_enc(pk, ss, ct); }};
        a.decapsulate = [](Byte* ss, Byte* ct, Byte* sk) {{ return {prefix}mkem_dec(sk, ct, ss); }};''']
    elif family == 'nev':
        lines += [f'''a.keypair = {prefix}kem_cca_keygen;
        a.encapsulate = [](Byte* ct, Byte* ss, Byte* pk) {{ return {prefix}kem_cca_enc(ss, ct, pk); }};
        a.decapsulate = {prefix}kem_cca_dec;''']
    else:
        lines += [f'a.keypair = {prefix}keypair;']
        if kem:
            lines += [f'a.encapsulate = {prefix}enc; a.decapsulate = {prefix}dec;',
                      f'a.seeded_encapsulate = {prefix}enc_internal;']
        else:
            context = ', nullptr, 0' if family in ('ml_dsa', 'aigis_sig') else ''
            lines += [f'''a.sign = [](Byte* sig, size_t* n, Byte* m, size_t len, Byte* sk) {{ return {prefix}signature(sig, n, m, len{context}, sk); }};
            a.verify = [](Byte* sig, size_t n, Byte* m, size_t len, Byte* pk) {{ return {prefix}verify(sig, n, m, len{context}, pk); }};''']
        if legacy:
            lines += [f'a.seeded_keypair = {prefix}keypair_internal;']
            if not kem:
                coins = '' if family == 'aigis_sig' else ', coins'
                verify = 'verify' if family == 'dilithium' else 'verify_internal'
                lines += [f'a.seeded_sign = [](Byte* sig, size_t* n, Byte* m, size_t len, Byte* coins, Byte* sk) {{ (void)coins; return {prefix}signature_internal(sig, n, m, len{coins}, sk); }};',
                          f'a.verify_core = {prefix}{verify};']
        else:
            lines += [f'a.seeded_keypair = {prefix}seed_keypair; a.verify_core = a.verify;']
    lines += ['result.push_back(std::move(a));']
    return declarations, '{\n' + '\n'.join(lines) + '\n}'


def generate(args):
    output = args.output
    entries = [line.split('|') for line in args.config.read_text().splitlines()]
    declarations, algorithms = [], []
    for kind, name in entries:
        if kind == 'algorithm':
            decl, code = algorithm_code(name)
            declarations += decl
            algorithms.append(code)
    prelude = '#include "cli.hpp"\nextern "C" {\n#include "pqmagic_api.h"\n}\nusing namespace pqcli;\n'
    write_generated(output / 'algorithms.cpp', prelude + 'extern "C" {\n' + '\n'.join(declarations) + '\n}\n'
        + 'std::vector<Algorithm> pqcli::algorithms() { std::vector<Algorithm> result;\n'
        + '\n'.join(algorithms) + '\nreturn result; }\n')
    manifest = {}
    manifest_lines = (args.source / 'test_vectors/ngcc/manifest.tsv').read_text().splitlines() if args.kat == 'ON' else []
    for line in manifest_lines:
        if line and not line.startswith('#'):
            target, path, digest = line.split('|')
            manifest[target] = path
    declarations, native, ctest = [], [], []
    def add_case(identifier, family, parameter, kind, call):
        native.append(f'{{"{identifier}", "{family}", "{parameter}", "{kind}", [] {{ {call}; }} }}')
        ctest.append(f'add_test(NAME {identifier} COMMAND pqmagic_test --case {identifier})\n'
                     f'set_tests_properties({identifier} PROPERTIES LABELS {kind} TIMEOUT 600)')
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
            declarations.append(f'int {entry}(int, char**);')
            add_case(target, 'common', 'iccs', 'security', f'require({entry}(1, nullptr) == 0, "ICCS regression failed")')
            add_case('test_iccs_long', 'common', 'iccs-long', 'security', f'require({entry}(2, nullptr) == 0, "ICCS long-input regression failed")')
            continue
        declarations.append(f'int {entry}(void);')
        if target == 'test_ternary_sampler':
            add_case(target, 'common', 'ternary-sampler', 'security', f'run_entry({entry})')
            continue
        name = re.sub(r'^(test|kat)_', '', target).replace('_iccs_', '_')
        family, parameter = metadata(name)
        category = 'kat' if target.startswith('kat_') else ('security' if '_iccs_' in target else 'correctness')
        call = f'run_ngcc({entry}, "{manifest[target]}")' if target in manifest else f'run_entry({entry})'
        if target.startswith('kat_qimen_pike_'):
            call = f'verify_fixture("ngcc/qimen-pike/KAT_KEM_NGCC-{name[-1]}.txt"); ' + call
        add_case(target, family, parameter, category, call)
    write_generated(output / 'native_tests.cpp', '#include "cli.hpp"\nusing namespace pqcli;\nextern "C" {\n'
        + '\n'.join(declarations) + '\n}\nstd::vector<TestCase> pqcli::native_tests() { return {\n'
        + ',\n'.join(native) + '\n}; }\n')
    if args.kat == 'ON':
        ctest += ['add_test(NAME kat_fixture_integrity COMMAND pqmagic_test --case kat_fixture_integrity)\nset_tests_properties(kat_fixture_integrity PROPERTIES LABELS kat)']
        for kind, target in entries:
            if kind != 'algorithm':
                continue
            name = target.replace('_objects_', '_').removesuffix('_objects')
            family, parameter = metadata(name)
            internal_family, mode = identify(name)
            if internal_family in ('ml_kem', 'kyber', 'aigis_enc', 'ml_dsa', 'dilithium', 'aigis_sig'):
                identifier, label = 'saved_' + name, 'kat'
            elif internal_family in ('slh_dsa', 'sphincs_a'):
                label = 'compatibility' if '_sm3_' in name or name.endswith('_robust') else 'kat'
                identifier = 'saved_' + name
            else:
                continue
            ctest.append(f'add_test(NAME {identifier} COMMAND pqmagic_test --case {identifier})\nset_tests_properties({identifier} PROPERTIES LABELS {label} TIMEOUT 1800)')
        regression = args.source / 'tests/regression'
        baseline = (regression / 'hash-signatures.json').read_bytes()
        expected_digest, filename = (regression / 'SHA256SUMS').read_text().split()
        if filename != 'hash-signatures.json' or hashlib.sha256(baseline).hexdigest() != expected_digest:
            raise ValueError('Regression fixture changed: tests/regression/hash-signatures.json')
        cases = json.loads(baseline)['cases']
        values = []
        for case in cases:
            expected = case['expected']
            fields = [case[k] for k in ('variant', 'seed', 'randomness', 'message')]
            fields += [expected[k] for k in ('pk_sha256', 'sk_sha256', 'signature_sha256')]
            values.append('{' + ', '.join(json.dumps(x) for x in fields) + ', ' + str(expected['signature_length']) + '}')
        write_generated(output / 'baselines.cpp', '#include "cli.hpp"\nstd::vector<pqcli::Baseline> pqcli::compatibility_baselines() { return {\n' + ',\n'.join(values) + '\n}; }\n')
    write_generated(output / 'ctest.cmake', '\n'.join(ctest) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('config', 'output', 'source'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--kat', choices=('ON', 'OFF'), required=True)
    generate(parser.parse_args())


if __name__ == '__main__':
    main()
