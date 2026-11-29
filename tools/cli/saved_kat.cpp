#include "cli.hpp"
#include <algorithm>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <map>
#include <sstream>
#include <openssl/sha.h>
#include <zlib.h>

extern "C" {
void kat_set_randomness(const unsigned char*, size_t);
void kat_clear_randomness(void);
void pqcli_drbg_init(unsigned char*, unsigned char*);
int pqcli_drbg_randombytes(unsigned char*, unsigned long long);
}

namespace pqcli {
namespace {
using Fields = std::map<std::string, std::string>;

Byte* message_data(Bytes& message) {
    static Byte empty = 0;
    return message.empty() ? &empty : message.data();
}

std::string trim(const std::string& text) {
    const auto begin = text.find_first_not_of(" \t\r\n");
    if (begin == std::string::npos) return {};
    return text.substr(begin, text.find_last_not_of(" \t\r\n") - begin + 1);
}

std::string read_file(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    require(input.good(), "cannot read " + path.string());
    return std::string(std::istreambuf_iterator<char>(input), {});
}

std::string sha256(const Byte* bytes, size_t length) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(bytes, length, hash);
    std::ostringstream result;
    for (auto byte : hash) result << std::hex << std::setfill('0') << std::setw(2) << static_cast<unsigned>(byte);
    return result.str();
}
std::string sha256(const Bytes& bytes) { return sha256(bytes.data(), bytes.size()); }

const Fields& manifest() {
    static const Fields expected = [] {
        Fields entries;
        std::istringstream input(read_file(vector_directory() / "SHA256SUMS"));
        std::string line;
        while (std::getline(input, line)) {
            if (line.empty() || line.front() == '#') continue;
            require(line.size() > 66 && line[64] == ' ', "invalid vector manifest");
            const auto path = trim(line.substr(64));
            require(std::filesystem::path(path).is_relative() && path.find("..") == std::string::npos, "invalid vector path");
            require(entries.emplace(path, line.substr(0, 64)).second, "duplicate vector manifest entry");
        }
        require(entries.size() == 93, "incomplete vector manifest");
        return entries;
    }();
    return expected;
}

std::string fixture(const std::string& relative) {
    verify_fixture(relative);
    const auto path = vector_directory() / relative;
    if (path.extension() != ".gz") return read_file(path);
    gzFile input = gzopen(path.string().c_str(), "rb");
    require(input != nullptr, "cannot decompress " + relative);
    std::string result;
    char buffer[16384];
    int length;
    while ((length = gzread(input, buffer, sizeof(buffer))) > 0) result.append(buffer, static_cast<size_t>(length));
    const int close_status = gzclose(input);
    require(length == 0 && close_status == Z_OK, "invalid gzip fixture: " + relative);
    return result;
}

Bytes hex(const std::string& text) {
    require(text.size() % 2 == 0, "odd-length hex field");
    auto digit = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<unsigned>(c - 'A' + 10);
        throw std::runtime_error("invalid hex field");
    };
    Bytes bytes(text.size() / 2);
    for (size_t i = 0; i < bytes.size(); ++i) bytes[i] = static_cast<Byte>((digit(text[2*i]) << 4) | digit(text[2*i+1]));
    return bytes;
}

std::pair<std::string, std::string> field(const std::string& line) {
    const auto separator = line.find('=');
    require(separator != std::string::npos, "missing field separator");
    return {trim(line.substr(0, separator)), trim(line.substr(separator + 1))};
}

size_t number(const std::string& text) {
    require(!text.empty() && text.find_first_not_of("0123456789") == std::string::npos, "invalid numeric field");
    return static_cast<size_t>(std::stoull(text));
}

std::vector<Fields> records(const std::string& text, bool legacy) {
    std::vector<Fields> result;
    std::istringstream input(text);
    std::string line;
    Fields current;
    auto flush = [&] { if (!current.empty()) { result.push_back(current); current.clear(); } };
    while (std::getline(input, line)) {
        line = trim(line);
        if (line.empty()) { if (!legacy) flush(); continue; }
        if (line[0] == '#') continue;
        if (legacy && line.rfind("NUM", 0) == 0) { require(number(field(line).second) == 10, "expected 10 legacy vectors"); continue; }
        if (legacy && line.rfind("TEST VEC ", 0) == 0) {
            flush();
            require(number(line.substr(9)) == result.size(), "unexpected legacy record number");
            continue;
        }
        const auto item = field(line);
        require(current.emplace(item).second, "duplicate vector field: " + item.first);
    }
    flush();
    return result;
}

void check_legacy(const Algorithm& a) {
    const std::string backend = std::string(PQMAGIC_HASH_BACKEND) == "SHAKE" ? "fips202" : "sm3";
    const auto cases = records(fixture(a.family + "/" + backend + "-" + a.parameter + ".txt"), true);
    require(cases.size() == 10, "incomplete legacy vectors");
    size_t index = 0;
    for (const auto& v : cases) {
        try {
            Bytes pk(a.public_bytes), sk(a.secret_bytes), output(a.output_bytes);
            auto coins = hex(v.at("keypair coins"));
            require(coins.size() == (a.encapsulate ? 64 : 32), "invalid keygen coins");
            require(a.seeded_keypair(pk.data(), sk.data(), coins.data()) == 0, "keygen failed");
            require(pk == hex(v.at("pk")), "public key mismatch");
            require(sk == hex(v.at("sk")), "secret key mismatch");
            if (a.encapsulate) {
                Bytes ss(a.shared_bytes), recovered(a.shared_bytes);
                coins = hex(v.at("kem_enc coins"));
                require(coins.size() == 32, "invalid encapsulation coins");
                require(a.seeded_encapsulate(output.data(), ss.data(), pk.data(), coins.data()) == 0, "encapsulation failed");
                require(output == hex(v.at("ct")) && ss == hex(v.at("ss")), "encapsulation mismatch");
                require(a.decapsulate(recovered.data(), output.data(), sk.data()) == 0 && recovered == ss, "decapsulation mismatch");
            } else {
                auto context = hex(v.at("ctx")), message = hex(v.at("m"));
                require(number(v.at("ctx_len")) == context.size() && context.size() <= 255, "invalid context length");
                require(number(v.at("mlen")) == message.size(), "invalid message length");
                Bytes encoded{0, static_cast<Byte>(context.size())};
                encoded.insert(encoded.end(), context.begin(), context.end());
                encoded.insert(encoded.end(), message.begin(), message.end());
                coins.clear();
                if (a.family != "aigis-sig") {
                    coins = hex(v.at("sign coins"));
                    require(coins.size() == (a.family == "ml-dsa" ? 32 : 64), "invalid signing coins");
                }
                size_t length = output.size();
                require(a.seeded_sign(output.data(), &length, encoded.data(), encoded.size(), coins.data(), sk.data()) == 0, "signing failed");
                require(length <= output.size(), "invalid signature length");
                output.resize(length);
                require(output == hex(v.at("sig")), "signature mismatch");
                require(a.verify_core(output.data(), length, encoded.data(), encoded.size(), pk.data()) == 0, "verification failed");
            }
        } catch (const std::exception& error) { throw std::runtime_error("record " + std::to_string(index) + ": " + error.what()); }
        ++index;
    }
}

void sign_fixed(const Algorithm& a, Bytes& output, Bytes& message, Bytes& sk, const Bytes& randomness) {
    kat_set_randomness(randomness.data(), randomness.size());
    size_t length = output.size();
    const int status = a.sign(output.data(), &length, message_data(message), message.size(), sk.data());
    kat_clear_randomness();
    require(status == 0 && length <= output.size(), "signing failed");
    output.resize(length);
}

void check_compatibility(const Algorithm& a) {
    size_t count = 0;
    for (const auto& v : compatibility_baselines()) {
        if (v.variant != a.fixture_name) continue;
        auto seed = hex(v.seed), randomness = hex(v.randomness), message = hex(v.message);
        Bytes pk(a.public_bytes), sk(a.secret_bytes), signature(a.output_bytes);
        require(seed.size() == 3 * a.public_bytes / 2 && randomness.size() == a.public_bytes / 2, "invalid compatibility input");
        require(a.seeded_keypair(pk.data(), sk.data(), seed.data()) == 0, "keygen failed");
        sign_fixed(a, signature, message, sk, randomness);
        require(sha256(pk) == v.public_hash && sha256(sk) == v.secret_hash, "pre-fix key mismatch");
        require(signature.size() == v.signature_bytes && sha256(signature) == v.signature_hash, "pre-fix signature mismatch");
        require(a.verify(signature.data(), signature.size(), message_data(message), message.size(), pk.data()) == 0, "verification failed");
        ++count;
    }
    require(count == 2, "expected two compatibility cases");
}

void check_sphincs(const Algorithm& a) {
    const auto path = "sphincs-a/" + a.parameter + ".rsp.gz";
    const auto cases = records(fixture(path), false);
    require(cases.size() == 100, "expected 100 NIST vectors");
    size_t index = 0;
    for (const auto& v : cases) {
        require(number(v.at("count")) == index, "unexpected NIST record number");
        auto seed = hex(v.at("seed")), message = hex(v.at("msg")), signed_message = hex(v.at("sm"));
        require(seed.size() == 48 && number(v.at("mlen")) == message.size(), "invalid NIST input");
        require(number(v.at("smlen")) == signed_message.size() && signed_message.size() == a.output_bytes + message.size(), "invalid signed message size");
        require(std::equal(message.begin(), message.end(), signed_message.begin() + static_cast<ptrdiff_t>(a.output_bytes)), "signed message mismatch");
        signed_message.resize(a.output_bytes);
        Bytes key_seed(3 * a.public_bytes / 2), randomness(a.public_bytes / 2);
        pqcli_drbg_init(seed.data(), nullptr);
        require(pqcli_drbg_randombytes(key_seed.data(), key_seed.size()) == 0 && pqcli_drbg_randombytes(randomness.data(), randomness.size()) == 0, "NIST DRBG failed");
        Bytes pk(a.public_bytes), sk(a.secret_bytes), signature(a.output_bytes);
        require(a.seeded_keypair(pk.data(), sk.data(), key_seed.data()) == 0, "keygen failed");
        require(pk == hex(v.at("pk")) && sk == hex(v.at("sk")), "NIST key mismatch at record " + std::to_string(index));
        sign_fixed(a, signature, message, sk, randomness);
        require(signature == signed_message, "NIST signature mismatch at record " + std::to_string(index));
        require(a.verify(signature.data(), signature.size(), message_data(message), message.size(), pk.data()) == 0, "verification failed");
        ++index;
    }
}

struct AcvpCase { std::string algorithm, operation; Fields fields, controls, outputs; Bytes key; };

std::vector<AcvpCase> acvp_cases(const std::string& text) {
    std::map<std::string, Bytes> keys;
    std::vector<AcvpCase> result;
    AcvpCase current;
    auto flush = [&] {
        for (const auto* operation : {"KeyGen", "Sign-Message", "Verify-Message-Public"}) {
            auto found = current.fields.find(operation);
            if (found == current.fields.end()) continue;
            current.operation = operation;
            const auto colon = found->second.find(':');
            current.algorithm = found->second.substr(0, colon);
            if (colon != std::string::npos) current.key = keys.at(found->second.substr(colon + 1));
            result.push_back(current);
        }
        current = {};
    };
    std::istringstream input(text);
    std::string line;
    while (std::getline(input, line)) {
        line = trim(line);
        if (line.empty()) { flush(); continue; }
        if (line[0] == '#') continue;
        const auto [name, value] = field(line);
        if (name == "PrivateKeyRaw" || name == "PublicKeyRaw") {
            const auto first = value.find(':'), second = value.find(':', first + 1);
            require(first != std::string::npos && second != std::string::npos, "invalid ACVP key");
            keys[value.substr(0, first)] = hex(value.substr(second + 1));
        } else if (name == "Ctrl" || name == "CtrlOut") {
            const auto colon = value.find(':');
            require(colon != std::string::npos, "invalid ACVP control");
            (name == "Ctrl" ? current.controls : current.outputs)[value.substr(0, colon)] = value.substr(colon + 1);
        } else current.fields[name] = value;
    }
    flush();
    return result;
}

void check_slh(const Algorithm& a) {
    const auto dash = a.parameter.find('-');
    const auto hash = a.parameter.substr(0, dash) == "sha2" ? "SHA2" : "SHAKE";
    const auto security = a.parameter.substr(dash + 1, 4);
    const std::string selected = std::string("SLH-DSA-") + hash + '-' + security;
    std::map<std::string, size_t> counts;
    for (const auto* suffix : {"keygen", "siggen", "sigver"}) {
        const auto path = std::string("slh-dsa/") + suffix + ".txt.gz";
        for (auto v : acvp_cases(fixture(path))) {
            if (v.algorithm != selected) continue;
            if (v.operation == "KeyGen") {
                auto seed = hex(v.controls.at("hexseed"));
                Bytes pk(a.public_bytes), sk(a.secret_bytes);
                require(seed.size() == 3 * a.public_bytes / 2, "invalid ACVP seed");
                require(a.seeded_keypair(pk.data(), sk.data(), seed.data()) == 0, "ACVP keygen failed");
                require(pk == hex(v.outputs.at("hexpub")) && sk == hex(v.outputs.at("hexpriv")), "ACVP key mismatch");
            } else {
                auto message = hex(v.fields.at("Input"));
                const auto encoding = v.controls.at("message-encoding");
                require(encoding == "0" || encoding == "1", "unsupported ACVP message encoding");
                if (encoding == "1") {
                    auto context = hex(v.controls["hexcontext-string"]);
                    require(context.size() <= 255, "ACVP context too long");
                    Bytes encoded{0, static_cast<Byte>(context.size())};
                    encoded.insert(encoded.end(), context.begin(), context.end());
                    encoded.insert(encoded.end(), message.begin(), message.end());
                    message = std::move(encoded);
                }
                auto expected = hex(v.fields.at("Output"));
                if (v.operation == "Sign-Message") {
                    require(v.key.size() == a.secret_bytes, "invalid ACVP secret key");
                    const auto n = a.public_bytes / 2;
                    auto randomness = v.controls.at("deterministic") == "1" ? Bytes(v.key.begin() + 2*n, v.key.begin() + 3*n) : hex(v.controls.at("hextest-entropy"));
                    require(randomness.size() == n, "invalid ACVP signing randomness");
                    Bytes signature(a.output_bytes);
                    sign_fixed(a, signature, message, v.key, randomness);
                    require(signature == expected, "ACVP signature mismatch");
                } else {
                    require(v.key.size() == a.public_bytes, "invalid ACVP public key");
                    const bool accepted = a.verify(expected.data(), expected.size(), message_data(message), message.size(), v.key.data()) == 0;
                    require(accepted == (v.fields["Result"] != "VERIFY_ERROR"), "ACVP verification mismatch");
                }
            }
            ++counts[v.operation];
        }
    }
    require(counts["KeyGen"] == 10 && counts["Sign-Message"] == 28 && counts["Verify-Message-Public"] == 28, "incomplete ACVP coverage");
}
}

void verify_fixture(const std::string& relative) {
    const auto found = manifest().find(relative);
    require(found != manifest().end(), "unrecorded vector: " + relative);
    const auto bytes = read_file(vector_directory() / relative);
    require(sha256(reinterpret_cast<const Byte*>(bytes.data()), bytes.size()) == found->second, "saved fixture changed: " + relative);
}

void add_saved_tests(std::vector<TestCase>& tests, const std::vector<Algorithm>& enabled) {
    tests.push_back({"kat_fixture_integrity", "common", "fixtures", "kat", [] {
        for (const auto& [path, digest] : manifest()) { (void)digest; verify_fixture(path); }
    }});
    for (const auto& a : enabled) {
        if (!a.seeded_keypair) continue;
        std::string id = "saved_" + a.fixture_name;
        if (a.family == "kyber") id = "saved_kyber_" + std::to_string(std::stoul(a.parameter) / 256);
        if (a.family != "slh-dsa" && a.family != "sphincs-a") {
            tests.push_back({id, a.family, a.parameter, "kat", [a] { check_legacy(a); }});
        } else if (a.parameter.find("sm3-") == 0 || a.parameter.find("-robust") != std::string::npos) {
            tests.push_back({id, a.family, a.parameter, "compatibility", [a] { check_compatibility(a); }});
        } else if (a.family == "slh-dsa") {
            tests.push_back({id, a.family, a.parameter, "kat", [a] { check_slh(a); }});
        } else tests.push_back({id, a.family, a.parameter, "kat", [a] { check_sphincs(a); }});
    }
}
}
