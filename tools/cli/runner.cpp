#include "cli.hpp"
#include <fstream>
#include <iterator>
#include <random>

namespace pqcli {
void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

std::filesystem::path& vector_directory() {
    static std::filesystem::path path(PQMAGIC_DEFAULT_VECTORS);
    return path;
}

void run_entry(int (*entry)()) {
    require(entry() == 0, "test returned a failure status");
}

#ifdef PQMAGIC_CLI_KAT
void verify_fixture(const std::string& relative);

class GeneratorDirectory {
    std::filesystem::path original = std::filesystem::current_path();
    std::filesystem::path temporary;
public:
    GeneratorDirectory() {
        std::random_device random;
        for (int attempt = 0; attempt < 100; ++attempt) {
            temporary = std::filesystem::temp_directory_path() /
                ("pqmagic-kat-" + std::to_string(random()) + "-" + std::to_string(random()));
            if (std::filesystem::create_directory(temporary)) {
                std::filesystem::current_path(temporary);
                return;
            }
        }
        throw std::runtime_error("cannot create KAT working directory");
    }
    ~GeneratorDirectory() {
        std::error_code error;
        std::filesystem::current_path(original, error);
        std::filesystem::remove_all(temporary, error);
    }
};

static std::string normalized_text(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    require(input.good(), "cannot read " + path.string());
    const std::string text((std::istreambuf_iterator<char>(input)), {});
    std::string normalized;
    normalized.reserve(text.size());
    for (size_t i = 0; i < text.size(); ++i)
        if (text[i] != '\r' || i + 1 == text.size() || text[i + 1] != '\n') normalized += text[i];
    return normalized;
}

void run_ngcc(int (*entry)(), const std::string& relative) {
    verify_fixture("ngcc/" + relative);
    const auto original = normalized_text(vector_directory() / "ngcc" / relative);
    GeneratorDirectory working_directory;
    run_entry(entry);
    const auto generated = normalized_text(std::filesystem::path("output") / std::filesystem::path(relative).filename());
    require(generated == original, "original KAT mismatch: " + relative);
}
#endif

std::vector<Measurement> benchmark(const Algorithm& algorithm, size_t iterations) {
    if (algorithm.exchange_bench) return algorithm.exchange_bench(iterations);
    Bytes pk(algorithm.public_bytes), sk(algorithm.secret_bytes), output(algorithm.output_bytes);
    Bytes message(32, 0x42), secret(algorithm.shared_bytes), recovered(secret.size());
    std::vector<Measurement> result;
    result.push_back(measure("keygen", iterations, [&] { return algorithm.keypair(pk.data(), sk.data()); }));
    if (algorithm.encapsulate) {
        result.push_back(measure("encaps", iterations, [&] { return algorithm.encapsulate(output.data(), secret.data(), pk.data()); }));
        result.push_back(measure("decaps", iterations, [&] { return algorithm.decapsulate(recovered.data(), output.data(), sk.data()); }));
        require(secret == recovered, "KEM shared secrets differ");
    } else {
        size_t length = output.size();
        result.push_back(measure("sign", iterations, [&] { return algorithm.sign(output.data(), &length, message.data(), message.size(), sk.data()); }));
        require(length <= output.size(), "invalid signature length");
        result.push_back(measure("verify", iterations, [&] { return algorithm.verify(output.data(), length, message.data(), message.size(), pk.data()); }));
    }
    return result;
}
}

extern "C" const char* pqmagic_vector_file(const char* relative) {
    static std::string path;
    path = (pqcli::vector_directory() / relative).string();
    return path.c_str();
}
