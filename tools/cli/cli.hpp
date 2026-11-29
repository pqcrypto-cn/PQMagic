#pragma once

#include <chrono>
#include <cstddef>
#include <filesystem>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

namespace pqcli {
using Byte = unsigned char;
using Bytes = std::vector<Byte>;
using Clock = std::chrono::steady_clock;

struct Measurement { std::string operation; double microseconds; };
struct Algorithm {
    std::string family, parameter, fixture_name;
    size_t public_bytes = 0, secret_bytes = 0, output_bytes = 0, shared_bytes = 0;
    std::function<int(Byte*, Byte*)> keypair;
    std::function<int(Byte*, Byte*, Byte*)> encapsulate, decapsulate;
    std::function<int(Byte*, size_t*, Byte*, size_t, Byte*)> sign;
    std::function<int(Byte*, size_t, Byte*, size_t, Byte*)> verify;
    std::function<int(Byte*, size_t, Byte*, size_t, Byte*)> verify_core;
    std::function<int(Byte*, Byte*, Byte*)> seeded_keypair;
    std::function<int(Byte*, Byte*, Byte*, Byte*)> seeded_encapsulate;
    std::function<int(Byte*, size_t*, Byte*, size_t, Byte*, Byte*)> seeded_sign;
    std::function<std::vector<Measurement>(size_t)> exchange_bench;
};
struct TestCase {
    std::string id, family, parameter, kind;
    std::function<void()> run;
};
struct Baseline {
    std::string variant, seed, randomness, message, public_hash, secret_hash, signature_hash;
    size_t signature_bytes;
};

std::vector<Algorithm> algorithms();
std::vector<TestCase> native_tests();
std::vector<Baseline> compatibility_baselines();
void add_saved_tests(std::vector<TestCase>& tests, const std::vector<Algorithm>& enabled);
void require(bool condition, const std::string& message);
void run_entry(int (*entry)());
void run_ngcc(int (*entry)(), const std::string& relative);
void verify_fixture(const std::string& relative);
std::filesystem::path& vector_directory();
std::vector<Measurement> benchmark(const Algorithm& algorithm, size_t iterations);

template<class Operation>
Measurement measure(const std::string& name, size_t iterations, Operation operation) {
    // Warm up once; allocation and correctness checks stay outside timed loops.
    require(operation() == 0, name + " warmup failed");
    const auto begin = Clock::now();
    for (size_t i = 0; i < iterations; ++i)
        if (operation() != 0) throw std::runtime_error(name + " failed");
    const double elapsed = std::chrono::duration<double, std::micro>(Clock::now() - begin).count();
    return {name, elapsed / static_cast<double>(iterations)};
}
}

extern "C" const char* pqmagic_vector_file(const char* relative);
