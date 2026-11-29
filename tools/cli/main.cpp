#include "cli.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <iomanip>
#include <iostream>
#include <map>
#ifdef _WIN32
#include <io.h>
#include <windows.h>
#define dup _dup
#define dup2 _dup2
#define close _close
#define fileno _fileno
#else
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#endif

using namespace pqcli;

namespace {
struct Options {
    std::string algorithm = "all", parameter, kind = "all", test_case;
    size_t iterations = 10;
    bool list = false;
};

std::string normalize(std::string text) {
    std::string result;
    for (unsigned char c : text) {
        if (c == '+') result += "-plus";
        else result += c == '_' ? '-' : static_cast<char>(std::tolower(c));
    }
    return result;
}

void help() {
#ifdef PQMAGIC_CLI_test
    std::cout << "Usage: pqmagic_test [--alg NAME] [--param NAME] [--kind TYPE]\n"
              << "  --list          List enabled algorithms and parameters\n"
              << "  --kind TYPE     all | kat | correctness | security | compatibility\n"
              << "  --vectors DIR   Test-vector directory\n";
#else
    std::cout << "Usage: pqmagic_bench [--alg NAME] [--param NAME] [--iterations N]\n"
              << "  --list          List enabled algorithms and parameters\n"
              << "  --iterations N  Timed operations per measurement (default: 10)\n";
#endif
    std::cout << "  --help          Show this help\n";
}

Options parse(int argc, char** argv) {
    Options options;
    for (int i = 1; i < argc; ++i) {
        const std::string flag(argv[i]);
        if (flag == "--list") { options.list = true; continue; }
        require(i + 1 < argc, "missing value for " + flag);
        const std::string value(argv[++i]);
        if (flag == "--alg") options.algorithm = normalize(value);
        else if (flag == "--param") options.parameter = normalize(value);
#ifdef PQMAGIC_CLI_test
        else if (flag == "--kind") {
            require(value == "all" || value == "kat" || value == "correctness" || value == "security" || value == "compatibility", "unknown test kind: " + value);
            options.kind = value;
        } else if (flag == "--case") options.test_case = value;
        else if (flag == "--vectors") vector_directory() = std::filesystem::absolute(value);
#else
        else if (flag == "--iterations") {
            require(!value.empty() && value.find_first_not_of("0123456789") == std::string::npos, "iterations must be a positive integer");
            const auto count = std::stoull(value);
            require(count > 0 && count <= 1000000, "iterations must be between 1 and 1000000");
            options.iterations = static_cast<size_t>(count);
        }
#endif
        else throw std::runtime_error("unknown option: " + flag);
    }
    return options;
}

bool matches(const Options& options, const std::string& family, const std::string& parameter) {
    return (options.algorithm == "all" || options.algorithm == family) &&
           (options.parameter.empty() || options.parameter == parameter);
}

void print_list(const std::map<std::string, std::vector<std::string>>& names, const Options& options) {
    if (options.algorithm != "all") {
        const auto found = names.find(options.algorithm);
        require(found != names.end(), "unknown algorithm: " + options.algorithm);
        std::cout << found->first << " parameters\n";
        for (const auto& parameter : found->second) std::cout << "  " << parameter << '\n';
        return;
    }
    std::cout << std::left << std::setw(18) << "ALGORITHM" << "PARAMETERS\n";
    for (const auto& [family, parameters] : names) {
        std::cout << std::setw(18) << family;
        size_t column = 18;
        for (size_t i = 0; i < parameters.size(); ++i) {
            if (i > 0) {
                std::cout << ',';
                ++column;
                if (column + 1 + parameters[i].size() > 96) {
                    std::cout << '\n' << std::setw(18) << "";
                    column = 18;
                } else {
                    std::cout << ' ';
                    ++column;
                }
            }
            std::cout << parameters[i];
            column += parameters[i].size();
        }
        std::cout << '\n';
    }
}

#ifdef PQMAGIC_CLI_test
// Keep old test diagnostics available on failure without flooding successful runs.
class Capture {
    FILE* file = nullptr;
    int saved_out = -1, saved_error = -1;
public:
    Capture() {
        std::cout.flush(); std::cerr.flush(); std::fflush(nullptr);
        file = std::tmpfile();
        require(file != nullptr, "cannot capture test output");
        saved_out = dup(fileno(stdout)); saved_error = dup(fileno(stderr));
        if (saved_out < 0 || saved_error < 0 || dup2(fileno(file), fileno(stdout)) < 0 || dup2(fileno(file), fileno(stderr)) < 0) {
            restore();
            if (file) std::fclose(file);
            throw std::runtime_error("cannot redirect test output");
        }
    }
    void restore() {
        std::cout.flush(); std::cerr.flush(); std::fflush(nullptr);
        if (saved_out >= 0) { dup2(saved_out, fileno(stdout)); close(saved_out); saved_out = -1; }
        if (saved_error >= 0) { dup2(saved_error, fileno(stderr)); close(saved_error); saved_error = -1; }
    }
    std::string finish() {
        restore();
        std::rewind(file);
        std::string result;
        char buffer[4096];
        size_t length;
        while ((length = std::fread(buffer, 1, sizeof(buffer), file))) result.append(buffer, length);
        return result;
    }
    ~Capture() { restore(); if (file) std::fclose(file); }
};

std::string run_test(const TestCase& test) {
    Capture output;
    std::string error;
    try { test.run(); }
    catch (const std::exception& exception) { error = exception.what(); }
    const auto diagnostic = output.finish();
    if (error.empty() && (diagnostic.find("[-]") != std::string::npos || diagnostic.find("[ERROR]") != std::string::npos))
        error = "legacy test reported a failure";
    if (!error.empty() && !diagnostic.empty()) error += "\n" + diagnostic.substr(0, 4096);
    return error;
}

int test_main(const Options& options, const std::vector<Algorithm>& enabled) {
    auto cases = native_tests();
#ifdef PQMAGIC_CLI_KAT
    add_saved_tests(cases, enabled);
#else
    (void)enabled;
#endif
    std::map<std::string, std::vector<std::string>> names;
    for (const auto& test : cases) {
        auto& parameters = names[test.family];
        if (std::find(parameters.begin(), parameters.end(), test.parameter) == parameters.end()) parameters.push_back(test.parameter);
    }
    if (options.list) { print_list(names, options); return 0; }
    if (!options.test_case.empty()) {
        auto test = std::find_if(cases.begin(), cases.end(), [&](const auto& item) { return item.id == options.test_case; });
        require(test != cases.end(), "unknown test case: " + options.test_case);
        const auto error = run_test(*test);
        std::cout << (error.empty() ? "PASS " : "FAIL ") << test->id << '\n';
        if (!error.empty()) std::cerr << error << '\n';
        return error.empty() ? 0 : 1;
    }
    std::map<std::string, std::vector<TestCase>> selected;
    for (const auto& test : cases)
        if (matches(options, test.family, test.parameter) && (options.kind == "all" || options.kind == test.kind))
            selected[test.family].push_back(test);
    require(!selected.empty(), "no matching tests; use --list");
    std::cout << "PQMagic tests\n";
    std::cout << std::left << std::setw(18) << "ALGORITHM" << std::setw(13) << "CORRECT"
              << std::setw(13) << "KAT" << std::setw(13) << "COMPAT" << std::setw(13) << "SECURITY" << "RESULT\n";
    size_t passed = 0, failed = 0;
    const auto start = Clock::now();
    for (const auto& [family, tests] : selected) {
        std::map<std::string, std::pair<size_t, size_t>> counts;
        std::vector<std::string> errors;
        for (const auto& test : tests) {
            auto& count = counts[test.kind];
            ++count.second;
            const auto error = run_test(test);
            if (error.empty()) { ++count.first; ++passed; }
            else { ++failed; errors.push_back(test.id + ": " + error); }
        }
        std::cout << std::left << std::setw(18) << family;
        for (const auto* kind : {"correctness", "kat", "compatibility", "security"}) {
            const auto count = counts[kind];
            const std::string cell = count.second ? std::to_string(count.first) + "/" + std::to_string(count.second) : "-";
            std::cout << std::setw(13) << cell;
        }
        std::cout << (errors.empty() ? "PASS" : "FAIL") << std::endl;
        for (const auto& error : errors) std::cerr << "  " << error << '\n';
    }
    const double seconds = std::chrono::duration<double>(Clock::now() - start).count();
    std::cout << '\n' << passed << " passed, " << failed << " failed | " << std::fixed << std::setprecision(2) << seconds << " s\n";
    return failed ? 1 : 0;
}
#else
int bench_main(const Options& options, const std::vector<Algorithm>& enabled) {
    std::map<std::string, std::vector<std::string>> names;
    std::vector<Algorithm> selected;
    for (const auto& algorithm : enabled) {
        names[algorithm.family].push_back(algorithm.parameter);
        if (matches(options, algorithm.family, algorithm.parameter)) selected.push_back(algorithm);
    }
    if (options.list) { print_list(names, options); return 0; }
    require(!selected.empty(), "no matching algorithms; use --list");
    std::cout << "PQMagic benchmark | " << options.iterations << " iterations | 32-byte messages\n";
    std::cout << std::left << std::setw(18) << "ALGORITHM" << std::setw(27) << "PARAMETER"
              << std::setw(14) << "OPERATION" << std::right << std::setw(14) << "us/op" << std::setw(14) << "ops/s" << '\n';
    size_t passed = 0, failed = 0;
    for (const auto& algorithm : selected) {
        try {
            const auto rows = benchmark(algorithm, options.iterations);
            bool first = true;
            for (const auto& row : rows) {
                std::cout << std::left << std::setw(18) << (first ? algorithm.family : "") << std::setw(27) << (first ? algorithm.parameter : "")
                          << std::setw(14) << row.operation << std::right << std::fixed << std::setprecision(3)
                          << std::setw(14) << row.microseconds << std::setprecision(1)
                          << std::setw(14) << 1e6 / row.microseconds << '\n';
                first = false;
            }
            ++passed;
        } catch (const std::exception& error) {
            ++failed;
            std::cerr << "FAIL " << algorithm.family << ' ' << algorithm.parameter << ": " << error.what() << '\n';
        }
        std::cout.flush();
    }
    std::cout << '\n' << passed << (passed == 1 ? " parameter set completed, " : " parameter sets completed, ") << failed << " failed\n";
    return failed ? 1 : 0;
}
#endif

void locate_installed_vectors() {
    std::filesystem::path executable;
#ifdef _WIN32
    wchar_t buffer[32768];
    const DWORD count = GetModuleFileNameW(nullptr, buffer, 32768);
    if (count > 0 && count < 32768) executable = std::wstring(buffer, count);
#elif defined(__APPLE__)
    uint32_t length = 0;
    _NSGetExecutablePath(nullptr, &length);
    std::vector<char> buffer(length);
    if (_NSGetExecutablePath(buffer.data(), &length) == 0) executable = buffer.data();
#else
    char buffer[4096];
    const auto count = readlink("/proc/self/exe", buffer, sizeof(buffer));
    if (count > 0 && static_cast<size_t>(count) < sizeof(buffer)) executable = std::string(buffer, static_cast<size_t>(count));
#endif
    const auto installed = executable.parent_path().parent_path() / "share/pqmagic/test_vectors";
    if (!executable.empty() && std::filesystem::is_regular_file(installed / "SHA256SUMS")) vector_directory() = installed;
}
}

int main(int argc, char** argv) {
    try {
        if (argc == 2 && (std::string(argv[1]) == "--help" || std::string(argv[1]) == "-h")) { help(); return 0; }
        locate_installed_vectors();
        const auto options = parse(argc, argv);
        const auto enabled = algorithms();
#ifdef PQMAGIC_CLI_test
        return test_main(options, enabled);
#else
        return bench_main(options, enabled);
#endif
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 2;
    }
}
