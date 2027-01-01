/**
 * @file test_harness.hpp
 * @brief A dependency-free test registry and check macros for the host tests.
 *
 * Built with -fno-exceptions -fno-rtti like the firmware, so it uses plain function pointers and a
 * fixed table.
 */
#ifndef SE05X_TEST_HARNESS_HPP
#define SE05X_TEST_HARNESS_HPP

#include <cstdio>
#include <cstdlib>

namespace ut {

using TestFn = void (*)();

struct TestCase {
  const char* name;
  TestFn fn;
};

/// Room in the registry. A test past it stops the binary at start-up, so none is dropped unseen.
inline constexpr int kMaxTests = 1024;

struct Registry {
  TestCase tests[kMaxTests]{};
  int count = 0;
  int failures = 0;
};

inline Registry& GetRegistry() {
  static Registry registry{};
  return registry;
}

struct Registrar {
  Registrar(const char* name, TestFn fn) {
    Registry& r = GetRegistry();
    if (r.count >= kMaxTests) {
      static_cast<void>(
          std::fprintf(stderr, "test registry full (kMaxTests = %d): cannot register \"%s\"\n",
                       kMaxTests, name));
      std::abort();
    }
    r.tests[r.count++] = {name, fn};
  }
};

inline void ReportFailure(const char* file, int line, const char* what) {
  ++GetRegistry().failures;
  static_cast<void>(std::printf("    FAIL %s:%d: %s\n", file, line, what));
}

inline void ReportFailureValues(const char* file, int line, const char* what, long long a,
                                long long b) {
  ++GetRegistry().failures;
  static_cast<void>(std::printf("    FAIL %s:%d: %s (%lld vs %lld)\n", file, line, what, a, b));
}

/// Runs the expression of a check at run time. Not `constexpr` on purpose: a compiler evaluates
/// `const auto v = f(constants)` itself when `f` is `constexpr`, even without optimisation, and
/// then neither the test nor the coverage figure ever runs the code under test.
template <typename F>
auto AtRunTime(F expression) {
  return expression();
}

} // namespace ut

#define UT_CONCAT2(a, b) a##b
#define UT_CONCAT(a, b) UT_CONCAT2(a, b)

/// Define a test case.
#define TEST_CASE(name)                                                                            \
  static void UT_CONCAT(ut_fn_, __LINE__)();                                                       \
  static const ::ut::Registrar UT_CONCAT(ut_reg_, __LINE__)(name, &UT_CONCAT(ut_fn_, __LINE__));   \
  static void UT_CONCAT(ut_fn_, __LINE__)()

/// Non-fatal check.
#define CHECK(cond)                                                                                \
  do {                                                                                             \
    const bool ut_ok = ::ut::AtRunTime(                                                            \
        [&] { return static_cast<bool>(cond); }); /* one name, so `a || b` is not rewritten */     \
    if (!ut_ok) {                                                                                  \
      ::ut::ReportFailure(__FILE__, __LINE__, #cond);                                              \
    }                                                                                              \
  } while (0)

/// Non-fatal equality check of two integral or enum values.
#define CHECK_EQ(a, b)                                                                             \
  do {                                                                                             \
    const auto ut_a = ::ut::AtRunTime([&] { return (a); });                                        \
    const auto ut_b = ::ut::AtRunTime([&] { return (b); });                                        \
    if (!(ut_a == ut_b)) {                                                                         \
      ::ut::ReportFailureValues(__FILE__, __LINE__, #a " == " #b, static_cast<long long>(ut_a),    \
                                static_cast<long long>(ut_b));                                     \
    }                                                                                              \
  } while (0)

/// Fatal check: stop the current test case.
#define REQUIRE(cond)                                                                              \
  do {                                                                                             \
    if (!::ut::AtRunTime([&] { return static_cast<bool>(cond); })) {                               \
      ::ut::ReportFailure(__FILE__, __LINE__, #cond);                                              \
      return;                                                                                      \
    }                                                                                              \
  } while (0)

#endif // SE05X_TEST_HARNESS_HPP
