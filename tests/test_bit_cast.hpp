/**
 * @file test_bit_cast.hpp
 * @brief `se05x_test::BitCast`, the tests' bit copy between two trivially copyable types.
 * @copyright Copyright (c) 2026 Kokeb Labs. SPDX-License-Identifier: MIT
 *
 * @details
 * The tests turn a `char` into a `uint8_t` without arithmetic on a character (MISRA C++:2023
 * 7.0.3) and build values that are none of an enumeration's enumerators for the refusal tests.
 * Both are bit copies. `std::bit_cast` does that where the standard library has it; the oldest
 * supported library (the floor compilers of the weekly job) does not, so there the same copy is
 * made with the compiler's `__builtin_bit_cast`, or with `std::memcpy` into a local where even
 * that is missing. Neither path uses `reinterpret_cast` or a union. Test
 * code only: the driver sources never include this header.
 */
#ifndef SE05X_TEST_BIT_CAST_HPP
#define SE05X_TEST_BIT_CAST_HPP

#include <version>

#if defined(__cpp_lib_bit_cast) && (__cpp_lib_bit_cast >= 201806L)
#include <bit>
#define SE05X_TEST_BIT_CAST_STD 1
#else
#include <cstring>
#include <type_traits>
#define SE05X_TEST_BIT_CAST_STD 0
#endif

#ifdef __has_builtin
#if __has_builtin(__builtin_bit_cast)
#define SE05X_TEST_BIT_CAST_BUILTIN 1
#endif
#endif
#ifndef SE05X_TEST_BIT_CAST_BUILTIN
#define SE05X_TEST_BIT_CAST_BUILTIN 0
#endif

namespace se05x_test {

#if SE05X_TEST_BIT_CAST_STD

/// The bytes of `from` as a `To` (`std::bit_cast`).
template <typename To, typename From>
constexpr To BitCast(const From& from) noexcept {
  return std::bit_cast<To>(from);
}

#elif SE05X_TEST_BIT_CAST_BUILTIN

/// The bytes of `from` as a `To`: the compiler's own bit cast, which `std::bit_cast` is made of
/// and which a library without `std::bit_cast` (the floor compilers) still has.
template <typename To, typename From>
constexpr To BitCast(const From& from) noexcept {
  static_assert(sizeof(To) == sizeof(From), "BitCast: the two types differ in size");
  return __builtin_bit_cast(To, from);
}

#else

/// The bytes of `from` as a `To`: the last resort, a `std::memcpy` into a local (not usable in a
/// constant expression).
template <typename To, typename From>
constexpr To BitCast(const From& from) noexcept {
  static_assert(sizeof(To) == sizeof(From), "BitCast: the two types differ in size");
  static_assert(std::is_trivially_copyable_v<To>, "BitCast: the target is not trivially copyable");
  static_assert(std::is_trivially_copyable_v<From>,
                "BitCast: the source is not trivially copyable");
  static_assert(std::is_trivially_default_constructible_v<To>,
                "BitCast: the target cannot be made before the copy");
  To to;
  std::memcpy(&to, &from, sizeof(To));
  return to;
}

#endif

} // namespace se05x_test

#endif // SE05X_TEST_BIT_CAST_HPP
