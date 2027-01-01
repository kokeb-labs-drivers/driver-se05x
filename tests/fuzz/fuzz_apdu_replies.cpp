// Verifies: REQ-SE05X-008
/**
 * @file fuzz_apdu_replies.cpp
 * @brief Fuzz target of the reply decoder of every command: byte 0 picks the command, so a command
 * added to the driver is fuzzed without a change here.
 * @copyright Copyright (c) 2026 Kokeb Labs. SPDX-License-Identifier: MIT
 *
 * @details
 * Input layout: byte 0 the command, bytes 1 and 2 the sizes of the first and second caller buffer,
 * byte 3 the direction (bit 0: encrypt, generate) and the algorithm; the rest is the reply body.
 *
 * Invariants (abort on violation): every error is an enumerator; no byte outside a caller buffer is
 * written; a reported length fits its buffer; a refused reply leaves the caller's buffers as they
 * were (zero here); decoding twice gives the same bytes and the same result.
 */
#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <span>
#include <utility>

#include "se05x_apdu_codec.hpp"

using namespace se05x;

namespace {

void Require(bool ok) {
  if (!ok) {
    std::abort();
  }
}

constexpr std::size_t kBuffer = 256U;
constexpr std::size_t kGuard = 8U;
constexpr std::size_t kHeader = 4U;
constexpr std::array<uint8_t, 16> kTagIn{};

/// The caller's side of one call: two byte buffers and an id list, each with a guard band.
struct Buffers {
  std::array<uint8_t, kBuffer + kGuard> first{};
  std::array<uint8_t, kBuffer + kGuard> second{};
  std::array<ObjectId, 16U + kGuard> ids{};
};

/// What the input chooses about the call.
struct Choice {
  std::size_t first{0};  ///< Size of the first buffer.
  std::size_t second{0}; ///< Size of the second buffer.
  uint8_t mode{0};       ///< Bit 0: encrypt or generate; the rest: the algorithm.
};

/// An enumerator of `E` from any byte.
template <typename E>
E Pick(uint8_t raw) {
  const auto count =
      static_cast<uint32_t>(se05x::detail::ToUnderlying(se05x::detail::EnumLast<E>::kValue)) + 1U;
  return static_cast<E>(static_cast<uint8_t>(static_cast<uint32_t>(raw) % count));
}

/// Sets the members of `args` a decoder reads: the output buffers, the direction, the algorithm.
template <typename Args>
Args MakeArgs(Buffers& b, const Choice& c) {
  const MutableByteSpan first = MutableByteSpan{b.first}.first(c.first);
  const MutableByteSpan second = MutableByteSpan{b.second}.first(c.second);
  const bool direction = (c.mode & 1U) != 0U;
  const auto which = static_cast<uint8_t>(static_cast<uint32_t>(c.mode) >> 1U);
  Args a{};
  if constexpr (std::same_as<Args, ReadIdListArgs>) {
    a.out = std::span<ObjectId>{b.ids}.first(c.first % 17U);
  } else if constexpr (requires { a.out = first; }) {
    a.out = first;
  }
  if constexpr (requires { a.data_out = first; }) {
    a.data_out = first;
  }
  if constexpr (requires { a.secret = first; }) {
    a.secret = first;
  }
  if constexpr (requires { a.signature = first; }) {
    a.signature = first;
  }
  if constexpr (requires { a.iv_out = first; }) {
    a.iv_out = first;
  }
  if constexpr (requires { a.signature_out = second; }) {
    a.signature_out = second;
  }
  if constexpr (requires { a.tag_out = second; }) {
    a.tag_out = second;
  }
  if constexpr (requires { a.encrypt = direction; }) {
    a.encrypt = direction;
  }
  if constexpr (requires { a.generate = direction; }) {
    a.generate = direction;
  }
  if constexpr (requires { a.tag_in; }) {
    a.tag_in = direction ? ByteSpan{} : kTagIn; // AeadFinal and MacFinal: a tag to check
  }
  if constexpr (requires { a.algo; }) {
    a.algo = Pick<decltype(a.algo)>(which);
  }
  if constexpr (requires { a.derived_length; }) {
    a.derived_length = static_cast<uint16_t>(c.first);
  }
  return a;
}

/// The lengths a reply reports fit what they describe.
template <typename Reply>
void CheckLengths(const Reply& r, const Buffers& b, const Choice& c) {
  if constexpr (requires { r.bytes.size(); }) {
    Require(r.length <= r.bytes.size());
  } else if constexpr (requires { r.length; }) {
    // MACFinal and MACOneShot report the tag, the others the first buffer.
    Require(r.length <= std::max(c.first, c.second));
  }
  if constexpr (requires { r.data_length; }) {
    Require((r.data_length <= c.first) && (r.signature_length <= c.second));
    Require(r.attributes.length <= r.attributes.bytes.size());
  }
  if constexpr (requires { r.count; }) {
    Require(r.count <= b.ids.size());
  }
}

bool IsZero(ByteSpan bytes) {
  return std::ranges::all_of(bytes, [](uint8_t v) { return v == 0U; });
}

bool IsZero(std::span<const ObjectId> ids) {
  return std::ranges::all_of(ids, [](const ObjectId& id) { return id.value == 0U; });
}

bool Same(const Buffers& x, const Buffers& y) {
  return std::ranges::equal(x.first, y.first) && std::ranges::equal(x.second, y.second) &&
         std::ranges::equal(x.ids, y.ids,
                            [](ObjectId a, ObjectId b) { return a.value == b.value; });
}

template <Command C>
void CheckCommand(const Choice& c, ByteSpan body) {
  Buffers b{};
  static_assert(Codec<C>::kImplemented, "the stub answers NotImplemented to everything");
  ReplyOf<C> reply{};
  const auto args = MakeArgs<ArgsOf<C>>(b, c);
  const Result<void> r = Codec<C>::Decode(args, body, reply);
  Require(std::strcmp(ToString(r.error), "Unknown") != 0);
  const std::size_t ids = c.first % 17U;
  Require(IsZero(ByteSpan{b.first}.subspan(c.first)));
  Require(IsZero(ByteSpan{b.second}.subspan(c.second)));
  Require(IsZero(std::span<const ObjectId>{b.ids}.subspan(ids)));
  if (r.ok()) {
    CheckLengths(reply, b, c);
  } else {
    Require(IsZero(ByteSpan{b.first}) && IsZero(ByteSpan{b.second}) &&
            IsZero(std::span<const ObjectId>{b.ids}));
  }

  Buffers again{};
  ReplyOf<C> second{};
  const auto args2 = MakeArgs<ArgsOf<C>>(again, c);
  Require(Codec<C>::Decode(args2, body, second).error == r.error);
  Require(Same(b, again));

  // The form without arguments: refused where the output would be lost, else the same answer.
  ReplyOf<C> plain{};
  const Error bare = Codec<C>::Decode(body, plain).error;
  Require(bare == (Codec<C>::kWritesCallerBuffers ? Error::InvalidArgument : r.error));
}

using Check = void (*)(const Choice&, ByteSpan);

template <std::size_t... I>
constexpr std::array<Check, sizeof...(I)> Table(std::index_sequence<I...> /*unused*/) {
  return {&CheckCommand<static_cast<Command>(static_cast<uint8_t>(I))>...};
}

constexpr auto kChecks = Table(std::make_index_sequence<kCommandCount>{});

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
  if (size < kHeader) {
    return 0;
  }
  const Choice choice{.first = data[1], .second = data[2], .mode = data[3]};
  kChecks[data[0] % kCommandCount](choice, ByteSpan{data, size}.subspan(kHeader));
  return 0;
}
