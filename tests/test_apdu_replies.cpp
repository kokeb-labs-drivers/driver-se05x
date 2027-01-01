/**
 * @file test_apdu_replies.cpp
 * @brief Every reply decoder against damaged replies: cut at every byte, one byte too long, another
 * tag, and a caller buffer that is too small.
 * @copyright Copyright (c) 2026 Kokeb Labs. SPDX-License-Identifier: MIT
 */
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <initializer_list>
#include <type_traits>
#include <utility>

#include "test_apdu_util.hpp"

namespace {

using se05x::ByteSpan;
using se05x::Command;
using se05x::Error;
using se05x::MutableByteSpan;
using se05x::ObjectId;

struct Buffers {
  std::array<uint8_t, 300> data{};
  std::array<uint8_t, 300> tag{};
};

Buffers& Buf() {
  static Buffers buffers{};
  return buffers;
}

MutableByteSpan Data(std::size_t n) {
  return MutableByteSpan{Buf().data}.first(n);
}

MutableByteSpan Tag(std::size_t n) {
  return MutableByteSpan{Buf().tag}.first(n);
}

bool BuffersZero() {
  const auto zero = [](uint8_t v) { return v == 0U; };
  return std::ranges::all_of(Buf().data, zero) && std::ranges::all_of(Buf().tag, zero);
}

template <Command C>
Error DecodeBytes(const se05x::ArgsOf<C>& args, ByteSpan body) {
  Buf() = Buffers{};
  se05x::ReplyOf<C> reply{};
  return se05x::Codec<C>::Decode(args, body, reply).error;
}

/// `hex` decodes; cut at any byte, with a byte more or with another first tag it does not, and then
/// nothing of it is in the caller's buffers.
template <Command C>
void Strict(const se05x::ArgsOf<C>& args, const char* hex, std::size_t shortest = 0U,
            bool tagged = true) {
  tu::Bytes body = tu::Hex(hex);
  CHECK(body.ok);
  CHECK_EQ(DecodeBytes<C>(args, body.View()), Error::Ok);
  const auto refused = [&](ByteSpan bytes, std::size_t at) {
    const Error error = DecodeBytes<C>(args, bytes);
    const bool clean = BuffersZero();
    if ((error == Error::Ok) || !clean) {
      static_cast<void>(std::printf("    %s, %zu bytes\n", se05x::ToString(C), at));
    }
    CHECK(error != Error::Ok);
    CHECK(clean);
  };
  for (std::size_t n = shortest; n < body.n; ++n) {
    refused(body.View().first(n), n);
  }
  refused(ByteSpan{body.b.data(), body.n + 1U}, body.n + 1U);
  if (tagged) {
    body.b[0] = static_cast<uint8_t>(static_cast<uint32_t>(body.b[0]) ^ 0x3FU);
    refused(body.View(), body.n);
  }
}

/// Each element of `hex` named in `fixed` is refused, in an otherwise well-formed reply, when it is
/// one byte shorter or longer.
template <Command C>
void FixedLengths(const se05x::ArgsOf<C>& args, const char* hex,
                  std::initializer_list<uint8_t> fixed) {
  const tu::Bytes body = tu::Hex(hex);
  CHECK_EQ(DecodeBytes<C>(args, body.View()), Error::Ok);
  std::size_t found = 0U;
  for (std::size_t at = 0U; at < body.n; at += 2U + body.b[at + 1U]) { // one-byte lengths
    if (std::ranges::find(fixed, body.b[at]) == fixed.end()) {
      continue;
    }
    ++found;
    const std::size_t length = body.b[at + 1U];
    for (const std::size_t other : {length - 1U, length + 1U}) {
      std::array<uint8_t, 300> changed{};
      const auto head = body.View().first(at + 2U + std::min(length, other));
      const auto tail = body.View().subspan(at + 2U + length);
      static_cast<void>(std::ranges::copy(head, changed.begin()));
      changed[at + 1U] = static_cast<uint8_t>(other);
      static_cast<void>(
          std::ranges::copy(tail, changed.begin() + static_cast<std::ptrdiff_t>(at + 2U + other)));
      CHECK_EQ(DecodeBytes<C>(args, ByteSpan{changed}.first(at + 2U + other + tail.size())),
               Error::FrameError);
      CHECK(BuffersZero());
    }
  }
  CHECK_EQ(found, fixed.size());
}

} // namespace

// Verifies: REQ-SE05X-008
TEST_CASE("An AEAD answer with too much output leaves no tag and no length behind") {
  se05x::AeadFinalArgs f{};
  f.out = Data(1U);
  f.tag_out = Tag(16U);
  const char* answer = "41 02 AA BB 42 10 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F";
  Buf() = Buffers{};
  se05x::LengthReply n{};
  CHECK_EQ(tu::Decode<Command::AeadFinal>(f, answer, n), Error::BufferTooSmall);
  CHECK(BuffersZero());
  CHECK_EQ(n.length, 0U);
  f.out = Data(2U);
  f.tag_out = Tag(15U);
  CHECK_EQ(tu::Decode<Command::AeadFinal>(f, answer, n), Error::BufferTooSmall);
  CHECK(BuffersZero());
  f.tag_out = Tag(16U);
  CHECK_EQ(tu::Decode<Command::AeadFinal>(f, answer, n), Error::Ok);
}

// Verifies: REQ-SE05X-008
TEST_CASE("An attested answer with a buffer too small leaves no unverified data behind") {
  const char* v2 =
      "41 02 CA FE | 42 12 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 | 43 03 A1 A2 A3 "
      "| 44 02 00 20 | 4F 0C 00 00 00 01 00 00 00 00 00 00 00 09 | 52 08 30 06 02 01 01 02 01 01";
  const char* v1 = "41 02 CA FE | 42 03 A1 A2 A3 | 43 0C 00 00 00 01 00 00 00 00 00 00 00 09 |"
                   " 44 10 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F |"
                   " 45 12 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 |"
                   " 46 08 30 06 02 01 01 02 01 01";
  for (const char* answer : {v2, v1}) {
    se05x::ReadObjectAttestedArgs a{};
    a.data_out = Data(2U);
    a.signature_out = Tag(7U);
    Buf() = Buffers{};
    se05x::AttestedRead r{};
    CHECK_EQ(tu::Decode<Command::ReadObjectAttested>(a, answer, r), Error::BufferTooSmall);
    CHECK(BuffersZero());
    CHECK_EQ(r.data_length, 0U);
    a.data_out = Data(1U);
    a.signature_out = Tag(8U);
    CHECK_EQ(tu::Decode<Command::ReadObjectAttested>(a, answer, r), Error::BufferTooSmall);
    CHECK(BuffersZero());
    a.data_out = Data(2U);
    Strict<Command::ReadObjectAttested>(a, answer);
  }
}

// Verifies: REQ-SE05X-008
TEST_CASE("An attribute block with the longest policy is taken, one byte more is refused") {
  const std::array<uint8_t, se05x::kMaxAttributeBytes + 1U> block{};
  const se05x::apdu::detail::AttestedSinks none{};
  se05x::AttestedRead r{};
  const ByteSpan over{block};
  CHECK(se05x::apdu::detail::CopyAttested({}, over.first(over.size() - 1U), {}, none, r).ok());
  CHECK_EQ(r.attributes.length, se05x::kMaxAttributeBytes);
  CHECK_EQ(se05x::apdu::detail::CopyAttested({}, over, {}, none, r).error, Error::BufferTooSmall);
}

// Verifies: REQ-SE05X-008
TEST_CASE("One field of the wrong length is enough to refuse a reply") {
  se05x::ReadObjectAttestedArgs a{};
  a.data_out = Data(2U);
  a.signature_out = Tag(8U);
  // Chip id, object size and timestamp; then timestamp, freshness and chip id of applet 3.x.
  FixedLengths<Command::ReadObjectAttested>(
      a,
      "41 02 CA FE | 42 12 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 | 43 03 A1 A2 A3 "
      "| 44 02 00 20 | 4F 0C 00 00 00 01 00 00 00 00 00 00 00 09 | 52 08 30 06 02 01 01 02 01 01",
      {0x42U, 0x44U, 0x4FU});
  FixedLengths<Command::ReadObjectAttested>(
      a,
      "41 02 CA FE | 42 03 A1 A2 A3 | 43 0C 00 00 00 01 00 00 00 00 00 00 00 09 | 44 10 00 01 02 "
      "03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F | 45 12 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E "
      "0F 10 11 12 | 46 08 30 06 02 01 01 02 01 01",
      {0x43U, 0x44U, 0x45U});
  FixedLengths<Command::EcKeySessionInternalAuthenticate>(
      {},
      "85 10 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 86 10 00 01 02 03 04 05 06 07 08 09 "
      "0A 0B 0C 0D 0E 0F",
      {0x85U, 0x86U});
  FixedLengths<Command::ReadType>({}, "41 01 01 42 01 01", {0x41U, 0x42U});
  std::array<ObjectId, 2> ids{};
  se05x::ReadIdListArgs l{};
  l.out = ids;
  FixedLengths<Command::ReadIdList>(l, "41 01 01 42 04 00 00 01 00", {0x41U, 0x42U});
  FixedLengths<Command::CreateSession>({}, "41 08 01 02 03 04 05 06 07 08", {0x41U});
  FixedLengths<Command::TlsGenerateRandom>({Data(32U)},
                                           "41 20 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F "
                                           "10 11 12 13 14 15 16 17 18 19 1A 1B 1C 1D 1E 1F",
                                           {0x41U});
}

// Verifies: REQ-SE05X-008
TEST_CASE("Damaged replies: signatures, secrets and crypto results") {
  se05x::SignArgs s{};
  s.signature = Data(72U);
  Strict<Command::EcdsaSign>(s, "41 08 30 06 02 01 01 02 01 01");
  s.signature = Data(64U);
  const char* k64 = "41 40 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 00 01 02 03 04 05 06 07 "
                    "08 09 0A 0B 0C 0D 0E 0F 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 00 01 "
                    "02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F";
  Strict<Command::EddsaSign>(s, k64);
  s.signature = Data(63U);
  CHECK_EQ(DecodeBytes<Command::EddsaSign>(s, tu::Hex(k64).View()), Error::BufferTooSmall);
  CHECK(BuffersZero());

  se05x::EcdhArgs h{};
  h.secret = Data(8U);
  Strict<Command::EcdhGenerateSharedSecret>(h, "41 04 01 02 03 04");
  se05x::StreamArgs st{};
  st.out = Data(8U);
  Strict<Command::CipherUpdate>(st, "41 04 01 02 03 04", 1U);
  CHECK_EQ(DecodeBytes<Command::CipherUpdate>(st, ByteSpan{}), Error::Ok);
  se05x::AeadInitArgs ai{};
  ai.iv_out = Data(12U);
  Strict<Command::AeadInit>(ai, "43 0C 00 01 02 03 04 05 06 07 08 09 0A 0B");
  const tu::Bytes own_iv = tu::Hex("00 01 02 03 04 05 06 07 08 09 0A 0B");
  ai.iv = own_iv.View(); // the caller's IV: the chip returns none
  CHECK_EQ(DecodeBytes<Command::AeadInit>(ai, ByteSpan{}), Error::Ok);
  CHECK(DecodeBytes<Command::AeadInit>(ai, own_iv.View()) != Error::Ok);
  se05x::AeadFinalArgs af{};
  af.out = Data(4U);
  af.tag_out = Tag(16U);
  Strict<Command::AeadFinal>(af,
                             "41 02 AA BB 42 10 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F");
  se05x::MacOneShotArgs m{};
  m.tag_out = Tag(16U);
  Strict<Command::MacOneShot>(m, "41 04 01 02 03 04");
  m.generate = false;
  Strict<Command::MacOneShot>(m, "41 01 01");
  CHECK_EQ(DecodeBytes<Command::MacOneShot>(m, tu::Hex("41 01 02").View()), Error::AuthFailed);

  se05x::DigestOneShotArgs d{};
  d.out = Data(64U);
  const char* k20 = "41 14 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13";
  const char* k32 = "41 20 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 10 11 12 13 14 15 16 17 "
                    "18 19 1A 1B 1C 1D 1E 1F";
  d.mode = se05x::DigestMode::Sha1;
  Strict<Command::DigestOneShot>(d, k20);
  d.mode = se05x::DigestMode::Sha256;
  Strict<Command::DigestOneShot>(d, k32);
  CHECK_EQ(DecodeBytes<Command::DigestOneShot>(d, tu::Hex(k20).View()), Error::FrameError);
  se05x::HkdfArgs hk{};
  hk.derived_length = 32U;
  hk.out = Data(32U);
  Strict<Command::Hkdf>(hk, k32);
  se05x::Pbkdf2Args pb{};
  pb.derived_length = 32U;
  pb.out = Data(32U);
  Strict<Command::Pbkdf2>(pb, k32);
  Strict<Command::TlsGenerateRandom>({Data(32U)}, k32);
  se05x::TlsPrfArgs pr{};
  pr.length = 32U;
  pr.out = Data(32U);
  Strict<Command::TlsPerformPrf>(pr, k32);
  Strict<Command::GetRandom>({Data(20U)}, k20);
  se05x::DfArgs df{};
  df.out = Data(32U);
  Strict<Command::DfAuthenticateFirstPart1>(df, k32);
  Strict<Command::DfChangeKeyPart2>(df, "41 01 01");
  CHECK_EQ(DecodeBytes<Command::DfChangeKeyPart2>(df, tu::Hex("41 01 02").View()),
           Error::AuthFailed);
}

// Verifies: REQ-SE05X-008
TEST_CASE("Damaged replies: identity, management and object information") {
  Strict<Command::SelectApplet>({}, "07 02 00 26 F2 01 0B", 0U, false); // no TLV
  Strict<Command::GetVersion>({}, "41 07 07 02 00 26 F2 01 0B");
  Strict<Command::GetCardIdentification>({}, "FE 11 DF 28 0E 01 0C 00 00 A1 B2 00 00 00 00 00 00 "
                                             "00 00");
  // The longer length forms of the same element.
  for (const char* longer : {"FE 12 DF 28 81 0E 01 0C 00 00 A1 B2 00 00 00 00 00 00 00 00",
                             "FE 13 DF 28 82 00 0E 01 0C 00 00 A1 B2 00 00 00 00 00 00 00 00"}) {
    CHECK_EQ(DecodeBytes<Command::GetCardIdentification>({}, tu::Hex(longer).View()), Error::Ok);
  }
  // A further element is accepted whole, and refused when it is cut inside the outer length.
  CHECK_EQ(
      DecodeBytes<Command::GetCardIdentification>(
          {}, tu::Hex("FE 14 DF 28 11 01 0C 00 00 A1 B2 00 00 00 00 00 00 00 00 02 01 AA").View()),
      Error::Ok);
  CHECK_EQ(
      DecodeBytes<Command::GetCardIdentification>(
          {}, tu::Hex("FE 14 DF 28 11 01 0C 00 00 A1 B2 00 00 00 00 00 00 00 00 02 02 AA").View()),
      Error::FrameError);
  CHECK_EQ(DecodeBytes<Command::GetCardIdentification>(
               {}, tu::Hex("FE 10 DF 28 0D 01 0B 00 00 A1 B2 00 00 00 00 00 00 00").View()),
           Error::FrameError);
  Strict<Command::GetCplc>({}, "9F 7F 2A 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 00 01 02 "
                               "03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 00 01 02 03 04 05 06 07 08 "
                               "09");
  Strict<Command::CreateSession>({}, "41 08 01 02 03 04 05 06 07 08");
  Strict<Command::GetFreeMemory>({}, "41 02 7F FF");
  Strict<Command::GetFreeMemory>({}, "41 04 00 00 7F FF");
  CHECK_EQ(DecodeBytes<Command::GetFreeMemory>({}, tu::Hex("41 03 00 7F FF").View()),
           Error::FrameError);
  Strict<Command::GetTimestamp>({}, "41 0C 00 00 00 01 00 00 00 00 00 00 00 09");
  CHECK_EQ(DecodeBytes<Command::GetTimestamp>({}, tu::Hex("41 01 00").View()), Error::FrameError);
  Strict<Command::ReadState>({}, "41 03 01 01 02");
  Strict<Command::EcKeySessionInternalAuthenticate>(
      {}, "85 10 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 86 10 00 01 02 03 04 05 06 07 08 "
          "09 0A 0B 0C 0D 0E 0F");

  Strict<Command::ReadType>({}, "41 01 01 42 01 01");
  CHECK_EQ(DecodeBytes<Command::ReadType>({}, tu::Hex("41 01 01 42 01 02").View()), Error::Ok);
  CHECK_EQ(DecodeBytes<Command::ReadType>({}, tu::Hex("41 01 01 42 01 03").View()),
           Error::FrameError);
  CHECK_EQ(DecodeBytes<Command::ReadType>({}, tu::Hex("41 01 FF 42 01 01").View()),
           Error::FrameError);
  Strict<Command::ReadSize>({}, "41 02 01 00");
  CHECK_EQ(DecodeBytes<Command::ReadSize>({}, tu::Hex("41 00").View()), Error::FrameError);
  CHECK_EQ(DecodeBytes<Command::ReadSize>({}, tu::Hex("41 05 00 00 00 01 00").View()),
           Error::FrameError);
  Strict<Command::GetEcCurveId>({}, "41 01 03");
  CHECK_EQ(DecodeBytes<Command::GetEcCurveId>({}, tu::Hex("41 01 FF").View()), Error::FrameError);
  Strict<Command::ReadCryptoObjectList>({}, "41 04 00 01 01 00");
  CHECK_EQ(DecodeBytes<Command::ReadCryptoObjectList>({}, tu::Hex("41 03 00 01 01").View()),
           Error::FrameError);
  Strict<Command::CheckObjectExists>({}, "41 01 01");
  CHECK_EQ(DecodeBytes<Command::CheckObjectExists>({}, tu::Hex("41 01 03").View()),
           Error::FrameError);

  std::array<ObjectId, 2> ids{};
  se05x::ReadIdListArgs l{};
  l.out = ids;
  Strict<Command::ReadIdList>(l, "41 01 02 42 04 00 00 01 00");
  for (const char* bad : {"41 01 01 42 03 00 00 01", "41 01 03 42 04 00 00 01 00"}) {
    CHECK_EQ(DecodeBytes<Command::ReadIdList>(l, tu::Hex(bad).View()), Error::FrameError);
  }
  ids = {};
  CHECK_EQ(DecodeBytes<Command::ReadIdList>(
               l, tu::Hex("41 01 01 42 0C 00 00 01 00 00 00 02 00 00 00 03 00").View()),
           Error::BufferTooSmall);
  CHECK_EQ(ids[0].value, 0U);

  Strict<Command::ReadObjectAttributes>({}, "43 1C 00 00 01 00 29 01 00 10 00 00 00 00 00 00 08 7F "
                                            "FF 00 01 10 02 00 00 02 00 00 00 05");
}

namespace {

/// A codec decodes an empty answer as success when the command has no answer data, and never takes
/// a byte that is no TLV. Both forms of `Decode` are asked: with and without the arguments.
template <std::size_t I>
void EmptyAndJunk() {
  constexpr auto kCommand = static_cast<Command>(static_cast<uint8_t>(I));
  using Codec = se05x::Codec<kCommand>;
  using Reply = se05x::ReplyOf<kCommand>;
  const std::array<uint8_t, 1> junk{0xFFU};
  const se05x::ArgsOf<kCommand> args{};
  Reply with{};
  Reply without{};
  const bool taken =
      Codec::Decode(args, ByteSpan{junk}, with).ok() || Codec::Decode(ByteSpan{junk}, without).ok();
  if (taken) {
    static_cast<void>(std::printf("    %s takes junk\n", se05x::ToString(kCommand)));
  }
  CHECK(!taken);
  // Two of these commands do answer data, which only `Decode` sees: an IV and a memory report.
  constexpr bool kAnswers =
      (kCommand == Command::AeadInit) || (kCommand == Command::CmInvokeGarbageCollection);
  if constexpr (std::is_same_v<Reply, se05x::Empty> && !kAnswers) {
    CHECK(Codec::Decode(args, ByteSpan{}, with).ok());
    CHECK(Codec::Decode(ByteSpan{}, without).ok());
  }
}

template <std::size_t... I>
void EveryCommand(std::index_sequence<I...> /*unused*/) {
  (EmptyAndJunk<I>(), ...);
}

} // namespace

// Verifies: REQ-SE05X-008
TEST_CASE("Every command: an empty answer where none is due, and junk in neither form") {
  EveryCommand(std::make_index_sequence<se05x::kCommandCount>{});
}
