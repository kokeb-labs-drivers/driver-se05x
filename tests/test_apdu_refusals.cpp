/**
 * @file test_apdu_refusals.cpp
 * @brief Every argument check of the codecs: a call with good arguments encodes, and the same call
 * with one argument changed is refused before a byte is sent.
 * @copyright Copyright (c) 2026 Kokeb Labs. SPDX-License-Identifier: MIT
 *
 * @details
 * One change at a time, so each test shows that the changed argument alone decides the refusal
 * (the independence MC/DC asks for). `tu::EncodeError` also checks that a refused command leaves
 * the command buffer zero.
 */
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>

#include "se05x_policy.hpp"
#include "test_apdu_util.hpp"

namespace {

using se05x::ByteSpan;
using se05x::Command;
using se05x::Error;
using se05x::MutableByteSpan;
using se05x::ObjectClass;
using se05x::ObjectId;
using se05x::Rule;

constexpr ObjectId kKey{0x00000100U};
constexpr ObjectId kTarget{0x00000200U};
constexpr ObjectId kReserved{0xF0000001U}; // the NXP area: never written
constexpr std::array<uint8_t, 1100> kZeros{};
constexpr ByteSpan kNone{};
constexpr MutableByteSpan kNoBuffer{};

ByteSpan In(std::size_t n) {
  return ByteSpan{kZeros}.first(n);
}

MutableByteSpan Out(std::size_t n) {
  static std::array<uint8_t, 1100> buffer{};
  return MutableByteSpan{buffer}.first(n);
}

template <typename E>
E Bad() {
  return tu::NotAnEnumerator<E>(0xFEU);
}

/// A policy with one rule; the codecs only ask that there is one.
const se05x::Policy& SomePolicy() {
  static const se05x::Result<se05x::Policy> kPolicy =
      se05x::PolicyBuilder<se05x::AppletGeneration::V7, ObjectClass::EcKeyPair>{}
          .For(se05x::AuthObject{ObjectId{0x7FFF0001U}})
          .Allow<Rule::Sign>()
          .RequireSecureMessaging()
          .Forbid<Rule::Write>()
          .Forbid<Rule::Delete>()
          .Forbid<Rule::Gen>()
          .Build();
  return kPolicy.value;
}

const se05x::Policy& EmptyPolicy() {
  static const se05x::Policy kEmpty{};
  return kEmpty;
}

/// `good` encodes; each edit of it alone gives `want`.
template <Command C, typename... Edits>
void RefusedWith(Error want, const se05x::ArgsOf<C>& good, Edits... edits) {
  CHECK_EQ(tu::EncodeError<C>(good), Error::Ok);
  int index = 0;
  const auto one = [&](auto edit) {
    se05x::ArgsOf<C> args = good;
    edit(args);
    const Error got = tu::EncodeError<C>(args);
    if (got != want) {
      static_cast<void>(std::printf("    %s, edit %d\n", se05x::ToString(C), index));
    }
    CHECK_EQ(got, want);
    ++index;
  };
  (one(edits), ...);
}

template <Command C, typename... Edits>
void Refused(const se05x::ArgsOf<C>& good, Edits... edits) {
  RefusedWith<C>(Error::InvalidArgument, good, edits...);
}

/// `good` and each edit of it encode: the values at the limits.
template <Command C, typename... Edits>
void Accepted(const se05x::ArgsOf<C>& good, Edits... edits) {
  RefusedWith<C>(Error::Ok, good, edits...);
}

constexpr std::array<uint8_t, 8> kShortestDer{0x30U, 0x06U, 0x02U, 0x01U,
                                              0x01U, 0x02U, 0x01U, 0x01U};

std::array<uint8_t, 65> Point() {
  std::array<uint8_t, 65> p{};
  p[0] = 0x04U;
  return p;
}

/// Whether the command is sent in the extended form, with a two-byte Le.
template <Command C>
bool Extended(const se05x::ArgsOf<C>& args) {
  tu::CommandBuffer buffer{};
  const auto length = se05x::Codec<C>::Encode(args, MutableByteSpan{buffer});
  CHECK(length.ok());
  return buffer[4] == 0U;
}

} // namespace

TEST_CASE("Refused arguments: ECDSA, EdDSA and ECDAA") {
  se05x::SignArgs s{};
  s.key = kKey;
  s.input = In(32U);
  s.signature = Out(72U);
  Refused<Command::EcdsaSign>(
      s, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.input = In(31U); },
      [](auto& a) { a.signature = kNoBuffer; }, [](auto& a) { a.algo = Bad<se05x::EcSignAlgo>(); },
      [](auto& a) {
        a.algo = se05x::EcSignAlgo::Ed25519Pure;
        a.input = kNone; // the length rule of this algorithm holds: the algorithm alone refuses
      });
  RefusedWith<Command::EcdsaSign>(Error::Unsupported, s,
                                  [](auto& a) { a.algo = se05x::EcSignAlgo::Plain; });
  Accepted<Command::EcdsaSign>(
      s,
      [](auto& a) {
        a.algo = se05x::EcSignAlgo::Sha1;
        a.input = In(20U);
      },
      [](auto& a) {
        a.algo = se05x::EcSignAlgo::Sha224;
        a.input = In(28U);
      },
      [](auto& a) {
        a.algo = se05x::EcSignAlgo::Sha384;
        a.input = In(48U);
      },
      [](auto& a) {
        a.algo = se05x::EcSignAlgo::Sha512;
        a.input = In(64U);
      });

  se05x::VerifyArgs v{};
  v.key = kKey;
  v.input = In(32U);
  v.signature = ByteSpan{kShortestDer};
  Refused<Command::EcdsaVerify>(
      v, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.input = In(33U); },
      [](auto& a) { a.algo = Bad<se05x::EcSignAlgo>(); },
      [](auto& a) {
        a.algo = se05x::EcSignAlgo::Ed25519Pure;
        a.input = kNone;
      },
      [](auto& a) { a.signature = a.signature.first(7U); },
      [](auto& a) { a.signature = In(8U); }, // not a SEQUENCE
      [](auto& a) { a.signature = In(200U); });
  RefusedWith<Command::EcdsaVerify>(Error::Unsupported, v,
                                    [](auto& a) { a.algo = se05x::EcSignAlgo::Plain; });

  se05x::SignArgs e{};
  e.key = kKey;
  e.algo = se05x::EcSignAlgo::Ed25519Pure;
  e.input = In(10U);
  e.signature = Out(64U);
  Refused<Command::EddsaSign>(
      e, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.algo = se05x::EcSignAlgo::Sha256; },
      [](auto& a) { a.input = kNone; }, [](auto& a) { a.input = In(1000U); },
      [](auto& a) { a.signature = Out(63U); });

  se05x::VerifyArgs ev{};
  ev.key = kKey;
  ev.algo = se05x::EcSignAlgo::Ed25519Pure;
  ev.input = In(10U);
  ev.signature = In(64U);
  Refused<Command::EddsaVerify>(
      ev, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.algo = se05x::EcSignAlgo::Sha256; },
      [](auto& a) { a.input = kNone; }, [](auto& a) { a.input = In(1000U); },
      [](auto& a) { a.signature = In(63U); });

  se05x::EcdaaSignArgs d{};
  d.key = kKey;
  d.random = In(32U);
  d.digest = In(32U);
  d.signature = Out(72U);
  Refused<Command::EcdaaSign>(
      d, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.random = In(31U); },
      [](auto& a) { a.digest = In(31U); }, [](auto& a) { a.signature = kNoBuffer; });
}

TEST_CASE("Refused arguments: ECDH and point multiplication") {
  const std::array<uint8_t, 65> point = Point();
  se05x::EcdhArgs h{};
  h.key = kKey;
  h.peer_public = ByteSpan{point};
  h.secret = Out(32U);
  Refused<Command::EcdhGenerateSharedSecret>(
      h, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.peer_public = kNone; },
      [](auto& a) { a.peer_public = In(65U); }, // not an uncompressed point
      [](auto& a) { a.algo = Bad<se05x::EcdhAlgo>(); }, [](auto& a) { a.secret = kNoBuffer; });
  Accepted<Command::EcdhGenerateSharedSecret>(
      h, [](auto& a) { a.peer_public = In(32U); },
      [](auto& a) { a.algo = se05x::EcdhAlgo::SvdpDh; });

  se05x::EcdhIntoObjectArgs o{};
  o.key = kKey;
  o.target = kTarget;
  o.peer_public = ByteSpan{point};
  Refused<Command::EcdhIntoObject>(
      o, [](auto& a) { a.target = ObjectId{}; }, [](auto& a) { a.policy = &SomePolicy(); },
      [](auto& a) { a.key = ObjectId{}; });

  se05x::EcPointMultiplyArgs m{};
  m.key = kKey;
  m.point = ByteSpan{point};
  m.out = Out(65U);
  Refused<Command::EcPointMultiply>(
      m, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.out = kNoBuffer; },
      [](auto& a) { a.point = kNone; }, [](auto& a) { a.point = In(32U); });

  se05x::EcPointMultiplyObjArgs mo{};
  mo.key = kKey;
  mo.point = kTarget;
  mo.out = Out(65U);
  Refused<Command::EcPointMultiplyInputObj>(
      mo, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.point = ObjectId{}; },
      [](auto& a) { a.out = kNoBuffer; });
}

TEST_CASE("Refused arguments: RSA") {
  se05x::RsaSignArgs s{};
  s.key = kKey;
  s.input = In(32U);
  s.signature = Out(512U);
  Refused<Command::RsaSign>(
      s, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.input = In(31U); },
      [](auto& a) { a.signature = kNoBuffer; },
      [](auto& a) { a.algo = Bad<se05x::RsaSignAlgo>(); });
  Accepted<Command::RsaSign>(
      s,
      [](auto& a) {
        a.algo = se05x::RsaSignAlgo::Sha1Pkcs1;
        a.input = In(20U);
      },
      [](auto& a) {
        a.algo = se05x::RsaSignAlgo::Sha224Pkcs1;
        a.input = In(28U);
      },
      [](auto& a) {
        a.algo = se05x::RsaSignAlgo::Sha384Pss;
        a.input = In(48U);
      },
      [](auto& a) {
        a.algo = se05x::RsaSignAlgo::Sha512Pkcs1;
        a.input = In(64U);
      });

  se05x::RsaVerifyArgs v{};
  v.key = kKey;
  v.input = In(32U);
  v.signature = In(512U);
  Refused<Command::RsaVerify>(
      v, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.input = In(31U); },
      [](auto& a) { a.signature = kNone; }, [](auto& a) { a.signature = In(513U); },
      [](auto& a) { a.algo = Bad<se05x::RsaSignAlgo>(); });

  se05x::RsaCryptArgs c{};
  c.key = kKey;
  c.input = In(512U);
  c.out = Out(512U);
  const auto refuse_crypt = [&]<Command C>() {
    Refused<C>(
        c, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.input = kNone; },
        [](auto& a) { a.input = In(513U); }, [](auto& a) { a.out = kNoBuffer; },
        [](auto& a) { a.algo = Bad<se05x::RsaCryptAlgo>(); });
  };
  refuse_crypt.template operator()<Command::RsaEncrypt>();
  refuse_crypt.template operator()<Command::RsaDecrypt>();
}

TEST_CASE("Refused arguments: ciphers, digests and MAC") {
  se05x::CipherInitArgs i{};
  i.key = kKey;
  Refused<Command::CipherInit>(
      i, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.iv = In(12U); });
  Accepted<Command::CipherInit>(i, [](auto& a) { a.iv = In(8U); }, [](auto& a) { a.iv = In(16U); });

  se05x::StreamArgs st{};
  st.input = In(16U);
  st.out = Out(32U);
  Refused<Command::CipherUpdate>(st, [](auto& a) { a.input = kNone; });
  Refused<Command::AeadUpdate>(st, [](auto& a) { a.input = kNone; });
  Accepted<Command::CipherFinal>(st, [](auto& a) { a.input = kNone; });

  se05x::CipherOneShotArgs o{};
  o.key = kKey;
  o.iv = In(16U);
  o.input = In(16U);
  o.out = Out(16U);
  Refused<Command::CipherOneShot>(
      o, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.iv = In(8U); },
      [](auto& a) { a.input = kNone; }, [](auto& a) { a.out = kNoBuffer; },
      [](auto& a) { a.mode = Bad<se05x::CipherMode>(); });

  se05x::DigestFinalArgs f{};
  f.out = Out(32U);
  Refused<Command::DigestFinal>(f, [](auto& a) { a.out = kNoBuffer; });
  se05x::InputArgs u{};
  u.input = In(1U);
  Refused<Command::DigestUpdate>(u, [](auto& a) { a.input = kNone; });
  Refused<Command::MacUpdate>(u, [](auto& a) { a.input = kNone; });

  se05x::DigestOneShotArgs d{};
  d.input = In(3U);
  d.out = Out(64U);
  Refused<Command::DigestOneShot>(
      d, [](auto& a) { a.input = kNone; }, [](auto& a) { a.out = Out(31U); },
      [](auto& a) { a.mode = Bad<se05x::DigestMode>(); });
  Accepted<Command::DigestOneShot>(
      d, [](auto& a) { a.mode = se05x::DigestMode::Sha1; },
      [](auto& a) { a.mode = se05x::DigestMode::Sha224; },
      [](auto& a) { a.mode = se05x::DigestMode::Sha384; },
      [](auto& a) { a.mode = se05x::DigestMode::Sha512; });

  se05x::MacInitArgs mi{};
  mi.key = kKey;
  Refused<Command::MacInit>(mi, [](auto& a) { a.key = ObjectId{}; });
  se05x::MacFinalArgs mf{};
  mf.tag_out = Out(32U);
  Refused<Command::MacFinal>(
      mf, [](auto& a) { a.tag_out = kNoBuffer; }, [](auto& a) { a.tag_in = In(32U); });

  se05x::MacOneShotArgs g{};
  g.key = kKey;
  g.input = In(4U);
  g.tag_out = Out(64U);
  Refused<Command::MacOneShot>(
      g, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.input = kNone; },
      [](auto& a) { a.tag_out = kNoBuffer; }, [](auto& a) { a.tag_in = In(32U); },
      [](auto& a) { a.algo = Bad<se05x::MacAlgo>(); });
  RefusedWith<Command::MacOneShot>(Error::Unsupported, g,
                                   [](auto& a) { a.algo = se05x::MacAlgo::DesCmac8; });
  se05x::MacOneShotArgs check = g;
  check.generate = false;
  check.tag_out = kNoBuffer;
  check.tag_in = In(32U);
  Refused<Command::MacOneShot>(
      check, [](auto& a) { a.tag_in = kNone; }, [](auto& a) { a.tag_out = Out(32U); });
}

TEST_CASE("Refused arguments: authenticated encryption") {
  se05x::AeadInitArgs i{};
  i.key = kKey;
  i.iv = In(12U);
  Refused<Command::AeadInit>(
      i, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.iv = In(11U); },
      [](auto& a) { a.iv = In(61U); }, [](auto& a) { a.iv_out = Out(12U); },
      [](auto& a) { a.mode = Bad<se05x::AeadMode>(); },
      [](auto& a) {
        a.iv = kNone; // the chip makes the IV only when it encrypts
        a.iv_out = Out(12U);
        a.encrypt = false;
      });
  i.mode = se05x::AeadMode::AesCcm;
  Refused<Command::AeadInit>(
      i, [](auto& a) { a.iv = In(6U); }, [](auto& a) { a.iv = In(14U); },
      [](auto& a) { a.tag_length = 3U; }, [](auto& a) { a.tag_length = 17U; },
      [](auto& a) { a.tag_length = 15U; });
  Accepted<Command::AeadInit>(
      i, [](auto& a) { a.iv = In(7U); }, [](auto& a) { a.iv = In(13U); },
      [](auto& a) { a.tag_length = 4U; });

  se05x::AeadAadArgs d{};
  d.aad = In(1U);
  Refused<Command::AeadUpdateAad>(d, [](auto& a) { a.aad = kNone; });

  se05x::AeadFinalArgs f{};
  f.out = Out(16U);
  f.tag_out = Out(16U);
  Refused<Command::AeadFinal>(f, [](auto& a) { a.tag_out = Out(15U); });
  f.tag_out = kNoBuffer;
  f.tag_in = In(16U);
  Refused<Command::AeadFinal>(
      f, [](auto& a) { a.tag_in = In(3U); }, [](auto& a) { a.tag_in = In(17U); },
      [](auto& a) { a.tag_out = Out(16U); });

  se05x::AeadOneShotArgs o{};
  o.key = kKey;
  o.iv = In(12U);
  o.input = In(16U);
  o.out = Out(16U);
  o.tag_out = Out(16U);
  Refused<Command::AeadOneShot>(
      o, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.iv = In(11U); },
      [](auto& a) { a.input = kNone; }, [](auto& a) { a.out = Out(15U); },
      [](auto& a) { a.tag_out = kNoBuffer; }, [](auto& a) { a.tag_in = In(16U); },
      [](auto& a) { a.mode = Bad<se05x::AeadMode>(); });
  Accepted<Command::AeadOneShot>(o, [](auto& a) {
    a.input = kNone;
    a.aad = In(4U);
  });
}

TEST_CASE("Refused arguments: key derivation and TLS") {
  se05x::HkdfArgs h{};
  h.key = kKey;
  h.salt = In(8U);
  h.info = In(8U);
  h.derived_length = 32U;
  h.out = Out(32U);
  Refused<Command::Hkdf>(
      h, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.salt = In(65U); },
      [](auto& a) { a.info = In(300U); }, [](auto& a) { a.derived_length = 0U; },
      [](auto& a) {
        a.derived_length = 1000U;
        a.out = Out(1000U);
      },
      [](auto& a) { a.out = Out(31U); }, [](auto& a) { a.target = kTarget; },
      [](auto& a) { a.digest = se05x::DigestMode::Sha224; },
      [](auto& a) { a.digest = Bad<se05x::DigestMode>(); },
      [](auto& a) { a.mode = Bad<se05x::HkdfMode>(); },
      [](auto& a) { a.mode = se05x::HkdfMode::ExpandOnly; }); // with a salt
  Accepted<Command::Hkdf>(
      h, [](auto& a) { a.salt = kNone; }, [](auto& a) { a.info = kNone; },
      [](auto& a) {
        a.out = kNoBuffer;
        a.target = kTarget;
      },
      [](auto& a) {
        a.mode = se05x::HkdfMode::ExpandOnly;
        a.salt = kNone;
      });

  se05x::Pbkdf2Args p{};
  p.key = kKey;
  p.salt = In(8U);
  p.iterations = 100U;
  p.derived_length = 32U;
  p.out = Out(32U);
  Refused<Command::Pbkdf2>(
      p, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.salt = In(1000U); },
      [](auto& a) { a.iterations = 0U; }, [](auto& a) { a.iterations = 0xFFFFU; },
      [](auto& a) { a.derived_length = 0U; },
      [](auto& a) {
        a.derived_length = 1000U;
        a.out = Out(1000U);
      },
      [](auto& a) { a.out = Out(31U); }, [](auto& a) { a.digest = Bad<se05x::DigestMode>(); });
  Accepted<Command::Pbkdf2>(
      p, [](auto& a) { a.salt = kNone; }, [](auto& a) { a.digest = se05x::DigestMode::Sha1; },
      [](auto& a) { a.digest = se05x::DigestMode::Sha384; },
      [](auto& a) { a.digest = se05x::DigestMode::Sha512; });

  se05x::TlsRandomArgs r{};
  r.out = Out(32U);
  Refused<Command::TlsGenerateRandom>(r, [](auto& a) { a.out = Out(31U); });

  se05x::TlsPmsArgs m{};
  m.key = kKey;
  m.target = kTarget;
  Refused<Command::TlsCalculatePreMasterSecret>(
      m, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.target = ObjectId{}; },
      [](auto& a) { a.policy = &SomePolicy(); });

  se05x::TlsPrfArgs t{};
  t.key = kKey;
  t.label = In(13U);
  t.random = In(64U);
  t.length = 48U;
  t.out = Out(48U);
  Refused<Command::TlsPerformPrf>(
      t, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.label = kNone; },
      [](auto& a) { a.label = In(200U); }, [](auto& a) { a.length = 0U; },
      [](auto& a) {
        a.length = 1000U;
        a.out = Out(1000U);
      },
      [](auto& a) { a.out = Out(47U); }, [](auto& a) { a.digest = se05x::DigestMode::Sha224; },
      [](auto& a) { a.digest = Bad<se05x::DigestMode>(); }, [](auto& a) { a.random = In(33U); },
      [](auto& a) { a.random = In(32U); }); // one random needs a TLS 1.2 label
  const tu::Bytes master = tu::Hex("6D 61 73 74 65 72 20 73 65 63 72 65 74");
  const tu::Bytes expansion = tu::Hex("6B 65 79 20 65 78 70 61 6E 73 69 6F 6E");
  t.label = master.View();
  t.random = In(32U);
  Refused<Command::TlsPerformPrf>(
      t, [](auto& a) { a.role = Bad<se05x::TlsRole>(); },
      [](auto& a) { a.label = a.label.first(12U); });
  Accepted<Command::TlsPerformPrf>(
      t, [](auto& a) { a.role = se05x::TlsRole::Server; },
      [&](auto& a) { a.label = expansion.View(); },
      [&](auto& a) {
        a.label = expansion.View();
        a.role = se05x::TlsRole::Server;
      });
}

TEST_CASE("Refused arguments: keys written or generated") {
  const std::array<uint8_t, 65> point = Point();
  se05x::WriteEcKeyArgs w{};
  w.id = kKey;
  w.policy = &SomePolicy();
  w.public_key = ByteSpan{point};
  Refused<Command::WriteEcKey>(
      w, [](auto& a) { a.policy = nullptr; }, [](auto& a) { a.policy = &EmptyPolicy(); },
      [](auto& a) { a.lifetime = Bad<se05x::Lifetime>(); },
      [](auto& a) { a.curve = Bad<se05x::EcCurve>(); }, [](auto& a) { a.id = ObjectId{}; },
      [](auto& a) { a.id = kReserved; }, [](auto& a) { a.public_key = kNone; },
      [](auto& a) { a.public_key = In(65U); }, [](auto& a) { a.private_key = In(31U); },
      [](auto& a) { a.version = 0xFFFFFFFFU; });
  Accepted<Command::WriteEcKey>(
      w, [](auto& a) { a.private_key = In(32U); }, [](auto& a) { a.version = 1U; },
      [](auto& a) { a.lifetime = se05x::Lifetime::TransientDeselect; });

  se05x::GenerateEcKeyArgs g{};
  g.id = kKey;
  g.policy = &SomePolicy();
  Refused<Command::GenerateEcKey>(
      g, [](auto& a) { a.policy = nullptr; }, [](auto& a) { a.policy = &EmptyPolicy(); },
      [](auto& a) { a.lifetime = Bad<se05x::Lifetime>(); },
      [](auto& a) { a.curve = Bad<se05x::EcCurve>(); }, [](auto& a) { a.id = kReserved; });

  se05x::GenerateRsaKeyArgs r{};
  r.id = kKey;
  r.policy = &SomePolicy();
  Refused<Command::GenerateRsaKey>(
      r, [](auto& a) { a.policy = nullptr; }, [](auto& a) { a.key_bits = 2047U; },
      [](auto& a) { a.lifetime = Bad<se05x::Lifetime>(); }, [](auto& a) { a.id = ObjectId{}; });

  se05x::WriteRsaKeyArgs k{};
  k.id = kKey;
  k.policy = &SomePolicy();
  k.key_bits = 2048U;
  k.parts.public_exponent = In(3U);
  std::array<uint8_t, 256> modulus{};
  modulus[0] = 0x80U;
  k.parts.modulus = ByteSpan{modulus};
  Refused<Command::WriteRsaKey>(
      k, [](auto& a) { a.policy = nullptr; }, [](auto& a) { a.key_bits = 1024U; },
      [](auto& a) { a.key_bits = 2047U; },
      [](auto& a) { a.parts.modulus = a.parts.modulus.first(255U); },
      [](auto& a) { a.parts.public_exponent = kNone; },
      [](auto& a) { a.parts.prime_p = In(128U); }, // no valid combination of parts
      [](auto& a) { a.lifetime = Bad<se05x::Lifetime>(); }, [](auto& a) { a.id = kReserved; });
  CHECK_EQ(se05x::Codec<Command::WriteRsaKey>::Steps(k), 2U);
  se05x::WriteRsaKeyArgs none = k;
  none.key_bits = 2047U;
  CHECK_EQ(se05x::Codec<Command::WriteRsaKey>::Steps(none), 0U);
  tu::CommandBuffer buffer{};
  CHECK_EQ(se05x::Codec<Command::WriteRsaKey>::Step(k, 2U, MutableByteSpan{buffer}).error,
           Error::InvalidArgument); // past the last component

  // The five combinations of AN12543 Table 117, each with its P1 and P2; any other is refused.
  using se05x::apdu::detail::ClassifyRsa;
  se05x::RsaKeyParts crt{};
  crt.prime_p = ByteSpan{modulus}.first(128U);
  crt.prime_q = crt.prime_p;
  crt.exponent_dp = crt.prime_p;
  crt.exponent_dq = crt.prime_p;
  crt.coefficient_iq = crt.prime_p;
  const auto with = [&](se05x::RsaKeyParts parts, bool e, bool d, bool n) {
    parts.public_exponent = e ? ByteSpan{modulus}.first(1U) : kNone;
    parts.private_exponent = d ? ByteSpan{modulus} : kNone;
    parts.modulus = n ? ByteSpan{modulus} : kNone;
    return ClassifyRsa(parts, 2048U);
  };
  struct Form {
    bool primes, e, d, n;
    uint8_t type, p2;
  };
  using namespace se05x::apdu;
  for (const Form& f : {Form{true, true, false, true, kP1KeyPair, kP2Default},
                        Form{false, true, true, true, kP1KeyPair, kP2Raw},
                        Form{true, false, false, false, kP1Private, kP2Default},
                        Form{false, false, true, true, kP1Private, kP2Raw},
                        Form{false, true, false, true, kP1Public, kP2Default}}) {
    const auto c = with(f.primes ? crt : se05x::RsaKeyParts{}, f.e, f.d, f.n);
    CHECK(c.valid);
    CHECK_EQ(c.key_type, f.type);
    CHECK_EQ(c.p2, f.p2);
  }
  CHECK(!with(crt, true, true, true).valid);
  CHECK(!with(crt, false, true, false).valid);
  CHECK(!with(se05x::RsaKeyParts{}, true, false, false).valid);
  crt.prime_q = ByteSpan{modulus}.first(129U); // longer than half the modulus
  CHECK(!with(crt, true, false, true).valid);

  se05x::WriteSymmKeyArgs s{};
  s.id = kKey;
  s.policy = &SomePolicy();
  s.key = In(16U);
  Refused<Command::WriteSymmKey>(
      s, [](auto& a) { a.policy = nullptr; }, [](auto& a) { a.key = In(15U); },
      [](auto& a) { a.type = Bad<se05x::SymmKeyType>(); },
      [](auto& a) { a.lifetime = Bad<se05x::Lifetime>(); }, [](auto& a) { a.id = ObjectId{}; },
      [](auto& a) {
        a.type = se05x::SymmKeyType::Des;
        a.key = In(12U);
      },
      [](auto& a) {
        a.type = se05x::SymmKeyType::Hmac;
        a.key = kNone;
      },
      [](auto& a) {
        a.type = se05x::SymmKeyType::Hmac;
        a.key = In(300U);
      },
      [](auto& a) { a.kek = kTarget; }, // 16 bytes wrapped hold 8 of key
      [](auto& a) {
        a.kek = kTarget;
        a.key = In(8U);
      },
      [](auto& a) {
        a.kek = kTarget;
        a.key = In(25U);
      });
  Accepted<Command::WriteSymmKey>(
      s, [](auto& a) { a.key = In(24U); }, [](auto& a) { a.key = In(32U); },
      [](auto& a) {
        a.type = se05x::SymmKeyType::Des;
        a.key = In(8U);
      },
      [](auto& a) {
        a.type = se05x::SymmKeyType::Des;
        a.key = In(24U);
      },
      [](auto& a) {
        a.type = se05x::SymmKeyType::Hmac;
        a.key = In(1U);
      },
      [](auto& a) {
        a.kek = kTarget;
        a.key = In(24U);
      });
}

TEST_CASE("Refused arguments: files, counters, PCRs and imports") {
  se05x::WriteBinaryArgs b{};
  b.id = kKey;
  b.policy = &SomePolicy();
  b.file_length = 64U;
  b.data = In(32U);
  Refused<Command::WriteBinary>(
      b, [](auto& a) { a.id = kReserved; }, [](auto& a) { a.policy = nullptr; },
      [](auto& a) { a.file_length = 0xFFFFU; }, [](auto& a) { a.offset = 33U; },
      [](auto& a) { a.file_length = 0U; }); // an update carries no policy
  b.policy = nullptr;
  b.file_length = 0U;
  b.offset = 1U;
  Refused<Command::WriteBinary>(
      b, [](auto& a) { a.data = kNone; }, [](auto& a) { a.offset = 0xFFF0U; });

  se05x::WriteUserIdArgs u{};
  u.id = kKey;
  u.policy = &SomePolicy();
  u.user_secret = In(8U);
  u.max_attempts = 3U;
  Refused<Command::WriteUserId>(
      u, [](auto& a) { a.policy = nullptr; }, [](auto& a) { a.id = ObjectId{}; },
      [](auto& a) { a.max_attempts = 0U; }, [](auto& a) { a.user_secret = In(3U); },
      [](auto& a) { a.user_secret = In(17U); });

  se05x::WriteCounterArgs c{};
  c.id = kKey;
  c.policy = &SomePolicy();
  Refused<Command::WriteCounter>(
      c, [](auto& a) { a.id = kReserved; }, [](auto& a) { a.counter_bytes = 0U; },
      [](auto& a) { a.counter_bytes = 9U; }, [](auto& a) { a.policy = &EmptyPolicy(); },
      [](auto& a) { a.policy = nullptr; }); // neither creates nor sets
  Accepted<Command::WriteCounter>(
      c, [](auto& a) { a.set_value = true; },
      [](auto& a) {
        a.policy = nullptr;
        a.set_value = true;
      });

  const se05x::IdArgs id{kKey};
  Refused<Command::IncrementCounter>(
      id, [](auto& a) { a.id = ObjectId{}; }, [](auto& a) { a.id = kReserved; });
  Refused<Command::DeleteSecureObject>(
      id, [](auto& a) { a.id = ObjectId{}; }, [](auto& a) { a.id = kReserved; });
  Refused<Command::ReadObjectAttributes>(id, [](auto& a) { a.id = ObjectId{}; });
  Refused<Command::ReadType>(id, [](auto& a) { a.id = ObjectId{}; });
  Refused<Command::ReadSize>(id, [](auto& a) { a.id = ObjectId{}; });
  Refused<Command::CheckObjectExists>(id, [](auto& a) { a.id = ObjectId{}; });
  Refused<Command::GetEcCurveId>(id, [](auto& a) { a.id = ObjectId{}; });

  se05x::WritePcrTypedArgs p{};
  p.id = kKey;
  p.policy = &SomePolicy();
  p.initial_value = In(32U);
  Refused<Command::WritePcrWithType>(
      p, [](auto& a) { a.id = kReserved; }, [](auto& a) { a.policy = nullptr; },
      [](auto& a) { a.initial_value = In(31U); },
      [](auto& a) { a.lifetime = Bad<se05x::Lifetime>(); });

  se05x::ExtendPcrArgs e{};
  e.id = kKey;
  e.data = In(1U);
  Refused<Command::ExtendPcr>(
      e, [](auto& a) { a.id = ObjectId{}; }, [](auto& a) { a.data = kNone; });

  se05x::ImportObjectArgs m{};
  m.id = kKey;
  m.serialised = In(16U);
  Refused<Command::ImportObject>(
      m, [](auto& a) { a.id = kReserved; }, [](auto& a) { a.serialised = kNone; },
      [](auto& a) { a.rsa_component = 0x20U; });

  const tu::Bytes envelope = tu::Hex("13 01 AA 14 04 00 00 00 01 41 01 BB");
  const se05x::ImportExternalObjectArgs x{envelope.View(), true};
  const tu::Bytes no_key_id = tu::Hex("13 01 AA 14 03 00 00 01 41 01 BB");
  const tu::Bytes no_data = tu::Hex("12 01 AA 14 04 00 00 00 01 41 01 BB");
  const tu::Bytes no_object = tu::Hex("13 01 AA 14 04 00 00 00 01 42 01 BB");
  const tu::Bytes trailing = tu::Hex("13 01 AA 14 04 00 00 00 01 41 01 BB 00");
  Refused<Command::ImportExternalObject>(
      x, [&](auto& a) { a.envelope = no_key_id.View(); },
      [&](auto& a) { a.envelope = no_data.View(); },
      [&](auto& a) { a.envelope = no_object.View(); },
      [&](auto& a) { a.envelope = trailing.View(); });
}

TEST_CASE("Refused arguments: reads, attested reads and lists") {
  se05x::ExportObjectArgs e{};
  e.id = kKey;
  e.out = Out(64U);
  Refused<Command::ExportObject>(
      e, [](auto& a) { a.id = ObjectId{}; }, [](auto& a) { a.out = kNoBuffer; },
      [](auto& a) { a.rsa_component = 0x20U; });

  se05x::ReadObjectArgs r{};
  r.id = kKey;
  r.out = Out(64U);
  Refused<Command::ReadObject>(
      r, [](auto& a) { a.id = ObjectId{}; }, [](auto& a) { a.out = kNoBuffer; },
      [](auto& a) { a.rsa_component = 0x05U; });
  Accepted<Command::ReadObject>(
      r, [](auto& a) { a.offset = 1U; }, [](auto& a) { a.length = 1U; },
      [](auto& a) { a.rsa_component = 0U; });

  se05x::ReadObjectAttestedArgs t{};
  t.id = kKey;
  t.attestation_key = kTarget;
  t.data_out = Out(64U);
  t.signature_out = Out(72U);
  Refused<Command::ReadObjectAttested>(
      t, [](auto& a) { a.id = ObjectId{}; }, [](auto& a) { a.attestation_key = ObjectId{}; },
      [](auto& a) { a.signature_out = kNoBuffer; },
      [](auto& a) { a.algo = Bad<se05x::AttestationAlgo>(); });
  Accepted<Command::ReadObjectAttested>(
      t, [](auto& a) { a.algo = se05x::AttestationAlgo::EcSha224; },
      [](auto& a) { a.algo = se05x::AttestationAlgo::EcSha384; },
      [](auto& a) { a.algo = se05x::AttestationAlgo::EcSha512; });

  se05x::AttributesAttestedArgs at{};
  at.id = kKey;
  at.attestation_key = kTarget;
  at.signature_out = Out(72U);
  Refused<Command::ReadObjectAttributesAttested>(
      at, [](auto& a) { a.id = ObjectId{}; }, [](auto& a) { a.signature_out = kNoBuffer; },
      [](auto& a) { a.attestation_key = ObjectId{}; });

  se05x::ReadRsaAttestedArgs ra{};
  ra.id = kKey;
  ra.attestation_key = kTarget;
  ra.data_out = Out(256U);
  ra.signature_out = Out(72U);
  Refused<Command::ReadRsaAttested>(
      ra, [](auto& a) { a.id = ObjectId{}; }, [](auto& a) { a.rsa_component = 0x05U; },
      [](auto& a) { a.data_out = kNoBuffer; }, [](auto& a) { a.signature_out = kNoBuffer; });

  std::array<ObjectId, 4> ids{};
  se05x::ReadIdListArgs l{};
  l.out = ids;
  Refused<Command::ReadIdList>(
      l, [](auto& a) { a.out = {}; },
      [](auto& a) {
        a.filter_by_class = true;
        a.object_class = Bad<ObjectClass>();
      });

  se05x::GetRandomArgs g{};
  g.out = Out(32U);
  Refused<Command::GetRandom>(
      g, [](auto& a) { a.out = kNoBuffer; }, [](auto& a) { a.out = Out(1100U); });
}

TEST_CASE("Refused arguments: curves, crypto objects, identity and management") {
  const se05x::CurveArgs c{};
  Refused<Command::CreateEcCurve>(
      c, [](auto& a) { a.curve = Bad<se05x::EcCurve>(); },
      [](auto& a) { a.curve = se05x::EcCurve::Ed25519; });

  se05x::SetCurveParamArgs p{};
  p.parameter = 0x01U;
  p.value = In(32U);
  Refused<Command::SetEcCurveParam>(
      p, [](auto& a) { a.curve = se05x::EcCurve::Ed25519; }, [](auto& a) { a.parameter = 0x03U; },
      [](auto& a) { a.value = kNone; }, [](auto& a) { a.value = In(66U); });
  Accepted<Command::SetEcCurveParam>(
      p, [](auto& a) { a.parameter = 0x02U; }, [](auto& a) { a.parameter = 0x04U; },
      [](auto& a) { a.parameter = 0x08U; }, [](auto& a) { a.parameter = 0x10U; });

  const se05x::CreateCryptoObjectArgs o{};
  Refused<Command::CreateCryptoObject>(
      o, [](auto& a) { a.type = Bad<se05x::CryptoObjectType>(); },
      [](auto& a) { a.algorithm = 5U; },
      [](auto& a) {
        a.type = se05x::CryptoObjectType::Cipher;
        a.algorithm = 14U;
      },
      [](auto& a) {
        a.type = se05x::CryptoObjectType::Mac;
        a.algorithm = 6U;
      },
      [](auto& a) {
        a.type = se05x::CryptoObjectType::Aead;
        a.algorithm = 2U;
      });

  se05x::VerifyUserIdArgs u{};
  u.user_secret = In(8U);
  Refused<Command::VerifySessionUserId>(
      u, [](auto& a) { a.user_secret = kNone; }, [](auto& a) { a.user_secret = In(17U); });
  se05x::ScpInitArgs i{};
  i.host_challenge = In(8U);
  Refused<Command::ScpInitializeUpdate>(i, [](auto& a) { a.host_challenge = In(9U); });
  Accepted<Command::ScpInitializeUpdate>(i, [](auto& a) { a.host_challenge = In(16U); });
  se05x::ScpExternalAuthArgs x{};
  x.host_cryptogram = In(16U);
  Refused<Command::ScpExternalAuthenticate>(x, [](auto& a) { a.host_cryptogram = In(9U); });

  std::array<uint8_t, 300> template_a6{};
  template_a6[0] = 0xA6U;
  se05x::EcKeyAuthArgs k{};
  k.host_data = ByteSpan{template_a6}.first(20U);
  Refused<Command::EcKeySessionInternalAuthenticate>(
      k, [](auto& a) { a.host_data = kNone; }, [](auto& a) { a.host_data = In(20U); },
      [&](auto& a) { a.host_data = ByteSpan{template_a6}; });

  const se05x::FreeMemoryArgs m{};
  Refused<Command::GetFreeMemory>(m, [](auto& a) { a.memory = Bad<se05x::MemoryType>(); });
  const se05x::SetPlatformScpRequestArgs s{};
  Refused<Command::SetPlatformScpRequest>(
      s, [](auto& a) { a.requirement = Bad<se05x::ScpRequirement>(); });
  const se05x::DisableObjCreationArgs d{};
  Refused<Command::DisableObjCreation>(d, [](auto& a) { a.mode = Bad<se05x::RestrictMode>(); });
}

TEST_CASE("Refused arguments: DESFire and the I2C controller") {
  se05x::DfArgs v{};
  v.key = kKey;
  v.target = kTarget;
  v.input = In(8U);
  Refused<Command::DfDiversifyKey>(
      v, [](auto& a) { a.key = ObjectId{}; }, [](auto& a) { a.target = ObjectId{}; },
      [](auto& a) { a.input = kNone; }, [](auto& a) { a.out = Out(1U); });
  se05x::DfArgs f{};
  f.key = kKey;
  f.input = In(16U);
  f.out = Out(32U);
  Refused<Command::DfAuthenticateFirstPart1>(
      f, [](auto& a) { a.target = kTarget; }, [](auto& a) { a.input = In(17U); },
      [](auto& a) { a.out = Out(31U); });
  const se05x::DfArgs bare{};
  Refused<Command::DfKillAuthentication>(bare, [](auto& a) { a.key = kKey; });

  se05x::DfArgs c1{};
  c1.target = kTarget;
  c1.input = In(2U);
  c1.out = Out(64U);
  Refused<Command::DfChangeKeyPart1>(
      c1, [](auto& a) { a.target = ObjectId{}; }, [](auto& a) { a.input = In(1U); },
      [](auto& a) { a.out = kNoBuffer; });
  Accepted<Command::DfChangeKeyPart1>(c1, [](auto& a) { a.input = In(3U); });
  se05x::DfArgs c2{};
  c2.input = In(8U);
  Refused<Command::DfChangeKeyPart2>(
      c2, [](auto& a) { a.key = kKey; }, [](auto& a) { a.target = kTarget; },
      [](auto& a) { a.input = kNone; }, [](auto& a) { a.input = In(17U); },
      [](auto& a) { a.out = Out(1U); });

  const tu::Bytes good = tu::Hex("01 00 02 48 01 | 03 00 01 AA | 04 00 02 00 01");
  se05x::I2cmArgs i{};
  i.commands = good.View();
  i.out = Out(16U);
  constexpr std::array<const char*, 9> kMalformed{
      "03 00 01 AA",                                  // CONFIGURE is not first
      "01 00 02 48 02",                               // clock byte
      "01 00 03 48 01 00",                            // CONFIGURE of 3 bytes
      "01 00 02 48 01 02 00 01 AA",                   // unknown item
      "01 00 02 48 01 03 00 02 AA",                   // WRITE past the end
      "01 00 02 48 01 03 00",                         // item header cut
      "01 00 02 48 01 01 00 02 48 01",                // CONFIGURE twice
      "01 00 02 48 01 04 00 01 00",                   // READ of 1 byte
      "01 00 02 48 01 04 00 02 00 01 04 00 02 00 01", // READ is not last
  };
  for (const char* hex : kMalformed) {
    const tu::Bytes bad = tu::Hex(hex);
    Refused<Command::I2cmExecuteCommandSet>(i, [&](auto& a) { a.commands = bad.View(); });
  }
  Refused<Command::I2cmExecuteCommandSet>(
      i, [](auto& a) { a.commands = kNone; }, [](auto& a) { a.commands = In(256U); },
      [](auto& a) { a.out = kNoBuffer; });
  se05x::I2cmAttestedArgs ia{};
  ia.commands = good.View();
  ia.attestation_key = kTarget;
  ia.data_out = Out(16U);
  ia.signature_out = Out(72U);
  Refused<Command::I2cmExecuteCommandSetAttested>(
      ia, [](auto& a) { a.commands = kNone; }, [](auto& a) { a.data_out = kNoBuffer; },
      [](auto& a) { a.signature_out = kNoBuffer; });
}

TEST_CASE("The printed limits: the last value each command takes and the first one it refuses") {
  using se05x::DigestMode;
  se05x::HkdfArgs h{};
  h.key = kKey;
  h.derived_length = 32U;
  h.out = Out(769U);
  Accepted<Command::Hkdf>(
      h, [](auto& a) { a.salt = In(64U); }, [](auto& a) { a.info = In(80U); },
      [](auto& a) { a.derived_length = 1U; }, [](auto& a) { a.derived_length = 768U; });
  Refused<Command::Hkdf>(
      h, [](auto& a) { a.salt = In(65U); }, [](auto& a) { a.info = In(81U); },
      [](auto& a) { a.derived_length = 769U; });

  se05x::Pbkdf2Args p{};
  p.key = kKey;
  p.iterations = 1U;
  p.derived_length = 1U;
  p.out = Out(513U);
  Accepted<Command::Pbkdf2>(
      p, [](auto& a) { a.salt = In(64U); }, [](auto& a) { a.iterations = 0x7FFFU; },
      [](auto& a) { a.derived_length = 512U; });
  Refused<Command::Pbkdf2>(
      p, [](auto& a) { a.salt = In(65U); }, [](auto& a) { a.iterations = 0x8000U; },
      [](auto& a) { a.derived_length = 513U; });

  se05x::TlsPrfArgs t{};
  t.key = kKey;
  t.label = In(64U);
  t.random = In(64U);
  t.length = 512U;
  t.out = Out(513U);
  Accepted<Command::TlsPerformPrf>(t, [](auto& a) { a.length = 1U; });
  Refused<Command::TlsPerformPrf>(
      t, [](auto& a) { a.label = In(65U); }, [](auto& a) { a.length = 513U; });

  se05x::AeadInitArgs g{};
  g.key = kKey;
  g.iv = In(12U);
  Accepted<Command::AeadInit>(g, [](auto& a) { a.iv = In(60U); });
  g.mode = se05x::AeadMode::AesCcm;
  Accepted<Command::AeadInit>(g, [](auto& a) { a.tag_length = 16U; });

  se05x::WriteSymmKeyArgs s{};
  s.id = kKey;
  s.policy = &SomePolicy();
  s.type = se05x::SymmKeyType::Hmac;
  s.key = In(256U);
  s.version = 0x07FFFFFFU;
  Refused<Command::WriteSymmKey>(
      s, [](auto& a) { a.key = In(257U); }, [](auto& a) { a.version = 0x08000000U; });
  s.type = se05x::SymmKeyType::Des;
  s.key = In(16U);
  Refused<Command::WriteSymmKey>(
      s, [](auto& a) { a.key = In(9U); }, [](auto& a) { a.key = In(32U); });

  se05x::WriteBinaryArgs b{};
  b.id = kKey;
  b.policy = &SomePolicy();
  b.file_length = 0x7FFFU;
  b.data = In(10U);
  Accepted<Command::WriteBinary>(b, [](auto& a) { a.offset = 0x7FFFU - 10U; });
  Refused<Command::WriteBinary>(
      b, [](auto& a) { a.file_length = 0x8000U; }, [](auto& a) { a.offset = 0x7FFFU - 9U; });
  b.policy = nullptr;
  b.file_length = 0U;
  Accepted<Command::WriteBinary>(b, [](auto& a) { a.offset = 0x7FFFU - 10U; });
  Refused<Command::WriteBinary>(b, [](auto& a) { a.offset = 0x7FFFU - 9U; });

  se05x::WriteCounterArgs c{};
  c.id = kKey;
  c.policy = &SomePolicy();
  Accepted<Command::WriteCounter>(
      c, [](auto& a) { a.counter_bytes = 1U; }, [](auto& a) { a.counter_bytes = 8U; });

  se05x::VerifyUserIdArgs u{};
  u.user_secret = In(1U);
  Accepted<Command::VerifySessionUserId>(u, [](auto& a) { a.user_secret = In(16U); });

  se05x::DfArgs v{};
  v.key = kKey;
  v.target = kTarget;
  v.input = In(1U);
  Accepted<Command::DfDiversifyKey>(v, [](auto& a) { a.input = In(31U); });
  Refused<Command::DfDiversifyKey>(v, [](auto& a) { a.input = In(32U); });
  se05x::DfArgs first{};
  first.key = kKey;
  first.input = In(16U);
  first.out = Out(32U);
  Refused<Command::DfAuthenticateFirstPart1>(first, [](auto& a) { a.input = In(15U); });
  Refused<Command::DfAuthenticateNonFirstPart1>(
      first, [](auto& a) { a.input = In(15U); }, [](auto& a) { a.input = In(17U); });

  // A TLV length has 16 bits: one value more is refused as such, not as a full buffer.
  static const std::array<uint8_t, 0x10000U> kHuge{};
  se05x::InputArgs d{};
  d.input = ByteSpan{kHuge}.first(0xFFFFU);
  CHECK_EQ(tu::EncodeError<Command::DigestUpdate>(d), Error::BufferTooSmall);
  d.input = ByteSpan{kHuge};
  CHECK_EQ(tu::EncodeError<Command::DigestUpdate>(d), Error::InvalidArgument);
}

TEST_CASE("An answer that may pass 256 bytes is asked for in the extended form, no other is") {
  // A one-byte Le cannot ask for more: the chip would cut the answer. Each element takes 4 bytes
  // more than its value.
  se05x::ReadObjectArgs r{};
  r.id = kKey;
  se05x::CipherOneShotArgs c{};
  c.key = kKey;
  c.iv = In(16U);
  c.input = In(16U);
  se05x::HkdfArgs h{};
  h.key = kKey;
  for (const std::size_t n : {std::size_t{252U}, std::size_t{253U}}) {
    const bool want = (n == 253U);
    r.out = Out(n);
    CHECK_EQ(Extended<Command::ReadObject>(r), want);
    CHECK_EQ(Extended<Command::GetRandom>({Out(n)}), want);
    c.out = Out(n);
    CHECK_EQ(Extended<Command::CipherOneShot>(c), want);
    h.derived_length = static_cast<uint16_t>(n);
    h.out = Out(n);
    CHECK_EQ(Extended<Command::Hkdf>(h), want);
  }
  // Output and tag: 232 + 4 + 16 + 4.
  se05x::AeadOneShotArgs o{};
  o.key = kKey;
  o.iv = In(12U);
  o.input = In(16U);
  o.tag_out = Out(16U);
  se05x::AeadFinalArgs f{};
  f.tag_out = Out(16U);
  for (const std::size_t n : {std::size_t{232U}, std::size_t{233U}}) {
    o.out = Out(n);
    CHECK_EQ(Extended<Command::AeadOneShot>(o), n == 233U);
    f.out = Out(n);
    CHECK_EQ(Extended<Command::AeadFinal>(f), n == 233U);
  }
  // The MoreIndicator and 4 bytes an id: 1 + 4 + 61 * 4 + 4.
  std::array<ObjectId, 62> ids{};
  se05x::ReadIdListArgs l{};
  l.out = std::span{ids}.first(61U);
  CHECK(!Extended<Command::ReadIdList>(l));
  l.out = ids;
  CHECK(Extended<Command::ReadIdList>(l));
}

TEST_CASE("Leading zeros of a key component go, but never its last byte") {
  using se05x::apdu::detail::StripLeadingZeros;
  const std::array<uint8_t, 4> bytes{0x00U, 0x00U, 0x05U, 0x00U};
  const ByteSpan all{bytes};
  CHECK_EQ(StripLeadingZeros(all).size(), 2U);
  CHECK_EQ(StripLeadingZeros(all)[0], 0x05U);
  CHECK_EQ(StripLeadingZeros(all.first(2U)).size(), 1U);
  CHECK_EQ(StripLeadingZeros(all.first(1U)).size(), 1U);
  CHECK(StripLeadingZeros(kNone).empty());
}
