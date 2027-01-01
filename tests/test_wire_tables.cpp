/**
 * @file test_wire_tables.cpp
 * @brief The constant tables of the codecs, each row against the value the specification prints:
 * curves, algorithms, digests and cipher modes. A wrong row is a command the chip reads
 * differently, or a length the driver accepts by mistake.
 * @copyright Copyright (c) 2026 Kokeb Labs. SPDX-License-Identifier: MIT
 */
#include <array>
#include <cstddef>
#include <cstdint>

#include "se05x_apdu_consts.hpp"
#include "se05x_commands.hpp"
#include "se05x_policy.hpp"
#include "test_apdu_util.hpp"
#include "test_harness.hpp"

using namespace se05x;
using tu::NotAnEnumerator;

namespace {

enum class Form : uint8_t { Weierstrass, Edwards, Montgomery };

struct CurveRow {
  EcCurve curve;
  uint8_t id;
  std::size_t private_length; // 0: no private key import
  std::size_t public_length;
  Form form;
};

/// ECCurve (AN12543 Table 44); lengths from the field size of each curve. The order of secp160k1
/// and secp224k1 is one bit longer than the field, so their private keys are never imported.
constexpr std::array<CurveRow, 20> kCurveRows{{
    {EcCurve::NistP192, 0x01U, 24U, 49U, Form::Weierstrass},
    {EcCurve::NistP224, 0x02U, 28U, 57U, Form::Weierstrass},
    {EcCurve::NistP256, 0x03U, 32U, 65U, Form::Weierstrass},
    {EcCurve::NistP384, 0x04U, 48U, 97U, Form::Weierstrass},
    {EcCurve::NistP521, 0x05U, 66U, 133U, Form::Weierstrass},
    {EcCurve::Brainpool160, 0x06U, 20U, 41U, Form::Weierstrass},
    {EcCurve::Brainpool192, 0x07U, 24U, 49U, Form::Weierstrass},
    {EcCurve::Brainpool224, 0x08U, 28U, 57U, Form::Weierstrass},
    {EcCurve::Brainpool256, 0x09U, 32U, 65U, Form::Weierstrass},
    {EcCurve::Brainpool320, 0x0AU, 40U, 81U, Form::Weierstrass},
    {EcCurve::Brainpool384, 0x0BU, 48U, 97U, Form::Weierstrass},
    {EcCurve::Brainpool512, 0x0CU, 64U, 129U, Form::Weierstrass},
    {EcCurve::Secp160k1, 0x0DU, 0U, 41U, Form::Weierstrass},
    {EcCurve::Secp192k1, 0x0EU, 24U, 49U, Form::Weierstrass},
    {EcCurve::Secp224k1, 0x0FU, 0U, 57U, Form::Weierstrass},
    {EcCurve::Secp256k1, 0x10U, 32U, 65U, Form::Weierstrass},
    {EcCurve::BnP256, 0x11U, 32U, 65U, Form::Weierstrass},
    {EcCurve::Ed25519, 0x40U, 32U, 32U, Form::Edwards},
    {EcCurve::Montgomery25519, 0x41U, 32U, 32U, Form::Montgomery},
    {EcCurve::Montgomery448, 0x43U, 56U, 56U, Form::Montgomery},
}};

/// `convert` gives `want[i]` for enumerator i, -1 standing for "refused", and refuses the next
/// value.
template <typename E, std::size_t N, typename Convert>
void CheckWire(const std::array<int, N>& want, Convert convert) {
  for (std::size_t i = 0U; i <= N; ++i) {
    uint8_t wire = 0xEEU;
    const bool ok = convert(NotAnEnumerator<E>(static_cast<uint8_t>(i)), wire);
    const int expected = (i < N) ? want[i] : -1;
    CHECK_EQ(ok, expected >= 0);
    if (ok) {
      CHECK_EQ(static_cast<int>(wire), expected);
    }
  }
}

template <typename E, std::size_t N, typename Length>
void CheckLength(const std::array<std::size_t, N>& want, Length length) {
  for (std::size_t i = 0U; i <= N; ++i) {
    CHECK_EQ(length(NotAnEnumerator<E>(static_cast<uint8_t>(i))), (i < N) ? want[i] : 0U);
  }
}

} // namespace

TEST_CASE("Tables: every curve has its identifier, key lengths and form (AN12543 Table 44)") {
  for (const CurveRow& row : kCurveRows) {
    const apdu::CurveInfo c = apdu::CurveOf(row.curve);
    CHECK_EQ(c.id, row.id);
    CHECK_EQ(c.private_length, row.private_length);
    CHECK_EQ(c.public_length, row.public_length);
    CHECK_EQ(c.weierstrass, row.form == Form::Weierstrass);
    CHECK_EQ(c.edwards, row.form == Form::Edwards);
    CHECK_EQ(c.montgomery, row.form == Form::Montgomery);
  }
  const apdu::CurveInfo none = apdu::CurveOf(NotAnEnumerator<EcCurve>(uint8_t{20U}));
  CHECK_EQ(none.public_length, 0U);
  for (uint32_t id = 0U; id <= 0xFFU; ++id) {
    bool listed = false;
    EcCurve want = EcCurve::NistP192;
    for (const CurveRow& row : kCurveRows) {
      if (row.id == id) {
        listed = true;
        want = row.curve;
      }
    }
    EcCurve got = EcCurve::NistP192;
    CHECK_EQ(apdu::CurveFromWire(static_cast<uint8_t>(id), got), listed);
    CHECK_EQ(got, want);
  }
}

TEST_CASE("Tables: signature, encryption and MAC algorithms (AN12543 Tables 34 to 47)") {
  CheckWire<EcSignAlgo>(std::array<int, 7>{-1, 0x11, 0x25, 0x21, 0x22, 0x26, 0xA3},
                        [](auto e, uint8_t& w) { return apdu::EcSignWire(e, w); });
  CheckWire<RsaSignAlgo>(
      std::array<int, 10>{0x15, 0x2B, 0x2C, 0x2D, 0x2E, 0x0A, 0x27, 0x28, 0x29, 0x2A},
      [](auto e, uint8_t& w) { return apdu::RsaSignWire(e, w); });
  CheckWire<RsaCryptAlgo>(std::array<int, 3>{0x0C, 0x0A, 0x0F},
                          [](auto e, uint8_t& w) { return apdu::RsaCryptWire(e, w); });
  CheckWire<AeadMode>(std::array<int, 2>{0xB0, 0xF4},
                      [](auto e, uint8_t& w) { return apdu::AeadWire(e, w); });
  CheckWire<MacAlgo>(std::array<int, 6>{0x18, 0x19, 0x1A, 0x1B, 0x31, 0x7A},
                     [](auto e, uint8_t& w) { return apdu::MacWire(e, w); });
  // No HMAC with SHA-224.
  CheckWire<DigestMode>(std::array<int, 5>{0x18, -1, 0x19, 0x1A, 0x1B},
                        [](auto e, uint8_t& w) { return apdu::HmacOfDigest(e, w); });
  // No attested read over a plain input or with Ed25519.
  CheckWire<AttestationAlgo>(
      std::array<int, 13>{-1, 0x11, 0x25, 0x21, 0x22, 0x26, -1, 0x2C, 0x2D, 0x2E, 0x28, 0x29, 0x2A},
      [](auto e, uint8_t& w) { return apdu::AttestationWire(e, w); });
  CheckWire<MemoryType>(std::array<int, 3>{0x01, 0x02, 0x03},
                        [](auto e, uint8_t& w) { return apdu::MemoryWire(e, w); });
  CheckWire<DigestMode>(std::array<int, 5>{0x01, 0x07, 0x04, 0x05, 0x06},
                        [](auto e, uint8_t& w) { return apdu::DigestWire(e, w); });
}

TEST_CASE("Tables: digest lengths and the cipher modes with their IV (AN12543 Table 46)") {
  CheckLength<DigestMode>(std::array<std::size_t, 5>{20U, 28U, 32U, 48U, 64U},
                          [](auto e) { return apdu::DigestLength(e); });
  CheckLength<EcSignAlgo>(std::array<std::size_t, 7>{0U, 20U, 28U, 32U, 48U, 64U, 0U},
                          [](auto e) { return apdu::EcSignDigestLength(e); });
  CheckLength<RsaSignAlgo>(
      std::array<std::size_t, 10>{20U, 28U, 32U, 48U, 64U, 20U, 28U, 32U, 48U, 64U},
      [](auto e) { return apdu::RsaSignDigestLength(e); });
  struct Row {
    CipherMode mode;
    uint8_t wire; // 0: the applet does not support it
    std::size_t iv;
  };
  constexpr std::array<Row, 14> kRows{{{CipherMode::DesCbcNoPad, 0x01U, 8U},
                                       {CipherMode::DesCbcIso9797M1, 0x02U, 8U},
                                       {CipherMode::DesCbcIso9797M2, 0x03U, 8U},
                                       {CipherMode::DesCbcPkcs5, 0x00U, 0U},
                                       {CipherMode::DesEcbNoPad, 0x05U, 0U},
                                       {CipherMode::DesEcbIso9797M1, 0x00U, 0U},
                                       {CipherMode::DesEcbIso9797M2, 0x00U, 0U},
                                       {CipherMode::DesEcbPkcs5, 0x00U, 0U},
                                       {CipherMode::AesEcbNoPad, 0x0EU, 0U},
                                       {CipherMode::AesCbcNoPad, 0x0DU, 16U},
                                       {CipherMode::AesCbcIso9797M1, 0x16U, 16U},
                                       {CipherMode::AesCbcIso9797M2, 0x17U, 16U},
                                       {CipherMode::AesCbcPkcs5, 0x00U, 0U},
                                       {CipherMode::AesCtr, 0xF0U, 16U}}};
  for (const Row& row : kRows) {
    CHECK_EQ(apdu::CipherModeOf(row.mode).wire, row.wire);
    CHECK_EQ(apdu::CipherModeOf(row.mode).iv_length, row.iv);
  }
  CHECK_EQ(apdu::CipherModeOf(NotAnEnumerator<CipherMode>(uint8_t{14U})).wire, 0U);
}

TEST_CASE("Tables: every policy rule is its own header bit (AN12543 Table 63, AN12413 Table 50)") {
  // ALLOW_KDF of 3.x and of 7.x (`Rule::Kdf`, `Rule::Hkdf`) is one bit; the rest have their own.
  constexpr std::array<uint32_t, 29> kBits{
      0x20000000U, 0x10000000U, 0x08000000U, 0x04000000U, 0x02000000U, 0x01000000U,
      0x00800000U, 0x00400000U, 0x00200000U, 0x00100000U, 0x00080000U, 0x00040000U,
      0x00020000U, 0x00010000U, 0x00008000U, 0x00004000U, 0x00002000U, 0x00001000U,
      0x00000800U, 0x00000400U, 0x80000000U, 0x40000000U, 0x00800000U, 0x00000200U,
      0x00000100U, 0x00000080U, 0x00000040U, 0x00000020U, 0x00000010U};
  for (std::size_t i = 0U; i < kBits.size(); ++i) {
    CHECK_EQ(policy::HeaderBit(NotAnEnumerator<Rule>(static_cast<uint8_t>(i))), kBits[i]);
  }
  CHECK_EQ(policy::HeaderBit(NotAnEnumerator<Rule>(uint8_t{29U})), 0U);
}

// Verifies: REQ-SE05X-022
TEST_CASE("Tables: exactly the five commands that cannot be undone are marked irreversible") {
  for (uint32_t i = 0U; i < 0xFFU; ++i) {
    const auto command = NotAnEnumerator<Command>(static_cast<uint8_t>(i));
    const bool want = (command == Command::SetLockState) ||
                      (command == Command::SetPlatformScpRequest) ||
                      (command == Command::SetAppletFeatures) || (command == Command::DeleteAll) ||
                      (command == Command::DisableObjCreation);
    CHECK_EQ(IsIrreversible(command), want);
  }
}
