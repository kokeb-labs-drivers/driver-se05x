/**
 * @file test_limits.cpp
 * @brief The edges of the pure functions: each field of `Validate` alone, every contradiction a
 * policy can hold, each AppletConfig and extended feature bit alone, the reserved id ranges, the
 * command table and the two rewriting helpers of an attested read.
 * @copyright Copyright (c) 2026 Kokeb Labs. SPDX-License-Identifier: MIT
 */
#include <array>
#include <cstdint>
#include <cstring>

#include "se05x_device_stage.hpp"
#include "se05x_gate.hpp"
#include "se05x_ids.hpp"
#include "se05x_policy.hpp"
#include "test_apdu_util.hpp"

using namespace se05x;

namespace {

/// `Validate` of the default configuration after one change.
template <typename Edit>
Error Changed(Edit edit) {
  Config c{};
  edit(c);
  return Validate(c);
}

template <AppletGeneration G, ObjectClass C>
using OpenBuilder = PolicyBuilder<G, C, Profile::Open>;
using AesOpen = OpenBuilder<AppletGeneration::V7, ObjectClass::AesKey>;
using EcStrict = PolicyBuilder<AppletGeneration::V7, ObjectClass::EcKeyPair>;

/// A 7.x chip with every AppletConfig bit and the extended feature bits that enable operations.
Capabilities FullV7() {
  Capabilities c{};
  c.generation = AppletGeneration::V7;
  c.applet_config = 0x3FFEU;
  c.ext = {0U, 0U, 0x01U, 0x0FU, 0x01U, 0x01U, 0x01U, 0x01U, 0x01U};
  return c;
}

std::size_t ShortestLc(const char* hex, std::size_t room) {
  const tu::Bytes command = tu::Hex(hex);
  std::array<uint8_t, 64> out{};
  return detail::ShortestLcForm(command.View(), MutableByteSpan{out}.first(room)).size();
}

} // namespace

TEST_CASE("Limits: Validate refuses each field alone, one past its limit") {
  CHECK_EQ(Changed([](Config&) {}), Error::Ok);
  const Error bad = Error::InvalidArgument;
  CHECK_EQ(Changed([](Config& c) { c.flavour = tu::NotAnEnumerator<TransportFlavour>(9U); }), bad);
  CHECK_EQ(Changed([](Config& c) { c.scp_policy = tu::NotAnEnumerator<ScpPolicy>(9U); }), bad);
  CHECK_EQ(Changed([](Config& c) { c.i2c_address = 0x80U; }), bad);
  CHECK_EQ(Changed([](Config& c) { c.boot_wait_ms = kMaxWaitMs + 1U; }), bad);
  CHECK_EQ(Changed([](Config& c) { c.atr_poll_budget_ms = 0U; }), bad);
  CHECK_EQ(Changed([](Config& c) { c.atr_poll_budget_ms = kMaxWaitMs + 1U; }), bad);
  CHECK_EQ(Changed([](Config& c) { c.poll_interval_us = 999U; }), bad);
  CHECK_EQ(Changed([](Config& c) { c.poll_interval_us = 1'000'001U; }), bad);
  CHECK_EQ(Changed([](Config& c) { c.timeouts.fast_ms = 0U; }), bad);
  CHECK_EQ(Changed([](Config& c) { c.timeouts.key_gen_ms = kMaxCommandTimeoutMs + 1U; }), bad);
  CHECK_EQ(Changed([](Config& c) { c.timeouts.kdf_ms = 0U; }), bad);
  CHECK_EQ(Changed([](Config& c) { c.timeouts.attest_ms = 0U; }), bad);
  CHECK_EQ(Changed([](Config& c) { c.frame_retries = 0U; }), bad);
  CHECK_EQ(Changed([](Config& c) { c.frame_retries = kMaxFrameRetries + 1U; }), bad);
  CHECK_EQ(Changed([](Config& c) { c.wtx_limit = 0U; }), bad);
  CHECK_EQ(Changed([](Config& c) { c.wtx_limit = kMaxWtxCount + 1U; }), bad);
  CHECK_EQ(Changed([](Config& c) { c.auth_attempt_limit = 0U; }), bad);
}

// Verifies: REQ-SE05X-021
TEST_CASE("Limits: a policy that contradicts itself is refused, whatever the profile") {
  const auto lab = OpenReason::Laboratory;
  const Error bad = Error::InvalidArgument;
  CHECK_EQ(AesOpen{}.WithReason(lab).Build().error, bad); // no policy at all
  CHECK_EQ(AesOpen{}.Allow<Rule::Encrypt>().ForAllOthers().WithReason(lab).Build().error, bad);
  CHECK_EQ(AesOpen{}.Forbid<Rule::Encrypt>().ForAllOthers().WithReason(lab).Build().error, bad);
  CHECK_EQ(AesOpen{}.RequireSecureMessaging().ForAllOthers().WithReason(lab).Build().error, bad);
  CHECK_EQ(AesOpen{}.ForAllOthers().Allow<Rule::Encrypt>().Build().error, bad); // no reason given
  CHECK_EQ(AesOpen{}.For(AuthObject{}).Allow<Rule::Encrypt>().WithReason(lab).Build().error, bad);
  CHECK_EQ(AesOpen{}
               .ForAllOthers()
               .Allow<Rule::Encrypt>()
               .Forbid<Rule::Encrypt>()
               .WithReason(lab)
               .Build()
               .error,
           bad);
  CHECK_EQ(AesOpen{}
               .ForAllOthers()
               .Allow<Rule::ForbidAll>()
               .Allow<Rule::Encrypt>()
               .WithReason(lab)
               .Build()
               .error,
           bad);
  CHECK(AesOpen{}.ForAllOthers().Allow<Rule::ForbidAll>().WithReason(lab).Build().ok());
  // The same authentication object twice: the chip would refuse the set.
  CHECK_EQ(AesOpen{}
               .ForAllOthers()
               .Allow<Rule::Encrypt>()
               .ForAllOthers()
               .Allow<Rule::Decrypt>()
               .WithReason(lab)
               .Build()
               .error,
           Error::PolicyInvalid);
}

// Verifies: REQ-SE05X-021
TEST_CASE("Limits: a private key is never readable; extensions come with their rule") {
  using EcPrivate = OpenBuilder<AppletGeneration::V7, ObjectClass::EcPrivKey>;
  using RsaPrivate = OpenBuilder<AppletGeneration::V7, ObjectClass::RsaPrivKey>;
  const auto lab = OpenReason::Laboratory;
  CHECK_EQ(EcPrivate{}.ForAllOthers().Allow<Rule::Read>().WithReason(lab).Build().error,
           Error::InvalidArgument);
  CHECK_EQ(RsaPrivate{}.ForAllOthers().Allow<Rule::Read>().WithReason(lab).Build().error,
           Error::InvalidArgument);
  CHECK_EQ(AesOpen{}.ForAllOthers().Allow<Rule::RequirePcrValue>().WithReason(lab).Build().error,
           Error::PolicyInvalid); // the rule without the PCR
  CHECK_EQ(AesOpen{}.ForAllOthers().Allow<Rule::DesfireChangeKey>().WithReason(lab).Build().error,
           Error::PolicyInvalid);
  const std::array<uint8_t, 32> pcr{};
  const ObjectId id{0x00001234U};
  CHECK(AesOpen{}.ForAllOthers().RequirePcr(id, ByteSpan{pcr}).WithReason(lab).Build().ok());
  CHECK_EQ(AesOpen{}.RequirePcr(id, ByteSpan{pcr}).WithReason(lab).Build().error,
           Error::InvalidArgument); // before any For()
  CHECK_EQ(
      AesOpen{}.ForAllOthers().RequirePcr(ObjectId{}, ByteSpan{pcr}).WithReason(lab).Build().error,
      Error::InvalidArgument);
  CHECK_EQ(AesOpen{}
               .ForAllOthers()
               .RequirePcr(id, ByteSpan{pcr}.first(31U))
               .WithReason(lab)
               .Build()
               .error,
           Error::InvalidArgument);
}

// Verifies: REQ-SE05X-021
TEST_CASE("Limits: the strict profile wants the lifecycle forbidden, SCP03 on and no export") {
  const auto locked = [](EcStrict b) {
    return b.Forbid<Rule::Write>().Forbid<Rule::Delete>().Forbid<Rule::Gen>();
  };
  const EcStrict sign = EcStrict{}.ForAllOthers().Allow<Rule::Sign>();
  CHECK_EQ(EcStrict{sign}.Build().error, Error::InvalidArgument); // nothing forbidden
  CHECK_EQ(EcStrict{sign}.RequireSecureMessaging().Forbid<Rule::Write>().Build().error,
           Error::InvalidArgument);                             // only one of the three
  CHECK_EQ(locked(sign).Build().error, Error::InvalidArgument); // in the clear
  CHECK(locked(sign).RequireSecureMessaging().Build().ok());
  CHECK_EQ(locked(sign).RequireSecureMessaging().Allow<Rule::ImportExport>().Build().error,
           Error::InvalidArgument);
  CHECK(EcStrict{}.ForAllOthers().Build().ok()); // grants nothing
}

TEST_CASE("Limits: classes and rules that are no enumerators allow nothing") {
  const auto v7 = AppletGeneration::V7;
  CHECK_EQ(policy::AllowedRules(v7, tu::NotAnEnumerator<ObjectClass>(14U)), 0U);
  CHECK_EQ(policy::AllowedRules(v7, ObjectClass::Curve), 0U);
  CHECK(!RuleAllowedFor(v7, ObjectClass::AesKey, tu::NotAnEnumerator<Rule>(29U)));
  for (const ObjectClass c :
       {ObjectClass::AesKey, ObjectClass::DesKey, ObjectClass::HmacKey, ObjectClass::EcKeyPair,
        ObjectClass::EcPrivKey, ObjectClass::RsaKeyPair, ObjectClass::RsaPrivKey}) {
    CHECK(policy::HoldsSecret(c));
  }
  CHECK(!policy::HoldsSecret(ObjectClass::EcPubKey));
  CHECK(!policy::HoldsSecret(ObjectClass::BinaryFile));
}

// Verifies: REQ-SE05X-005
TEST_CASE("Limits: on applet 7.x an operation needs both its config bit and its feature bit") {
  using gate::detail::GroupsOf;
  const Capabilities full = FullV7();
  const auto all = GroupsOf(full);
  CHECK(all.ecdsa && all.aes && all.hmac && all.hkdf && all.pbkdf && all.tls);
  CHECK(!all.ecdh_forbidden && !all.rsa_crypt_forbidden);
  // No feature bit: everything off. The same configuration on applet 3.x needs none of them.
  Capabilities bare = full;
  bare.ext = {};
  const auto none = GroupsOf(bare);
  CHECK(none.ecdsa && !none.aes && !none.hmac && !none.hkdf && !none.pbkdf && !none.tls);
  bare.generation = AppletGeneration::V3;
  const auto old = GroupsOf(bare);
  CHECK(old.aes && old.hmac && old.hkdf && old.pbkdf && old.tls);
  // No config bit: everything off again.
  Capabilities off = full;
  off.applet_config = 0U;
  const auto unset = GroupsOf(off);
  CHECK(!unset.ecdsa && !unset.aes && !unset.hmac && !unset.hkdf && !unset.pbkdf && !unset.tls);
  // HMAC on and HKDF off.
  Capabilities hmac = full;
  hmac.ext[4] = 0U;
  CHECK(GroupsOf(hmac).hmac && !GroupsOf(hmac).hkdf);
  CHECK_EQ(gate::SymmKeyAllowed(full, SymmKeyType::Aes), Error::Ok);
  CHECK_EQ(gate::SymmKeyAllowed(full, SymmKeyType::Hmac), Error::Ok);
  CHECK_EQ(gate::SymmKeyAllowed(off, SymmKeyType::Aes), Error::Unsupported);
  CHECK_EQ(gate::SymmKeyAllowed(off, SymmKeyType::Hmac), Error::Unsupported);
  CHECK_EQ(gate::SymmKeyAllowed(full, SymmKeyType::Des), Error::Unsupported); // features.des off
  CHECK_EQ(gate::Check(full, Config{}, tu::NotAnEnumerator<Command>(250U)), Error::InvalidArgument);
  CHECK(gate::CurveAllowed(full, tu::NotAnEnumerator<EcCurve>(250U)) != Error::Ok);
}

TEST_CASE("Limits: reserved ids: each range at its first and last id, and just outside") {
  for (const uint32_t id :
       {uint32_t{0U}, kReservedSystemBase, kReservedSystemLast, kReservedCurveBase,
        kReservedCurveLast, kReservedNxpBase, kReservedNxpLast}) {
    CHECK(IsReservedValue(id));
    CHECK(!MakeUserObject(id).ok());
  }
  for (const uint32_t id : {uint32_t{1U}, kReservedSystemBase - 1U, kReservedSystemLast + 1U,
                            kReservedCurveBase - 1U}) {
    CHECK(!IsReservedValue(id));
    CHECK(MakeUserObject(id).ok());
  }
}

TEST_CASE("Limits: the command table answers for values that are no command") {
  const auto odd = tu::NotAnEnumerator<Command>(250U);
  CHECK(std::strcmp(ToString(odd), "Unknown") == 0);
  CHECK_EQ(GroupOf(odd), Group::Identity);
  CHECK(!IsIrreversible(odd));
  CommandSet set{};
  static_cast<void>(set.Add(odd).Add(Command::GetRandom));
  CHECK(!set.Contains(odd));
  CHECK(set.Contains(Command::GetRandom));
  CHECK(std::strcmp(ToString(tu::NotAnEnumerator<Error>(250U)), "Unknown") == 0);
}

TEST_CASE("Limits: the slow commands get the longer deadlines") {
  for (const Command c : {Command::GenerateRsaKey, Command::GenerateEcKey}) {
    CHECK_EQ(detail::ClassOf(c), CommandClass::KeyGen);
  }
  for (const Command c : {Command::Pbkdf2, Command::Hkdf, Command::TlsPerformPrf,
                          Command::TlsCalculatePreMasterSecret}) {
    CHECK_EQ(detail::ClassOf(c), CommandClass::Kdf);
  }
  for (const Command c : {Command::ReadObjectAttested, Command::ReadObjectAttributesAttested,
                          Command::ReadRsaAttested, Command::I2cmExecuteCommandSetAttested,
                          Command::RsaSign, Command::RsaDecrypt, Command::TriggerSelfTest}) {
    CHECK_EQ(detail::ClassOf(c), CommandClass::Attest);
  }
  CHECK_EQ(detail::ClassOf(Command::GetRandom), CommandClass::Fast);
}

TEST_CASE("Limits: the shortest Lc form rewrites only an extended Lc of 1 to 255 that fits") {
  CHECK_EQ(ShortestLc("80 02 00 00 00 00 02 AA BB", 64U), 7U);
  CHECK_EQ(ShortestLc("80 02 00 00 00 00 02 AA BB 00 00", 64U), 7U); // the Le is dropped
  CHECK_EQ(ShortestLc("80 02 00 00 00 00 02 AA BB", 6U), 9U);        // no room: unchanged
  CHECK_EQ(ShortestLc("80 02 00 00 00 00 00 AA", 64U), 8U);          // Lc of zero
  CHECK_EQ(ShortestLc("80 02 00 00 00 01 00 AA", 64U), 8U);          // Lc of 256
  CHECK_EQ(ShortestLc("80 02 00 00 00 00 03 AA BB", 64U), 9U);       // shorter than its Lc
  CHECK_EQ(ShortestLc("80 02 00 00 03 01 02 03", 64U), 8U);          // short already
  CHECK_EQ(ShortestLc("80 02 00 00 00 00 00", 64U), 7U);             // no data
}

TEST_CASE("Limits: the signed TLVs end at the signature tag; a malformed list gives none") {
  struct Case {
    const char* body;
    std::size_t length;
  };
  const Case cases[] = {
      {"41 01 AA 52 01 00", 3U},
      {"41 81 01 AA 52 01 00", 4U},
      {"41 82 00 01 AA 52 01 00", 5U},
      {"52 01 00", 0U},
      {"41 01 AA", 0U},       // no signature
      {"41 05 AA", 0U},       // a value past the end
      {"41 81", 0U},          // half a length
      {"41 82 00", 0U},       // half a length
      {"41 83 00 00 01", 0U}, // a length form the chip does not use
      {"", 0U},
  };
  for (const Case& c : cases) {
    const tu::Bytes body = tu::Hex(c.body);
    CHECK_EQ(detail::SignedTlvs(body.View()).size(), c.length);
  }
}
