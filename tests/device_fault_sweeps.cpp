/**
 * @file device_fault_sweeps.cpp
 * @brief One fault at every step of a whole job: crypto call n fails, chip command n is refused,
 * or frame n is lost, for every n until the job runs without meeting the fault.
 * @copyright Copyright (c) 2026 Kokeb Labs. SPDX-License-Identifier: MIT
 *
 * @details
 * A job that met a fault reports an error, or the driver repaired it: a frame sent again, or a
 * session that would not close ended by selecting the applet again. Whatever happened, `Close()`
 * releases every session key, and the same device then opens and answers again.
 */
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>

#include "hrot_bench.hpp"
#include "model/faulty_crypto.hpp"
#include "test_harness.hpp"

using namespace se05x;
using testmodel::ChipBench;
using testmodel::ChipModel;

namespace {

constexpr uint32_t kMost = 600U; ///< More steps than any job here has; reaching it is a failure.
constexpr ObjectId kKey{0x00001001U};

/// A key the job may sign with and delete again.
Policy JobPolicy() {
  return PolicyBuilder<AppletGeneration::V7, ObjectClass::EcKeyPair, Profile::Open>{}
      .ForAllOthers()
      .Allow<Rule::Sign>()
      .Allow<Rule::Delete>()
      .WithReason(OpenReason::Laboratory)
      .Build()
      .value;
}

/// What a job does besides a key and a signature.
struct Job {
  bool platform{false}; ///< Platform SCP03 from `Open()` on.
  bool session{false};  ///< An AESKey session around the key.
  bool attested{false}; ///< A verified attested read at the end.
};

template <typename Bench>
Bench MakeBench(const Job& job) {
  return Bench(testmodel::kSe050E, testmodel::T1Knobs{},
               job.platform ? testmodel::ScpRequired() : Config{});
}

/// A verified read of the chip's ECKA public key.
template <typename Bench>
Error AttestedRead65(Bench& b) {
  std::array<uint8_t, 65> data{};
  std::array<uint8_t, 80> signature{};
  ReadObjectAttestedArgs a{};
  a.id = FromReserved(ReservedId::EcKeySession);
  a.attestation_key = ObjectId{ChipModel::kAttestKey};
  a.data_out = MutableByteSpan{data};
  a.signature_out = MutableByteSpan{signature};
  const std::array<uint8_t, 65> trusted = b.chip.AttestPublic();
  return b.device.ReadVerified(a, std::span<const uint8_t, 65>{trusted}).error;
}

/// Make a key, sign with it, delete it.
template <typename Bench>
Error SignOnce(Bench& b) {
  const Policy policy = JobPolicy();
  Error e = b.device.GenerateEcKey(kKey, policy, EcCurve::NistP256).error;
  std::array<uint8_t, 80> signature{};
  if (e == Error::Ok) {
    e = b.device
            .EcdsaSign(kKey, EcSignAlgo::Sha256, ByteSpan{testmodel::kDigestAbc},
                       MutableByteSpan{signature})
            .error;
  }
  return (e == Error::Ok) ? b.device.DeleteObject(kKey).error : e;
}

/// The whole job on a closed device; the first error ends it.
template <typename Bench>
Error Run(Bench& b, const Job& job) {
  Error e = b.device.Open().error;
  if ((e == Error::Ok) && job.session) {
    const AesKeySessionParams params = b.AesParams();
    e = params.keys.enc.IsValid() ? b.device.BeginAesKeySession(params).error
                                  : Error::CryptoFailure; // the test's own import met the fault
    if (e == Error::Ok) {
      e = SignOnce(b);
    }
    if (e == Error::Ok) {
      e = b.device.EndSession().error;
    }
    static_cast<void>(b.crypto.ReleaseKey(params.keys.enc));
  } else if (e == Error::Ok) {
    e = SignOnce(b);
  } else {
    return e;
  }
  return (job.attested && (e == Error::Ok)) ? AttestedRead65(b) : e;
}

/// After a fault: the state agrees with the session; `Close()` leaves no session key in the crypto
/// port; the device opens and answers again.
template <typename Bench>
void CheckAfter(Bench& b, uint32_t n) {
  CHECK_EQ(b.device.State() == DeviceState::InSession, b.device.Session() != SessionKind::None);
  static_cast<void>(b.device.Close());
  const std::size_t held = b.crypto.KeysInUse();
  Error again = b.device.Open().error;
  if (again == Error::BusStuck) {
    again = b.device.PowerCycle().error; // the cure the API guide gives for it
  }
  std::array<uint8_t, 8> random{};
  if (again == Error::Ok) {
    again = b.device.GetRandom(MutableByteSpan{random}).error;
  }
  if ((held != 2U) || (again != Error::Ok)) {
    static_cast<void>(std::printf("    step %u: %zu keys held, then %s\n", static_cast<unsigned>(n),
                                  held, ToString(again)));
  }
  CHECK_EQ(held, 2U); // the two platform keys
  CHECK_EQ(again, Error::Ok);
}

constexpr auto kKeySlot = hrot::Slot::At<0>();
constexpr auto kAnchorSlot = hrot::Slot::At<1>();
constexpr auto kData = hrot::DataSlot::At<0>();
constexpr auto kCounter = hrot::CounterSlot::At<0>();

/// Keep the first error.
void Then(Error& first, Error next) {
  first = (first == Error::Ok) ? next : first;
}

/// One pass over the facade: keys, a trust anchor, data and a counter. The first error ends it.
template <typename Facade>
Error FacadeJob(Facade& f) {
  const hrot::Digest digest{testmodel::kDigestAbc};
  const auto key = f.template Provision<hrot::KeyUse::Sign>(kKeySlot);
  Error e = key.error;
  const auto pub = (e == Error::Ok) ? f.GetPublicKey(key.value) : Result<hrot::EcPublicKey>{};
  Then(e, pub.error);
  const auto sig = (e == Error::Ok) ? f.Sign(key.value, digest) : Result<hrot::Signature>{};
  Then(e, sig.error);
  if (e == Error::Ok) {
    const auto anchor = f.ImportPublicKey(kAnchorSlot, pub.value);
    Then(e, anchor.error);
    if (e == Error::Ok) {
      Then(e, f.VerifySignature(anchor.value, digest, sig.value.View()).error);
    }
  }
  if (e == Error::Ok) {
    Then(e, f.template Find<hrot::KeyUse::Sign>(kKeySlot).error);
  }
  const std::array<uint8_t, 300> data{0x5AU}; // two chunks
  std::array<uint8_t, 300> back{};
  if (e == Error::Ok) {
    Then(e, f.Store(kData, ByteSpan{data}, hrot::Protection::Secret).error);
  }
  if (e == Error::Ok) {
    Then(e, f.Load(kData, MutableByteSpan{back}, hrot::Protection::Secret).error);
  }
  if (e == Error::Ok) {
    Then(e, f.CreateCounter(kCounter, 5U).error);
  }
  if (e == Error::Ok) {
    Then(e, f.CounterIncrement(kCounter).error);
  }
  if (e == Error::Ok) {
    Then(e, f.RaiseCounterTo(kCounter, 9U).error);
  }
  if (e == Error::Ok) {
    Then(e, f.Identify().error);
  }
  if (e == Error::Ok) {
    Then(e, f.Erase(kData).error);
  }
  return e;
}

testmodel::T1Knobs Throttle(uint32_t after) {
  testmodel::T1Knobs k{};
  k.base.throttle_enabled = true;
  k.base.throttle_after = after;
  return k;
}

} // namespace

// Verifies: REQ-SE05X-011
TEST_CASE("Sweep: whichever crypto call fails, the job fails and every session key is released") {
  for (const Job& job : {Job{.platform = true, .attested = true}, Job{.session = true}}) {
    auto clean = MakeBench<testmodel::FaultyBench>(job);
    REQUIRE(clean.GivePlatformKeys());
    REQUIRE(Run(clean, job) == Error::Ok);
    uint32_t n = 1U;
    for (; n < kMost; ++n) {
      auto b = MakeBench<testmodel::FaultyBench>(job);
      REQUIRE(b.GivePlatformKeys());
      b.crypto.FailAt(n);
      const Error e = Run(b, job);
      if (!b.crypto.hit) {
        CHECK_EQ(e, Error::Ok);
        break;
      }
      // Only `EndSession()` may repair a crypto failure: selecting the applet ends the session too.
      CHECK((e != Error::Ok) || (b.chip.selects > clean.chip.selects));
      CheckAfter(b, n);
    }
    CHECK(n < kMost);
    CHECK(n > 20U); // the sweep really went through the job
  }
}

TEST_CASE("Sweep: whichever command the chip refuses, the device works again after Close") {
  for (const uint16_t sw : {uint16_t{0x6985U}, uint16_t{0x6A82U}, uint16_t{0x66A6U}}) {
    for (const Job& job : {Job{.platform = true}, Job{.session = true, .attested = true}}) {
      uint32_t n = 0U;
      for (; n < kMost; ++n) {
        auto b = MakeBench<ChipBench>(job);
        REQUIRE(b.GivePlatformKeys());
        b.chip.knobs.inject_sw = sw;
        b.chip.knobs.inject_count = 1U;
        b.chip.knobs.inject_skip = n;
        const Error e = Run(b, job);
        if (b.chip.knobs.inject_count != 0U) {
          CHECK_EQ(e, Error::Ok);
          break;
        }
        CheckAfter(b, n);
      }
      CHECK(n < kMost);
      CHECK(n > 5U);
    }
  }
}

// Verifies: REQ-SE05X-003
TEST_CASE("Sweep: whichever frame is damaged or lost, the device works again after Close") {
  const Job job{.session = true};
  for (const testmodel::Fault fault :
       {testmodel::Fault::Drop, testmodel::Fault::CorruptCrc, testmodel::Fault::BadNad,
        testmodel::Fault::CorruptPcb, testmodel::Fault::AllIdle, testmodel::Fault::StuckBus}) {
    uint32_t n = 0U;
    for (; n < kMost; ++n) {
      auto b = MakeBench<ChipBench>(job);
      REQUIRE(b.GivePlatformKeys());
      b.t1.SetFault(0U, n, fault);
      static_cast<void>(Run(b, job));
      if (b.t1.frames_out <= n) { // the model counts frames from 0
        break;
      }
      b.t1.SetFault(0U, 0U, testmodel::Fault::None);
      CheckAfter(b, n);
    }
    CHECK(n < kMost);
    CHECK(n > 10U);
  }
}

// Verifies: REQ-SE05X-004
TEST_CASE("Sweep: the throughput limit at any APDU is reported, and the device works again") {
  for (const Job& job : {Job{.platform = true}, Job{.session = true}}) {
    uint32_t n = 1U;
    for (; n < kMost; ++n) {
      ChipBench b(testmodel::kSe050E, Throttle(n),
                  job.platform ? testmodel::ScpRequired() : Config{});
      REQUIRE(b.GivePlatformKeys());
      const Error e = Run(b, job);
      if (e == Error::Ok) {
        break; // the whole job fits below the limit
      }
      CHECK_EQ(e, Error::ThroughputLimited);
      b.t1.Knobs().base.throttle_enabled = false;
      CheckAfter(b, n);
    }
    CHECK(n < kMost);
    CHECK(n > 5U);
  }
}

// Verifies: REQ-SE05X-003
TEST_CASE("Sweep: a bus that sticks for good at any frame ends in an error, never in a hang") {
  for (const Job& job : {Job{.platform = true}, Job{.session = true}}) {
    uint32_t n = 0U;
    for (; n < kMost; ++n) {
      testmodel::ChipPlainBench b(testmodel::kSe050E, testmodel::T1Knobs{},
                                  job.platform ? testmodel::ScpRequired() : Config{});
      REQUIRE(b.GivePlatformKeys());
      b.t1.SetFault(0U, n, testmodel::Fault::StuckBus); // no reset port: nothing can clear it
      const Error e = Run(b, job);
      if (b.t1.frames_out <= n) { // the model counts frames from 0
        CHECK_EQ(e, Error::Ok);
        break;
      }
      CHECK(e != Error::Ok);
      CHECK_EQ(b.device.Session(), SessionKind::None);
      CHECK(!b.device.Recover().ok());
      static_cast<void>(b.device.Close());
      CHECK_EQ(b.crypto.KeysInUse(), 2U);
    }
    CHECK(n < kMost);
    CHECK(n > 10U);
  }
}

// Verifies: REQ-SE05X-018
TEST_CASE("Sweep: whichever command of a facade call the chip refuses, the call reports it") {
  uint32_t n = 0U;
  for (; n < kMost; ++n) {
    testmodel::HrotBench t;
    REQUIRE(t.Open());
    t.bench.chip.knobs.inject_sw = 0x6985U;
    t.bench.chip.knobs.inject_count = 1U;
    t.bench.chip.knobs.inject_skip = n;
    const Error e = FacadeJob(t.facade);
    if (t.bench.chip.knobs.inject_count != 0U) {
      CHECK_EQ(e, Error::Ok);
      break;
    }
    CHECK(e != Error::Ok);
    // What was stored before the fault reads back whole, or not at all.
    std::array<uint8_t, 300> back{};
    const auto load = t.facade.Load(kData, MutableByteSpan{back}, hrot::Protection::Secret);
    CHECK(!load.ok() || (load.value == back.size()));
  }
  CHECK(n < kMost);
  CHECK(n > 20U);
}
