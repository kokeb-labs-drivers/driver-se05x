// Verifies: REQ-SE05X-011
/**
 * @file fuzz_handshakes.cpp
 * @brief Fuzz target of the session handshakes: a genuine SCP03, AESKey or UserID handshake with
 * the SCP model, where one answer of the chip is replaced by the input. Invariants: every error is
 * an enumerator, a changed INITIALIZE UPDATE answer never opens a channel, and a handshake that
 * failed leaves no session key in the crypto port.
 * @copyright Copyright (c) 2026 Kokeb Labs. SPDX-License-Identifier: MIT
 *
 * @details
 * Input layout: byte 0 picks the handshake (bits 0-1) and the 32-byte form of INITIALIZE UPDATE
 * (bit 2); byte 1 the answer to replace, from 0; the rest is the answer.
 */
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include "model/bytes.hpp"
#include "model/chip_bench.hpp"
#include "model/scp_script.hpp"
#include "model/scp_target.hpp"
#include "se05x_crypto.hpp"
#include "se05x_scp03.hpp"

using namespace se05x;

namespace {

void Check(bool ok) {
  if (!ok) {
    std::abort();
  }
}

/// The SCP model as a transport that replaces one answer.
class Swapped {
public:
  Swapped(testmodel::ScpTarget& chip, std::size_t at, ByteSpan answer) noexcept
      : chip_(chip), at_(at), answer_(answer) {}

  Result<std::size_t> Transceive(ByteSpan command, MutableByteSpan response) noexcept {
    std::array<uint8_t, 1200> genuine{};
    std::size_t n = chip_.Handle(command, MutableByteSpan{genuine});
    const std::size_t index = count_;
    ++count_;
    if (index == at_) {
      const bool same = (n == answer_.size()) &&
                        testmodel::SameBytes(genuine.data(), answer_.data(), answer_.size());
      changed_init = (command.size() > 1U) && (command[1] == 0x50U) && !same;
      n = (answer_.size() < response.size()) ? answer_.size() : response.size();
      testmodel::CopyBytes(response.data(), answer_.data(), n);
      return Result<std::size_t>::Success(n);
    }
    n = (n < response.size()) ? n : response.size();
    testmodel::CopyBytes(response.data(), genuine.data(), n);
    return (n == 0U) ? Result<std::size_t>::Failure(Error::Timeout)
                     : Result<std::size_t>::Success(n);
  }

  bool changed_init{false}; ///< The INITIALIZE UPDATE answer was another than the chip's.

private:
  testmodel::ScpTarget& chip_;
  std::size_t at_;
  ByteSpan answer_;
  std::size_t count_{0};
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
  if (size < 2U) {
    return 0;
  }
  const uint32_t mode = data[0];
  testmodel::ScpTarget chip;
  chip.SetPlatformKeys(testmodel::kPlatformEnc.data(), testmodel::kPlatformMac.data(), 16U, 0x0BU);
  chip.AddAesKey(testmodel::kAesCredential, testmodel::kAesKey.data());
  chip.AddUserId(testmodel::kUserCredential, testmodel::kUserValue.data(),
                 testmodel::kUserValue.size(), 5U);
  chip.knobs.sequence_counter = (mode & 4U) != 0U;
  Swapped wire(chip, data[1] & 3U, ByteSpan{data + 2U, size - 2U});

  testmodel::SimClock clock;
  testmodel::T1Target bus(clock, nullptr, testmodel::T1Knobs{});
  ReferenceCrypto crypto{&testmodel::FixedEntropy};
  const testmodel::BenchPlainPorts ports(bus, clock, crypto);

  Error e = Error::Ok;
  const uint32_t kind = mode & 3U;
  std::size_t base_keys = 0U;
  if (kind >= 2U) {
    session::UserIdSession<testmodel::BenchPlainPorts, Swapped> user(ports, wire);
    e = user.Open(ObjectId{testmodel::kUserCredential}, ByteSpan{testmodel::kUserValue}).error;
    Check(user.IsOpen() == (e == Error::Ok));
  } else {
    scp03::ChannelParams p{};
    p.kind = (kind == 0U) ? scp03::ChannelKind::Platform : scp03::ChannelKind::AesKeySession;
    p.credential = ObjectId{testmodel::kAesCredential};
    const ByteSpan enc =
        (kind == 0U) ? ByteSpan{testmodel::kPlatformEnc} : ByteSpan{testmodel::kAesKey};
    const ByteSpan mac =
        (kind == 0U) ? ByteSpan{testmodel::kPlatformMac} : ByteSpan{testmodel::kAesKey};
    Check(crypto.ImportKey(KeyKind::Aes128, enc, p.keys.enc) == CryptoStatus::Ok);
    Check(crypto.ImportKey(KeyKind::Aes128, mac, p.keys.mac) == CryptoStatus::Ok);
    base_keys = crypto.KeysInUse();
    scp03::Channel<testmodel::BenchPlainPorts, Swapped> channel(ports, wire);
    e = channel.Open(p).error;
    Check(channel.IsOpen() == (e == Error::Ok));
    Check((e != Error::Ok) || !wire.changed_init);
    Check((e == Error::Ok) || (crypto.KeysInUse() == base_keys));
  }
  Check(std::strcmp(ToString(e), "Unknown") != 0);
  Check(crypto.KeysInUse() == base_keys); // the channel is gone: its keys too
  return 0;
}
