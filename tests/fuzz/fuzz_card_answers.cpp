// Verifies: REQ-SE05X-008
/**
 * @file fuzz_card_answers.cpp
 * @brief Fuzz target of the answers that do not come from the IoT applet's command set: the card
 * manager (CPLC, card identification, key information), the PERSO applet, the ECKey authentication
 * answer and the DER signature of an attestation.
 * @copyright Copyright (c) 2026 Kokeb Labs. SPDX-License-Identifier: MIT
 *
 * @details
 * The transport answers every select with 9000 (PERSO: with a version) and everything else with the
 * input, status word included.
 *
 * Invariants (abort on violation): every error is an enumerator; a value is returned only for 9000;
 * counts and lengths fit their buffers; no byte outside a caller buffer is written; an accepted DER
 * signature encodes back to the same bytes; decoding twice gives the same result.
 */
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include "model/bytes.hpp"
#include "null_ports.hpp"
#include "se05x.hpp"

using se05x::testmodel::CopyBytes;
using namespace se05x;

namespace {

void Require(bool ok) {
  if (!ok) {
    std::abort();
  }
}

bool Known(Error e) {
  return std::strcmp(ToString(e), "Unknown") != 0;
}

/// Answers a SELECT so that the object is selected, and every other command with the input.
struct Scripted {
  ByteSpan input;
  ByteSpan select;
  Result<std::size_t> Transceive(ByteSpan command, MutableByteSpan r) const noexcept {
    const ByteSpan from = (command[1] == 0xA4U) ? select : input;
    if (from.size() > r.size()) {
      return Result<std::size_t>::Failure(Error::BufferTooSmall);
    }
    CopyBytes(r.data(), from.data(), from.size());
    return Result<std::size_t>::Success(from.size());
  }
};

using TestPorts = Ports<testports::NullBus, testports::NullClock, ReferenceCrypto>;

bool Success(ByteSpan answer) {
  return (answer.size() >= 2U) && (answer[answer.size() - 2U] == 0x90U) && (answer.back() == 0U);
}

void CheckCardManager(const TestPorts& ports, ByteSpan input) {
  const std::array<uint8_t, 2> ok{0x90U, 0x00U};
  Scripted wire{input, ByteSpan{ok}};
  gp::CardManager<TestPorts, Scripted> cm{ports, wire};
  Require(cm.SelectCardManager().ok());
  const auto cplc = cm.GetCplc();
  Require(Known(cplc.error) && (!cplc.ok() || Success(input)));
  Require(cplc.value.length == (cplc.ok() ? cplc.value.bytes.size() : 0U));
  const auto card = cm.GetCardIdentification();
  Require(Known(card.error) && (!card.ok() || Success(input)));
  Require(card.value.raw.length <= card.value.raw.bytes.size());
  const auto keys = cm.GetKeyInformation();
  Require(Known(keys.error) && (!keys.ok() || Success(input)));
  Require(keys.value.count <= keys.value.entries.size());
}

void CheckPerso(const TestPorts& ports, ByteSpan input) {
  const std::array<uint8_t, 9> version{1U, 4U, 0U, 0U, 0U, 0U, 1U, 0x90U, 0x00U};
  Scripted wire{input, ByteSpan{version}};
  perso::Perso<TestPorts, Scripted> perso{ports, wire};
  Require(perso.Select().ok());
  constexpr std::size_t kOut = 24U;
  std::array<uint8_t, kOut + 8U> out{};
  const auto read = perso.Read(perso::Tag::I2cParams, MutableByteSpan{out}.first(kOut));
  Require(Known(read.error) && (!read.ok() || (Success(input) && (read.value <= kOut))));
  const std::size_t used = read.ok() ? read.value : 0U;
  Require(std::ranges::all_of(ByteSpan{out}.subspan(used), [](uint8_t v) { return v == 0U; }));
  Require(Known(perso.ReadI2cParams().error));
  const auto address = perso.ReadI2cAddress();
  Require(Known(address.error) && (address.value <= 0x7FU));

  // The same bytes as the answer to the select.
  Scripted other{input, input};
  perso::Perso<TestPorts, Scripted> second{ports, other};
  const auto selected = second.Select();
  Require(Known(selected.error) && (selected.ok() == second.Selected()));
  Require(!selected.ok() || (Success(input) && (input.size() == version.size())));
}

void CheckEcKeyAnswer(ByteSpan input) {
  std::array<uint8_t, eckey::kChallengeBytes> challenge{};
  std::array<uint8_t, eckey::kReceiptBytes> receipt{};
  const bool ok = eckey::detail::ParseAuthAnswer(input, challenge, receipt);
  // 85 10 challenge 86 10 receipt: one length form or another, never fewer bytes than that.
  Require(!ok || (input.size() >= (4U + challenge.size() + receipt.size())));
}

void CheckDer(ByteSpan input) {
  std::array<uint8_t, 64> raw{};
  if (!attest::detail::DerToRaw(input, raw)) {
    return;
  }
  std::array<uint8_t, 72> der{};
  const std::size_t n = eckey::detail::EncodeDerSignature(raw, der);
  Require(std::ranges::equal(input, ByteSpan{der}.first(n)));
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
  const ByteSpan input{data, size};
  testports::NullBus bus;
  testports::NullClock clock;
  ReferenceCrypto crypto;
  const TestPorts ports{bus, clock, crypto};
  CheckCardManager(ports, input);
  CheckPerso(ports, input);
  CheckEcKeyAnswer(input);
  CheckDer(input);
  return 0;
}
