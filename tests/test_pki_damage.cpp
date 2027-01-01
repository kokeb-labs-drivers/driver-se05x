/**
 * @file test_pki_damage.cpp
 * @brief PKI layer: every byte of a certificate and of a request, damaged one at a time. A parser
 * either refuses the result or returns views inside the input, and no damaged signed part ever
 * verifies.
 * @copyright Copyright (c) 2026 Kokeb Labs. SPDX-License-Identifier: MIT
 */
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>

#include "pki_test_util.hpp"
#include "se05x_pki_csr.hpp"
#include "se05x_pki_verify.hpp"
#include "se05x_pki_x509.hpp"
#include "test_harness.hpp"
#include "vectors/pki_vectors.hpp"

using namespace se05x;
using namespace se05x::pki;
using pkitest::Copy;
using pkitest::FixedVerifier;

namespace {

/// What a damaged byte becomes: another tag or value near it, and the extremes.
constexpr std::array<uint8_t, 6> kFlips{0x01U, 0x02U, 0x04U, 0x20U, 0x80U, 0xFFU};

/// Whether a view is empty or lies inside the input.
bool Inside(ByteSpan view, ByteSpan input) {
  return view.empty() || ((view.data() >= input.data()) &&
                          ((view.data() + view.size()) <= (input.data() + input.size())));
}

bool FieldsInside(const Certificate& c, ByteSpan input) {
  const std::array<ByteSpan, 10> views{c.der,           c.tbs,
                                       c.serial,        c.issuer,
                                       c.subject,       c.public_key.bytes,
                                       c.signature,     c.subject_alt_names,
                                       c.ext_key_usage, c.subject_key_id};
  return std::all_of(views.begin(), views.end(), [&](ByteSpan v) { return Inside(v, input); });
}

/// Damage every byte of a certificate; returns how many results still parse.
template <std::size_t N>
std::size_t SweepCertificate(const std::array<uint8_t, N>& good) {
  std::size_t parsed = 0U;
  for (std::size_t at = 0U; at < N; ++at) {
    for (const uint8_t flip : kFlips) {
      Copy<N> c(good);
      c.bytes[at] = static_cast<uint8_t>(c.bytes[at] ^ flip);
      const Result<Certificate> r = ParseCertificate(c.View());
      if (r.ok()) {
        ++parsed;
        CHECK(FieldsInside(r.value, c.View()));
      } else {
        CHECK(ReasonOf(r.detail) != Reason::Ok);
      }
    }
  }
  return parsed;
}

} // namespace

TEST_CASE("PKI damage: a certificate with any byte changed is refused or read inside its bounds") {
  for (const std::size_t parsed :
       {SweepCertificate(testvec::kLeafP256), SweepCertificate(testvec::kIntermediateP256),
        SweepCertificate(testvec::kLeafP384)}) {
    CHECK(parsed > 0U); // names, keys and signatures may change and still be well formed
  }
}

TEST_CASE("PKI damage: a certificate cut at any length is refused") {
  for (std::size_t n = 0U; n < testvec::kLeafP256.size(); ++n) {
    CHECK(!ParseCertificate(ByteSpan{testvec::kLeafP256}.first(n)).ok());
  }
}

// Verifies: REQ-SE05X-024
TEST_CASE("PKI damage: a certificate with one signed byte changed never verifies") {
  ReferenceCrypto crypto{&pkitest::TestEntropy};
  PortVerifier<ReferenceCrypto> verifier(crypto);
  const Result<Certificate> root = ParseCertificate(ByteSpan{testvec::kRootP256});
  REQUIRE(root.ok());
  const Result<Certificate> good = ParseCertificate(ByteSpan{testvec::kIntermediateP256});
  REQUIRE(good.ok());
  const auto verify = [&](const Certificate& c) {
    return pki::VerifySigned(verifier, crypto, root.value.public_key, c.signature_algorithm, c.tbs,
                             c.signature);
  };
  CHECK_EQ(verify(good.value), Reason::Ok);
  std::size_t checked = 0U;
  for (std::size_t at = 0U; at < testvec::kIntermediateP256.size(); at += 3U) { // ECDSA is slow
    Copy<testvec::kIntermediateP256.size()> c(testvec::kIntermediateP256);
    c.bytes[at] = static_cast<uint8_t>(c.bytes[at] ^ 0x01U);
    const Result<Certificate> r = ParseCertificate(c.View());
    if (r.ok()) {
      ++checked;
      CHECK(verify(r.value) != Reason::Ok);
    }
  }
  CHECK(checked > 20U);
}

TEST_CASE("PKI damage: a request with any byte changed is refused or read inside its bounds") {
  // The signature check always says yes here: what is refused is refused by the parser.
  FixedVerifier yes{};
  ReferenceCrypto crypto{&pkitest::TestEntropy};
  constexpr std::size_t kSize = testvec::kCsrP256.size();
  std::size_t refused = 0U;
  for (std::size_t at = 0U; at < kSize; ++at) {
    for (const uint8_t flip : kFlips) {
      Copy<kSize> c(testvec::kCsrP256);
      c.bytes[at] = static_cast<uint8_t>(c.bytes[at] ^ flip);
      const Result<CsrInfo> r = VerifyCsr(c.View(), yes, crypto);
      if (r.ok()) {
        CHECK(Inside(r.value.subject, c.View()));
        CHECK(Inside(r.value.key.bytes, c.View()));
        CHECK(Inside(r.value.attributes, c.View()));
      } else {
        ++refused;
      }
    }
  }
  CHECK(refused > kSize);
  for (std::size_t n = 0U; n < kSize; ++n) {
    CHECK(!VerifyCsr(ByteSpan{testvec::kCsrP256}.first(n), yes, crypto).ok());
  }
}

TEST_CASE("PKI time: each field just outside its range makes a time invalid") {
  const Time good{2024U, 2U, 29U, 23U, 59U, 59U};
  CHECK(IsValid(good));
  CHECK(ToUnixSeconds(good) != 0U);
  const std::array<Time, 12> bad{Time{1949U, 2U, 28U, 0U, 0U, 0U},
                                 Time{10000U, 1U, 1U, 0U, 0U, 0U},
                                 Time{2024U, 0U, 1U, 0U, 0U, 0U},
                                 Time{2024U, 13U, 1U, 0U, 0U, 0U},
                                 Time{2024U, 1U, 0U, 0U, 0U, 0U},
                                 Time{2024U, 1U, 32U, 0U, 0U, 0U},
                                 Time{2023U, 2U, 29U, 0U, 0U, 0U},
                                 Time{2100U, 2U, 29U, 0U, 0U, 0U}, // a century is no leap year
                                 Time{2024U, 1U, 1U, 24U, 0U, 0U},
                                 Time{2024U, 1U, 1U, 0U, 60U, 0U},
                                 Time{2024U, 1U, 1U, 0U, 0U, 60U},
                                 Time{2024U, 4U, 31U, 0U, 0U, 0U}};
  for (const Time& t : bad) {
    CHECK(!IsValid(t));
    CHECK_EQ(ToUnixSeconds(t), 0U);
  }
  CHECK(IsValid(Time{2000U, 2U, 29U, 0U, 0U, 0U})); // a fourth century is one
  CHECK(IsValid(Time{1969U, 12U, 31U, 0U, 0U, 0U}));
  CHECK_EQ(ToUnixSeconds(Time{1969U, 12U, 31U, 0U, 0U, 0U}), 0U); // before Unix time
  CHECK_EQ(Compare(good, good), 0);
}

TEST_CASE("PKI CSR: every name attribute is written with its own identifier and limit") {
  const std::array<uint8_t, 2> two{0x43U, 0x48U};
  std::array<std::size_t, 7> sizes{};
  std::size_t n = 0U;
  for (const Attribute a :
       {Attribute::CommonName, Attribute::SerialNumber, Attribute::Country, Attribute::Locality,
        Attribute::State, Attribute::Organization, Attribute::OrganizationalUnit}) {
    Name name{};
    static_cast<void>(name.Add(a, ByteSpan{two}));
    std::array<uint8_t, 64> buffer{};
    const ByteSpan encoded = pkitest::EncodeName(name, buffer);
    bool empty = true;
    CHECK_EQ(CheckName(encoded, empty), Reason::Ok);
    CHECK(!empty);
    sizes[n] = encoded.size();
    ++n;
  }
  CHECK(std::all_of(sizes.begin(), sizes.end(), [&](std::size_t s) { return s == sizes[0]; }));
}
