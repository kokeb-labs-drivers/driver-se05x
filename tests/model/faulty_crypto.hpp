/**
 * @file faulty_crypto.hpp
 * @brief The reference crypto with one failing call: the fault sweeps let call number n fail, for
 * every n, and check that the driver reports it and can start again.
 * @copyright Copyright (c) 2026 Kokeb Labs. SPDX-License-Identifier: MIT
 */
#ifndef SE05X_TESTS_MODEL_FAULTY_CRYPTO_HPP
#define SE05X_TESTS_MODEL_FAULTY_CRYPTO_HPP

#include <cstddef>
#include <cstdint>
#include <span>

#include "model/chip_bench.hpp"
#include "se05x_crypto.hpp"

namespace se05x::testmodel {

/** @brief A crypto port that fails call number `fail_at`. Releasing a key never fails: a port
 * can always forget a key. */
class FaultyCrypto : public CryptoInterface<FaultyCrypto> {
public:
  explicit FaultyCrypto(ReferenceCrypto::EntropySource entropy) noexcept : real_(entropy) {}

  CryptoStatus ImportKey(KeyKind kind, ByteSpan key, KeyRef& out) noexcept {
    return fails() ? CryptoStatus::Failed : real_.ImportKey(kind, key, out);
  }
  CryptoStatus ReleaseKey(KeyRef key) noexcept {
    return real_.ReleaseKey(key);
  }
  CryptoStatus AesCmac(KeyRef key, ByteSpan message, std::span<uint8_t, 16> mac) noexcept {
    return fails() ? CryptoStatus::Failed : real_.AesCmac(key, message, mac);
  }
  CryptoStatus AesCbc(KeyRef key, bool encrypt, std::span<uint8_t, 16> iv,
                      MutableByteSpan data) noexcept {
    return fails() ? CryptoStatus::Failed : real_.AesCbc(key, encrypt, iv, data);
  }
  CryptoStatus GenerateP256(KeyRef& priv, std::span<uint8_t, 65> pub) noexcept {
    return fails() ? CryptoStatus::Failed : real_.GenerateP256(priv, pub);
  }
  CryptoStatus EcdhP256(KeyRef priv, std::span<const uint8_t, 65> peer,
                        std::span<uint8_t, 32> secret) noexcept {
    return fails() ? CryptoStatus::Failed : real_.EcdhP256(priv, peer, secret);
  }
  CryptoStatus EcdsaP256Sign(KeyRef priv, std::span<const uint8_t, 32> digest,
                             std::span<uint8_t, 64> signature) noexcept {
    return fails() ? CryptoStatus::Failed : real_.EcdsaP256Sign(priv, digest, signature);
  }
  CryptoStatus EcdsaP256Verify(std::span<const uint8_t, 65> pub,
                               std::span<const uint8_t, 32> digest,
                               std::span<const uint8_t, 64> signature) noexcept {
    return fails() ? CryptoStatus::Failed : real_.EcdsaP256Verify(pub, digest, signature);
  }
  CryptoStatus Hash(HashAlg alg, ByteSpan message, MutableByteSpan digest) noexcept {
    return fails() ? CryptoStatus::Failed : real_.Hash(alg, message, digest);
  }
  CryptoStatus Random(MutableByteSpan out) noexcept {
    return fails() ? CryptoStatus::Failed : real_.Random(out);
  }

  /** @brief Let call number `n` from now (from 1) fail; 0 stops failing. */
  void FailAt(uint32_t n) noexcept {
    left_ = n;
    hit = false;
  }
  /** @return The number of key slots in use. */
  [[nodiscard]] std::size_t KeysInUse() const noexcept {
    return real_.KeysInUse();
  }
  bool hit{false}; ///< The fault was used.

private:
  bool fails() noexcept {
    if (left_ == 0U) {
      return false;
    }
    --left_;
    hit = hit || (left_ == 0U);
    return left_ == 0U;
  }
  ReferenceCrypto real_;
  uint32_t left_{0U};
};

/// The port set and the bench of the crypto fault sweeps.
using FaultyPorts = Ports<T1Target, SimClock, FaultyCrypto, SimReset, SimLog>;
using FaultyBench = ChipBenchT<FaultyPorts>;

} // namespace se05x::testmodel

#endif // SE05X_TESTS_MODEL_FAULTY_CRYPTO_HPP
