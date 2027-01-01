/**
 * @file test_log_numbers.cpp
 * @brief The numbers a log record or a `Detail` carries (docs/status-words.md): each error, layer
 * and PKI reason keeps its value, so a record written by one release reads the same in the next.
 * @copyright Copyright (c) 2026 Kokeb Labs. SPDX-License-Identifier: MIT
 */
#include <array>
#include <cstddef>
#include <cstdint>

#include "se05x_pki_types.hpp"
#include "se05x_status.hpp"
#include "test_harness.hpp"

using namespace se05x;

namespace {

/// `in_order[i]` has the value `first + i`.
template <typename E, std::size_t N>
void CheckNumbers(const std::array<E, N>& in_order, std::size_t first) {
  for (std::size_t i = 0U; i < N; ++i) {
    CHECK_EQ(static_cast<std::size_t>(in_order[i]), first + i);
  }
}

} // namespace

TEST_CASE("Log numbers: every error keeps its value, the chip's own from 16 on") {
  CheckNumbers(std::array{Error::Ok, Error::NotInitialized, Error::InvalidArgument, Error::Bus,
                          Error::Timeout, Error::DeviceIdMismatch, Error::Crc, Error::Busy,
                          Error::DeviceFault, Error::Unsupported},
               0U);
  CheckNumbers(std::array{Error::BufferTooSmall,
                          Error::WrongState,
                          Error::Nack,
                          Error::BusStuck,
                          Error::TransportDead,
                          Error::FrameError,
                          Error::Resynced,
                          Error::NeedsReselect,
                          Error::ObjectNotFound,
                          Error::ObjectExists,
                          Error::PolicyDenied,
                          Error::PolicyInvalid,
                          Error::AuthFailed,
                          Error::AuthLocked,
                          Error::ConditionsNotSatisfied,
                          Error::MemoryFull,
                          Error::SecureChannelError,
                          Error::AttestationInvalid,
                          Error::Counterfeit,
                          Error::IrreversibleNotConfirmed,
                          Error::ChipSwUnknown,
                          Error::CryptoFailure,
                          Error::NotImplemented,
                          Error::ThroughputLimited},
               16U);
}

TEST_CASE("Log numbers: every layer and PKI reason keeps its value") {
  CheckNumbers(std::array{Layer::None, Layer::Port, Layer::T1, Layer::Apdu, Layer::Scp03,
                          Layer::EcKey, Layer::Gp, Layer::Device, Layer::Hrot, Layer::Pki},
               0U);
  CheckNumbers(std::array{pki::Reason::Ok,
                          pki::Reason::Truncated,
                          pki::Reason::HighTagNumber,
                          pki::Reason::IndefiniteLength,
                          pki::Reason::NonMinimalLength,
                          pki::Reason::LengthTooLarge,
                          pki::Reason::TrailingData,
                          pki::Reason::TooDeep,
                          pki::Reason::UnexpectedTag,
                          pki::Reason::BadInteger,
                          pki::Reason::BadBoolean,
                          pki::Reason::BadBitString,
                          pki::Reason::BadOid,
                          pki::Reason::BadString,
                          pki::Reason::BadTime,
                          pki::Reason::BadNull,
                          pki::Reason::UnsupportedVersion,
                          pki::Reason::UnsupportedAlgorithm,
                          pki::Reason::UnsupportedCurve,
                          pki::Reason::BadPublicKey,
                          pki::Reason::AlgorithmMismatch,
                          pki::Reason::UnknownCriticalExtension,
                          pki::Reason::DuplicateExtension,
                          pki::Reason::BadExtension,
                          pki::Reason::UniqueIdPresent,
                          pki::Reason::BadName,
                          pki::Reason::BadSignatureValue,
                          pki::Reason::NameMismatch,
                          pki::Reason::SignatureInvalid,
                          pki::Reason::NotYetValid,
                          pki::Reason::Expired,
                          pki::Reason::NotCa,
                          pki::Reason::KeyCertSignMissing,
                          pki::Reason::PathLengthExceeded,
                          pki::Reason::ChainTooLong,
                          pki::Reason::NoTrustAnchor,
                          pki::Reason::LeafKeyUsageMissing,
                          pki::Reason::LeafIsCa,
                          pki::Reason::CurveNotSupported,
                          pki::Reason::CryptoFailure,
                          pki::Reason::NoTime,
                          pki::Reason::EmptyInput,
                          pki::Reason::BufferTooSmall,
                          pki::Reason::InvalidInput,
                          pki::Reason::TooManyEntries,
                          pki::Reason::SignerFailed,
                          pki::Reason::SignerOutputInvalid,
                          pki::Reason::ObjectTooLarge,
                          pki::Reason::PolicyAllowsWrite,
                          pki::Reason::ReadBackMismatch,
                          pki::Reason::NotACertificate},
               0U);
}
