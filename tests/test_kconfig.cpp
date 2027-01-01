/**
 * @file test_kconfig.cpp
 * @brief KconfigDefaults(): the defaults without Kconfig, and menuconfig values when they are set.
 *
 * Built twice: without CONFIG_ macros (KCONFIG_SET undefined) and with the values an sdkconfig.h
 * would define (KCONFIG_SET=1, see tests/CMakeLists.txt).
 */
#include "se05x_kconfig.hpp"
#include "test_harness.hpp"

#ifdef KCONFIG_SET
TEST_CASE("Kconfig values reach the Config") {
  const se05x::Config c = se05x::KconfigDefaults();
  CHECK_EQ(c.boot_wait_ms, 50U);
  CHECK_EQ(c.atr_poll_budget_ms, 500U);
  CHECK_EQ(c.frame_retries, 5U);
  CHECK_EQ(c.scp_policy, se05x::ScpPolicy::Require);
  CHECK(!c.probe_capabilities);
  CHECK_EQ(c.flavour, se05x::TransportFlavour::Auto); // not a Kconfig option: default
  CHECK_EQ(se05x::Validate(c), se05x::Error::Ok);
}
#else
TEST_CASE("Without Kconfig, KconfigDefaults() equals Config{}") {
  const se05x::Config c = se05x::KconfigDefaults();
  const se05x::Config d{};
  CHECK_EQ(c.boot_wait_ms, d.boot_wait_ms);
  CHECK_EQ(c.atr_poll_budget_ms, d.atr_poll_budget_ms);
  CHECK_EQ(c.frame_retries, d.frame_retries);
  CHECK_EQ(c.scp_policy, d.scp_policy);
  CHECK_EQ(c.probe_capabilities, d.probe_capabilities);
}
#endif
