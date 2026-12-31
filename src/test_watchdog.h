#pragma once

namespace fc::test_watchdog {

#if defined(DAFFY_TEST_WATCHDOG) && DAFFY_TEST_WATCHDOG
// A remote-incident failsafe: end this process after the fixed two-minute
// window, even if the UI or the core is wedged.
void start();
#else
inline void start() noexcept {}
#endif

} // namespace fc::test_watchdog
