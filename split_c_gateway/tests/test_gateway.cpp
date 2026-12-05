#include <string>

#include "common/hp_test.h"
#include "gateway.h"

HP_TEST(gateway_scaffold_links) { HP_CHECK(std::string(hp::gw::version()).size() > 0); }

// TODO(C): start the gateway on loopback with hp::ThresholdDetector and assert each
// Action routes to the right backend; decoy protocol tests with scripted clients.

HP_TEST_MAIN()
