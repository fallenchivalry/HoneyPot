#include <string>

#include "common/hp_test.h"
#include "core.h"

HP_TEST(core_scaffold_links) { HP_CHECK(std::string(hp::core::version()).size() > 0); }

// TODO(A): per-structure unit tests, randomized differential tests against std::
// containers, and engine scenario tests driven by hp::ScriptedSource.

HP_TEST_MAIN()
