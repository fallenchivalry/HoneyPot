#include <string>

#include "common/hp_test.h"
#include "wire.h"

HP_TEST(wire_scaffold_links) { HP_CHECK(std::string(hp::wire::version()).size() > 0); }

// TODO(B): golden byte arrays per header, writer->reader->parser round trip,
// truncated/garbage input must fail cleanly, generated traces replay end to end.

HP_TEST_MAIN()
