#pragma once
// hp contract v1 -- FROZEN (see README).
// One-header test macros so no test library is needed.
//
//   #include "common/hp_test.h"
//   HP_TEST(addition_works) { HP_CHECK_EQ(1 + 1, 2); }
//   HP_TEST_MAIN()
#include <cstdio>
#include <vector>

namespace hp {
namespace test {

struct Case {
    const char* name;
    void (*fn)();
};

inline std::vector<Case>& registry() {
    static std::vector<Case> r;
    return r;
}
inline int& failures() {
    static int f = 0;
    return f;
}

struct Registrar {
    Registrar(const char* name, void (*fn)()) { registry().push_back(Case{name, fn}); }
};

inline void report_fail(const char* file, int line, const char* what) {
    std::fprintf(stderr, "  FAIL %s:%d: %s\n", file, line, what);
    ++failures();
}

inline int run_all() {
    int failed_cases = 0;
    for (const Case& c : registry()) {
        const int before = failures();
        c.fn();
        const bool ok = failures() == before;
        std::printf("[%s] %s\n", ok ? " ok " : "FAIL", c.name);
        if (!ok) ++failed_cases;
    }
    std::printf("%zu test(s), %d failed\n", registry().size(), failed_cases);
    return failed_cases == 0 ? 0 : 1;
}

}  // namespace test
}  // namespace hp

#define HP_TEST(name)                                          \
    static void name();                                        \
    static ::hp::test::Registrar hp_registrar_##name(#name, &name); \
    static void name()

#define HP_CHECK(cond)                                                    \
    do {                                                                  \
        if (!(cond)) ::hp::test::report_fail(__FILE__, __LINE__, #cond);  \
    } while (0)

#define HP_CHECK_EQ(a, b)                                                           \
    do {                                                                            \
        if (!((a) == (b))) ::hp::test::report_fail(__FILE__, __LINE__, #a " == " #b); \
    } while (0)

#define HP_TEST_MAIN() \
    int main() { return ::hp::test::run_all(); }
