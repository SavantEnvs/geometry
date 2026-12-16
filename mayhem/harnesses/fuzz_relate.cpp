// Two WKT geometries -> DE-9IM relation + every spatial predicate, for a selected type pair.
#include "fuzz_common.hpp"

template <typename G1, typename G2>
static void run(std::string const& a, std::string const& b) {
    G1 g1;
    G2 g2;
    if (!fz::read_valid(a, g1) || !fz::read_valid(b, g2)) return;
    try {
        std::string m = bg::relation(g1, g2).str();
        bool r = bg::relate(g1, g2, bg::de9im::mask("T*F**F***"));
        r ^= bg::intersects(g1, g2);
        r ^= bg::disjoint(g1, g2);
        r ^= bg::within(g1, g2);
        r ^= bg::covered_by(g1, g2);
        r ^= bg::touches(g1, g2);
        r ^= bg::crosses(g1, g2);
        r ^= bg::overlaps(g1, g2);
        r ^= bg::equals(g1, g2);
        (void)m;
        (void)r;
    } catch (std::exception const&) {
    }
}

template <typename G1, typename G2>
static void run_basic(std::string const& a, std::string const& b) {
    G1 g1;
    G2 g2;
    if (!fz::read_valid(a, g1) || !fz::read_valid(b, g2)) return;
    try {
        std::string m = bg::relation(g1, g2).str();
        bool r = bg::intersects(g1, g2) ^ bg::disjoint(g1, g2) ^ bg::within(g1, g2) ^
                 bg::covered_by(g1, g2) ^ bg::touches(g1, g2);
        (void)m;
        (void)r;
    } catch (std::exception const&) {
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1 || size > fz::kMaxInput) return -1;
    std::string a, b;
    fz::split2(fz::as_string(data + 1, size - 1), a, b);
    switch (data[0] % 9) {
    case 0: run<fz::mpoly, fz::mpoly>(a, b); break;
    case 1: run<fz::poly, fz::poly>(a, b); break;
    case 2: run<fz::mls, fz::mls>(a, b); break;
    case 3: run<fz::ls, fz::ls>(a, b); break;
    case 4: run_basic<fz::mls, fz::mpoly>(a, b); break;
    case 5: run_basic<fz::ls, fz::poly>(a, b); break;
    case 6: run_basic<fz::mpt, fz::mpoly>(a, b); break;
    case 7: run_basic<fz::mpt, fz::mls>(a, b); break;
    default: run_basic<fz::pt, fz::poly>(a, b); break;
    }
    return 0;
}
