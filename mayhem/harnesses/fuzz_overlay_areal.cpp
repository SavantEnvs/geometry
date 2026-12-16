// Two WKT multi-polygons (split at the first '\n') -> the four areal set operations.
// Reaches io/wkt/read.hpp and algorithms/detail/overlay/** (get_turns, enrich,
// graph/traverse_graph.hpp).
#include "fuzz_common.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > fz::kMaxInput) return -1;
    std::string a, b;
    fz::split2(fz::as_string(data, size), a, b);
    fz::mpoly g1, g2;
    if (!fz::read_valid(a, g1) || !fz::read_valid(b, g2)) return -1;
    try {
        fz::mpoly out;
        bg::intersection(g1, g2, out);
        double s = bg::area(out);
        out.clear();
        bg::union_(g1, g2, out);
        s += bg::area(out);
        out.clear();
        bg::difference(g1, g2, out);
        s += bg::area(out);
        out.clear();
        bg::sym_difference(g1, g2, out);
        s += bg::area(out);
        (void)s;
    } catch (std::exception const&) {
    }
    return 0;
}
