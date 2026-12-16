// Linear/areal, linear/linear and pointlike overlay; linestring clipping by a box.
#include "fuzz_common.hpp"

template <typename G1, typename G2, typename Out>
static void ops(G1 const& g1, G2 const& g2) {
    Out out;
    bg::intersection(g1, g2, out);
    out.clear();
    bg::difference(g1, g2, out);
}

template <typename G1, typename G2>
static bool both(std::string const& a, std::string const& b, G1& g1, G2& g2) {
    if (!fz::read_valid(a, g1) || !fz::read_valid(b, g2)) return false;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1 || size > fz::kMaxInput) return -1;
    std::string a, b;
    fz::split2(fz::as_string(data + 1, size - 1), a, b);
    try {
        switch (data[0] % 6) {
        case 0: {
            fz::mls g1; fz::mpoly g2;
            if (both(a, b, g1, g2)) ops<fz::mls, fz::mpoly, fz::mls>(g1, g2);
            break;
        }
        case 1: {
            fz::mls g1, g2;
            if (both(a, b, g1, g2)) {
                ops<fz::mls, fz::mls, fz::mls>(g1, g2);
                fz::mls u; bg::union_(g1, g2, u);
                fz::mls sd; bg::sym_difference(g1, g2, sd);
                fz::mpt ip; bg::intersection(g1, g2, ip);
            }
            break;
        }
        case 2: {
            fz::mpt g1, g2;
            if (both(a, b, g1, g2)) {
                ops<fz::mpt, fz::mpt, fz::mpt>(g1, g2);
                fz::mpt u; bg::union_(g1, g2, u);
                fz::mpt sd; bg::sym_difference(g1, g2, sd);
            }
            break;
        }
        case 3: {
            fz::mpt g1; fz::mls g2;
            if (both(a, b, g1, g2)) ops<fz::mpt, fz::mls, fz::mpt>(g1, g2);
            break;
        }
        case 4: {
            fz::mpt g1; fz::mpoly g2;
            if (both(a, b, g1, g2)) ops<fz::mpt, fz::mpoly, fz::mpt>(g1, g2);
            break;
        }
        default: {
            fz::ls g1; fz::box g2;
            if (both(a, b, g1, g2)) { fz::mls out; bg::intersection(g1, g2, out); }
            break;
        }
        }
    } catch (std::exception const&) {
    }
    return 0;
}
