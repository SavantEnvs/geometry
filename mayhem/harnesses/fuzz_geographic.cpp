// Two WKT geometries in geographic / spherical coordinates -> distance, area, length,
// azimuth, envelope, intersects, intersection with a selected geodesic formula.
#include "fuzz_common.hpp"

using gpt = bg::model::point<double, 2, bg::cs::geographic<bg::degree>>;
using spt = bg::model::point<double, 2, bg::cs::spherical_equatorial<bg::degree>>;

template <typename P, typename S>
static void run(std::string const& a, std::string const& b, S const& st, int pair) {
    using L = bg::model::linestring<P>;
    using Po = bg::model::polygon<P>;
    using MPo = bg::model::multi_polygon<Po>;
    using B = bg::model::box<P>;
    if (pair == 0) {
        L l1, l2;
        if (!fz::read_valid(a, l1, st) || !fz::read_valid(b, l2, st)) return;
        (void)bg::length(l1, st);
        if (!bg::is_empty(l1) && !bg::is_empty(l2)) (void)bg::distance(l1, l2, st);
        (void)bg::intersects(l1, l2, st);
        bg::model::multi_point<P> ip;
        bg::intersection(l1, l2, ip, st);
        B e;
        if (!bg::is_empty(l1)) bg::envelope(l1, e, st);
        if (l1.size() >= 2) (void)bg::azimuth(l1[0], l1[1], st);
    } else if (pair == 1) {
        MPo p1, p2;
        if (!fz::read_valid(a, p1, st) || !fz::read_valid(b, p2, st)) return;
        (void)bg::area(p1, st);
        (void)bg::perimeter(p1, st);
        (void)bg::intersects(p1, p2, st);
        MPo out;
        bg::intersection(p1, p2, out, st);
        out.clear();
        bg::union_(p1, p2, out, st);
        B e;
        if (!bg::is_empty(p1)) bg::envelope(p1, e, st);
    } else {
        P p;
        Po po;
        if (!fz::read_valid(a, p, st) || !fz::read_valid(b, po, st)) return;
        if (!bg::is_empty(po)) (void)bg::distance(p, po, st);
        (void)bg::within(p, po, st);
        (void)bg::area(po, st);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2 || size > fz::kMaxInput) return -1;
    std::string a, b;
    fz::split2(fz::as_string(data + 2, size - 2), a, b);
    int pair = data[1] % 3;
    namespace sg = bg::strategies;
    try {
        switch (data[0] % 5) {
        case 0: run<gpt>(a, b, sg::geographic<bg::strategy::andoyer>(), pair); break;
        case 1: run<gpt>(a, b, sg::geographic<bg::strategy::thomas>(), pair); break;
        case 2: run<gpt>(a, b, sg::geographic<bg::strategy::vincenty>(), pair); break;
        case 3: run<gpt>(a, b, sg::geographic<bg::strategy::karney>(), pair); break;
        default: run<spt>(a, b, sg::spherical<>(), pair); break;
        }
    } catch (std::exception const&) {
    }
    return 0;
}
