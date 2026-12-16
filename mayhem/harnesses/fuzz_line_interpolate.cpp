// Linestrings -> line_interpolate (single point AND multi_point outputs) in cartesian,
// spherical and geographic coordinate systems, plus densify / simplify / length.
#include "fuzz_common.hpp"
#include <cstring>

template <typename P>
static void run(std::string const& s, double frac, double tol) {
    using L = bg::model::linestring<P>;
    using ML = bg::model::multi_linestring<L>;
    L l;
    if (!fz::read(s, l)) {
        ML ml;
        if (!fz::read(s, ml)) return;
        try {
            double len = bg::length(ml);
            ML d;
            if (len > 0 && std::isfinite(len)) bg::densify(ml, d, len / 64.0 + 1e-9);
        } catch (std::exception const&) {
        }
        return;
    }
    try {
        double len = bg::length(l);
        if (!std::isfinite(len)) return;
        P p;
        bg::line_interpolate(l, frac * len, p);
        bg::line_interpolate(l, frac, p);
        // Multi-point output: number of points is len/dist; keep it bounded.
        double dist = len * (0.02 + std::fabs(frac));
        if (dist > 0 && len / dist <= 512) {
            bg::model::multi_point<P> mp;
            bg::line_interpolate(l, dist, mp);
        }
        if (len > 0) {
            L d;
            bg::densify(l, d, len / 64.0 + 1e-9);
        }
        L simp;
        bg::simplify(l, simp, tol);
    } catch (std::exception const&) {
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 3 || size > fz::kMaxInput) return -1;
    // byte 0: coordinate system; byte 1: fraction of the length (may exceed 1 or be <0);
    // byte 2: simplify tolerance.
    int cs = data[0] % 3;
    double frac = (static_cast<int>(data[1]) - 32) / 128.0;
    double tol = data[2] / 16.0;
    std::string s = fz::as_string(data + 3, size - 3);
    switch (cs) {
    case 0: run<fz::pt>(s, frac, tol); break;
    case 1: run<bg::model::point<double, 2, bg::cs::spherical_equatorial<bg::degree>>>(s, frac, tol); break;
    default: run<bg::model::point<double, 2, bg::cs::geographic<bg::degree>>>(s, frac, tol); break;
    }
    return 0;
}
