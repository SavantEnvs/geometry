// Shared helpers for the Boost.Geometry fuzz harnesses (mayhem/ layer).
#pragma once
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>
#include <vector>

#include <boost/geometry.hpp>
#include <boost/geometry/geometries/geometries.hpp>
#include <boost/geometry/geometries/point_xy.hpp>

namespace bg = boost::geometry;

namespace fz {

using pt = bg::model::d2::point_xy<double>;
using poly = bg::model::polygon<pt>;
using mpoly = bg::model::multi_polygon<poly>;
using ls = bg::model::linestring<pt>;
using mls = bg::model::multi_linestring<ls>;
using mpt = bg::model::multi_point<pt>;
using box = bg::model::box<pt>;
using ring = bg::model::ring<pt>;
using seg = bg::model::segment<pt>;

// Libfuzzer-style bound on how much WKT one input may carry: the algorithms are
// super-linear in the number of vertices, and multi-KB inputs only slow fuzzing down.
constexpr std::size_t kMaxInput = 8192;

inline std::string as_string(const uint8_t* d, std::size_t n) {
    return std::string(reinterpret_cast<const char*>(d), n);
}

// Split the input at the first '\n' into two WKT strings.
inline void split2(const std::string& s, std::string& a, std::string& b) {
    std::size_t p = s.find('\n');
    if (p == std::string::npos) { a = s; b.clear(); }
    else { a = s.substr(0, p); b = s.substr(p + 1); }
}

// Boost.Geometry's own validity contract treats a NaN/inf coordinate as an invalid
// geometry (is_valid -> failure_invalid_coordinate); the algorithms are only defined
// on finite coordinates, so the harnesses keep to that domain.
template <typename G>
inline bool finite(G const& g) {
    bool ok = true;
    bg::for_each_point(g, [&ok](auto const& p) {
        if (!std::isfinite(static_cast<double>(bg::get<0>(p))) ||
            !std::isfinite(static_cast<double>(bg::get<1>(p))))
            ok = false;
    });
    return ok;
}

template <typename P>
inline bool finite(bg::model::box<P> const& b) {
    return finite(b.min_corner()) && finite(b.max_corner());
}

// read_wkt throws bg::read_wkt_exception (a std::exception) on malformed text.
template <typename G>
inline bool read(std::string const& s, G& g) {
    try {
        bg::read_wkt(s, g);
    } catch (std::exception const&) {
        return false;
    }
    return finite(g);
}

// Boost.Geometry's algorithms (intersection, union, relate, buffer, ...) do not check
// validity; the caller is expected to run bg::is_valid first (doc/concept/polygon.qbk:
// "The algorithms such as intersection, area, centroid, union, etc. do not check
// validity. There will be an algorithm is_valid ... which can be called (by the library
// user) before."). The algorithm harnesses therefore read, bg::correct (orientation /
// closure, which the user may fix) and then reject what is_valid still rejects.
// fuzz_validity keeps unvalidated input: is_valid itself is what it fuzzes.
template <typename G>
inline bool read_valid(std::string const& s, G& g) {
    if (!read(s, g)) return false;
    bg::correct(g);
    return bg::is_valid(g);
}

template <typename G, typename Strategy>
inline bool read_valid(std::string const& s, G& g, Strategy const& st) {
    if (!read(s, g)) return false;
    bg::correct(g, st);
    return bg::is_valid(g, st);
}

}  // namespace fz
