// Areal set operations with integer coordinates and counter-clockwise/open ring models.
#include "fuzz_common.hpp"
#include <type_traits>

// Coordinate domain per selector. Boost.Geometry does its integer intersection arithmetic
// in unpromoted types: comparable_length_a/b is dx*dx+dy*dy in the coordinate type
// (strategies/cartesian/intersection.hpp), and assign() multiplies a determinant (~c^2)
// by dx in promote_integral<long long> == long long (~c^3). With full-range coordinates
// every input overflows at those few sites, so most selectors map each coordinate into
// (-Bound, Bound) (c % Bound) where those products fit -- int: 2^14 (2*(2^15)^2 < 2^31),
// long long: 2^18 (~(2^19)^3 < 2^63) -- and fuzz the overlay logic itself. Selector 4
// keeps full-range int coordinates so that overflow class stays reachable. This changes
// what the harness generates; it does not reject any input.
template <typename MP>
static bool read_in_domain(std::string const& s, MP& g, long long bound) {
    if (!fz::read(s, g)) return false;
    if (bound > 0) {
        bg::for_each_point(g, [bound](auto& p) {
            using C = typename bg::coordinate_type<std::remove_reference_t<decltype(p)>>::type;
            bg::set<0>(p, static_cast<C>(static_cast<long long>(bg::get<0>(p)) % bound));
            bg::set<1>(p, static_cast<C>(static_cast<long long>(bg::get<1>(p)) % bound));
        });
    }
    // Validity precondition of the algorithms: see fz::read_valid (doc/concept/polygon.qbk).
    bg::correct(g);
    return bg::is_valid(g);
}

template <typename MP>
static void run(std::string const& a, std::string const& b, long long bound) {
    MP g1, g2;
    if (!read_in_domain(a, g1, bound) || !read_in_domain(b, g2, bound)) return;
    try {
        MP out;
        bg::intersection(g1, g2, out);
        double s = bg::area(out);
        out.clear();
        bg::union_(g1, g2, out);
        s += bg::area(out);
        out.clear();
        bg::difference(g1, g2, out);
        out.clear();
        bg::sym_difference(g1, g2, out);
        std::string msg;
        (void)bg::is_valid(out, msg);
        (void)s;
    } catch (std::exception const&) {
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1 || size > fz::kMaxInput) return -1;
    std::string a, b;
    fz::split2(fz::as_string(data + 1, size - 1), a, b);
    using pi = bg::model::d2::point_xy<long long>;
    using pi32 = bg::model::d2::point_xy<int>;
    constexpr long long kInt = 1LL << 14, kLong = 1LL << 18;
    switch (data[0] % 5) {
    case 0: run<bg::model::multi_polygon<bg::model::polygon<pi>>>(a, b, kLong); break;
    case 1: run<bg::model::multi_polygon<bg::model::polygon<pi32>>>(a, b, kInt); break;
    case 2: run<bg::model::multi_polygon<bg::model::polygon<fz::pt, false, false>>>(a, b, 0); break;
    case 3: run<bg::model::multi_polygon<bg::model::polygon<pi, false, true>>>(a, b, kLong); break;
    default: run<bg::model::multi_polygon<bg::model::polygon<pi32>>>(a, b, 0); break;
    }
    return 0;
}
