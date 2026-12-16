// Raw .shp bytes -> read_shapefile (extensions/gis/io/shapefile) for each geometry kind.
#include "fuzz_common.hpp"
#include <sstream>
#include <boost/geometry/extensions/gis/io/shapefile/read.hpp>
#include <boost/geometry/strategies/io/cartesian.hpp>
#include <boost/geometry/strategies/relate/cartesian.hpp>

// The polygon reader still asks its strategy for the pre-umbrella accessors
// (point_order_strategy_type / get_point_in_geometry_strategy), which the default
// strategies::io::cartesian<> no longer has. Supply them through the public 3-argument
// read_shapefile(is, range, strategy) overload instead of editing the extension.
struct shp_strategy : bg::strategies::io::cartesian<> {
    using point_order_strategy_type = bg::strategy::point_order::cartesian<>;
    point_order_strategy_type get_point_order_strategy() const { return {}; }
    template <typename G1, typename G2>
    struct point_in_geometry_strategy { using type = bg::strategies::relate::cartesian<>; };
    template <typename G1, typename G2>
    bg::strategies::relate::cartesian<> get_point_in_geometry_strategy() const { return {}; }
};

template <typename G>
static void run(std::string const& s) {
    std::istringstream is(s, std::ios::in | std::ios::binary);
    std::vector<G> v;
    try {
        bg::read_shapefile(is, v, shp_strategy());
        for (auto const& g : v) (void)bg::num_points(g);
    } catch (std::exception const&) {
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > 65536) return -1;
    std::string s = fz::as_string(data, size);
    run<fz::pt>(s);
    run<fz::mpt>(s);
    run<fz::ls>(s);
    run<fz::mls>(s);
    run<fz::poly>(s);
    run<fz::mpoly>(s);
    return 0;
}
