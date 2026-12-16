// WKT reader for every geometry model, then write -> re-read and cheap accessors.
#include <sstream>
#include <boost/geometry/geometries/adapted/boost_variant.hpp>
#include "fuzz_common.hpp"

template <typename G>
static void roundtrip(std::string const& s) {
    G g;
    try {
        bg::read_wkt(s, g);
    } catch (std::exception const&) {
        return;
    }
    try {
        std::ostringstream os;
        os << bg::wkt(g);
        G g2;
        bg::read_wkt(os.str(), g2);
        (void)bg::num_points(g2);
        (void)bg::num_geometries(g2);
        (void)bg::is_empty(g2);
    } catch (std::exception const&) {
    }
}

template <typename G>
static void roundtrip_measure(std::string const& s) {
    roundtrip<G>(s);
    G g;
    if (!fz::read(s, g)) return;
    try {
        (void)bg::area(g);
        (void)bg::length(g);
        (void)bg::perimeter(g);
        if (!bg::is_empty(g)) {
            auto env = bg::return_envelope<fz::box>(g);
            (void)env;
        }
    } catch (std::exception const&) {
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > fz::kMaxInput) return -1;
    std::string s = fz::as_string(data, size);
    using p3 = bg::model::point<double, 3, bg::cs::cartesian>;
    using pi = bg::model::d2::point_xy<int>;
    roundtrip<fz::pt>(s);
    roundtrip<p3>(s);
    roundtrip<pi>(s);
    roundtrip<fz::seg>(s);
    roundtrip_measure<fz::box>(s);
    roundtrip_measure<fz::ls>(s);
    roundtrip_measure<fz::ring>(s);
    roundtrip_measure<fz::poly>(s);
    roundtrip_measure<fz::mpt>(s);
    roundtrip_measure<fz::mls>(s);
    roundtrip_measure<fz::mpoly>(s);
    roundtrip<bg::model::polygon<p3>>(s);
    roundtrip<bg::model::linestring<pi>>(s);
    using var = boost::variant<fz::pt, fz::ls, fz::poly, fz::mpt, fz::mls, fz::mpoly>;
    roundtrip<var>(s);
    roundtrip<bg::model::geometry_collection<var>>(s);
    return 0;
}
