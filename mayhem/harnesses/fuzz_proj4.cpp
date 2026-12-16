// proj4 definition strings -> srs::projection<> forward/inverse and srs::transformation<>.
#include "fuzz_common.hpp"
#include <cstring>
#include <boost/geometry/srs/projection.hpp>
#include <boost/geometry/srs/transformation.hpp>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4 || size > 2048) return -1;
    // First 4 bytes: a lon/lat test point; rest: "<proj4 A>\n<proj4 B>".
    double lon = (static_cast<int>(data[0] | (data[1] << 8)) - 32768) / 182.0;
    double lat = (static_cast<int>(data[2] | (data[3] << 8)) - 32768) / 364.0;
    std::string a, b;
    fz::split2(fz::as_string(data + 4, size - 4), a, b);
    using ll_t = bg::model::point<double, 2, bg::cs::geographic<bg::degree>>;
    using xy_t = bg::model::point<double, 2, bg::cs::cartesian>;
    try {
        bg::srs::projection<> prj{bg::srs::proj4(a)};
        ll_t ll(lon, lat), ll2;
        xy_t xy;
        if (prj.forward(ll, xy)) (void)prj.inverse(xy, ll2);
        bg::model::linestring<ll_t> l{{lon, lat}, {lon / 2, lat / 3}, {0, 0}};
        bg::model::linestring<xy_t> lx;
        (void)prj.forward(l, lx);
    } catch (std::exception const&) {
    }
    if (b.empty()) return 0;
    try {
        bg::srs::transformation<> tr{bg::srs::proj4(a), bg::srs::proj4(b)};
        xy_t p(lon, lat), q, r;
        if (tr.forward(p, q)) (void)tr.inverse(q, r);
    } catch (std::exception const&) {
    }
    return 0;
}
