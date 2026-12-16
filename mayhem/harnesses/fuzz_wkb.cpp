// Raw bytes -> read_wkb (extensions/gis/io/wkb) for point / linestring / polygon models,
// then write_wkb and re-read the result.
#include "fuzz_common.hpp"
#include <iterator>
#include <boost/geometry/extensions/gis/io/wkb/read_wkb.hpp>
#include <boost/geometry/extensions/gis/io/wkb/write_wkb.hpp>

template <typename G>
static void run(const uint8_t* d, size_t n) {
    G g;
    try {
        if (!bg::read_wkb(d, d + n, g)) return;
        std::vector<uint8_t> out;
        if (bg::write_wkb(g, std::back_inserter(out))) {
            G g2;
            (void)bg::read_wkb(out.begin(), out.end(), g2);
        }
        if (fz::finite(g)) (void)bg::num_points(g);
    } catch (std::exception const&) {
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > fz::kMaxInput) return -1;
    using p3 = bg::model::point<double, 3, bg::cs::cartesian>;
    run<fz::pt>(data, size);
    run<fz::ls>(data, size);
    run<fz::poly>(data, size);
    run<p3>(data, size);
    run<bg::model::linestring<p3>>(data, size);
    run<bg::model::polygon<p3>>(data, size);
    return 0;
}
