// WKT -> bg::buffer with input-selected distance / join / end / point strategies.
#include "fuzz_common.hpp"

template <typename G, typename Join, typename End>
static void run(G const& g, double d, Join const& join, End const& end, int n) {
    fz::mpoly out;
    bg::strategy::buffer::distance_symmetric<double> dist(d);
    bg::strategy::buffer::side_straight side;
    bg::strategy::buffer::point_circle circle(n);
    bg::buffer(g, out, dist, side, join, end, circle);
    (void)bg::area(out);
}

template <typename G>
static void dispatch(G const& g, const uint8_t* h) {
    double d = (static_cast<int>(h[0]) - 64) / 16.0;  // [-4, 12)
    int n = 3 + h[1] % 14;                              // points per circle: 3..16
    bool round_join = h[2] & 1, round_end = h[2] & 2;
    try {
        if (round_join && round_end)
            run(g, d, bg::strategy::buffer::join_round(n), bg::strategy::buffer::end_round(n), n);
        else if (round_join)
            run(g, d, bg::strategy::buffer::join_round(n), bg::strategy::buffer::end_flat(), n);
        else if (round_end)
            run(g, d, bg::strategy::buffer::join_miter(1.0 + (h[2] >> 2) / 8.0), bg::strategy::buffer::end_round(n), n);
        else
            run(g, d, bg::strategy::buffer::join_miter(1.0 + (h[2] >> 2) / 8.0), bg::strategy::buffer::end_flat(), n);
    } catch (std::exception const&) {
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 3 || size > fz::kMaxInput) return -1;
    std::string s = fz::as_string(data + 3, size - 3);
    fz::mpoly mp;
    fz::mls ml;
    fz::mpt mpt;
    if (fz::read_valid(s, mp)) dispatch(mp, data);
    else if (fz::read_valid(s, ml)) dispatch(ml, data);
    else if (fz::read_valid(s, mpt)) dispatch(mpt, data);
    else return -1;
    return 0;
}
