// Byte stream -> operations on bgi::rtree (insert / remove / spatial + nearest queries /
// bulk construction), cross-checked against a brute-force vector.
#include "fuzz_common.hpp"
#include <algorithm>
#include <cstdlib>
#include <boost/geometry/index/rtree.hpp>

namespace bgi = boost::geometry::index;
using ipt = bg::model::point<int, 2, bg::cs::cartesian>;
using ibox = bg::model::box<ipt>;

static ibox make_box(const uint8_t* p) {
    int x = p[0] % 64, y = p[1] % 64;
    return ibox(ipt(x, y), ipt(x + p[2] % 8, y + p[3] % 8));
}

template <typename Params>
static void run(const uint8_t* d, size_t n) {
    std::vector<ibox> ref;
    size_t i = 0;
    // Optional bulk construction from the first values.
    if (n > 0 && (d[0] & 1)) {
        size_t k = std::min<size_t>(d[0] >> 1, (n - 1) / 4);
        for (size_t j = 0; j < k; ++j) ref.push_back(make_box(d + 1 + 4 * j));
        i = 1 + 4 * k;
    } else if (n > 0) {
        i = 1;
    }
    bgi::rtree<ibox, Params> t(ref.begin(), ref.end());
    for (; i + 5 <= n; i += 5) {
        ibox b = make_box(d + i + 1);
        switch (d[i] % 5) {
        case 0:
            t.insert(b);
            ref.push_back(b);
            break;
        case 1: {
            size_t removed = t.remove(b);
            auto it = std::find_if(ref.begin(), ref.end(), [&](ibox const& r) { return bg::equals(r, b); });
            size_t expect = it != ref.end() ? 1 : 0;
            if (it != ref.end()) ref.erase(it);
            if (removed != expect) abort();
            break;
        }
        case 2: {
            std::vector<ibox> res;
            t.query(bgi::intersects(b), std::back_inserter(res));
            size_t expect = std::count_if(ref.begin(), ref.end(), [&](ibox const& r) { return bg::intersects(r, b); });
            if (res.size() != expect) abort();
            break;
        }
        case 3: {
            std::vector<ibox> res;
            t.query(bgi::within(b), std::back_inserter(res));
            size_t expect = std::count_if(ref.begin(), ref.end(), [&](ibox const& r) { return bg::within(r, b); });
            if (res.size() != expect) abort();
            break;
        }
        default: {
            std::vector<ibox> res;
            unsigned k = 1 + d[i] % 7;
            t.query(bgi::nearest(b.min_corner(), k), std::back_inserter(res));
            if (res.size() != std::min<size_t>(k, ref.size())) abort();
            break;
        }
        }
        if (t.size() != ref.size()) abort();
    }
    size_t cnt = 0;
    for (auto it = t.begin(); it != t.end(); ++it) ++cnt;
    if (cnt != ref.size()) abort();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1 || size > 4096) return -1;
    switch (data[0] % 3) {
    case 0: run<bgi::linear<4>>(data + 1, size - 1); break;
    case 1: run<bgi::quadratic<4>>(data + 1, size - 1); break;
    default: run<bgi::rstar<4>>(data + 1, size - 1); break;
    }
    return 0;
}
