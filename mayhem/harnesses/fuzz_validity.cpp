// WKT -> is_valid (message + failure type), is_simple, correct, remove_spikes, unique.
#include "fuzz_common.hpp"

template <typename G>
static bool run(std::string const& s, bool areal) {
    G g;
    try {
        bg::read_wkt(s, g);
    } catch (std::exception const&) {
        return false;
    }
    try {
        std::string msg;
        bool v = bg::is_valid(g, msg);
        bg::validity_failure_type ft;
        v ^= bg::is_valid(g, ft);
        if (!fz::finite(g)) return true;
        v ^= bg::is_simple(g);
        bg::unique(g);
        if (areal) {
            bg::correct(g);
            v ^= bg::is_valid(g);
        }
        (void)v;
    } catch (std::exception const&) {
    }
    return true;
}

template <typename G>
static void run_areal(std::string const& s) {
    if (!run<G>(s, true)) return;
    G g;
    if (!fz::read(s, g)) return;
    try {
        bg::correct(g);
        bg::remove_spikes(g);
        std::string msg;
        (void)bg::is_valid(g, msg);
    } catch (std::exception const&) {
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1 || size > fz::kMaxInput) return -1;
    std::string s = fz::as_string(data + 1, size - 1);
    switch (data[0] % 6) {
    case 0: run_areal<fz::poly>(s); break;
    case 1: run_areal<fz::mpoly>(s); break;
    case 2: run_areal<fz::ring>(s); break;
    case 3: run<fz::ls>(s, false); break;
    case 4: run<fz::mls>(s, false); break;
    default: run_areal<bg::model::polygon<fz::pt, false, false>>(s); break;
    }
    return 0;
}
