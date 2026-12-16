// Two WKT geometries + a tolerance -> convex_hull, centroid, simplify, distance,
// closest_points, discrete Frechet/Hausdorff, is_convex, transform.
#include "fuzz_common.hpp"
#include <boost/geometry/algorithms/closest_points.hpp>
#include <boost/geometry/strategies/transform/matrix_transformers.hpp>

template <typename G>
static void unary(G const& g, double tol) {
    fz::poly hull;
    bg::convex_hull(g, hull);
    (void)bg::area(hull);
    if (!bg::is_empty(g)) {
        try {
            fz::pt c;
            bg::centroid(g, c);
        } catch (bg::centroid_exception const&) {
        }
    }
    G s;
    bg::simplify(g, s, tol);
    G t;
    bg::strategy::transform::matrix_transformer<double, 2, 2> m(tol, 0.5, 3.0, -0.25, tol, -7.0, 0.0, 0.0, 1.0);
    bg::transform(g, t, m);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2 || size > fz::kMaxInput) return -1;
    double tol = data[1] / 8.0;
    std::string a, b;
    fz::split2(fz::as_string(data + 2, size - 2), a, b);
    try {
        switch (data[0] % 4) {
        case 0: {
            fz::ls l1, l2;
            if (!fz::read(a, l1) || !fz::read(b, l2)) return 0;
            unary(l1, tol);
            if (!bg::is_empty(l1) && !bg::is_empty(l2)) {
                (void)bg::discrete_frechet_distance(l1, l2);
                (void)bg::discrete_hausdorff_distance(l1, l2);
                (void)bg::distance(l1, l2);
                fz::seg sg;
                bg::closest_points(l1, l2, sg);
            }
            break;
        }
        case 1: {
            fz::mpoly p1, p2;
            if (!fz::read(a, p1) || !fz::read(b, p2)) return 0;
            bg::correct(p1);
            bg::correct(p2);
            unary(p1, tol);
            if (!bg::is_empty(p1) && !bg::is_empty(p2)) {
                (void)bg::distance(p1, p2);
                (void)bg::comparable_distance(p1, p2);
                fz::seg sg;
                bg::closest_points(p1, p2, sg);
            }
            break;
        }
        case 2: {
            fz::poly p;
            fz::mpt m;
            if (!fz::read(a, p) || !fz::read(b, m)) return 0;
            bg::correct(p);
            (void)bg::is_convex(p);
            unary(m, tol);
            if (!bg::is_empty(p) && !bg::is_empty(m)) (void)bg::distance(m, p);
            break;
        }
        default: {
            fz::mls l;
            fz::mpt m;
            if (!fz::read(a, l) || !fz::read(b, m)) return 0;
            unary(l, tol);
            if (!bg::is_empty(l) && !bg::is_empty(m)) {
                (void)bg::distance(l, m);
                fz::seg sg;
                bg::closest_points(l, m, sg);
            }
            break;
        }
        }
    } catch (std::exception const&) {
    }
    return 0;
}
