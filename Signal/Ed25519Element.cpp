/*
 * Ed25519Element.cpp
 *
 */

#include "Ed25519Element.h"

#include "Math/gfp.hpp"

#include <algorithm>

const true_type Ed25519Element::invertible;

void Ed25519Element::init()
{
    Scalar::get_ZpD() = {};
    Scalar::init_field(
        (bigint(1) << 252) + bigint("27742317777372353535851937790883648493"),
        false);

    Coordinate::get_ZpD() = {};
    Coordinate::init_field((bigint(1) << 255) - 19, false);
}

Ed25519Element::Coordinate Ed25519Element::curve_d()
{
    return bigint("37095705934669439343138083508754565189542113879843219016388785533085940283555");
}

Ed25519Element::Coordinate Ed25519Element::base_x()
{
    return bigint("15112221349535400772501151409588531511454012693041857206046113283949847762202");
}

Ed25519Element::Coordinate Ed25519Element::base_y()
{
    return bigint("46316835694926478169428394003475163141307993866256225615783033603165251855960");
}

void Ed25519Element::coordinate_to_mpz(mpz_t& out, const Coordinate& in)
{
    bigint tmp;
    to_bigint(tmp, in);
    mpz_set(out, tmp.get_mpz_t());
}

Ed25519Element::Ed25519Element() :
        X(0), Y(1)
{
}

Ed25519Element::Ed25519Element(const Scalar& other) :
        Ed25519Element()
{
    Ed25519Element base;
    base.X = base_x();
    base.Y = base_y();
    *this = base * other;
}

Ed25519Element::Ed25519Element(word other) :
        Ed25519Element()
{
    Scalar scalar(other);
    *this = Ed25519Element(scalar);
}

void Ed25519Element::check()
{
    Coordinate x2 = X * X;
    Coordinate y2 = Y * Y;
    Coordinate lhs = y2 - x2;
    Coordinate rhs = Coordinate(1) + curve_d() * x2 * y2;
    if (lhs != rhs)
        throw runtime_error("Ed25519 point not on curve");
}

Ed25519Element::Scalar Ed25519Element::x_scalar() const
{
    bigint tmp;
    to_bigint(tmp, X);
    return tmp;
}

bool Ed25519Element::x_sign_bit() const
{
    bigint tmp;
    to_bigint(tmp, X);
    return mpz_tstbit(tmp.get_mpz_t(), 0) != 0;
}

Ed25519Element::Coordinate Ed25519Element::montgomery_u() const
{
    return (Coordinate(1) + Y) / (Coordinate(1) - Y);
}

Ed25519Element::Coordinate Ed25519Element::montgomery_scalar_mul(
    const Coordinate& u,
    const Scalar& scalar)
{
    bigint scalar_big;
    to_bigint(scalar_big, scalar);

    Coordinate x2(1);
    Coordinate z2(0);
    Coordinate x3(u);
    Coordinate z3(1);
    bool swapped = false;
    const Coordinate a24(121665);

    for (int bit = 254; bit >= 0; --bit)
    {
        bool scalar_bit = mpz_tstbit(scalar_big.get_mpz_t(), bit) != 0;
        if (scalar_bit != swapped)
        {
            std::swap(x2, x3);
            std::swap(z2, z3);
            swapped = scalar_bit;
        }

        Coordinate A = x2 + z2;
        Coordinate AA = A * A;
        Coordinate B = x2 - z2;
        Coordinate BB = B * B;
        Coordinate E = AA - BB;
        Coordinate C = x3 + z3;
        Coordinate D = x3 - z3;
        Coordinate DA = D * A;
        Coordinate CB = C * B;
        Coordinate DA_plus_CB = DA + CB;
        Coordinate DA_minus_CB = DA - CB;

        x3 = DA_plus_CB * DA_plus_CB;
        z3 = u * DA_minus_CB * DA_minus_CB;
        x2 = AA * BB;
        z2 = E * (AA + a24 * E);
    }

    if (swapped)
    {
        std::swap(x2, x3);
        std::swap(z2, z3);
    }

    return x2 / z2;
}

Ed25519Element Ed25519Element::from_coordinates(const Coordinate& x, const Coordinate& y)
{
    Ed25519Element point;
    point.X = x;
    point.Y = y;
    point.check();
    return point;
}

Ed25519Element Ed25519Element::from_montgomery_u(const Coordinate& u, bool sign_bit)
{
    Coordinate one(1);
    if (u + one == Coordinate(0))
        throw runtime_error("Montgomery u = -1 cannot be mapped to Edwards");

    Coordinate y = (u - one) / (u + one);
    Coordinate y2 = y * y;
    Coordinate x2 = (y2 - one) / (curve_d() * y2 + one);
    Coordinate x = x2.sqrRoot();

    bigint x_big;
    to_bigint(x_big, x);
    if ((mpz_tstbit(x_big.get_mpz_t(), 0) != 0) != sign_bit)
        x = -x;

    return from_coordinates(x, y);
}

Ed25519Element::Scalar Ed25519Element::y_scalar() const
{
    bigint tmp;
    to_bigint(tmp, Y);
    return tmp;
}

Ed25519Element Ed25519Element::operator+(const Ed25519Element& other) const
{
    Coordinate x1x2 = X * other.X;
    Coordinate y1y2 = Y * other.Y;
    Coordinate x1y2 = X * other.Y;
    Coordinate y1x2 = Y * other.X;
    Coordinate dxy = curve_d() * x1x2 * y1y2;

    Ed25519Element res;
    res.X = (x1y2 + y1x2) / (Coordinate(1) + dxy);
    res.Y = (y1y2 + x1x2) / (Coordinate(1) - dxy);
    res.check();
    return res;
}

Ed25519Element Ed25519Element::operator-(const Ed25519Element& other) const
{
    Ed25519Element neg = other;
    neg.X = -neg.X;
    return *this + neg;
}

Ed25519Element Ed25519Element::operator*(const Scalar& other) const
{
    bigint scalar;
    to_bigint(scalar, other);

    Ed25519Element res;
    Ed25519Element acc = *this;

    size_t n_bits = mpz_sizeinbase(scalar.get_mpz_t(), 2);
    for (size_t i = 0; i < n_bits; ++i)
    {
        if (mpz_tstbit(scalar.get_mpz_t(), i))
            res += acc;
        acc += acc;
    }

    res.check();
    return res;
}

Ed25519Element& Ed25519Element::operator+=(const Ed25519Element& other)
{
    *this = *this + other;
    return *this;
}

Ed25519Element& Ed25519Element::operator*=(const Scalar& other)
{
    *this = *this * other;
    return *this;
}

Ed25519Element& Ed25519Element::operator/=(const Scalar& other)
{
    *this *= other.invert();
    return *this;
}

bool Ed25519Element::operator==(const Ed25519Element& other) const
{
    return X == other.X && Y == other.Y;
}

bool Ed25519Element::operator!=(const Ed25519Element& other) const
{
    return not (*this == other);
}

void Ed25519Element::pack(octetStream& os, int) const
{
    X.pack(os);
    Y.pack(os);
}

void Ed25519Element::unpack(octetStream& os, int)
{
    X.unpack(os);
    Y.unpack(os);
    check();
}

void Ed25519Element::output(ostream& s, bool human) const
{
    assert(human);
    s << *this;
}

Ed25519Element operator*(const Ed25519Element::Scalar& x, const Ed25519Element& y)
{
    return y * x;
}

ostream& operator<<(ostream& s, const Ed25519Element& x)
{
    s << "(" << x.x() << "," << x.y() << ")";
    return s;
}
