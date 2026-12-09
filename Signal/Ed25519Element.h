/*
 * Ed25519Element.h
 *
 */

#ifndef ECDSA_ED25519ELEMENT_H_
#define ECDSA_ED25519ELEMENT_H_

#include "Math/gfp.h"

class Ed25519Element : public ValueInterface
{
public:
    typedef gfp_<2, 4> Scalar;
    typedef gfp_<4, 4> Coordinate;

private:
    Coordinate X;
    Coordinate Y;

    static Coordinate curve_d();
    static Coordinate base_x();
    static Coordinate base_y();
    static void coordinate_to_mpz(mpz_t& out, const Coordinate& in);

public:
    typedef Ed25519Element next;
    typedef void Square;

    static const true_type invertible;

    static int size() { return 0; }
    static int length() { return 255; }
    static string type_string() { return "Ed25519"; }
    static string type_short() { return Scalar::type_short(); }
    static char type_char() { return Scalar::type_char(); }

    static void init();
    static void finish() {}

    Ed25519Element();
    Ed25519Element(const Ed25519Element& other) = default;
    Ed25519Element(const Scalar& other);
    Ed25519Element(word other);

    Ed25519Element& operator=(const Ed25519Element& other) = default;

    void check();

    Coordinate x() const { return X; }
    Coordinate y() const { return Y; }
    bool x_sign_bit() const;
    Coordinate montgomery_u() const;
    static Coordinate montgomery_scalar_mul(const Coordinate& u, const Scalar& scalar);
    static Ed25519Element from_coordinates(const Coordinate& x, const Coordinate& y);
    static Ed25519Element from_montgomery_u(const Coordinate& u, bool x_sign_bit);
    Scalar x_scalar() const;
    Scalar y_scalar() const;
    void x_ec_field(mpz_t& out) const { coordinate_to_mpz(out, X); }
    void y_ec_field(mpz_t& out) const { coordinate_to_mpz(out, Y); }

    Ed25519Element operator+(const Ed25519Element& other) const;
    Ed25519Element operator-(const Ed25519Element& other) const;
    Ed25519Element operator*(const Scalar& other) const;

    Ed25519Element& operator+=(const Ed25519Element& other);
    Ed25519Element& operator*=(const Scalar& other);
    Ed25519Element& operator/=(const Scalar& other);

    bool operator==(const Ed25519Element& other) const;
    bool operator!=(const Ed25519Element& other) const;

    void assign_zero() { *this = Ed25519Element(); }
    bool is_zero() { return *this == Ed25519Element(); }

    void pack(octetStream& os, int = -1) const;
    void unpack(octetStream& os, int = -1);
    void output(ostream& s, bool human) const;
};

Ed25519Element operator*(const Ed25519Element::Scalar& x, const Ed25519Element& y);
ostream& operator<<(ostream& s, const Ed25519Element& x);

#endif /* ECDSA_ED25519ELEMENT_H_ */
