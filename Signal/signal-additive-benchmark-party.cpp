#include "signal_ecdsa.hpp"

// Undefine MP-SPDZ macros that conflict with emp-agmpc, then redefine them
// temporarily so emp-agmpc headers can be included without conflicts
#undef Hash
#undef error
#undef S0
#undef S1
#undef R0
#undef C0
#undef I0
#undef SIZE
#define Hash MP_SPDZ_Hash
#define error MP_SPDZ_error
#define S0 MP_SPDZ_S0
#define S1 MP_SPDZ_S1
#define R0 MP_SPDZ_R0
#define C0 MP_SPDZ_C0
#define I0 MP_SPDZ_I0
#define SIZE MP_SPDZ_SIZE

// Include emp-agmpc/emp-tool
#include <emp-agmpc/cmpc_config.h>
// emp-agmpc enables __MORE_FLUSH automatically under Clang, which flushes
// every NetIOMP::send_data() call. The preprocessing code already flushes at
// batch and send/receive boundaries; per-call flushing turns millions of tiny
// writes into RTT-dependent packetization and can make a higher-latency link
// appear faster by forcing TCP-side batching.
#ifdef __MORE_FLUSH
#undef __MORE_FLUSH
#endif
#include <emp-agmpc/emp-agmpc.h>
#include <emp-tool/emp-tool.h>

// Restore MP-SPDZ symbols
#undef Hash
#undef error
#undef S0
#undef S1
#undef R0
#undef C0
#undef I0
#undef SIZE

// Now include MP-SPDZ headers
#include "Machines/maximal.hpp"
#include "Protocols/Opener.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <csignal>
#include <functional>
#include <iomanip>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <gmp.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/random.h>
#include <unistd.h>

namespace
{

struct BaseMachineSingletonAccess : BaseMachine
{
    static void clear_after_temporary_machine()
    {
        singleton = nullptr;
        program = nullptr;
    }
};

using clear_type = gfp_<0, 4>;
using share_type = Share<clear_type>;
using gf2n_share_type = Share<gf2n_long>;
using Scalar = ECElement::Scalar;
using Coordinate = ECElement::Coordinate;
using ecdsa_scalar_share = Share<Scalar>;
using ecdsa_point_share = Share<ECElement>;
static_assert(share_type::malicious);
static_assert(gf2n_share_type::malicious);
static_assert(ecdsa_scalar_share::malicious);
static_assert(ecdsa_point_share::malicious);
const char* SIGNAL_E2E_PRIME =
    "57896044618658097711785492504343953926634992332820282019728792003956564819949";

bigint bigint_from_mpz(const mpz_t value)
{
    bigint res;
    mpz_set(res.get_mpz_t(), value);
    return res;
}

clear_type clear_from_mpz(const mpz_t value)
{
    return clear_type(bigint_from_mpz(value));
}

struct PlainValue
{
    mpz_t value;

    PlainValue()
    {
        mpz_init(value);
    }

    PlainValue(const PlainValue& other)
    {
        mpz_init_set(value, other.value);
    }

    PlainValue& operator=(const PlainValue& other)
    {
        if (this != &other)
            mpz_set(value, other.value);
        return *this;
    }

    ~PlainValue()
    {
        mpz_clear(value);
    }
};

PlainValue plain_from_mpz(const mpz_t value)
{
    PlainValue res;
    mpz_set(res.value, value);
    return res;
}

PlainValue plain_from_clear(const clear_type& value)
{
    bigint as_bigint;
    to_bigint(as_bigint, value);
    PlainValue res;
    mpz_set(res.value, as_bigint.get_mpz_t());
    return res;
}

PlainValue plain_from_coordinate(const Coordinate& value)
{
    mpz_t z;
    mpz_init(z);
    coordinate2mpz(value, z);
    auto res = plain_from_mpz(z);
    mpz_clear(z);
    return res;
}

bigint signal_e2e_prime()
{
    return bigint(SIGNAL_E2E_PRIME);
}

void restore_signal_e2e_field()
{
    clear_type::init_field(signal_e2e_prime());
}

vector<unsigned char> little_endian_32(const mpz_t value)
{
    vector<unsigned char> out(32, 0);
    mpz_t reduced, prime;
    mpz_init(reduced);
    mpz_init_set_str(prime, SIGNAL_E2E_PRIME, 10);
    mpz_mod(reduced, value, prime);
    size_t count = 0;
    mpz_export(out.data(), &count, -1, 1, 0, 0, reduced);
    mpz_clear(reduced);
    mpz_clear(prime);
    if (count > out.size())
        throw runtime_error("field element does not fit in 32 bytes");
    return out;
}

[[maybe_unused]]
vector<unsigned char> little_endian_32(const clear_type& value)
{
    auto plain = plain_from_clear(value);
    return little_endian_32(plain.value);
}

clear_type clear_from_coordinate(const Coordinate& value)
{
    mpz_t z;
    mpz_init(z);
    coordinate2mpz(value, z);
    auto result = clear_from_mpz(z);
    mpz_clear(z);
    return result;
}

// Standard compressed Edwards encoding: little-endian y-coordinate with the
// parity bit of x in the most significant bit.
vector<unsigned char> encode_edwards_point(const ECElement& point)
{
    auto y = plain_from_coordinate(point.y());
    auto x = plain_from_coordinate(point.x());
    auto encoded = little_endian_32(y.value);
    if (mpz_tstbit(x.value, 0))
        encoded.at(31) |= 0x80;
    else
        encoded.at(31) &= 0x7f;
    return encoded;
}

ECElement decode_edwards_point(const vector<unsigned char>& encoded)
{
    if (encoded.size() != crypto_core_ed25519_BYTES)
        throw runtime_error("invalid compressed Edwards point length");
    if (crypto_core_ed25519_is_valid_point(encoded.data()) != 1)
        throw runtime_error("invalid Edwards25519 public point from client");

    vector<unsigned char> y_bytes = encoded;
    const bool x_sign_bit = (y_bytes[31] & 0x80) != 0;
    y_bytes[31] &= 0x7f;

    bigint y_big;
    mpz_import(
            y_big.get_mpz_t(),
            y_bytes.size(),
            -1, 1, 0, 0,
            y_bytes.data());

    const Coordinate y(y_big);
    const Coordinate one(1);
    const Coordinate denominator = one - y;
    if (denominator == Coordinate(0))
        throw runtime_error("compressed Edwards point has y = 1");

    const Coordinate u = (one + y) / denominator;
    return ECElement::from_montgomery_u(u, x_sign_bit);
}

ecdsa_point_share edwards_dh_point_share(
        const ECElement& peer_public_point,
        const ecdsa_scalar_share& private_scalar_share)
{
    return ecdsa_point_share(
        SemiShare<ECElement>(peer_public_point * private_scalar_share.get_share()),
        SemiShare<ECElement>(peer_public_point * private_scalar_share.get_mac()));
}

class AdditiveEcTf
{
public:
    using Pt = std::pair<share_type, share_type>;

private:
    Player& P_;
    clear_type alpha_;
    DataPositions usage_;
    ArithmeticProcessor arithmetic_processor_;
    typename share_type::Direct_MC mc_;
    typename share_type::TriplePrep prep_;
    SubProcessor<share_type> processor_;

    clear_type one_clear_;
    clear_type edwards_d_clear_;

    std::vector<std::array<share_type, 3>> triple_cache_;
    std::vector<share_type> inverse_mask_cache_;
    size_t triple_pos_ = 0;
    size_t inverse_pos_ = 0;

    int my_num() const { return P_.my_num(); }

    share_type constant_share(const clear_type& value) const
    {
        return share_type::constant(value, my_num(), alpha_);
    }

    share_type one_share() const { return constant_share(one_clear_); }

    std::array<share_type, 3> next_triple()
    {
        if (triple_pos_ >= triple_cache_.size())
            throw runtime_error(
                "AdditiveEcTf: Beaver triple cache exhausted; warm up more");
        return triple_cache_[triple_pos_++];
    }

    share_type next_inverse_mask()
    {
        if (inverse_pos_ >= inverse_mask_cache_.size())
            throw runtime_error(
                "AdditiveEcTf: inverse-mask cache exhausted; warm up more");
        return inverse_mask_cache_[inverse_pos_++];
    }

    clear_type open_one(const share_type& share)
    {
        std::vector<clear_type> opened;
        mc_.POpen(opened, {share}, P_);
        mc_.Check(P_);
        if (opened.size() != 1)
            throw runtime_error("AdditiveEcTf: unexpected single-open size");
        return opened[0];
    }

    std::array<clear_type, 2> open_pair(
            const share_type& first,
            const share_type& second)
    {
        std::vector<clear_type> opened;
        mc_.POpen(opened, {first, second}, P_);
        mc_.Check(P_);
        if (opened.size() != 2)
            throw runtime_error("AdditiveEcTf: unexpected pair-open size");
        return {opened[0], opened[1]};
    }

    // One Beaver multiplication. No independent multiplications are batched
    // together; only the two masks d and e required by this multiplication are
    // opened in the same protocol opening.
    share_type multiply(const share_type& x, const share_type& y)
    {
        const auto triple = next_triple();
        const auto opened = open_pair(
                x - triple[0],
                y - triple[1]);
        const clear_type d = opened[0];
        const clear_type e = opened[1];

        share_type z = triple[2];
        z = z + triple[0] * e;
        z = z + triple[1] * d;
        z = z + constant_share(d * e);
        return z;
    }

    // One masked inversion: [1/v] = [r] / open([r][v]).
    share_type invert(const share_type& value)
    {
        const share_type mask = next_inverse_mask();
        const share_type masked_product = multiply(mask, value);
        const clear_type opened = open_one(masked_product);
        if (opened.is_zero())
            throw runtime_error(
                "AdditiveEcTf aborted: masked denominator opened to zero");
        return mask * opened.invert();
    }

    // One Edwards addition, evaluated strictly in program order. This avoids
    // sharing multiplication/opening/inversion rounds across independent ECTF
    // instances.
    Pt edwards_add(const Pt& p, const Pt& q)
    {
        const share_type x1x2 = multiply(p.first, q.first);
        const share_type y1y2 = multiply(p.second, q.second);
        const share_type x1y2 = multiply(p.first, q.second);
        const share_type y1x2 = multiply(p.second, q.first);
        const share_type cross = multiply(x1x2, y1y2);

        const share_type one = one_share();
        const share_type d_cross = cross * edwards_d_clear_;
        const share_type x_den_inv = invert(one + d_cross);
        const share_type y_den_inv = invert(one - d_cross);

        const share_type x_num = x1y2 + y1x2;
        const share_type y_num = y1y2 + x1x2;
        return {
            multiply(x_num, x_den_inv),
            multiply(y_num, y_den_inv),
        };
    }

public:
    AdditiveEcTf(Player& P, const clear_type& mac_key)
        : P_(P),
          alpha_(mac_key),
          usage_(P.num_players()),
          arithmetic_processor_({}, 0),
          mc_(mac_key),
          prep_(0, usage_),
          processor_(arithmetic_processor_, mc_, prep_, P)
    {
        // d = -121665 / 121666 mod p on Edwards25519.
        mpz_t d;
        mpz_init(d);
        mpz_set_str(d,
            "37095705934669439343138083508754565189542113879843219016388785533085940283555",
            10);
        edwards_d_clear_ = clear_from_mpz(d);
        mpz_clear(d);
        one_clear_ = clear_type(1);
    }

    // Input one local Edwards point share. Each Pi^ECTF invocation resets the
    // input protocol, receives exactly one affine (x_i, y_i) from every party,
    // exchanges it, and finalizes the three authenticated point shares before
    // the next Pi^ECTF invocation starts.
    std::array<Pt, 3> input_point_share(
            const ecdsa_point_share& local_point_share)
    {
        if (P_.num_players() != 3)
            throw runtime_error("Pi^ECTF is fixed to three parties");

        const ECElement& local_point = local_point_share.get_share();
        const clear_type local_x = clear_from_coordinate(local_point.x());
        const clear_type local_y = clear_from_coordinate(local_point.y());

        const int old_batch = OnlineOptions::singleton.batch_size;
        struct InputBatchRestorer
        {
            int old_value;
            ~InputBatchRestorer()
            {
                OnlineOptions::singleton.batch_size = old_value;
            }
        } restore_batch{old_batch};

        // This controls MASCOT input-preprocessing buffer size only. It does not
        // batch multiple Pi^ECTF evaluations together.
        OnlineOptions::singleton.batch_size = 16;

        auto& input = processor_.input;
        input.reset_all(P_);
        input.add_from_all(local_x);
        input.add_from_all(local_y);
        input.exchange();

        std::array<Pt, 3> points;
        for (int owner = 0; owner < 3; ++owner)
        {
            points[owner].first = input.finalize(owner);
            points[owner].second = input.finalize(owner);
        }
        return points;
    }

    // Pre-generate the tuples consumed by the online Pi^ECTF phase.
    void warmup(int n_triples, int n_inverses)
    {
        if (n_triples < 0 || n_inverses < 0)
            throw runtime_error("AdditiveEcTf::warmup received a negative count");

        const int old_batch = OnlineOptions::singleton.batch_size;
        struct BatchSizeRestorer
        {
            int old_value;
            ~BatchSizeRestorer()
            {
                OnlineOptions::singleton.batch_size = old_value;
            }
        } restore_batch{old_batch};

        OnlineOptions::singleton.batch_size =
                std::max(1, std::max(n_triples, n_inverses));

        triple_cache_.reserve(triple_cache_.size() + n_triples);
        if (n_triples > 0)
            prep_.buffer_triples();
        for (int i = 0; i < n_triples; ++i)
        {
            std::array<share_type, 3> t;
            prep_.get_three(DATA_TRIPLE, t[0], t[1], t[2]);
            triple_cache_.push_back(t);
        }

        inverse_mask_cache_.reserve(inverse_mask_cache_.size() + n_inverses);
        for (int i = 0; i < n_inverses; ++i)
        {
            share_type r, r_inv;
            prep_.get_two(DATA_INVERSE, r, r_inv);
            inverse_mask_cache_.push_back(r);
        }
    }

    size_t triples_consumed() const { return triple_pos_; }
    size_t inverses_consumed() const { return inverse_pos_; }

    // Reconstruct one P = P_1 + P_2 + P_3 and convert it to Montgomery u.
    // One invocation consumes exactly 20 Beaver triples and 5 inverse masks.
    share_type reconstruct_montgomery_u(
            const std::array<Pt, 3>& points)
    {
        // Additive shares need no Lagrange coefficients.
        const Pt partial = edwards_add(points[0], points[1]);
        const Pt reconstructed = edwards_add(partial, points[2]);

        const share_type one = one_share();
        const share_type denominator_inv = invert(one - reconstructed.second);
        return multiply(one + reconstructed.second, denominator_inv);
    }

};

// Pi^ECTF for exactly three parties.
//
// Every server first authenticates the affine coordinates of its local Edwards
// point shares through AdditiveEcTf's own input protocol.  The resulting
// coordinate shares, Beaver triples, inverse masks, MAC checker, and player all
// therefore belong to one MASCOT/SubProcessor context.
share_type ectf_edwards_to_u_shared(
        AdditiveEcTf& ectf,
        const ecdsa_point_share& local_point_share)
{
    const auto points = ectf.input_point_share(local_point_share);
    return ectf.reconstruct_montgomery_u(points);
}

double time_offline_pregeneration(Player& P, AdditiveEcTf& ectf)
{
    Timer timer;
    timer.start();

    // Five sequential Pi^ECTF conversions consume 20 triples and 5 inverse
    // masks each, for 100 triples and 25 inverse masks in total.
    ectf.warmup(100, 25);

    timer.stop();
    double elapsed = timer.elapsed();
    if (P.my_num() == 0)
        cout << "[offline pregenerate triples+inverses] " << elapsed
             << " seconds" << endl;
    timer.reset();
    return elapsed;
}

struct TimedSignature
{
    ECSignature signature;
    double seconds = 0;
};

struct ServerMaterial
{
    // All server private keys remain malicious-additive (Mascot) shares in
    // the Edwards scalar field. Their corresponding public keys are Edwards
    // points.
    ecdsa_scalar_share ik, prek, eprek, ek, rchk, next_rchk;
    ECElement ipk, prepk, eprepk, epk, rchpk, next_rchpk;

    ECSignature prepk_sig;
    double offline_seconds = 0;
};

// A scalar share [sk]_i with MAC gamma_i = alpha * sk_i induces the point
// share [sk * G]_i whose MAC is gamma_i * G = alpha * (sk_i * G).
ecdsa_point_share point_share_from_scalar_share(const ecdsa_scalar_share& share)
{
    return ecdsa_point_share(
        SemiShare<ECElement>(ECElement(share.get_share())),
        SemiShare<ECElement>(ECElement(share.get_mac())));
}

ecdsa_scalar_share generate_random_ecdsa_share(
        SubProcessor<ecdsa_scalar_share>& proc)
{
    Player& P = proc.P;
    ecdsa_scalar_share sk, dummy;
    Bundle<octetStream> bundle(P);
    P.unchecked_broadcast(bundle);
    proc.DataF.get_two(DATA_INVERSE, sk, dummy);
    return sk;
}

void additive_sign_preprocessing(
        vector<EcTuple>& tuples,
        int buffer_size,
        ecdsa_scalar_share& sk,
        SubProcessor<ecdsa_scalar_share>& proc,
        const EcdsaOptions& opts)
{
    bool prep_mul = opts.prep_mul;
    if (prep_mul)
        proc.protocol.init_mul();

    Timer timer;
    timer.start();
    Player& P = proc.P;
    auto& prep = proc.DataF;
    auto& protocol = proc.protocol;
    auto& MCp = proc.MC;

    vector<ecdsa_scalar_share> inv_ks;
    vector<ecdsa_point_share> secret_Rs;
    vector<ecdsa_scalar_share> bs, cs;

    prep.buffer_triples();
    inv_ks.reserve(buffer_size);
    secret_Rs.reserve(buffer_size);
    bs.reserve(buffer_size);
    cs.reserve(buffer_size);

    for (int i = 0; i < buffer_size; i++)
    {
        ecdsa_scalar_share a, b, c;
        prep.get_three(DATA_TRIPLE, a, b, c);
        inv_ks.push_back(a);
        bs.push_back(b);
        cs.push_back(c);
    }

    vector<Scalar> cs_opened;
    MCp.POpen_Begin(cs_opened, cs, P);

    if (opts.fewer_rounds)
    {
        for (int i = 0; i < buffer_size; i++)
            secret_Rs.push_back(point_share_from_scalar_share(bs[i]));
    }
    else
    {
        MCp.POpen_End(cs_opened, cs, P);
        for (int i = 0; i < buffer_size; i++)
            secret_Rs.push_back(point_share_from_scalar_share(bs[i] / cs_opened[i]));
    }

    vector<ECElement> opened_Rs(buffer_size);
    typename ecdsa_point_share::Direct_MC MCc(MCp.get_alphai());

    if (!opts.R_after_msg)
        MCc.POpen_Begin(opened_Rs, secret_Rs, P);

    if (prep_mul)
    {
        for (int i = 0; i < buffer_size; i++)
            protocol.prepare_mul(inv_ks[i], sk);
        protocol.start_exchange();
    }

    if (opts.fewer_rounds)
        MCp.POpen_End(cs_opened, cs, P);

    if (!opts.R_after_msg)
    {
        MCc.POpen_End(opened_Rs, secret_Rs, P);
        if (opts.fewer_rounds)
            for (int i = 0; i < buffer_size; i++)
                opened_Rs[i] /= cs_opened[i];
    }

    if (prep_mul)
        protocol.stop_exchange();

    tuples.reserve(tuples.size() + buffer_size);
    for (int i = 0; i < buffer_size; i++)
    {
        EcTuple tuple;
        tuple.a = inv_ks[i];
        tuple.b = prep_mul ? protocol.finalize_mul() : ecdsa_scalar_share();
        tuple.c = cs_opened[i];
        tuple.secret_R = secret_Rs[i];
        tuple.R = opened_Rs[i];
        tuples.push_back(tuple);
    }

    // Flush pending MAC-check data before the local point MC and the outer
    // scalar MC are destroyed — the Tree_MAC_Check destructor aborts when
    // WaitingForCheck() is non-zero.
    MCc.Check(P);
    MCp.Check(P);

    timer.stop();
    if (P.my_num() == 0)
        cout << "[server] sign preprocessing generated " << buffer_size
             << " malicious additive (Mascot) ECDSA tuple(s) in " << timer.elapsed()
             << " seconds" << endl;
}

ECSignature additive_sign(
        const unsigned char* message,
        size_t length,
        EcTuple tuple,
        ecdsa_scalar_share::MAC_Check& MC,
        ecdsa_point_share::MAC_Check& MCc,
        Player& P,
        const EcdsaOptions& opts,
        const ECElement& pk,
        ecdsa_scalar_share sk,
        SubProcessor<ecdsa_scalar_share>& proc)
{
    ECSignature signature;
    vector<ECElement> opened_R;

    if (opts.R_after_msg)
        MCc.POpen_Begin(opened_R, {tuple.secret_R}, P);

    ecdsa_scalar_share prod = tuple.b;
    auto& protocol = proc.protocol;

    protocol.init_mul();
    protocol.prepare_mul(sk, tuple.a);
    protocol.start_exchange();

    if (opts.R_after_msg)
    {
        MCc.POpen_End(opened_R, {tuple.secret_R}, P);
        tuple.R = opened_R[0];
        if (opts.fewer_rounds)
            tuple.R /= tuple.c;
    }

    protocol.stop_exchange();
    prod = protocol.finalize_mul();

    signature.R = tuple.R;
    signature.public_key_sign_bit = pk.x_sign_bit();
    auto rx = coordinate2scalar(tuple.R);
    signature.s = MC.open(
            tuple.a * hash_to_Scalar(message, length) + prod * rx, P);

    return signature;
}

struct EcMaterial
{
    // Server secret scalars and public keys are all Edwards-domain objects.
    ecdsa_scalar_share server_ik, server_prek, server_eprek, server_ek;
    ecdsa_scalar_share server_rchk, server_next_rchk;
    ECElement server_ipk, server_prepk, server_eprepk, server_epk;
    ECElement server_rchpk, server_next_rchpk;

    // Public client points are received from the independent client process
    // during online session setup. No client private scalar exists here.
    ECElement client_ipk, client_prepk, client_eprepk;

    ECSignature server_prepk_sig;
    double offline_seconds = 0;
};

ServerMaterial make_server_material(
        int argc,
        const char** argv,
        int my_num,
        int nplayers,
        int edwards_port_base,
        std::unique_ptr<Names>& edwards_names_owner,
        std::unique_ptr<Machine<ecdsa_scalar_share>>& edwards_machine_owner,
        const std::function<void()>& finish_offline_phase)
{
    Timer timer;
    timer.start();

    ez::ezOptionParser opt;
    EcdsaOptions ecdsa_opts(opt, argc, argv);

    edwards_names_owner = std::make_unique<Names>(
            my_num, nplayers, "localhost", edwards_port_base);
    OnlineOptions edwards_opts;
    edwards_opts.lg2 = 40;
    edwards_opts.live_prep = true;
    edwards_opts.batch_size = 1000;
    // This context never evaluates a binary-domain program. Using Machine's
    // NoShare default avoids installing an unused GF(2^n) MAC coordinator and
    // lets the main Pi^ECTF machine be initialized before online session keys
    // are generated in this still-live Edwards context.
    edwards_machine_owner =
        std::make_unique<Machine<ecdsa_scalar_share>>(
                *edwards_names_owner, true, edwards_opts);
    auto& P = edwards_machine_owner->get_player();

    // The machine only sets up a MAC coordinator for the additive scalar
    // shares; the Edwards point shares reuse it for their openings, mirroring
    // the signal server's cShare setup.
    ecdsa_point_share::MAC_Check::set_coordinator(
            ecdsa_scalar_share::MAC_Check::coordinator);

    DataPositions usage;
    ArithmeticProcessor proc({}, 0);
    typename ecdsa_scalar_share::Direct_MC scalar_MC(
            edwards_machine_owner->get_sint_mac_key());
    typename ecdsa_scalar_share::TriplePrep prep(0, usage);
    SubProcessor<ecdsa_scalar_share> subproc(proc, scalar_MC, prep, P);

    ServerMaterial material;
    // Long-lived identity and prekey material belongs to preprocessing. Key
    // generation pulls one masked inverse at a time; keep the batch at one to
    // avoid over-generating.
    int last_batch_size = OnlineOptions::singleton.batch_size;
    OnlineOptions::singleton.batch_size = 1;
    material.ik = generate_random_ecdsa_share(subproc);
    material.prek = generate_random_ecdsa_share(subproc);
    material.eprek = generate_random_ecdsa_share(subproc);
    OnlineOptions::singleton.batch_size = last_batch_size;

    vector<ecdsa_point_share> public_key_shares = {
        point_share_from_scalar_share(material.ik),
        point_share_from_scalar_share(material.prek),
        point_share_from_scalar_share(material.eprek),
    };

    typename ecdsa_point_share::Direct_MC point_MC(
            edwards_machine_owner->get_sint_mac_key());
    vector<ECElement> opened_public_keys;
    point_MC.POpen(opened_public_keys, public_key_shares, P);
    point_MC.Check(P);
    material.ipk = opened_public_keys.at(0);
    material.prepk = opened_public_keys.at(1);
    material.eprepk = opened_public_keys.at(2);

    // The Edwards identity scalar ik also signs the Edwards prekey. The
    // signing tuple and its k^-1 * sk multiplication need only a handful of
    // Beaver triples; keep the OT batch small to avoid over-generating.
    OnlineOptions::singleton.batch_size = 64;
    vector<EcTuple> tuples;
    additive_sign_preprocessing(
            tuples, 1, material.ik, subproc, ecdsa_opts);
    auto prepk_msg = encode_edwards_point(material.prepk);
    material.prepk_sig = additive_sign(
            prepk_msg.data(), prepk_msg.size(), tuples.at(0),
            scalar_MC, point_MC, P, ecdsa_opts,
            material.ipk, material.ik, subproc);

    if (!verify_ecdsa_local(material.prepk_sig,
            prepk_msg.data(), prepk_msg.size(), material.ipk))
        throw runtime_error("server Edwards prekey signature verification failed");

    timer.stop();
    material.offline_seconds = timer.elapsed();
    if (P.my_num() == 0)
    {
        cout << "[server] Edwards offline phase " << material.offline_seconds
             << " seconds" << endl;
        cout << "[offline server Edwards prekey signature verified]" << endl;
    }

    // Complete all other preprocessing before generating fresh session keys.
    // The Edwards machine stays alive so this is actual online key generation,
    // not just a timing reclassification of offline-generated material.
    finish_offline_phase();

    Timer session_key_timer;
    session_key_timer.start();
    last_batch_size = OnlineOptions::singleton.batch_size;
    OnlineOptions::singleton.batch_size = 1;
    material.ek = generate_random_ecdsa_share(subproc);
    material.rchk = generate_random_ecdsa_share(subproc);
    material.next_rchk = generate_random_ecdsa_share(subproc);
    OnlineOptions::singleton.batch_size = last_batch_size;

    public_key_shares = {
        point_share_from_scalar_share(material.ek),
        point_share_from_scalar_share(material.rchk),
        point_share_from_scalar_share(material.next_rchk),
    };
    opened_public_keys.clear();
    point_MC.POpen(opened_public_keys, public_key_shares, P);
    point_MC.Check(P);
    material.epk = opened_public_keys.at(0);
    material.rchpk = opened_public_keys.at(1);
    material.next_rchpk = opened_public_keys.at(2);
    session_key_timer.stop();

    if (P.my_num() == 0)
        cout << "[online server ek+rchk generation] "
             << session_key_timer.elapsed() << " seconds" << endl;

    // No server secret scalar or DH point is opened.
    return material;
}

EcMaterial make_ec_material(
        int argc,
        const char** argv,
        int my_num,
        int nplayers,
        int edwards_port_base,
        std::unique_ptr<Names>& edwards_names_owner,
        std::unique_ptr<Machine<ecdsa_scalar_share>>& edwards_machine_owner,
        const std::function<void()>& finish_offline_phase)
{
    EcMaterial m;

    auto server_material = make_server_material(
            argc, argv, my_num, nplayers, edwards_port_base,
            edwards_names_owner, edwards_machine_owner,
            finish_offline_phase);
    m.server_ik = server_material.ik;
    m.server_prek = server_material.prek;
    m.server_eprek = server_material.eprek;
    m.server_ek = server_material.ek;
    m.server_rchk = server_material.rchk;
    m.server_next_rchk = server_material.next_rchk;
    m.server_ipk = server_material.ipk;
    m.server_prepk = server_material.prepk;
    m.server_eprepk = server_material.eprepk;
    m.server_epk = server_material.epk;
    m.server_rchpk = server_material.rchpk;
    m.server_next_rchpk = server_material.next_rchpk;
    m.server_prepk_sig = server_material.prepk_sig;
    m.offline_seconds = server_material.offline_seconds;

    return m;
}

// ============================================================================
// AGMPC benchmark continuation
// ============================================================================

using Clock = std::chrono::steady_clock;
using Bytes = std::vector<unsigned char>;
constexpr int agmpc_parties = 3;
constexpr int client_port_offset = 70;
using AuthShare = AuthBitShare<agmpc_parties>;

struct StageResult
{
    std::vector<AuthShare> authenticated;
    std::vector<bool> plaintext_bits;
    double offline_seconds = 0;
    double online_seconds = 0;
    std::int64_t communication_bytes = 0;
};

double elapsed(Clock::time_point start, Clock::time_point end)
{
    return std::chrono::duration<double>(end - start).count();
}

std::string circuit_path(const char* name)
{
    const char* directory = std::getenv("SIGNAL_AG2PC_CIRCUIT_DIR");
    if (!directory || *directory == '\0')
        directory = "Signal/ag2pc-circuits";
    return std::string(directory) + "/" + name + ".txt";
}

void flush(NetIOMP<agmpc_parties>* ios[2])
{
    ios[0]->flush();
    ios[1]->flush();
}

bool timing_barrier_enabled()
{
    // Same knob as the AG2PC runner: without the barrier, parties that own
    // no stage output finish the online phase before the output owners do,
    // so each party's wall-clock timers measure different protocol windows.
    // Enabled by default; set SIGNAL_AG2PC_TIMING_BARRIER=0 to disable.
    const char* flag = std::getenv("SIGNAL_AG2PC_TIMING_BARRIER");
    return !flag || std::string(flag) != "0";
}

void timing_barrier(NetIOMP<agmpc_parties>* ios[2])
{
    // Pairwise one-byte handshake across all parties. NetIOMP::sync already
    // covers both of its internal channels, so syncing io alone reaches every
    // peer connection.
    if (timing_barrier_enabled())
        ios[0]->sync();
}

std::int64_t communication(NetIOMP<agmpc_parties>* ios[2])
{
    return ios[0]->count() + ios[1]->count();
}

StageResult run_stage(
    int party,
    NetIOMP<agmpc_parties>* ios[2],
    ThreadPool& pool,
    bool delta[128],
    const char* circuit_name,
    int output_owner,
    const std::function<void(FlexIn<agmpc_parties>&)>& configure_input,
    const std::vector<int>& output_owners = {})
{
    const auto offline_start = Clock::now();
    const std::int64_t communication_before = communication(ios);
    const std::string path = circuit_path(circuit_name);
    emp::BristolFormat circuit(path.c_str());
    auto protocol = std::make_unique<CMPC<agmpc_parties>>(
        ios, &pool, party, &circuit, delta);
    flush(ios);
    protocol->function_independent();
    flush(ios);
    protocol->function_dependent();
    flush(ios);
    const auto offline_end = Clock::now();

    // Everything after preprocessing is part of this stage's online work:
    // input materialization, online evaluation, output extraction, and flushes.
    const auto online_start = Clock::now();
    FlexIn<agmpc_parties> input(circuit.n1 + circuit.n2, party);
    configure_input(input);
    FlexOut<agmpc_parties> output(circuit.n3, party);
    if (!output_owners.empty() &&
        output_owners.size() != static_cast<std::size_t>(circuit.n3))
        throw std::invalid_argument("per-wire output owner count mismatch");
    for (int i = 0; i < circuit.n3; ++i)
        output.assign_party(
            i,
            output_owners.empty()
                ? output_owner
                : output_owners.at(static_cast<std::size_t>(i)));

    protocol->online(&input, &output);
    flush(ios);

    StageResult result;
    if (!output_owners.empty())
    {
        result.plaintext_bits.resize(circuit.n3, false);
        for (int i = 0; i < circuit.n3; ++i)
        {
            const int owner =
                output_owners.at(static_cast<std::size_t>(i));
            if (owner == 0 || owner == party)
                result.plaintext_bits.at(static_cast<std::size_t>(i)) =
                    output.get_plaintext_bit(i);
        }
    }
    else if (output_owner == -1)
    {
        result.authenticated.reserve(circuit.n3);
        for (int i = 0; i < circuit.n3; ++i)
            result.authenticated.push_back(
                output.get_authenticated_bitshare(i));
    }
    else if (output_owner == 0 || output_owner == party)
    {
        result.plaintext_bits.reserve(circuit.n3);
        for (int i = 0; i < circuit.n3; ++i)
            result.plaintext_bits.push_back(output.get_plaintext_bit(i));
    }

    // Align every party at the end of the stage so the per-stage and
    // per-phase wall-clock measurements cover the same protocol window.
    timing_barrier(ios);

    const auto online_end = Clock::now();

    result.offline_seconds = elapsed(offline_start, offline_end);
    result.online_seconds = elapsed(online_start, online_end);
    result.communication_bytes =
        communication(ios) - communication_before;
    return result;
}

void assign_mpz_bits(FlexIn<agmpc_parties>& input,
                     int offset,
                     int owner,
                     int party,
                     mpz_srcptr value,
                     int bit_length)
{
    for (int i = 0; i < bit_length; ++i)
    {
        input.assign_party(offset + i, owner);
        if (party == owner)
            input.assign_plaintext_bit(
                offset + i, mpz_tstbit(value, i) != 0);
    }
}

void assign_authenticated_bits(FlexIn<agmpc_parties>& input,
                               int input_offset,
                               const std::vector<AuthShare>& shares,
                               int share_offset,
                               int length)
{
    for (int i = 0; i < length; ++i)
    {
        input.assign_party(input_offset + i, -1);
        AuthShare share = shares.at(share_offset + i);
        input.assign_authenticated_bitshare(input_offset + i, &share);
    }
}

void bits_to_mpz(const std::vector<bool>& bits,
                 std::size_t offset,
                 std::size_t length,
                 mpz_t output)
{
    if (offset + length > bits.size())
        throw std::out_of_range("AGMPC output slice out of range");
    mpz_set_ui(output, 0);
    for (std::size_t i = 0; i < length; ++i)
        if (bits[offset + i])
            mpz_setbit(output, i);
}

struct Socket
{
    int fd = -1;

    explicit Socket(int value = -1) : fd(value) {}
    ~Socket()
    {
        if (fd >= 0)
            ::close(fd);
    }

    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
};

void send_all(int fd, const Bytes& bytes)
{
    std::size_t offset = 0;
    while (offset < bytes.size())
    {
        const ssize_t sent = ::send(
            fd, bytes.data() + offset, bytes.size() - offset, MSG_NOSIGNAL);
        if (sent <= 0)
            throw std::runtime_error("failed to send external-client message");
        offset += static_cast<std::size_t>(sent);
    }
}

Bytes receive_exact(int fd, std::size_t length)
{
    Bytes bytes(length, 0);
    std::size_t offset = 0;
    while (offset < length)
    {
        const ssize_t received =
            ::recv(fd, bytes.data() + offset, length - offset, 0);
        if (received <= 0)
            throw std::runtime_error("failed to receive external-client message");
        offset += static_cast<std::size_t>(received);
    }
    return bytes;
}

Socket accept_client(int port)
{
    Socket listener(::socket(AF_INET, SOCK_STREAM, 0));
    if (listener.fd < 0)
        throw std::runtime_error("failed to create client listener");
    int reuse = 1;
    if (::setsockopt(
            listener.fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) != 0)
        throw std::runtime_error("failed to configure client listener");

    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_ANY);
    address.sin_port = htons(static_cast<std::uint16_t>(port));
    if (::bind(
            listener.fd,
            reinterpret_cast<const sockaddr*>(&address),
            sizeof(address)) != 0 ||
        ::listen(listener.fd, 1) != 0)
        throw std::runtime_error("failed to listen for benchmark client");

    const int accepted = ::accept(listener.fd, nullptr, nullptr);
    if (accepted < 0)
        throw std::runtime_error("failed to accept benchmark client");
    return Socket(accepted);
}

void sample_secret_share(mpz_t output)
{
    // Each server independently samples its local additive share [r]_i.
    // No process ever constructs the complete r. The protocol reconstructs
    // r = [r]_1 + [r]_2 + [r]_3 mod p only inside AGMPC.
    PlainValue prime;
    mpz_set_str(
        prime.value,
        "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
        16);

    unsigned char bytes[32];
    for (;;)
    {
        std::size_t offset = 0;
        while (offset < sizeof(bytes))
        {
            const ssize_t n = ::getrandom(
                bytes + offset, sizeof(bytes) - offset, 0);
            if (n < 0)
            {
                if (errno == EINTR)
                    continue;
                throw std::runtime_error("getrandom failed while sampling [r]_i");
            }
            if (n == 0)
                throw std::runtime_error("getrandom returned zero bytes");
            offset += static_cast<std::size_t>(n);
        }

        // Sample uniformly from [0, 2^255), then reject the tiny interval
        // [p, 2^255).  mpz_import below interprets bytes as little-endian.
        bytes[31] &= 0x7f;
        mpz_import(output, sizeof(bytes), -1, 1, 0, 0, bytes);
        if (mpz_cmp(output, prime.value) < 0)
            return;
    }
}

void initialize_input_shares(
    const std::vector<std::string>& supplied_shares,
    std::array<PlainValue, 5>& shares)
{
    if (supplied_shares.size() != 5)
        throw std::runtime_error("expected five in-memory Pi^ECTF shares");
    for (int i = 0; i < 5; ++i)
        if (mpz_set_str(
                shares[i].value, supplied_shares[i].c_str(), 16) != 0)
            throw std::runtime_error("invalid in-memory Pi^ECTF share");
}

void run_agmpc_benchmark(
    int party,
    int port,
    Socket& client,
    const PlainValue& sid,
    const PlainValue& id,
    const PlainValue& nonce_share,
    const std::vector<std::string>& supplied_shares,
    double& out_offline_seconds,
    double& out_online_seconds,
    double& out_session_setup_seconds,
    double& out_setup_sender_seconds,
    double& out_sratchet_seconds,
    double& out_setup_encrypt_seconds,
    double& out_auth_prf_seconds,
    double& out_sendmsg_seconds,
    std::int64_t& out_communication_bytes)
{
    const auto total_start = Clock::now();
    const auto session_phase_start = total_start;

    PlainValue r_share;
    sample_secret_share(r_share.value);

    const auto network_start = Clock::now();
    NetIOMP<agmpc_parties> io(party, port);
    NetIOMP<agmpc_parties> io2(
        party, port + 2 * (agmpc_parties + 1) * (agmpc_parties + 1) + 1);
    NetIOMP<agmpc_parties>* ios[2] = {&io, &io2};
    ThreadPool pool(2 * (agmpc_parties - 1) + 2);
    bool delta[128];
    emp::PRG prg;
    prg.random_bool(delta, 128);
    const auto network_end = Clock::now();
    const double network_seconds = elapsed(network_start, network_end);

    std::array<PlainValue, 5> additive_shares;
    initialize_input_shares(supplied_shares, additive_shares);

    StageResult hkdf_init = run_stage(
        party,
        ios,
        pool,
        delta,
        "agmpc-hkdf-r-init",
        -1,
        [&](FlexIn<agmpc_parties>& input) {
            for (int i = 0; i < 4; ++i)
            {
                for (int owner = 1; owner <= agmpc_parties; ++owner)
                    assign_mpz_bits(
                        input,
                        (owner - 1) * 1024 + i * 256,
                        owner,
                        party,
                        additive_shares[i].value,
                        256);
            }
        });

    StageResult hkdf_aratchet = run_stage(
        party,
        ios,
        pool,
        delta,
        "agmpc-hkdf-r-init-2",
        -1,
        [&](FlexIn<agmpc_parties>& input) {
            assign_authenticated_bits(
                input, 0, hkdf_init.authenticated, 0, 256);
            for (int owner = 1; owner <= agmpc_parties; ++owner)
                assign_mpz_bits(
                    input,
                    owner * 256,
                    owner,
                    party,
                    additive_shares[4].value,
                    256);
        });

    const auto session_phase_end = Clock::now();
    const double session_offline_seconds =
        network_seconds + hkdf_init.offline_seconds +
        hkdf_aratchet.offline_seconds;
    const double session_setup_seconds =
        elapsed(session_phase_start, session_phase_end) -
        session_offline_seconds;

    const auto auth_phase_start = session_phase_end;
    std::vector<int> credential_output_owners(
        agmpc_parties * 256);
    for (int target = 1; target <= agmpc_parties; ++target)
        std::fill(
            credential_output_owners.begin() + (target - 1) * 256,
            credential_output_owners.begin() + target * 256,
            target);

    StageResult credential_result = run_stage(
        party,
        ios,
        pool,
        delta,
        "agmpc-authn-credentials",
        0,
        [&](FlexIn<agmpc_parties>& input) {
            for (int owner = 1; owner <= agmpc_parties; ++owner)
            {
                const int base = (owner - 1) * 512;
                assign_mpz_bits(
                    input, base, owner, party, nonce_share.value, 256);
                assign_mpz_bits(
                    input, base + 256, owner, party, r_share.value, 256);
            }
        },
        credential_output_owners);

    std::array<PlainValue, agmpc_parties> expected_credentials;
    if (credential_result.plaintext_bits.size() !=
        static_cast<std::size_t>(agmpc_parties * 256))
        throw std::runtime_error("AGMPC credential outputs are missing");
    bits_to_mpz(
        credential_result.plaintext_bits,
        (party - 1) * 256,
        256,
        expected_credentials[party - 1].value);
    const auto auth_phase_end = Clock::now();

    const double auth_prf_offline_seconds =
        credential_result.offline_seconds;
    const double auth_prf_seconds =
        elapsed(auth_phase_start, auth_phase_end) -
        auth_prf_offline_seconds;

    const auto sendmsg_phase_start = auth_phase_end;
    StageResult hkdf_m = run_stage(
        party,
        ios,
        pool,
        delta,
        "agmpc-hkdf-m",
        -1,
        [&](FlexIn<agmpc_parties>& input) {
            assign_authenticated_bits(
                input, 0, hkdf_aratchet.authenticated, 256, 256);
        });

    PlainValue encryption_iv;
    mpz_set_str(
        encryption_iv.value, "f1e1b6748e2283c78b91704a7aa98d34", 16);

    StageResult encryption = run_stage(
        party,
        ios,
        pool,
        delta,
        "agmpc-auth-encrypt",
        0,
        [&](FlexIn<agmpc_parties>& input) {
            assign_authenticated_bits(
                input, 0, hkdf_m.authenticated, 256, 256);
            assign_authenticated_bits(
                input, 256, hkdf_m.authenticated, 512, 256);
            assign_mpz_bits(
                input, 512, 1, party, encryption_iv.value, 128);
            assign_mpz_bits(input, 640, 1, party, sid.value, 128);
            assign_mpz_bits(input, 768, 1, party, id.value, 128);
            for (int owner = 1; owner <= agmpc_parties; ++owner)
            {
                const int base = 896 + (owner - 1) * 512;
                assign_mpz_bits(
                    input, base, owner, party, nonce_share.value, 256);
                assign_mpz_bits(
                    input, base + 256, owner, party, r_share.value, 256);
            }
        });

    if (encryption.plaintext_bits.size() != 577 ||
        !encryption.plaintext_bits.at(576))
        throw std::runtime_error("AGMPC Authn encryption output failed");

    PlainValue ciphertext;
    PlainValue mac;
    bits_to_mpz(encryption.plaintext_bits, 0, 512, ciphertext.value);
    bits_to_mpz(encryption.plaintext_bits, 512, 64, mac.value);

    if (party == 1)
    {
        Bytes packet = mpz_to_fixed_bytes(encryption_iv.value, 16);
        Bytes ciphertext_bytes = mpz_to_fixed_bytes(ciphertext.value, 64);
        Bytes mac_bytes = mpz_to_fixed_bytes(mac.value, 8);
        packet.insert(
            packet.end(), ciphertext_bytes.begin(), ciphertext_bytes.end());
        packet.insert(packet.end(), mac_bytes.begin(), mac_bytes.end());
        send_all(client.fd, packet);
    }

    PlainValue client_credential;
    bytes_to_mpz(receive_exact(client.fd, 32), client_credential.value);
    if (mpz_cmp(
            client_credential.value,
            expected_credentials[party - 1].value) != 0)
        throw std::runtime_error("authentication PRF verification failed");
    std::cout << "# Authentication PRF verified successfully for server "
              << party - 1 << "\n" << std::flush;

    const auto sendmsg_phase_end = Clock::now();
    const double sendmsg_offline_seconds =
        hkdf_m.offline_seconds + encryption.offline_seconds;
    const double sendmsg_seconds =
        elapsed(sendmsg_phase_start, sendmsg_phase_end) -
        sendmsg_offline_seconds;

    const double agmpc_offline_seconds =
        session_offline_seconds + auth_prf_offline_seconds +
        sendmsg_offline_seconds;

    const auto total_end = sendmsg_phase_end;
    const double total_seconds = elapsed(total_start, total_end);
    const double agmpc_online_seconds =
        total_seconds - agmpc_offline_seconds;

    const double online_breakdown =
        session_setup_seconds + auth_prf_seconds + sendmsg_seconds;
    if (std::abs(online_breakdown - agmpc_online_seconds) > 1e-6)
        throw std::runtime_error("AGMPC timing breakdown does not cover online time");

    std::int64_t complete_communication_bytes =
        hkdf_init.communication_bytes + hkdf_aratchet.communication_bytes +
        hkdf_m.communication_bytes + encryption.communication_bytes;
    complete_communication_bytes +=
        credential_result.communication_bytes;

    out_offline_seconds = agmpc_offline_seconds;
    out_online_seconds = agmpc_online_seconds;
    out_session_setup_seconds = session_setup_seconds;
    // Online sub-phases of the Signal encrypted path: SetupSender corresponds
    // to the AGMPC session phase, SRatchet to the HKDF-M stage, and Encrypt
    // to the AES-CBC/HMAC stage.
    out_setup_sender_seconds = session_setup_seconds;
    out_sratchet_seconds = hkdf_m.online_seconds;
    out_setup_encrypt_seconds = encryption.online_seconds;
    out_auth_prf_seconds = auth_prf_seconds;
    out_sendmsg_seconds = sendmsg_seconds;
    out_communication_bytes = complete_communication_bytes;

    if (party == 1)
    {
        std::cout << "[protocol] EMP-AGMPC CMPC (n=3)\n";
        std::cout << "[input sharing] 3-party additive (all 3 parties online)\n";
        std::cout << "[workflow] non-robust three-server Authn baseline with separate client\n";
        std::cout << "[message] sid || id || nonce_c || r\n";
        std::cout << "[credential] PRF_r(nonce_c || j), j in {1,2,3}\n";
        std::cout << "[circuit scope] HKDF init + ARatchet step 1 + one 3-output PRF + HKDF_M + AES-CBC/HMAC\n";
        std::cout << "[Pi^ECTF] in-memory MP-SPDZ additive shares consumed\n";
        std::cout << "server->client verification ok\n";
        std::cout << "three-server Authn credential verification ok\n" << std::flush;
    }
}

} 

int benchmark_main(int argc, const char** argv)
{
    if (argc < 5)
    {
        cerr << "Usage: " << argv[0]
             << " <playerno> <nparties> <spdz_port> <agmpc_port>" << endl;
        return 1;
    }

    int my_num = atoi(argv[1]);
    int nplayers = atoi(argv[2]);
    int port_base = atoi(argv[3]);
    const int agmpc_port = atoi(argv[4]);
    if (agmpc_port <= 0)
    {
        cerr << "agmpc_port must be positive" << endl;
        return 1;
    }

    if (nplayers != 3)
    {
        cerr << "This malicious additive (Mascot) benchmark requires exactly three parties"
             << endl;
        return 1;
    }

    // Client connection setup is infrastructure, not protocol: accept before
    // the total timer so waiting for the client never enters any measurement.
    signal(SIGPIPE, SIG_IGN);
    Socket client = accept_client(
            agmpc_port + client_port_offset + my_num);

    const auto benchmark_total_start = Clock::now();

    // ---------------------------------------------------------------------
    // PRE-AGMPC OFFLINE
    // ---------------------------------------------------------------------
    const auto pre_agmpc_offline_start = benchmark_total_start;

    Timer process_setup_timer;
    process_setup_timer.start();
    ECElement::init();
    restore_signal_e2e_field();

    OnlineOptions opts;
    opts.prime = signal_e2e_prime();
    opts.lgp = numBits(opts.prime);
    opts.lg2 = 40;
    opts.live_prep = true;
    opts.batch_size = 1000;
    process_setup_timer.stop();
    const double process_setup_seconds = process_setup_timer.elapsed();

    // Keep the Edwards context alive until after the main Pi^ECTF machine is
    // destroyed. Its scalar preprocessing is reused for online ek/rchk keygen.
    std::unique_ptr<Names> edwards_names;
    std::unique_ptr<Machine<ecdsa_scalar_share>> edwards_machine;
    std::unique_ptr<Names> main_names;
    std::unique_ptr<Machine<share_type, gf2n_share_type>> machine;
    std::unique_ptr<AdditiveEcTf> ectf;
    double machine_setup_seconds = 0;
    Clock::time_point pre_agmpc_offline_end;
    double pre_agmpc_offline_seconds = 0;

    auto finish_offline_phase = [&] {
        // Edwards scalar processing never uses its binary domain. Release that
        // coordinator before the main machine installs the one it does use.
        ecdsa_scalar_share::bit_type::MAC_Check::teardown();
        BaseMachineSingletonAccess::clear_after_temporary_machine();

        Timer machine_setup_timer;
        machine_setup_timer.start();
        main_names = std::make_unique<Names>(
                my_num, nplayers, "localhost", port_base);
        machine = std::make_unique<Machine<share_type, gf2n_share_type>>(
                *main_names, true, opts);
        machine_setup_timer.stop();
        machine_setup_seconds = machine_setup_timer.elapsed();
        auto& main_player = machine->get_player();

        if (&BaseMachine::s() != static_cast<BaseMachine*>(machine.get()))
            throw runtime_error("main Pi^ECTF Machine is not registered");

        OnlineOptions::singleton = opts;
        const bigint active_prime = clear_type::pr();
        if (active_prime != signal_e2e_prime())
            throw runtime_error(
                    "main MP-SPDZ field is not the Signal/Curve25519 prime");

        ectf = std::make_unique<AdditiveEcTf>(
                main_player, machine->get_sint_mac_key());
        (void)time_offline_pregeneration(main_player, *ectf);

        pre_agmpc_offline_end = Clock::now();
        pre_agmpc_offline_seconds =
            elapsed(pre_agmpc_offline_start, pre_agmpc_offline_end);
    };

    auto ec = make_ec_material(
            argc, argv, my_num, nplayers, port_base + 500,
            edwards_names, edwards_machine,
            finish_offline_phase);

    if (!edwards_machine || !machine || !ectf)
        throw runtime_error("offline phase did not initialize Pi^ECTF");
    auto& P = machine->get_player();

    if (P.my_num() == 0)
    {
        cout << "[protocol] malicious additive (Mascot) Edwards points + Pi^ECTF (n=3)" << endl;
        cout << "[offline process setup] " << process_setup_seconds
             << " seconds" << endl;
        cout << "[offline machine setup] " << machine_setup_seconds
             << " seconds" << endl;
    }

    // ---------------------------------------------------------------------
    // PRE-AGMPC ONLINE / SESSION SETUP
    // ---------------------------------------------------------------------
    const auto pre_agmpc_online_start = pre_agmpc_offline_end;

    // The session epk/rchpk have just been generated online. Their encoding
    // and transmission are therefore part of online session setup as well.
    Bytes server_public_packet;
    if (P.my_num() == 0)
    {
        server_public_packet.reserve(3 * 32);
        for (const ECElement* point :
                {&ec.server_ipk, &ec.server_epk, &ec.server_rchpk})
        {
            const auto encoded = encode_edwards_point(*point);
            server_public_packet.insert(
                    server_public_packet.end(), encoded.begin(), encoded.end());
        }
    }

    signal(SIGPIPE, SIG_IGN);

    // Client -> every server: ipk_c || prepk_c || eprepk_c (3 compressed points).
    const Bytes client_public_packet = receive_exact(client.fd, 3 * 32);
    ec.client_ipk = decode_edwards_point(Bytes(
            client_public_packet.begin(), client_public_packet.begin() + 32));
    ec.client_prepk = decode_edwards_point(Bytes(
            client_public_packet.begin() + 32, client_public_packet.begin() + 64));
    ec.client_eprepk = decode_edwards_point(Bytes(
            client_public_packet.begin() + 64, client_public_packet.end()));

    if (P.my_num() == 0)
        send_all(client.fd, server_public_packet);

    PlainValue sid;
    PlainValue id;
    bytes_to_mpz(receive_exact(client.fd, 16), sid.value);
    bytes_to_mpz(receive_exact(client.fd, 16), id.value);
    PlainValue nonce_share;
    bytes_to_mpz(receive_exact(client.fd, 32), nonce_share.value);

    const std::array<ecdsa_point_share, 5> ectf_inputs = {
        edwards_dh_point_share(ec.client_prepk, ec.server_ik),
        edwards_dh_point_share(ec.client_ipk, ec.server_ek),
        edwards_dh_point_share(ec.client_prepk, ec.server_ek),
        edwards_dh_point_share(ec.client_eprepk, ec.server_ek),
        edwards_dh_point_share(ec.client_prepk, ec.server_rchk),
    };

    Timer ectf_online_timer;
    ectf_online_timer.start();
    std::vector<share_type> ectf_outputs;
    ectf_outputs.reserve(ectf_inputs.size());
    for (const auto& local_point_share : ectf_inputs)
        ectf_outputs.push_back(
            ectf_edwards_to_u_shared(*ectf, local_point_share));
    ectf_online_timer.stop();
    const double ectf_online_seconds = ectf_online_timer.elapsed();
    if (P.my_num() == 0)
        cout << "[server session Pi^ECTF sequential] " << ectf_online_seconds
             << " seconds" << endl;

    if (ectf->triples_consumed() != 100 ||
            ectf->inverses_consumed() != 25)
        throw runtime_error(
                "sequential Pi^ECTF consumed unexpected preprocessing");

    auto encode_value = [](mpz_srcptr value) {
        char* text = mpz_get_str(nullptr, 16, value);
        if (!text)
            throw runtime_error("failed to encode in-memory Pi^ECTF value");
        string result(text);
        free(text);
        return result;
    };

    vector<string> local_shares;
    local_shares.reserve(ectf_outputs.size());
    for (const auto& output : ectf_outputs)
    {
        const PlainValue local = plain_from_clear(output.get_share());
        local_shares.push_back(encode_value(local.value));
    }
    if (P.my_num() == 0)
        cout << "[Pi^ECTF in-memory] fresh additive shares ready" << endl;

    const auto pre_agmpc_online_end = Clock::now();
    const double pre_agmpc_online_seconds =
        elapsed(pre_agmpc_online_start, pre_agmpc_online_end);

    if (P.my_num() == 0)
    {
        cout << "[pre-AGMPC offline time] " << pre_agmpc_offline_seconds
             << " seconds" << endl;
        cout << "[pre-AGMPC online time] " << pre_agmpc_online_seconds
             << " seconds" << endl;
    }

    // ---------------------------------------------------------------------
    // AGMPC: returns a complete offline/online partition of its own wall clock.
    // ---------------------------------------------------------------------
    double agmpc_offline_seconds = 0;
    double agmpc_online_seconds = 0;
    double agmpc_session_setup_seconds = 0;
    double agmpc_setup_sender_seconds = 0;
    double agmpc_sratchet_seconds = 0;
    double agmpc_setup_encrypt_seconds = 0;
    double agmpc_auth_prf_seconds = 0;
    double agmpc_sendmsg_seconds = 0;
    std::int64_t agmpc_communication_bytes = 0;

    run_agmpc_benchmark(
        P.my_num() + 1,
        agmpc_port,
        client,
        sid,
        id,
        nonce_share,
        local_shares,
        agmpc_offline_seconds,
        agmpc_online_seconds,
        agmpc_session_setup_seconds,
        agmpc_setup_sender_seconds,
        agmpc_sratchet_seconds,
        agmpc_setup_encrypt_seconds,
        agmpc_auth_prf_seconds,
        agmpc_sendmsg_seconds,
        agmpc_communication_bytes);

    // Stop before reporting/printing so benchmark I/O is not charged to protocol.
    const auto benchmark_total_end = Clock::now();
    const double measured_total_seconds =
        elapsed(benchmark_total_start, benchmark_total_end);

    const double total_offline_seconds =
        pre_agmpc_offline_seconds + agmpc_offline_seconds;
    const double total_online_seconds =
        measured_total_seconds - total_offline_seconds;

    // Auth PRF and SendMsg are explicitly measured inside AGMPC. Everything
    // else online belongs to session setup, which makes the online breakdown
    // exhaustive by construction.
    const double total_auth_prf_seconds = agmpc_auth_prf_seconds;
    const double total_sendmsg_seconds = agmpc_sendmsg_seconds;
    const double total_session_setup_seconds =
        total_online_seconds - total_auth_prf_seconds - total_sendmsg_seconds;
    // SetupSender spans the pre-AGMPC Pi^ECTF online work plus the AGMPC
    // session phase; SRatchet/Encrypt live entirely inside the AGMPC sendmsg
    // phase.
    const double total_setup_sender_seconds =
        agmpc_setup_sender_seconds + ectf_online_seconds;
    const double total_sratchet_seconds = agmpc_sratchet_seconds;
    const double total_setup_encrypt_seconds = agmpc_setup_encrypt_seconds;

    if (total_online_seconds < 0 || total_session_setup_seconds < 0)
        throw runtime_error("invalid offline/online timing partition");

    const double timing_total_check =
        total_offline_seconds + total_online_seconds;
    const double timing_online_check =
        total_session_setup_seconds + total_auth_prf_seconds +
        total_sendmsg_seconds;
    if (std::abs(timing_total_check - measured_total_seconds) > 1e-6 ||
        std::abs(timing_online_check - total_online_seconds) > 1e-6)
        throw runtime_error("timing partition is not exhaustive");

    if (P.my_num() == 0)
    {
        std::cout << std::fixed << std::setprecision(6);
        std::cout << "[offline time] " << total_offline_seconds << " seconds\n";
        std::cout << "  pre-AGMPC offline: " << pre_agmpc_offline_seconds << " seconds\n";
        std::cout << "  EMP-AGMPC offline: " << agmpc_offline_seconds << " seconds\n";
        std::cout << "[online time] " << total_online_seconds << " seconds\n";
        std::cout << "[session setup time] " << total_session_setup_seconds << " seconds\n";
        std::cout << "[setup sender time] " << total_setup_sender_seconds << " seconds\n";
        std::cout << "    MP-SPDZ Pi^ECTF online: " << ectf_online_seconds << " seconds\n";
        std::cout << "[auth prf time] " << total_auth_prf_seconds << " seconds\n";
        std::cout << "[sendmsg time] " << total_sendmsg_seconds << " seconds\n";
        std::cout << "[sratchet time] " << total_sratchet_seconds << " seconds\n";
        std::cout << "[setup encrypt time] " << total_setup_encrypt_seconds << " seconds\n";
        std::cout << "[total time] " << measured_total_seconds << " seconds\n";
        std::cout << "[total communication] " << agmpc_communication_bytes
                  << " bytes\n" << std::flush;
    }

    ECElement::finish();
    return 0;
}

int main(int argc, const char** argv)
{
    try
    {
        return benchmark_main(argc, argv);
    }
    catch (const std::exception& e)
    {
        cerr << "[FATAL C++ exception] " << e.what() << endl;
        return 1;
    }
    catch (...)
    {
        cerr << "[FATAL C++ exception] unknown exception" << endl;
        return 1;
    }
}
