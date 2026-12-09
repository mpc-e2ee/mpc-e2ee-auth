#ifndef ECDSA_SIGNAL_ECDSA_HPP_
#define ECDSA_SIGNAL_ECDSA_HPP_

#include "signal_utils.hpp"

#include "Ed25519Element.h"
#include "EcdsaOptions.h"
#include "Processor/Data_Files.h"
#include "Protocols/ReplicatedPrep.h"
#include "Protocols/MaliciousShamirShare.h"
#include "Protocols/Rep3Share.h"
#include "GC/TinierSecret.h"
#include "GC/MaliciousCcdSecret.h"
#include "GC/TinyMC.h"

#include "GC/TinierSharePrep.hpp"
#include "GC/CcdSecret.h"

class EcTuple
{
public:
    pShare a; 
    pShare b; 
    ECElement::Scalar c;
    cShare secret_R; 
    ECElement R;
};

inline ECElement::Scalar hash_to_Scalar(const unsigned char* message, size_t length)
{
    ECElement::Scalar res;
    assert(res.size() == crypto_hash_sha256_BYTES);
    crypto_hash_sha256((unsigned char*) res.get_ptr(), message, length);
    size_t size = crypto_hash_sha256_BYTES;
    char* ptr = (char*) res.get_ptr();
    for (size_t i = 0; i < size / 2; i++)
        swap(ptr[i], ptr[size - 1 - i]);
    res.zero_overhang();
    return res;
}

inline void debug_check_tuple_consistency(
        const EcTuple& tuple,
        int index,
        pShare::MAC_Check& MCp,
        cShare::MAC_Check& MCc,
        Player& P,
        bool have_b = false,
        const pShare& sk = {})
{
    auto open_a = MCp.open(tuple.a, P);
    auto k = open_a.invert();
    auto R_ref = ECElement(k);

    if (tuple.R != R_ref)
    {
        cerr << "[tuple " << index << "] R mismatch with inverse(a)" << endl;
        cerr << "  open(a) = " << open_a << endl;
        cerr << "  tuple.R  = " << tuple.R << endl;
        cerr << "  R_ref    = " << R_ref << endl;
        throw runtime_error("tuple.R != ECElement(open(a).invert())");
    }

    auto open_secret_R = MCc.open(tuple.secret_R, P);
    if (open_secret_R != tuple.R)
    {
        cerr << "[tuple " << index << "] secret_R mismatch with R" << endl;
        cerr << "  open(secret_R) = " << open_secret_R << endl;
        cerr << "  tuple.R        = " << tuple.R << endl;
        throw runtime_error("open(secret_R) != tuple.R");
    }

    if (have_b)
    {
        auto open_b = MCp.open(tuple.b, P);
        auto open_sk = MCp.open(sk, P);
        auto b_ref = open_sk * open_a;
        if (open_b != b_ref)
        {
            cerr << "[tuple " << index << "] b mismatch with sk * a" << endl;
            cerr << "  open(b)   = " << open_b << endl;
            cerr << "  open(sk)  = " << open_sk << endl;
            cerr << "  open(a)   = " << open_a << endl;
            cerr << "  sk * a    = " << b_ref << endl;
            throw runtime_error("open(b) != open(sk) * open(a)");
        }
    }

    MCp.Check(P);
    MCc.Check(P);
}

inline void debug_check_preprocessing_batch(
        const vector<EcTuple>& tuples,
        pShare& sk,
        pShare::MAC_Check& MCp,
        cShare::MAC_Check& MCc,
        Player& P,
        bool prep_mul)
{
    size_t n = min<size_t>(tuples.size(), 3);
    for (size_t i = 0; i < n; ++i)
        debug_check_tuple_consistency(tuples[i], (int)i, MCp, MCc, P, prep_mul, sk);
}

void sign_preprocessing(
    vector<EcTuple>& tuples,
    int buffer_size,
    pShare& sk,
    SubProcessor<pShare>& proc,
    EcdsaOptions opts)
{
    bool prep_mul = opts.prep_mul;
    if (prep_mul)
        proc.protocol.init_mul();

    Timer timer;
    timer.start();
    Player& P = proc.P;
    auto& prep = proc.DataF;
    size_t start = P.total_comm().sent;
    auto stats = P.total_comm();
    auto& extra_player = P;

    auto& protocol = proc.protocol;
    auto& MCp = proc.MC;

    vector<pShare> inv_ks;
    vector<cShare> secret_Rs;
    prep.buffer_triples();
    vector<pShare> bs, cs;

    inv_ks.reserve(buffer_size);
    secret_Rs.reserve(buffer_size);
    bs.reserve(buffer_size);
    cs.reserve(buffer_size);

    for (int i = 0; i < buffer_size; i++)
    {
        pShare a, b, c;
        prep.get_three(DATA_TRIPLE, a, b, c);
        inv_ks.push_back(a);
        bs.push_back(b);
        cs.push_back(c);
    }

    vector<ECElement::Scalar> cs_opened;
    MCp.POpen_Begin(cs_opened, cs, extra_player);

    if (opts.fewer_rounds)
        secret_Rs.insert(secret_Rs.begin(), bs.begin(), bs.end());
    else
    {
        MCp.POpen_End(cs_opened, cs, extra_player);
        for (int i = 0; i < buffer_size; i++)
            secret_Rs.push_back(bs[i] / cs_opened[i]);
    }

    vector<ECElement> opened_Rs(buffer_size);
    typename cShare::Direct_MC MCc(MCp.get_alphai());

    if (!opts.R_after_msg)
        MCc.POpen_Begin(opened_Rs, secret_Rs, extra_player);

    if (prep_mul)
    {
        for (int i = 0; i < buffer_size; i++)
            protocol.prepare_mul(inv_ks[i], sk);
        protocol.start_exchange();
    }

    if (opts.fewer_rounds)
        MCp.POpen_End(cs_opened, cs, extra_player);

    if (!opts.R_after_msg)
    {
        MCc.POpen_End(opened_Rs, secret_Rs, extra_player);
        if (opts.fewer_rounds)
            for (int i = 0; i < buffer_size; i++)
                opened_Rs[i] /= cs_opened[i];
    }

    if (prep_mul)
        protocol.stop_exchange();

    if (opts.check_open)
        MCc.Check(extra_player);
    if (opts.check_open || opts.check_beaver_open)
        MCp.Check(extra_player);

    tuples.reserve(tuples.size() + buffer_size);
    for (int i = 0; i < buffer_size; i++)
    {
        EcTuple tuple;
        tuple.a = inv_ks[i];
        tuple.b = prep_mul ? protocol.finalize_mul() : pShare();
        tuple.c = cs_opened[i];
        tuple.secret_R = secret_Rs[i];
        tuple.R = opened_Rs[i];
        tuples.push_back(tuple);
    }

    // Extra debug consistency checks for first few tuples
    {
        typename cShare::Direct_MC MCc_dbg(MCp.get_alphai());
        debug_check_preprocessing_batch(tuples, sk, MCp, MCc_dbg, P, prep_mul);
    }

    timer.stop();
    cout << "Generated " << buffer_size << " tuples in " << timer.elapsed()
         << " seconds, throughput " << buffer_size / timer.elapsed() << ", "
         << 1e-3 * (P.total_comm().sent - start) / buffer_size
         << " kbytes per tuple" << endl;
    (P.total_comm() - stats).print(true);
}

inline ECSignature sign(const unsigned char* message, size_t length,
        EcTuple tuple,
        pShare::MAC_Check& MC,
        cShare::MAC_Check& MCc,
        Player& P,
        EcdsaOptions opts,
        ECElement pk,
        pShare sk = {},
        SubProcessor<pShare>* proc = 0)
{
    Timer timer;
    timer.start();
    auto stats = P.total_comm();

    ECSignature signature;
    vector<ECElement> opened_R;

    if (opts.R_after_msg)
        MCc.POpen_Begin(opened_R, {tuple.secret_R}, P);

    pShare prod = tuple.b;
    auto& protocol = proc->protocol;

    if (proc)
    {
        protocol.init_mul();
        protocol.prepare_mul(sk, tuple.a);
        protocol.start_exchange();
    }

    if (opts.R_after_msg)
    {
        MCc.POpen_End(opened_R, {tuple.secret_R}, P);
        tuple.R = opened_R[0];
        if (opts.fewer_rounds)
            tuple.R /= tuple.c;
    }

    if (proc)
    {
        protocol.stop_exchange();
        prod = protocol.finalize_mul();
    }

    signature.R = tuple.R;
    signature.public_key_sign_bit = pk.x_sign_bit();
    auto rx = coordinate2scalar(tuple.R);
    signature.s = MC.open(
            tuple.a * hash_to_Scalar(message, length) + prod * rx, P);

    auto diff = (P.total_comm() - stats);
    cout << "Minimal signing took " << timer.elapsed() * 1e3
         << " ms and sending " << diff.sent << " bytes" << endl;
    diff.print(true);
    return signature;
}

inline ECSignature sign(const unsigned char* message, size_t length,
        ECElement::Scalar sk)
{
    ECSignature signature;
    auto k = SeededPRNG().get<ECElement::Scalar>();
    signature.R = k;
    signature.public_key_sign_bit = ECElement(sk).x_sign_bit();
    auto rx = coordinate2scalar(signature.R);
    signature.s = k.invert() * (hash_to_Scalar(message, length) + rx * sk);
    return signature;
}

inline void check(ECSignature signature, const unsigned char* message, size_t length,
        ECElement pk)
{
    Timer timer;
    timer.start();
    signature.s.check();
    signature.R.check();
    auto w = signature.s.invert();
    auto r = coordinate2scalar(signature.R);
    auto u1 = hash_to_Scalar(message, length) * w;
    auto u2 = r * w;
    assert(ECElement(u1) + pk * u2 == signature.R);
    cout << "Offline checking took " << timer.elapsed() * 1e3 << " ms" << endl;
}

inline void sign_benchmark(vector<EcTuple>& tuples, pShare sk,
        pShare::MAC_Check& MCp, Player& P,
        EcdsaOptions& opts,
        SubProcessor<pShare>* proc = 0)
{
    unsigned char message[1024];
    GlobalPRNG(P).get_octets(message, 1024);

    typename cShare::Direct_MC MCc(MCp.get_alphai());

    Bundle<octetStream> bundle(P);
    P.unchecked_broadcast(bundle);

    Timer timer;
    timer.start();
    auto stats = P.total_comm();

    auto open_sk = MCp.open(sk, P);
    MCp.Check(P);

    ECElement pk;
    pk = ECElement(open_sk);

    cout << "Public key generation took " << timer.elapsed() * 1e3 << " ms" << endl;
    (P.total_comm() - stats).print(true);

    // Check first tuple before signing
    if (!tuples.empty())
        debug_check_tuple_consistency(tuples[0], 0, MCp, MCc, P, opts.prep_mul, sk);

    for (size_t i = 0; i < min(10lu, tuples.size()); i++)
    {
        auto sig = sign(message, 1 << i, tuples[i], MCp, MCc, P, opts, pk, sk, proc);
        check(sig, message, 1 << i, pk);

        if (!opts.check_open)
            continue;

        Timer timer;
        timer.start();
        auto& check_player = MCp.get_check_player(P);
        auto stats = check_player.total_comm();

        MCp.Check(P);
        MCc.Check(P);

        auto diff = (check_player.total_comm() - stats);
        cout << "Online checking took " << timer.elapsed() * 1e3
             << " ms and sending " << diff.sent << " bytes" << endl;
        diff.print();
    }
}

ECElement::Scalar hash_to_scalar_ecdsa_local(const unsigned char* message,
                                                    size_t length)
{
    ECElement::Scalar res;
    crypto_hash_sha256((unsigned char*) res.get_ptr(), message, length);

    char* ptr = (char*) res.get_ptr();
    for (size_t i = 0; i < crypto_hash_sha256_BYTES / 2; ++i)
        swap(ptr[i], ptr[crypto_hash_sha256_BYTES - 1 - i]);

    res.zero_overhang();
    return res;
}

ECSignature sign_ecdsa_local(const unsigned char* message,
                                    size_t length,
                                    const ECElement::Scalar& ik)
{
    auto k = SeededPRNG().get<ECElement::Scalar>();

    ECSignature sig;
    sig.R = ECElement(k);
    sig.public_key_sign_bit = ECElement(ik).x_sign_bit();

    auto h = hash_to_scalar_ecdsa_local(message, length);
    auto rx = coordinate2scalar(sig.R);
    sig.s = k.invert() * (h + rx * ik);

    return sig;
}

bool verify_ecdsa_local(const ECSignature& sig,
                               const unsigned char* message,
                               size_t length,
                               const ECElement& pk)
{
    auto h = hash_to_scalar_ecdsa_local(message, length);
    auto rx = coordinate2scalar(sig.R);
    auto w = sig.s.invert();
    auto u1 = h * w;
    auto u2 = rx * w;

    return ECElement(u1) + pk * u2 == sig.R;
}

bool verify_ecdsa_local(const ECSignature& sig,
                               const unsigned char* message,
                               size_t length,
                               const MontgomeryPoint& pk)
{
    return verify_ecdsa_local(sig, message, length, pk.to_edwards(sig.sign_bit()));
}

#endif
