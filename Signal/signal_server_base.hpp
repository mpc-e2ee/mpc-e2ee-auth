#ifndef SIGNAL_SERVER_BASE_HPP
#define SIGNAL_SERVER_BASE_HPP

#include "signal_utils.hpp"
#include "signal_ectf.hpp"
#include "signal_ecdsa.hpp"
#include "Processor/ExternalClients.h"

class SignalServerBase
{
public:
    ez::ezOptionParser opt;
    std::unique_ptr<EcdsaOptions> opts;
    std::unique_ptr<Names> names;
    std::unique_ptr<Machine<cpShare, Share<gf2n>>> machine;

    Player* P;
    int player_id;
    int num_players = 2;

    DataPositions usage;
    ArithmeticProcessor arithmetic_processor;

    ECElement::Scalar mac_key;
    ECElement::Coordinate mac_key_fp;
    int n_tuples;

    std::vector<octetStream> os;
    std::vector<int> server_ids;

    bool initialized;

    std::unique_ptr<typename pShare::Direct_MC> mc;
    std::unique_ptr<SubProcessor<pShare>> subproc;
    std::unique_ptr<typename pShare::prep_type::Direct_MC> prep_mc;
    typename pShare::TriplePrep prep;

    std::unique_ptr<typename cpShare::Direct_MC> mc_cpshare;
    std::unique_ptr<SubProcessor<cpShare>> subproc_cpshare;
    std::unique_ptr<typename cpShare::prep_type::Direct_MC> prep_mc_cpshare;
    typename cpShare::TriplePrep prep_cpshare;

    std::unique_ptr<ECtFProtocol> ectf;

    std::unique_ptr<SignalInitialPrivateKeys> initial_keys;
    std::unique_ptr<SignalInitialPublicKeys> initial_public_keys;
    std::unique_ptr<SignalInitialPublicKeys> client_initial_public_keys;

private:
    void init_runtime(int argc, const char** argv)
    {
        ECElement::init();

        add_ecdsa_flags(opt);
        opts = std::make_unique<EcdsaOptions>(opt, argc, argv);
        names = std::make_unique<Names>(
            player_id,
            num_players,
            "127.0.0.1",
            SIGNAL_PORT_BASE);
        machine = std::make_unique<Machine<cpShare, Share<gf2n>>>(*names);

        P = &machine->get_player();
        mac_key_fp = machine->get_sint_mac_key();
        coordinate2scalar(mac_key_fp, mac_key);

        initial_keys = std::make_unique<SignalInitialPrivateKeys>();
        initial_public_keys = std::make_unique<SignalInitialPublicKeys>();
        client_initial_public_keys = std::make_unique<SignalInitialPublicKeys>();

        os.resize(P->num_players());
        cShare::MAC_Check::set_coordinator(cpShare::MAC_Check::coordinator);
        pShare::MAC_Check::set_coordinator(cpShare::MAC_Check::coordinator);
        initialized = true;
    }

    void init_server_prep()
    {
        // Right-size the live-preprocessing batch. The old value
        // (1 + uses_triples) * n_tuples generated ~2000 triples on every
        // buffer fill while the online phase consumes only a few dozen,
        // which both wasted offline work and pushed lazy generation into
        // the online path. Sizing the batch to one authenticated ECtF's
        // worth of triples covers the offline ECDSA signing preprocessing
        // in a single fill and keeps any online lazy refill cheap. The bulk
        // of the online ECtF triples are pre-generated in init_server_ectf().
        OnlineOptions::singleton.batch_size =
            ECtFProtocol::triples_per_montgomery;

        prep.params.correlation_check &= !opt.isSet("-U");
        prep.params.fewer_rounds = opt.isSet("-A");
        prep.params.fiat_shamir = opt.isSet("-H");
        prep.params.check = !opt.isSet("-E");
        prep.params.generateMACs = !opt.isSet("-M");
        opts->check_beaver_open &= prep.params.generateMACs;
        opts->check_open &= prep.params.generateMACs;

        mc = std::make_unique<typename pShare::Direct_MC>(mac_key);
        subproc = std::make_unique<SubProcessor<pShare>>(
            arithmetic_processor,
            *mc,
            prep,
            player());

        prep_mc =
            std::make_unique<typename pShare::prep_type::Direct_MC>(mac_key);

        if (!prep.triple_generator)
            throw std::runtime_error("prep.triple_generator is null");

        prep.triple_generator->MC = prep_mc.get();
        prep.params.use_extension = !opt.isSet("-S");

        prep_cpshare.params.correlation_check &= !opt.isSet("-U");
        prep_cpshare.params.fewer_rounds = opt.isSet("-A");
        prep_cpshare.params.fiat_shamir = opt.isSet("-H");
        prep_cpshare.params.check = !opt.isSet("-E");
        prep_cpshare.params.generateMACs = !opt.isSet("-M");

        mc_cpshare =
            std::make_unique<typename cpShare::Direct_MC>(mac_key_fp);
        subproc_cpshare = std::make_unique<SubProcessor<cpShare>>(
            arithmetic_processor,
            *mc_cpshare,
            prep_cpshare,
            player());

        prep_mc_cpshare =
            std::make_unique<typename cpShare::prep_type::Direct_MC>(
                mac_key_fp);

        if (!prep_cpshare.triple_generator)
            throw std::runtime_error(
                "prep_cpshare.triple_generator is null");

        prep_cpshare.triple_generator->MC = prep_mc_cpshare.get();
        prep_cpshare.params.use_extension = !opt.isSet("-S");
    }

    void init_server_ectf()
    {
        // Reuse the coordinate-field MP-SPDZ context. This keeps MASCOT
        // preprocessing, SPDZ multiplication, input state, and MAC checking
        // under one SubProcessor and one MAC key.
        ectf = std::make_unique<ECtFProtocol>(
            player(),
            *subproc_cpshare);

        // Online ECtF budget: recv_hello performs 5 authenticated ECtF
        // calls, and each received message that advances the asymmetric
        // ratchet performs one more. Pre-generate enough coordinate-field
        // preprocessing to cover the handshake plus a couple of ratchets so
        // the online phase never triggers MASCOT/OT generation mid-protocol.
        const int online_ectf_calls = 5 + 2;
        const int online_triples =
            online_ectf_calls * ECtFProtocol::triples_per_montgomery;
        const int online_inverses =
            online_ectf_calls * ECtFProtocol::inverses_per_montgomery;

        // Inverse tuples are cached inside the ECtF protocol. Generating
        // them here also consumes triples from the shared buffer, so it must
        // happen before we pre-fill the triples for the online phase.
        ectf->warmup_inverses(online_inverses);

        // Beaver triples live in the shared coordinate-field prep buffer and
        // are consumed by the online SPDZ multiplications. Pre-fill exactly
        // the online budget; restore buffer_size so any overflow falls back
        // to the (small) global batch size.
        int saved_buffer_size = prep_cpshare.buffer_size;
        prep_cpshare.buffer_size = online_triples;
        prep_cpshare.buffer_triples();
        prep_cpshare.buffer_size = saved_buffer_size;
    }

public:
    SignalServerBase(
        int argc,
        const char** argv,
        int _player_id,
        int _n_tuples = 1000)
        : P(nullptr),
          player_id(_player_id),
          arithmetic_processor({}, 0),
          mac_key(0),
          n_tuples(_n_tuples),
          initialized(false),
          prep(0, usage),
          prep_cpshare(0, usage)
    {
        init_runtime(argc, argv);

        for (int i = 0; i < num_players; ++i)
            server_ids.push_back(i);

        init_server_prep();
        init_server_ectf();
        init_keys();

        vector<EcTuple> tuples;
        sign_preprocessing(tuples, 3, initial_keys->ik, *subproc, *opts);
        initial_public_keys->refresh_montgomery_from_edwards();

        Bytes prepk_msg =
            montgomery_public_key_bytes(initial_public_keys->prepk_mont);

        typename cShare::Direct_MC MCc(mc->get_alphai());
        initial_public_keys->prepk_sig = sign(
            prepk_msg.data(),
            prepk_msg.size(),
            tuples[0],
            *mc,
            MCc,
            *P,
            *opts,
            initial_public_keys->ipk,
            initial_keys->ik,
            &(*subproc));
    }

    virtual ~SignalServerBase()
    {
        if (initialized)
        {
            ECElement::finish();
            initialized = false;
        }
    }

    std::vector<pShare> generate_random_pshares(std::size_t count)
    {
        if (count == 0)
            return {};

        int last_batch_size = OnlineOptions::singleton.batch_size;
        struct BatchSizeGuard
        {
            int saved_batch_size;

            ~BatchSizeGuard()
            {
                OnlineOptions::singleton.batch_size = saved_batch_size;
            }
        } batch_size_guard{last_batch_size};

        // BufferPrep generates this many inverse tuples on the first request.
        // All requested random shares below are then served from the same
        // preprocessing context instead of constructing one context per key.
        OnlineOptions::singleton.batch_size = static_cast<int>(count);

        ArithmeticProcessor proc({}, 0);
        typename pShare::TriplePrep sk_prep(0, usage);
        SubProcessor<pShare> sk_proc(proc, *mc, sk_prep, player());

        Bundle<octetStream> bundle(player());
        player().unchecked_broadcast(bundle);

        std::vector<pShare> shares;
        shares.reserve(count);
        for (std::size_t i = 0; i < count; ++i)
        {
            pShare share, dummy;
            sk_prep.get_two(DATA_INVERSE, share, dummy);
            shares.push_back(share);
        }
        return shares;
    }

    pShare generate_random_pshare()
    {
        return generate_random_pshares(1).front();
    }

    void init_keys()
    {
#ifdef SIGNAL_TIMER_MODE
        SignalTimer init_public_keys_timer;
#endif

        initial_keys = std::make_unique<SignalInitialPrivateKeys>();
        initial_public_keys = std::make_unique<SignalInitialPublicKeys>();

        auto key_shares =
            generate_random_pshares(2 + NUM_PREP_KEYS);
        initial_keys->ik = key_shares.at(0);
        initial_keys->prek = key_shares.at(1);
        for (int i = 0; i < NUM_PREP_KEYS; i++)
            initial_keys->epreks.push_back(key_shares.at(2 + i));

        cShare _pk(initial_keys->ik);
        cShare _prepk(initial_keys->prek);
        vector<cShare> _eprepks;
        for (int i = 0; i < NUM_PREP_KEYS; i++)
            _eprepks.push_back(cShare(initial_keys->epreks[i]));

        typename cShare::Direct_MC MCc(mc->get_alphai());
        vector<ECElement> opened;
        vector<cShare> to_open;
        to_open.push_back(_pk);
        to_open.push_back(_prepk);
        for (int i = 0; i < NUM_PREP_KEYS; i++)
            to_open.push_back(_eprepks[i]);

        MCc.POpen(opened, to_open, *P);
        MCc.Check(*P);

        initial_public_keys->ipk = opened[0];
        initial_public_keys->prepk = opened[1];
        for (int i = 0; i < NUM_PREP_KEYS; i++)
            initial_public_keys->eprepks.push_back(opened[2 + i]);

#ifdef SIGNAL_TIMER_MODE
        init_public_keys_timer.stop_and_print(
            "Initial public key generation");
#endif
    }

    Player& player()
    {
        return *P;
    }

    int my_num()
    {
        return P->my_num();
    }

    int num_servers()
    {
        return static_cast<int>(server_ids.size());
    }

    ECElement::Scalar& get_mac_key()
    {
        return mac_key;
    }

    ECElement::Coordinate& get_mac_key_fp()
    {
        return mac_key_fp;
    }

    void send_to(int peer_id, octetStream& stream)
    {
        P->send_to(peer_id, stream);
    }

    void receive_from(int peer_id, octetStream& stream)
    {
        P->receive_player(peer_id, stream);
    }
};

#endif
