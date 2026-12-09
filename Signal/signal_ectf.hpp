#ifndef ECDSA_SIGNAL_ECTF_HPP
#define ECDSA_SIGNAL_ECTF_HPP

#include "Signal/signal_utils.hpp"
#include <array>
#include <stdexcept>
#include <utility>
#include <vector>

class ECtFProtocol
{
public:
    using Share = cpShare;
    using Clear = typename Share::open_type;

    // Coordinate-field preprocessing consumed by one authenticated
    // run_montgomery_u(): 11 Beaver triples and 3 inverse tuples. Used by
    // the offline warmup to pre-generate an appropriate number of tuples.
    static constexpr int triples_per_montgomery = 11;
    static constexpr int inverses_per_montgomery = 3;

    struct SecretEdwardsPoint
    {
        Share x;
        Share y;
    };

private:
    Player& P;
    SubProcessor<Share>& processor;

    mpz_t field_prime;
    Clear one_clear;
    Clear edwards_d_clear;

    // Pre-computed inverse pairs for offline warmup
    std::vector<std::pair<Share, Share>> inverse_cache_;

private:
    static Clear clear_from_mpz(const mpz_t& value)
    {
        bigint tmp;
        mpz_set(tmp.get_mpz_t(), value);

        Clear result;
        to_gfp(result, tmp);
        return result;
    }

    static void clear_to_mpz(const Clear& value, mpz_t& out)
    {
        bigint tmp;
        to_bigint(tmp, value);
        mpz_set(out, tmp.get_mpz_t());
    }

    void init_constants()
    {
        mpz_t one, d;
        mpz_inits(one, d, NULL);

        mpz_set_ui(one, 1);
        mpz_set_str(
            d,
            "37095705934669439343138083508754565189542113879843219016388785533085940283555",
            10);

        one_clear = clear_from_mpz(one);
        edwards_d_clear = clear_from_mpz(d);

        mpz_clears(one, d, NULL);
    }

    Share public_constant(const Clear& value) const
    {
        return Share::constant(
            value,
            P.my_num(),
            processor.MC.get_alphai());
    }

    Share one_share() const
    {
        return public_constant(one_clear);
    }

    static bool clear_is_zero(const Clear& value)
    {
        mpz_t tmp;
        mpz_init(tmp);
        clear_to_mpz(value, tmp);
        const bool is_zero = (mpz_cmp_ui(tmp, 0) == 0);
        mpz_clear(tmp);
        return is_zero;
    }

    Clear invert_clear_or_throw(const Clear& value) const
    {
        mpz_t in, inv;
        mpz_inits(in, inv, NULL);
        clear_to_mpz(value, in);
        mpz_mod(in, in, field_prime);

        if (mpz_cmp_ui(in, 0) == 0 ||
            mpz_invert(inv, in, field_prime) == 0)
        {
            mpz_clears(in, inv, NULL);
            throw std::runtime_error(
                "ECtF aborted: zero or non-invertible denominator");
        }

        Clear result = clear_from_mpz(inv);
        mpz_clears(in, inv, NULL);
        return result;
    }

    std::array<SecretEdwardsPoint, 2> input_local_points(
        const Clear& local_x,
        const Clear& local_y)
    {
        if (P.num_players() != 2)
            throw std::runtime_error(
                "ECtFProtocol currently supports exactly two parties");

        std::array<SecretEdwardsPoint, 2> points;
        auto& input = processor.input;

        input.reset_all(P);
        for (int owner = 0; owner < 2; ++owner)
        {
            if (P.my_num() == owner)
            {
                input.add_mine(local_x);
                input.add_mine(local_y);
            }
            else
            {
                input.add_other(owner);
                input.add_other(owner);
            }
        }

        input.exchange();
        for (int owner = 0; owner < 2; ++owner)
        {
            points.at(owner).x = input.finalize(owner);
            points.at(owner).y = input.finalize(owner);
        }

        return points;
    }

    std::vector<Share> multiply_batch(
        const std::vector<std::pair<Share, Share>>& operands)
    {
        auto& protocol = processor.protocol;
        protocol.init_mul();

        for (const auto& operand : operands)
            protocol.prepare_mul(operand.first, operand.second);

        protocol.exchange();

        std::vector<Share> results;
        results.reserve(operands.size());
        for (size_t i = 0; i < operands.size(); ++i)
            results.push_back(protocol.finalize_mul());

        protocol.check();
        return results;
    }

    Share multiply(const Share& left, const Share& right)
    {
        return multiply_batch({{left, right}}).at(0);
    }

    std::vector<Clear> open_checked_batch(
        const std::vector<Share>& secrets)
    {
        auto& output = processor.MC;
        output.init_open(P);

        for (const auto& secret : secrets)
            output.prepare_open(secret);

        output.exchange(P);

        std::vector<Clear> opened;
        opened.reserve(secrets.size());
        for (size_t i = 0; i < secrets.size(); ++i)
            opened.push_back(output.finalize_open());

        output.Check(P);
        return opened;
    }

    Clear open_checked(const Share& secret)
    {
        return open_checked_batch({secret}).at(0);
    }

    std::vector<Share> invert_batch(const std::vector<Share>& values)
    {
        if (values.empty())
            return {};

        std::vector<Share> masks(values.size());
        std::vector<std::pair<Share, Share>> masked_products;
        masked_products.reserve(values.size());

        for (size_t i = 0; i < values.size(); ++i)
        {
            Share mask, unused_inverse;
            if (!inverse_cache_.empty())
            {
                mask = inverse_cache_.back().first;
                inverse_cache_.pop_back();
            }
            else
            {
                processor.DataF.get_two(
                    DATA_INVERSE,
                    mask,
                    unused_inverse);
            }
            masks.at(i) = mask;
            masked_products.emplace_back(masks.at(i), values.at(i));
        }

        const auto masked_shares = multiply_batch(masked_products);
        const auto opened_masks = open_checked_batch(masked_shares);

        std::vector<Share> inverses;
        inverses.reserve(values.size());
        for (size_t i = 0; i < values.size(); ++i)
        {
            if (clear_is_zero(opened_masks.at(i)))
                throw std::runtime_error(
                    "ECtF aborted: masked denominator opened to zero");

            const Clear clear_inverse =
                invert_clear_or_throw(opened_masks.at(i));
            inverses.push_back(masks.at(i) * clear_inverse);
        }

        return inverses;
    }

    Share invert(const Share& value)
    {
        return invert_batch({value}).at(0);
    }

    SecretEdwardsPoint add_edwards(
        const SecretEdwardsPoint& first,
        const SecretEdwardsPoint& second)
    {
        const auto products = multiply_batch({
            {first.x, second.x},
            {first.y, second.y},
            {first.x, second.y},
            {first.y, second.x},
        });

        const Share& x1x2 = products.at(0);
        const Share& y1y2 = products.at(1);
        const Share& x1y2 = products.at(2);
        const Share& y1x2 = products.at(3);

        const Share xxyy = multiply(x1x2, y1y2);
        const Share d_xxyy = xxyy * edwards_d_clear;
        const Share one = one_share();

        const Share numerator_x = x1y2 + y1x2;
        const Share numerator_y = y1y2 + x1x2;
        const Share denominator_x = one + d_xxyy;
        const Share denominator_y = one - d_xxyy;

        const auto denominator_inverses =
            invert_batch({denominator_x, denominator_y});

        const auto coordinates = multiply_batch({
            {numerator_x, denominator_inverses.at(0)},
            {numerator_y, denominator_inverses.at(1)},
        });

        return {coordinates.at(0), coordinates.at(1)};
    }

    Share edwards_to_montgomery_u(const SecretEdwardsPoint& point)
    {
        const Share one = one_share();
        const Share numerator = one + point.y;
        const Share denominator = one - point.y;
        const Share denominator_inverse = invert(denominator);
        return multiply(numerator, denominator_inverse);
    }

public:
    ECtFProtocol(
        Player& player,
        SubProcessor<Share>& subprocessor)
        : P(player),
          processor(subprocessor)
    {
        mpz_init(field_prime);
        mpz_ui_pow_ui(field_prime, 2, 255);
        mpz_sub_ui(field_prime, field_prime, 19);
        init_constants();
    }

    ~ECtFProtocol()
    {
        mpz_clear(field_prime);
    }

    mpz_srcptr modulus() const
    {
        return field_prime;
    }

    // Pre-generate DATA_INVERSE tuples during offline/setup phase.
    // Call this before the online phase to avoid OT latency on first use.
    void warmup_inverses(int count)
    {
        inverse_cache_.reserve(inverse_cache_.size() + count);
        for (int i = 0; i < count; ++i)
        {
            Share r, r_inv;
            processor.DataF.get_two(DATA_INVERSE, r, r_inv);
            inverse_cache_.emplace_back(r, r_inv);
        }
    }

    Share run_edwards_x(const Clear& local_x, const Clear& local_y)
    {
        auto points = input_local_points(local_x, local_y);
        const SecretEdwardsPoint sum =
            add_edwards(points.at(0), points.at(1));
        return sum.x;
    }

    Share run_montgomery_u(const Clear& local_x, const Clear& local_y)
    {
        auto points = input_local_points(local_x, local_y);
        const SecretEdwardsPoint sum =
            add_edwards(points.at(0), points.at(1));
        return edwards_to_montgomery_u(sum);
    }

    Clear open_for_test(const Share& value)
    {
        return open_checked(value);
    }

    void export_local_value_share(
        const Share& value,
        mpz_t& local_value_share) const
    {
        coordinate2mpz(value.get_share(), local_value_share);
        mpz_mod(local_value_share, local_value_share, field_prime);
    }
};

#endif
