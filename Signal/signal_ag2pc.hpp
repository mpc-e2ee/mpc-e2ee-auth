#ifndef SIGNAL_AG2PC_HPP
#define SIGNAL_AG2PC_HPP

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <gmp.h>

namespace signal_ag2pc
{

constexpr const char* default_circuit_directory = "Signal/ag2pc-circuits";

struct CircuitSpec
{
    const char* name;
    std::size_t bob_input_bits;
    std::size_t alice_input_bits;
    std::size_t output_bits;
    bool output_to_both;
};

struct PreprocessingRequest
{
    std::string circuit_name;
    int evaluator_server_id;
    int port;
    std::size_t count = 1;
};

const CircuitSpec& circuit_spec(const std::string& name);
std::string circuit_directory();
std::string circuit_path(const std::string& name);

// Prepare a workflow-specific set of circuits. Prepared executions are kept
// in a process-wide one-shot pool and automatically consumed by Session::run,
// including calls made through a newly constructed wrapper object.
void preprocess_circuits(
    int actual_server_id,
    const std::vector<PreprocessingRequest>& requests);

std::size_t preprocessed_circuit_count(
    int actual_server_id,
    int evaluator_server_id,
    const std::string& circuit_name);

void append_mpz_bits(std::vector<std::uint8_t>& out,
                     mpz_srcptr value,
                     std::size_t bit_length);
void append_u32_bits(std::vector<std::uint8_t>& out, std::uint32_t value);
void bits_to_mpz(const std::vector<std::uint8_t>& bits,
                 std::size_t offset,
                 std::size_t bit_length,
                 mpz_t out);
void random_mpz_bits(mpz_t out, std::size_t bit_length);

// A one-shot AG2PC execution whose input-independent work has already
// completed.  The prepared material is consumed by run() and must never be
// reused, even when the caller later rolls back its higher-level state.
class PreparedSession
{
    struct Impl;
    std::unique_ptr<Impl> impl_;

    explicit PreparedSession(std::unique_ptr<Impl> impl);
    friend class Session;

public:
    ~PreparedSession();
    PreparedSession(PreparedSession&&) noexcept;
    PreparedSession& operator=(PreparedSession&&) noexcept;

    PreparedSession(const PreparedSession&) = delete;
    PreparedSession& operator=(const PreparedSession&) = delete;

    std::vector<std::uint8_t> run(
        const std::vector<std::uint8_t>& local_input);
    bool ready() const;
};

class Session
{
    int actual_server_id_;
    int evaluator_server_id_;
    int protocol_party_;
    int port_;
    std::string peer_ip_;

public:
    Session(int actual_server_id,
            int evaluator_server_id,
            int port,
            std::string peer_ip = "127.0.0.1");

    int protocol_party() const;
    bool is_evaluator() const;

    // Complete the input-independent AG2PC phases and return a one-shot
    // handle that waits for the real input.  This is the API used to move
    // function_independent() and function_dependent() into an offline phase.
    std::unique_ptr<PreparedSession> prepare(
        const CircuitSpec& spec) const;

    std::unique_ptr<PreparedSession> prepare_at_port(
        const CircuitSpec& spec,
        int requested_port) const;

    void preprocess(
        const CircuitSpec& spec,
        std::size_t count = 1) const;

    std::size_t preprocessed_count(
        const CircuitSpec& spec) const;

    std::vector<std::uint8_t> run(
        const CircuitSpec& spec,
        const std::vector<std::uint8_t>& local_input) const;

    // Run a session on an explicitly selected base port.  This is used when
    // independent circuits are launched concurrently: relying on the
    // process-wide allocator would make the peer port depend on thread
    // scheduling.
    std::vector<std::uint8_t> run_at_port(
        const CircuitSpec& spec,
        const std::vector<std::uint8_t>& local_input,
        int requested_port) const;
};

} // namespace signal_ag2pc

#endif
