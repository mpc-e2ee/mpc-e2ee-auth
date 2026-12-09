#include "signal_ag2pc.hpp"

#include <emp-ag2pc/emp-ag2pc.h>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <unistd.h>
#include <vector>

namespace
{

// emp-ag2pc's Fpre opens extra connections via `new T(..., in_io->port, ...)`
// on the SAME port as the main io. Re-listening on one port races under WAN
// latency: the peer's next SYN can land in the previous listener's dying
// backlog, yielding a half-dead connection that is reset mid-protocol.
// Since T is a template parameter, this subclass shifts every construction
// to the next port in sequence; construction order is identical on both
// parties (main io, then Fpre's io[i]/io2[i]), so the ports still pair up
// while each listener gets a port of its own.
class SequencedNetIO : public emp::NetIO
{
public:
    SequencedNetIO(const char* address, int port, bool quiet = false)
        : emp::NetIO(address, port + next_offset_++, quiet)
    {
    }

private:
    static int next_offset_; // runner constructs NetIOs single-threaded
};

int SequencedNetIO::next_offset_ = 0;

void crash_handler(int sig)
{
    // async-signal-safe: write() + _exit() only
    char msg[64];
    int n = snprintf(msg, sizeof(msg), "ag2pc runner killed by signal %d\n", sig);
    if (n > 0)
        (void)!write(STDERR_FILENO, msg, static_cast<size_t>(n));
    _exit(128 + sig);
}

int parse_int(const char* text, const char* name)
{
    if (!text)
        throw std::invalid_argument(std::string("missing ") + name);
    char* end = nullptr;
    const long value = std::strtol(text, &end, 10);
    if (*text == '\0' || !end || *end != '\0')
        throw std::invalid_argument(std::string("invalid ") + name);
    return static_cast<int>(value);
}

bool timing_barrier_enabled()
{
    // When a circuit output is revealed to only one party, that party's
    // runner finishes the online phase long before the evaluator finishes
    // gate evaluation, so the two servers' wall-clock timers measure
    // different protocol windows. A one-byte exchange after online() lets
    // both sides return only once the peer is done as well. Enabled by
    // default; set SIGNAL_AG2PC_TIMING_BARRIER=0 for raw-throughput runs.
    const char* flag = std::getenv("SIGNAL_AG2PC_TIMING_BARRIER");
    return !flag || std::string(flag) != "0";
}

void read_all(int fd, void* data, std::size_t size)
{
    auto* cursor = static_cast<std::uint8_t*>(data);
    while (size > 0)
    {
        const ssize_t received = ::read(fd, cursor, size);
        if (received == 0)
            throw std::runtime_error("runner input pipe closed early");
        if (received < 0)
        {
            if (errno == EINTR)
                continue;
            throw std::runtime_error("runner input read failed");
        }
        cursor += received;
        size -= static_cast<std::size_t>(received);
    }
}

void write_all(int fd, const void* data, std::size_t size)
{
    const auto* cursor = static_cast<const std::uint8_t*>(data);
    while (size > 0)
    {
        const ssize_t written = ::write(fd, cursor, size);
        if (written < 0)
        {
            if (errno == EINTR)
                continue;
            throw std::runtime_error("runner result write failed");
        }
        cursor += written;
        size -= static_cast<std::size_t>(written);
    }
}

std::unique_ptr<bool[]> make_bool_array(
    const std::vector<std::uint8_t>& bits)
{
    std::unique_ptr<bool[]> result(new bool[bits.size()]);
    for (std::size_t i = 0; i < bits.size(); ++i)
        result[i] = bits[i] != 0;
    return result;
}

} // namespace

int main(int argc, const char** argv)
{
    // Line-buffer stdout even when redirected to a file so runner prints
    // ("connected", circuit dims, emp errors) appear in true order instead
    // of being scrambled or lost when the process dies.
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    for (int sig : {SIGSEGV, SIGBUS, SIGABRT, SIGPIPE})
        std::signal(sig, crash_handler);
    try
    {
        if (argc != 5 && argc != 6)
            throw std::invalid_argument(
                "usage: signal-ag2pc-runner.x "
                "<circuit> <party> <port> <peer-ip> [alice-output]");

        const auto& spec = signal_ag2pc::circuit_spec(argv[1]);
        const int party = parse_int(argv[2], "party");
        const int port = parse_int(argv[3], "port");
        if (party != emp::ALICE && party != emp::BOB)
            throw std::invalid_argument("party must be ALICE or BOB");
        const bool alice_output =
            argc == 6 && std::string(argv[5]) == "alice-output";
        if (argc == 6 && !alice_output &&
            std::string(argv[5]) != "bob-output")
            throw std::invalid_argument("invalid output mode");

        const std::string path = signal_ag2pc::circuit_path(spec.name);
        emp::BristolFormat circuit(path.c_str());
        if (circuit.n1 != static_cast<int>(spec.bob_input_bits) ||
            circuit.n2 != static_cast<int>(spec.alice_input_bits) ||
            circuit.n3 != static_cast<int>(spec.output_bits))
            throw std::runtime_error("runner circuit metadata mismatch");

        SequencedNetIO io(
            party == emp::ALICE ? nullptr : argv[4],
            port);
        emp::C2PC<SequencedNetIO> protocol(&io, party, &circuit);
        protocol.function_independent();
        protocol.function_dependent();

        // Everything above is independent of the real circuit input.  Tell
        // the parent that this one-shot execution is ready, then wait until
        // the online phase supplies the local input shares.
        const std::uint8_t ready_marker = 0x52; // 'R'
        write_all(3, &ready_marker, sizeof(ready_marker));

        const std::size_t local_bits =
            party == emp::BOB
                ? spec.bob_input_bits
                : spec.alice_input_bits;
        std::vector<std::uint8_t> local_input(local_bits, 0);
        read_all(STDIN_FILENO, local_input.data(), local_input.size());

        std::vector<std::uint8_t> all_input(
            spec.bob_input_bits + spec.alice_input_bits, 0);
        const std::size_t offset =
            party == emp::BOB ? 0 : spec.bob_input_bits;
        std::copy(
            local_input.begin(),
            local_input.end(),
            all_input.begin() + offset);
        auto input = make_bool_array(all_input);
        std::unique_ptr<bool[]> output(new bool[spec.output_bits]());
        protocol.online(input.get(), output.get(), alice_output);

        // Timing barrier: synchronize both parties at the end of the online
        // phase so the parents' measurements cover the same time window.
        if (timing_barrier_enabled())
            io.sync();

        std::vector<std::uint8_t> result(spec.output_bits, 0);
        if (party == emp::BOB || alice_output)
            for (std::size_t i = 0; i < result.size(); ++i)
                result[i] = static_cast<std::uint8_t>(output[i]);
        write_all(3, result.data(), result.size());
        return 0;
    }
    catch (const std::exception& error)
    {
        std::cerr << "AG2PC runner: " << error.what() << std::endl;
        return 1;
    }
}
