#include "signal_ag2pc.hpp"

#include <emp-tool/emp-tool.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <deque>
#include <fstream>
#include <limits>
#include <map>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <tuple>
#include <utility>
#include <unistd.h>

namespace signal_ag2pc
{

namespace
{

std::atomic<unsigned> next_runtime_session{0};

int allocate_runtime_port(int requested_port)
{
    // Keep runtime C2PC sessions inside a dedicated range below the external
    // client ports (17000+).  The old 1000-port stride eventually reached
    // 18100, which collides with the authentication backup-server channel.
    //
    // Every runner owns three consecutive TCP ports (the main C2PC channel
    // plus Fpre's io/io2 channels). Prepared runners stay alive across later
    // protocol calls, so adjacent session slots must not overlap.
    //
    // Ports in one protocol family are spaced by the global session slot.
    // Rounding the requested port to its 100-port family boundary prevents
    // adjacent variants such as hkdf-m (16100) and hkdf-r (16101) from
    // producing the same runtime port.
    const unsigned slot = next_runtime_session.fetch_add(1) % 32;
    const int protocol_family = requested_port - requested_port % 100;
    constexpr int ports_per_runner = 3;
    return protocol_family + 500 +
        static_cast<int>(slot) * ports_per_runner;
}

constexpr std::array<CircuitSpec, 28> specs{{
    {"commit-round2-128", 384, 384, 257, true},
    {"commit-srauthn-384", 384, 384, 257, true},
    {"aes-encrypt-128", 768, 768, 193, true},
    {"aes-encrypt-256", 896, 896, 321, true},
    {"aes-encrypt-512", 1152, 1152, 577, true},
    {"aes-encrypt-1024", 1664, 1664, 1089, true},
    {"aes-encrypt-2048", 2688, 2688, 2113, true},
    {"aes-encrypt-4096", 4736, 4736, 4161, true},
    {"aes-encrypt-8192", 8832, 8832, 8257, true},
    {"aes-encrypt-mixed-384", 1024, 1024, 449, true},
    {"aes-encrypt-auth-512", 1152, 1152, 577, true},
    {"aes-encrypt-srauthn-384", 1024, 1024, 449, true},
    {"aes-decrypt-128", 832, 832, 193, true},
    {"aes-decrypt-256", 960, 960, 321, true},
    {"aes-decrypt-384", 1088, 1088, 449, true},
    {"authn-credentials", 608, 864, 769, false},
    {"hkdf-m", 256, 1024, 768, false},
    {"hkdf-r", 512, 1024, 512, false},
    {"hkdf-r-double", 512, 1536, 1024, false},
    {"hkdf-r-init", 1024, 1536, 512, false},
    {"hkdf-r-init-2", 512, 1024, 512, false},
    {"hkdf-r-init-combined", 1280, 1792, 512, false},
    // Three AGMPC parties provide four 256-bit additive shares to HKDF init.
    // Bristol has only two input groups, so the first group contains P1/P2
    // and the second contains P3; FlexIn assigns every range to its real owner.
    {"agmpc-hkdf-r-init", 2048, 1024, 256, true},
    // The ARatchet KDF consumes the authenticated initial root key followed by
    // one 256-bit ratchet-DH additive share from each of P1, P2, and P3.
    {"agmpc-hkdf-r-init-2", 768, 256, 512, true},
    {"agmpc-hkdf-m", 256, 0, 768, true},
    {"agmpc-aes-encrypt-128", 768, 0, 193, true},
    {"agmpc-authn-credentials", 1024, 512, 768, true},
    {"agmpc-auth-encrypt", 1920, 512, 577, true},
}};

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
            throw std::runtime_error("write to AG2PC runner failed");
        }
        cursor += written;
        size -= static_cast<std::size_t>(written);
    }
}

void read_all(int fd, void* data, std::size_t size)
{
    auto* cursor = static_cast<std::uint8_t*>(data);
    while (size > 0)
    {
        const ssize_t received = ::read(fd, cursor, size);
        if (received == 0)
            throw std::runtime_error("AG2PC runner closed its result pipe");
        if (received < 0)
        {
            if (errno == EINTR)
                continue;
            throw std::runtime_error("read from AG2PC runner failed");
        }
        cursor += received;
        size -= static_cast<std::size_t>(received);
    }
}

std::string runner_path()
{
    const char* path = std::getenv("SIGNAL_AG2PC_RUNNER");
    return path && *path ? path : "./signal-ag2pc-runner.x";
}

std::string describe_runner_exit(pid_t child)
{
    int status = 0;
    if (::waitpid(child, &status, 0) < 0)
        return " (waitpid failed)";
    if (WIFEXITED(status))
        return " (runner exit code " + std::to_string(WEXITSTATUS(status)) + ")";
    if (WIFSIGNALED(status))
        return " (runner killed by signal " + std::to_string(WTERMSIG(status)) +
            ")";
    return " (runner exit status unknown)";
}

int wait_for_child(pid_t child)
{
    int status = 0;
    while (::waitpid(child, &status, 0) < 0)
        if (errno != EINTR)
            throw std::runtime_error("waitpid for AG2PC runner failed");
    return status;
}

void close_if_open(int& fd)
{
    if (fd >= 0)
    {
        ::close(fd);
        fd = -1;
    }
}

} // namespace

struct PreparedSession::Impl
{
    CircuitSpec spec;
    std::size_t expected_local_bits;
    pid_t child = -1;
    int input_fd = -1;
    int result_fd = -1;
    bool consumed = false;

    Impl(const CircuitSpec& spec,
         std::size_t expected_local_bits,
         int party,
         int port,
         const std::string& peer_ip,
         bool alice_output)
        : spec(spec),
          expected_local_bits(expected_local_bits)
    {
        int input_pipe[2];
        int result_pipe[2];
        if (::pipe(input_pipe) != 0)
            throw std::runtime_error("cannot create AG2PC runner pipes");
        if (::pipe(result_pipe) != 0)
        {
            ::close(input_pipe[0]);
            ::close(input_pipe[1]);
            throw std::runtime_error("cannot create AG2PC runner pipes");
        }

        child = ::fork();
        if (child < 0)
        {
            ::close(input_pipe[0]);
            ::close(input_pipe[1]);
            ::close(result_pipe[0]);
            ::close(result_pipe[1]);
            throw std::runtime_error("cannot fork AG2PC runner");
        }
        if (child == 0)
        {
            // Die together with the parent server so a crashed or killed
            // server never leaves an orphan runner holding EMP ports.
            ::prctl(PR_SET_PDEATHSIG, SIGKILL);
            if (::getppid() == 1)
                _exit(125); // parent already gone before prctl took effect

            if (::dup2(input_pipe[0], STDIN_FILENO) < 0 ||
                ::dup2(result_pipe[1], 3) < 0)
                _exit(126);

            const long open_max = ::sysconf(_SC_OPEN_MAX);
            const long close_limit =
                open_max > 0 ? std::min<long>(open_max, 4096) : 4096;
            for (int fd = 4; fd < close_limit; ++fd)
                ::close(fd);

            const std::string party_text = std::to_string(party);
            const std::string port_text = std::to_string(port);
            const char* output_mode =
                alice_output ? "alice-output" : "bob-output";
            const std::string executable = runner_path();
            ::execl(
                executable.c_str(),
                executable.c_str(),
                spec.name,
                party_text.c_str(),
                port_text.c_str(),
                peer_ip.c_str(),
                output_mode,
                static_cast<char*>(nullptr));
            _exit(127);
        }

        ::close(input_pipe[0]);
        ::close(result_pipe[1]);
        input_fd = input_pipe[1];
        result_fd = result_pipe[0];

        try
        {
            std::uint8_t ready_marker = 0;
            read_all(result_fd, &ready_marker, sizeof(ready_marker));
            if (ready_marker != 0x52)
                throw std::runtime_error(
                    std::string("invalid AG2PC ready marker for ") +
                    spec.name);
        }
        catch (...)
        {
            close_if_open(input_fd);
            close_if_open(result_fd);
            const std::string exit_description =
                describe_runner_exit(child);
            child = -1;
            throw std::runtime_error(
                std::string(
                    "AG2PC runner failed during preprocessing for ") +
                spec.name + exit_description);
        }
    }

    ~Impl()
    {
        close_if_open(input_fd);
        close_if_open(result_fd);
        if (child > 0)
        {
            // Prepared material is one-shot.  If it was never consumed, close
            // the input pipe and reap the runner instead of leaving a process
            // and its EMP ports behind.
            int status = 0;
            while (::waitpid(child, &status, 0) < 0 && errno == EINTR)
                ;
        }
    }

    std::vector<std::uint8_t> run(
        const std::vector<std::uint8_t>& local_input)
    {
        if (consumed)
            throw std::logic_error("AG2PC prepared session already consumed");
        if (local_input.size() != expected_local_bits)
            throw std::invalid_argument(
                std::string("AG2PC input size mismatch for ") + spec.name);

        // Mark consumed before any I/O.  A partially failed online execution
        // must never be retried with the same authenticated material.
        consumed = true;
        try
        {
            write_all(input_fd, local_input.data(), local_input.size());
            close_if_open(input_fd);

            std::vector<std::uint8_t> result(spec.output_bits, 0);
            read_all(result_fd, result.data(), result.size());
            close_if_open(result_fd);

            const int status = wait_for_child(child);
            child = -1;
            if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
            {
                std::ostringstream reason;
                reason << "AG2PC runner failed for " << spec.name;
                if (WIFEXITED(status))
                    reason << " (exit code " << WEXITSTATUS(status) << ")";
                else if (WIFSIGNALED(status))
                    reason << " (killed by signal "
                           << WTERMSIG(status) << ")";
                throw std::runtime_error(reason.str());
            }
            return result;
        }
        catch (...)
        {
            close_if_open(input_fd);
            close_if_open(result_fd);
            if (child > 0)
            {
                const std::string exit_description =
                    describe_runner_exit(child);
                child = -1;
                throw std::runtime_error(
                    std::string("AG2PC runner died during online phase for ") +
                    spec.name + exit_description);
            }
            throw;
        }
    }
};

PreparedSession::PreparedSession(std::unique_ptr<Impl> impl)
    : impl_(std::move(impl))
{
}

PreparedSession::~PreparedSession() = default;
PreparedSession::PreparedSession(PreparedSession&&) noexcept = default;
PreparedSession& PreparedSession::operator=(PreparedSession&&) noexcept =
    default;

std::vector<std::uint8_t> PreparedSession::run(
    const std::vector<std::uint8_t>& local_input)
{
    if (!impl_)
        throw std::logic_error("empty AG2PC prepared session");
    return impl_->run(local_input);
}

bool PreparedSession::ready() const
{
    return impl_ && !impl_->consumed && impl_->child > 0;
}

namespace
{

struct PreparedKey
{
    int actual_server_id;
    int evaluator_server_id;
    std::string circuit_name;

    bool operator<(const PreparedKey& other) const
    {
        return std::tie(
                   actual_server_id,
                   evaluator_server_id,
                   circuit_name) <
            std::tie(
                   other.actual_server_id,
                   other.evaluator_server_id,
                   other.circuit_name);
    }
};

std::mutex prepared_pool_mutex;
std::map<
    PreparedKey,
    std::deque<std::unique_ptr<PreparedSession>>>
    prepared_pool;

PreparedKey make_prepared_key(
    int actual_server_id,
    int evaluator_server_id,
    const CircuitSpec& spec)
{
    return {
        actual_server_id,
        evaluator_server_id,
        spec.name,
    };
}

std::unique_ptr<PreparedSession> take_preprocessed(
    const PreparedKey& key)
{
    std::lock_guard<std::mutex> lock(prepared_pool_mutex);
    auto it = prepared_pool.find(key);
    if (it == prepared_pool.end() || it->second.empty())
        return nullptr;

    auto prepared = std::move(it->second.front());
    it->second.pop_front();
    if (it->second.empty())
        prepared_pool.erase(it);
    return prepared;
}

} // namespace

const CircuitSpec& circuit_spec(const std::string& name)
{
    auto it = std::find_if(
        specs.begin(), specs.end(),
        [&](const CircuitSpec& spec) { return name == spec.name; });
    if (it == specs.end())
        throw std::invalid_argument("unknown AG2PC circuit: " + name);
    return *it;
}

std::string circuit_directory()
{
    const char* directory = std::getenv("SIGNAL_AG2PC_CIRCUIT_DIR");
    if (!directory || *directory == '\0')
        directory = default_circuit_directory;
    return directory;
}

void preprocess_circuits(
    int actual_server_id,
    const std::vector<PreprocessingRequest>& requests)
{
    for (const auto& request : requests)
    {
        Session session(
            actual_server_id,
            request.evaluator_server_id,
            request.port);
        session.preprocess(
            circuit_spec(request.circuit_name),
            request.count);
    }
}

std::size_t preprocessed_circuit_count(
    int actual_server_id,
    int evaluator_server_id,
    const std::string& circuit_name)
{
    const auto key = make_prepared_key(
        actual_server_id,
        evaluator_server_id,
        circuit_spec(circuit_name));
    std::lock_guard<std::mutex> lock(prepared_pool_mutex);
    auto it = prepared_pool.find(key);
    return it == prepared_pool.end() ? 0 : it->second.size();
}

std::string circuit_path(const std::string& name)
{
    return circuit_directory() + "/" + name + ".txt";
}

void append_mpz_bits(std::vector<std::uint8_t>& out,
                     mpz_srcptr value,
                     std::size_t bit_length)
{
    out.reserve(out.size() + bit_length);
    for (std::size_t i = 0; i < bit_length; ++i)
        out.push_back(static_cast<std::uint8_t>(mpz_tstbit(value, i) != 0));
}

void append_u32_bits(std::vector<std::uint8_t>& out, std::uint32_t value)
{
    out.reserve(out.size() + 32);
    for (std::size_t i = 0; i < 32; ++i)
        out.push_back(static_cast<std::uint8_t>((value >> i) & 1U));
}

void bits_to_mpz(const std::vector<std::uint8_t>& bits,
                 std::size_t offset,
                 std::size_t bit_length,
                 mpz_t out)
{
    if (offset + bit_length > bits.size())
        throw std::out_of_range("AG2PC output slice is out of range");

    mpz_set_ui(out, 0);
    for (std::size_t i = 0; i < bit_length; ++i)
        if (bits[offset + i])
            mpz_setbit(out, i);
}

void random_mpz_bits(mpz_t out, std::size_t bit_length)
{
    const std::size_t byte_length = (bit_length + 7) / 8;
    std::vector<unsigned char> bytes(byte_length);
    if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1)
        throw std::runtime_error("OpenSSL RAND_bytes failed");

    mpz_import(out, bytes.size(), -1, 1, 0, 0, bytes.data());
    if (bit_length % 8)
        mpz_fdiv_r_2exp(out, out, bit_length);
}

Session::Session(int actual_server_id,
                 int evaluator_server_id,
                 int port,
                 std::string peer_ip)
    : actual_server_id_(actual_server_id),
      evaluator_server_id_(evaluator_server_id),
      protocol_party_(actual_server_id == evaluator_server_id
                          ? emp::BOB
                          : emp::ALICE),
      port_(port),
      peer_ip_(std::move(peer_ip))
{
    if (actual_server_id < 0 || actual_server_id > 1)
        throw std::invalid_argument("Signal AG2PC requires server id 0 or 1");
    if (evaluator_server_id < 0 || evaluator_server_id > 1)
        throw std::invalid_argument("AG2PC evaluator id must be 0 or 1");
}

int Session::protocol_party() const
{
    return protocol_party_;
}

bool Session::is_evaluator() const
{
    return actual_server_id_ == evaluator_server_id_;
}

std::unique_ptr<PreparedSession> Session::prepare(
    const CircuitSpec& spec) const
{
    return prepare_at_port(spec, -1);
}

std::unique_ptr<PreparedSession> Session::prepare_at_port(
    const CircuitSpec& spec,
    int requested_port) const
{
    if (requested_port >= 0)
    {
        // Preserve the global allocator position even when a caller needs a
        // deterministic explicit port for concurrently launched circuits.
        next_runtime_session.fetch_add(1);
    }

    const std::size_t expected_local_bits =
        protocol_party_ == emp::BOB
            ? spec.bob_input_bits
            : spec.alice_input_bits;

    const std::string path = circuit_path(spec.name);
    std::ifstream circuit_file(path);
    if (!circuit_file.good())
        throw std::runtime_error(
            "missing AG2PC circuit; run `make signal-ag2pc-circuits`: " + path);
    circuit_file.close();

    emp::BristolFormat circuit(path.c_str());
    if (circuit.n1 != static_cast<int>(spec.bob_input_bits) ||
        circuit.n2 != static_cast<int>(spec.alice_input_bits) ||
        circuit.n3 != static_cast<int>(spec.output_bits))
        throw std::runtime_error(
            std::string("AG2PC circuit metadata mismatch: ") + spec.name);

    const int party =
        actual_server_id_ == evaluator_server_id_ ? emp::BOB : emp::ALICE;
    auto impl = std::unique_ptr<PreparedSession::Impl>(
        new PreparedSession::Impl(
            spec,
            expected_local_bits,
            party,
            requested_port >= 0
                ? requested_port
                : allocate_runtime_port(port_),
            peer_ip_,
            spec.output_to_both));
    return std::unique_ptr<PreparedSession>(
        new PreparedSession(std::move(impl)));
}

void Session::preprocess(
    const CircuitSpec& spec,
    std::size_t count) const
{
    const auto key = make_prepared_key(
        actual_server_id_, evaluator_server_id_, spec);
    for (std::size_t i = 0; i < count; ++i)
    {
        auto prepared = prepare(spec);
        std::lock_guard<std::mutex> lock(prepared_pool_mutex);
        prepared_pool[key].push_back(std::move(prepared));
    }
}

std::size_t Session::preprocessed_count(
    const CircuitSpec& spec) const
{
    return preprocessed_circuit_count(
        actual_server_id_, evaluator_server_id_, spec.name);
}

std::vector<std::uint8_t> Session::run(
    const CircuitSpec& spec,
    const std::vector<std::uint8_t>& local_input) const
{
    return run_at_port(spec, local_input, -1);
}

std::vector<std::uint8_t> Session::run_at_port(
    const CircuitSpec& spec,
    const std::vector<std::uint8_t>& local_input,
    int requested_port) const
{
    auto prepared = take_preprocessed(
        make_prepared_key(
            actual_server_id_, evaluator_server_id_, spec));
    if (!prepared)
        prepared = prepare_at_port(spec, requested_port);
    return prepared->run(local_input);
}

} // namespace signal_ag2pc
