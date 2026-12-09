#ifndef SIGNAL_AG2PC_PREPROCESSING_HPP
#define SIGNAL_AG2PC_PREPROCESSING_HPP

#include "signal_ag2pc.hpp"
#include "signal_utils.hpp"

#include <vector>

enum class SignalAg2pcWorkflow
{
    PhaseSend,
    PhaseReceive,
    Authentication,
    SigningRequestAuthentication,
    All,
};

inline std::vector<signal_ag2pc::PreprocessingRequest>
signal_ag2pc_preprocessing_plan(SignalAg2pcWorkflow workflow)
{
    using Request = signal_ag2pc::PreprocessingRequest;
    const auto request = [](const char* name,
                            int port,
                            std::size_t count = 1,
                            int evaluator = 1) {
        return Request{name, evaluator, port, count};
    };

    switch (workflow)
    {
        case SignalAg2pcWorkflow::PhaseSend:
            return {
                request("hkdf-r-init-combined", SIGNAL_EMP_HKDF_PORT),
                request("hkdf-m", SIGNAL_EMP_HKDF_PORT),
                request("aes-encrypt-128", SIGNAL_EMP_AES_PORT),
            };
        case SignalAg2pcWorkflow::PhaseReceive:
            return {
                request("hkdf-r-init-combined", SIGNAL_EMP_HKDF_PORT),
                request("hkdf-r-init-2", SIGNAL_EMP_HKDF_PORT),
                request("hkdf-m", SIGNAL_EMP_HKDF_PORT),
                request("aes-decrypt-128", SIGNAL_EMP_AES_PORT),
            };
        case SignalAg2pcWorkflow::Authentication:
            return {
                request("hkdf-r-init-combined", SIGNAL_EMP_HKDF_PORT),
                request("hkdf-m", SIGNAL_EMP_HKDF_PORT),
                request("aes-encrypt-auth-512", SIGNAL_EMP_AES_PORT),
                request("authn-credentials", SIGNAL_EMP_PRF_PORT),
            };
        case SignalAg2pcWorkflow::SigningRequestAuthentication:
            return {
                request("commit-srauthn-384", SIGNAL_EMP_COMMIT_PORT),
                request("hkdf-r-init-combined", SIGNAL_EMP_HKDF_PORT),
                request("hkdf-m", SIGNAL_EMP_HKDF_PORT),
                request("aes-encrypt-srauthn-384", SIGNAL_EMP_AES_PORT),
            };
        case SignalAg2pcWorkflow::All:
            return {
                request("commit-round2-128", SIGNAL_EMP_COMMIT_PORT),
                request("commit-srauthn-384", SIGNAL_EMP_COMMIT_PORT),
                request("aes-encrypt-128", SIGNAL_EMP_AES_PORT),
                request("aes-encrypt-mixed-384", SIGNAL_EMP_AES_PORT),
                request("aes-encrypt-auth-512", SIGNAL_EMP_AES_PORT),
                request("aes-encrypt-srauthn-384", SIGNAL_EMP_AES_PORT),
                request("aes-decrypt-128", SIGNAL_EMP_AES_PORT),
                request("aes-decrypt-256", SIGNAL_EMP_AES_PORT),
                request("aes-decrypt-384", SIGNAL_EMP_AES_PORT),
                request("authn-credentials", SIGNAL_EMP_PRF_PORT),
                request("hkdf-m", SIGNAL_EMP_HKDF_PORT),
                request("hkdf-r", SIGNAL_EMP_HKDF_PORT),
                request("hkdf-r-double", SIGNAL_EMP_HKDF_PORT),
                request("hkdf-r-init", SIGNAL_EMP_HKDF_PORT),
                request("hkdf-r-init-2", SIGNAL_EMP_HKDF_PORT),
                request("hkdf-r-init-combined", SIGNAL_EMP_HKDF_PORT),
            };
    }
    return {};
}

inline void preprocess_signal_ag2pc(
    int player_id,
    SignalAg2pcWorkflow workflow)
{
    signal_ag2pc::preprocess_circuits(
        player_id,
        signal_ag2pc_preprocessing_plan(workflow));
}

#endif
