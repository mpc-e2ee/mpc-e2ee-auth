#ifndef SIGNAL_EXTERNAL_CLIENT_HPP
#define SIGNAL_EXTERNAL_CLIENT_HPP

#include "Signal/signal_utils.hpp"

// client
class MultiServerExternalClient
{
public:
    struct Connection
    {
        int server_id;
        std::unique_ptr<ExternalClients> external;
        int socket_id;
        client_socket* sock;
    };

private:
    int my_client_id;
    int num_servers;
    int port_base;
    std::vector<std::string> hosts;
    std::vector<Connection> conns;

public:
    MultiServerExternalClient(int _my_client_id,
                              int _num_servers,
                              int _port_base,
                              const std::vector<std::string>& _hosts = {})
        : my_client_id(_my_client_id),
          num_servers(_num_servers),
          port_base(_port_base),
          hosts(_hosts)
    {
        conns.resize(num_servers);

        for (int i = 0; i < num_servers; ++i)
        {
            conns[i].server_id = i;
            conns[i].external.reset(new ExternalClients(i));

            int port = port_base + i;
            conns[i].socket_id =
                conns[i].external->init_client_connection(hosts[i], port, my_client_id);
            conns[i].sock = conns[i].external->get_socket(conns[i].socket_id);

            cout << "Connected to server P" << i
                 << " at " << hosts[i] << ":" << port << endl;
        }
    }

    client_socket* get_socket(int server_id)
    {
        if (server_id < 0 || server_id >= num_servers)
            throw runtime_error("invalid server_id");
        return conns[server_id].sock;
    }

    void send_to_server(int server_id, const octetStream& os)
    {
        octetStream tmp = os;
        tmp.Send(get_socket(server_id));
    }

    void send_to_all_servers(const octetStream& os)
    {
        for (int i = 0; i < num_servers; ++i)
            send_to_server(i, os);
    }

    void receive_from(int server_id, octetStream& os)
    {
        os.Receive(get_socket(server_id));
    }

    int servers() const
    {
        return num_servers;
    }
};

// server
class SignalExternalClient
{
public:
    int party_num;
    int port_base;
    ExternalClients* external;
    int client_id;
    client_socket* sock;

    SignalExternalClient(int _party_num, int _port_base)
        : party_num(_party_num), port_base(_port_base)
    {
        external = new ExternalClients(party_num);
        external->start_listening(port_base);
        client_id = external->get_client_connection(port_base);
        sock = external->get_socket(client_id);

        octetStream spec;
        spec.store((int)1);
        spec.Send(sock);
    }

    ~SignalExternalClient()
    {
        if (external)
        {
            external->close_connection(client_id);
            delete external;
        }
    }

    void send_to_client(const octetStream& os)
    {
        octetStream tmp = os;
        tmp.Send(sock);
    }

    void receive_from_client(octetStream& os)
    {
        os.Receive(sock);
    }
};

#endif