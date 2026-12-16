# Quicer

QUIC (Next-generation transport protocol) erlang library.

[msquic](https://github.com/microsoft/msquic) NIF binding.

Project Status: Preview

![Erlang](https://img.shields.io/badge/Erlang-white.svg?style=plastic&logo=erlang&logoColor=a90533)
![CI](https://github.com/emqx/quic/workflows/ci/badge.svg)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![codecov](https://codecov.io/gh/emqx/quic/branch/main/graph/badge.svg)](https://codecov.io/gh/emqx/quic)

## OS Support

| OS      | Status      |
|---------|-------------|
| Linux   | Supported   |
| macOS   | Supported   |
| Windows | Help Needed |

# Add to your project 

## rebar.config

``` erlang
{deps, [
    {quicer, {git, "https://github.com/emqx/quic.git", {tag, "0.4.13"}}},
    ...
```

## mix.exs

``` elixir
defp deps do
  [
    {:quicer, git: "https://github.com/emqx/quic.git", tag: "0.4.13"},
    ...
  ]
end

```

# Examples

## Ping Pong server and client

### Server

``` erlang
application:ensure_all_started(quicer),
Port = 4567,
LOptions = [ {certfile, "cert.pem"}
           , {keyfile,  "key.pem"}
           , {alpn, ["sample"]}
           , {peer_bidi_stream_count, 1}
             ],
{ok, L} = quicer:listen(Port, LOptions),
{ok, Conn} = quicer:accept(L, [], 120000),
{ok, Conn} = quicer:handshake(Conn),
{ok, Stm} = quicer:accept_stream(Conn, []),
receive {quic, <<"ping">>, Stm, _Props} -> ok end,
{ok, 4} = quicer:send(Stm, <<"pong">>),
quicer:close_listener(L).
```

### Client

``` erlang
application:ensure_all_started(quicer),
Port = 4567,
{ok, Conn} = quicer:connect("localhost", Port, [{alpn, ["sample"]}, {verify, none}], 5000),
{ok, Stm} = quicer:start_stream(Conn, []),
{ok, 4} = quicer:send(Stm, <<"ping">>),
receive {quic, <<"pong">>, Stm, _Props} -> ok end,
ok = quicer:close_connection(Conn).
```

## Optional client certificates

By default, a listener does not request a client certificate. With
`verify => verify_peer` (or `peer`), a listener requires a valid client
certificate. Choose how the listener verifies client certificates.

* Set `cacertfile` to trust only the CAs in that file. This takes precedence
  over `verify_default_paths`.
* Omit `cacertfile` and set `verify_default_paths => true` to use MsQuic's
  system trust store.

`verify_default_paths` defaults to `false`. With neither trust source configured,
the listener starts but rejects every presented certificate during the
handshake, including when `custom_verify` is enabled. This listener option
does not change how clients verify servers.

Put the server certificate first in `certfile`, followed by each intermediate
CA certificate in order toward the root. Omit the root. When the listener
uses an empty trust store or only `cacertfile`, OpenSSL cannot fetch missing
intermediates from the system store. A client that trusts the root can then
fail with `cert_untrusted_root`.

To allow clients without a certificate, set `fail_if_no_peer_cert` to `false`.
This also works when no CAs are configured.

```erlang
{ok, Listener} = quicer:listen(4567, #{
    alpn => ["sample"],
    certfile => "server-chain.pem",
    keyfile => "server.key",
    verify => verify_peer,
    cacertfile => "client-ca.pem",
    fail_if_no_peer_cert => false
}).
```

The listener still rejects invalid certificates. After a successful handshake,
`quicer:peercert(Conn)` returns `{ok, DerCert}` for a verified client or
`{error, no_peercert}` for a client that sent no certificate.

`fail_if_no_peer_cert` defaults to `true` and only applies to listeners using
`peer` or `verify_peer`. For applications using
`custom_verify`, see [Peer Certificate Received](docs/messages_to_owner.md#peer-certificate-received).

## Try connect to Google with QUIC transport

``` erlang
%% Connect to google and disconnect, 
%% You could also tweak the parameters to see how it goes
{ok, Conn} = quicer:connect("google.com", 443, [{alpn, ["h3"]}, 
                            {verify, verify_peer}, 
                            {peer_unidi_stream_count, 3}], 5000),
quicer:shutdown_connection(Conn).
```

## More examples in test dir

refer to [test](./test) dir.

# Documentation

## Get Started

1. Understand the `handles` and the `ownership` in [Terminology](docs/Terminology.md)

1. Then check how to receives the data and signals:  [Messages](docs/messages_to_owner.md)

1. Read more in [msquic doc](https://github.com/microsoft/msquic/tree/main/docs)

## Offline hex doc

``` sh
make doc
firefox doc/index.html
```

# Dependencies

1. OTP25+
1. rebar3
1. cmake3.16+

# Build and test

## Dev mode
``` sh
make ci
```

## Selecting the TLS backend

`QUICER_TLS_VER` selects where libcrypto comes from:

| Value | Behaviour |
| --- | --- |
| `quictls` | Build and link the bundled quictls submodule. Works on any supported system. |
| `sys` | Link the libcrypto provided by the system. Requires OpenSSL 3.0 or newer; the build fails on older systems. |
| `auto` | Use `sys` when the system provides OpenSSL >= 3.0, `quictls` otherwise. |

Prefer `sys` where it is available: the NIF then picks up the distribution's
libcrypto security updates without rebuilding quicer. Use `auto` to get that
on modern systems while still building on distributions that ship OpenSSL
1.1.1 or older, such as Ubuntu 20.04, Debian 11, EL8, EL7 and Amazon Linux 2.

``` sh
QUICER_TLS_VER=auto make
```

The value is part of the pre-built package name, so `sys` and `quictls`
artifacts are published and cached independently.

# Troubleshooting 

### Log to `stdout`

Debug log could be enabled to print to `stdout` with the envvar `QUIC_LOGGING_TYPE=stdout` 

``` sh
QUIC_LOGGING_TYPE=stdout make
```

``` sh
%% Debug one testcase
QUIC_LOGGING_TYPE=stdout rebar3 ct --suite test/quicer_connection_SUITE.erl --case tc_conn_basic_verify_peer
```

### Decrypt traffic with Wireshark

Client could specify the connect param `sslkeylogfile` to record tls secrets for wireshark to decrypt.

``` erlang
    {ok, Conn} = quicer:connect(
        "google.com",
        443,
        [
            {verify, verify_peer},
            {sslkeylogfile, "/tmp/SSLKEYLOGFILE"},
            {peer_unidi_stream_count, 3},
            {alpn, ["h3"]}
        ],
        5000
    )
```

# Hot upgrade

Supports patch-level hot upgrades only (e.g., a.b.x -> a.b.y).

# License
Apache License Version 2.0
