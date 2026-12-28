%%--------------------------------------------------------------------
%% Copyright (c) 2023-2026 EMQ Technologies Co., Ltd. All Rights Reserved.
%%
%% Licensed under the Apache License, Version 2.0 (the "License");
%% you may not use this file except in compliance with the License.
%% You may obtain a copy of the License at
%%
%%     http://www.apache.org/licenses/LICENSE-2.0
%%
%% Unless required by applicable law or agreed to in writing, software
%% distributed under the License is distributed on an "AS IS" BASIS,
%% WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
%% See the License for the specific language governing permissions and
%% limitations under the License.
%%--------------------------------------------------------------------
-module(quicer_connection_SUITE).

-compile(export_all).
-compile(nowarn_export_all).

-include("quicer.hrl").

-include_lib("common_test/include/ct.hrl").
-include_lib("stdlib/include/assert.hrl").
-include_lib("snabbkaffe/include/snabbkaffe.hrl").
-include_lib("kernel/include/file.hrl").

-import(quicer_test_lib, [
    default_listen_opts/1,
    default_conn_opts/0,
    default_stream_opts/0,
    select_free_port/1,
    flush/1,
    ensure_server_exit_normal/1,
    ensure_server_exit_normal/2,
    ensure_server_exit_abnormal/1
]).

%%--------------------------------------------------------------------
%% @spec suite() -> Info
%% Info = [tuple()]
%% @end
%%--------------------------------------------------------------------
suite() ->
    [{timetrap, {seconds, 30}}].

%%--------------------------------------------------------------------
%% @spec init_per_suite(Config0) ->
%%     Config1 | {skip,Reason} | {skip_and_save,Reason,Config1}
%% Config0 = Config1 = [tuple()]
%% Reason = term()
%% @end
%%--------------------------------------------------------------------
init_per_suite(Config) ->
    quicer_test_lib:generate_tls_certs(Config),
    Config.

%%--------------------------------------------------------------------
%% @spec end_per_suite(Config0) -> term() | {save_config,Config1}
%% Config0 = Config1 = [tuple()]
%% @end
%%--------------------------------------------------------------------
end_per_suite(_Config) ->
    code:purge(quicer_nif),
    code:delete(quicer_nif),
    ok.

%%--------------------------------------------------------------------
%% @spec init_per_group(GroupName, Config0) ->
%%               Config1 | {skip,Reason} | {skip_and_save,Reason,Config1}
%% GroupName = atom()
%% Config0 = Config1 = [tuple()]
%% Reason = term()
%% @end
%%--------------------------------------------------------------------
init_per_group(global_reg, Config) ->
    Config;
init_per_group(suite_reg, Config) ->
    {ok, SReg} = quicer:new_registration(
        atom_to_list(?MODULE),
        quic_execution_profile_max_throughput
    ),
    [{quic_registration, SReg} | Config].

%%--------------------------------------------------------------------
%% @spec end_per_group(GroupName, Config0) ->
%%               term() | {save_config,Config1}
%% GroupName = atom()
%% Config0 = Config1 = [tuple()]
%% @end
%%--------------------------------------------------------------------
end_per_group(suite_reg, Config) ->
    Reg = ?config(quic_registration, Config),
    ct:pal("Unclosed Listeners: ~p", [quicer:get_listeners(Reg)]),
    quicer:shutdown_registration(Reg),
    ok = quicer:close_registration(Reg);
end_per_group(_GroupName, _Config) ->
    ok.

%%--------------------------------------------------------------------
%% @spec init_per_testcase(TestCase, Config0) ->
%%               Config1 | {skip,Reason} | {skip_and_save,Reason,Config1}
%% TestCase = atom()
%% Config0 = Config1 = [tuple()]
%% Reason = term()
%% @end
%%--------------------------------------------------------------------
init_per_testcase(_TestCase, Config) ->
    application:ensure_all_started(quicer),
    quicer_test_lib:cleanup_msquic(),
    Config.

%%--------------------------------------------------------------------
%% @spec end_per_testcase(TestCase, Config0) ->
%%               term() | {save_config,Config1} | {fail,Reason}
%% TestCase = atom()
%% Config0 = Config1 = [tuple()]
%% Reason = term()
%% @end
%%--------------------------------------------------------------------
end_per_testcase(_TestCase, _Config) ->
    quicer_test_lib:report_active_connections(),
    ct:pal("Counters ~p", [quicer:perf_counters()]),
    ok.

%%--------------------------------------------------------------------
%% @spec groups() -> [Group]
%% Group = {GroupName,Properties,GroupsAndTestCases}
%% GroupName = atom()
%% Properties = [parallel | sequence | Shuffle | {RepeatType,N}]
%% GroupsAndTestCases = [Group | {group,GroupName} | TestCase]
%% TestCase = atom()
%% Shuffle = shuffle | {shuffle,{integer(),integer(),integer()}}
%% RepeatType = repeat | repeat_until_all_ok | repeat_until_all_fail |
%%              repeat_until_any_ok | repeat_until_any_fail
%% N = integer() | forever
%% @end
%%--------------------------------------------------------------------
groups() ->
    TCs = quicer_test_lib:all_tcs(?MODULE),
    [
        {global_reg, [], TCs},
        {suite_reg, [], TCs}
    ].

%%--------------------------------------------------------------------
%% @spec all() -> GroupsAndTestCases | {skip,Reason}
%% GroupsAndTestCases = [{group,GroupName} | TestCase]
%% GroupName = atom()
%% TestCase = atom()
%% Reason = term()
%% @end
%%--------------------------------------------------------------------
all() ->
    [
        {group, global_reg},
        {group, suite_reg}
    ].

%%--------------------------------------------------------------------
%% @spec TestCase(Config0) ->
%%               ok | exit() | {skip,Reason} | {comment,Comment} |
%%               {save_config,Config1} | {skip_and_save,Reason,Config1}
%% Config0 = Config1 = [tuple()]
%% Reason = term()
%% Comment = term()
%% @end
%%--------------------------------------------------------------------
tc_open0(_) ->
    {ok, H} = quicer_nif:open_connection(),
    quicer:close_connection(H).

tc_open1(_) ->
    {ok, H} = quicer_nif:open_connection(#{}),
    quicer:close_connection(H).

tc_open2(Config0) ->
    Config = maps:from_list(Config0),
    {ok, H} = quicer_nif:open_connection(Config),
    quicer:close_connection(H).

tc_open_invalid_ticket(_Config) ->
    {ok, Reg} = quicer:new_registration("failed-open", quic_execution_profile_low_latency),
    ?assertEqual(
        {error, invalid_parameter},
        quicer_nif:open_connection(#{quic_registration => Reg, nst => <<>>})
    ),
    ?assertEqual([], quicer:get_connections(Reg)),
    %% By the time the callback releases the registration, any close event is queued.
    ?retry(10, 100, ?assertEqual(1, quicer:get_registration_refcnt(Reg))),
    ok = quicer:close_registration(Reg),
    receive
        {quic, closed, _, _} -> ct:fail(unexpected_close)
    after 0 ->
        ok
    end.

tc_conn_reuse_invalid_config(Config) ->
    %% Missing ALPN fails configuration loading after the reuse path locks.
    %% Let the resource be collected when its owner exits, exercising mutex
    %% destruction as well as the error return.
    {Pid, Ref} = spawn_monitor(fun() ->
        {ok, Conn} = quicer_nif:open_connection(maps:from_list(Config)),
        ?assertEqual(
            {error, alpn},
            quicer_nif:async_connect("localhost", 443, #{handle => Conn})
        ),
        wait_conn_closed(Conn, 1000),
        ?assertEqual({error, closed}, quicer:controlling_process(Conn, self()))
    end),
    ensure_server_exit_normal(Ref),
    ?assertNot(is_process_alive(Pid)).

tc_conn_new_invalid_config(Config) ->
    %% The same configuration error on a fresh context must not unlock a
    %% mutex that has not yet been acquired.
    ?assertEqual(
        {error, alpn},
        quicer_nif:async_connect("localhost", 443, maps:from_list(Config))
    ).

tc_conn_invalid_start_options(Config) ->
    %% GIVEN: The client has valid connection options.
    Opts = maps:from_list(default_conn_opts(Config)),
    %% WHEN: The client supplies an oversized hostname or an invalid handle.
    %% THEN: async_connect rejects the argument before starting a connection.
    ?assertEqual({error, badarg}, quicer:async_connect(lists:duplicate(256, $a), 443, Opts)),
    ?assertEqual(
        {error, param_error}, quicer:async_connect("localhost", 443, Opts#{handle => make_ref()})
    ),
    lists:foreach(
        fun({Key, Reason}) ->
            %% GIVEN: The client has already opened a native connection.
            {ok, Conn} = quicer_nif:open_connection(Opts),
            %% WHEN: The client starts it with an invalid encryption option or event mask.
            %% These checks run on opposite sides of the mutex acquisition in async_connect.
            ?assertEqual(
                {error, Reason},
                quicer:async_connect("localhost", 443, Opts#{handle => Conn, Key => invalid})
            ),
            %% THEN: The native handle is released and the owner PID remains available.
            wait_conn_closed(Conn, 1000),
            ?assertEqual({ok, 0}, quicer:get_conn_rid(Conn)),
            ?assertEqual({ok, self()}, quicer:get_conn_owner(Conn))
        end,
        [{disable_1rtt_encryption, badarg}, {quic_event_mask, quic_event_mask}]
    ).

tc_conn_invalid_shutdown(Config) ->
    %% GIVEN: The client holds an open connection.
    {ok, Conn} = quicer_nif:open_connection(maps:from_list(Config)),
    try
        %% WHEN: The client requests shutdown with negative flags or an error code of -1.
        ?assertEqual({error, badarg}, quicer:async_shutdown_connection(Conn, -1, 0)),
        ?assertEqual({error, badarg}, quicer:async_shutdown_connection(Conn, 0, -1)),
        %% THEN: Both requests return badarg and the native handle remains valid.
        ?assertMatch({ok, Id} when Id =/= 0, quicer:get_conn_rid(Conn))
    after
        ok = quicer:close_connection(Conn)
    end.

tc_conn_reuse_closed(Config) ->
    {ok, Conn} = quicer_nif:open_connection(maps:from_list(Config)),
    ok = quicer:close_connection(Conn),
    wait_conn_closed(Conn, 1000),
    ?assertEqual(
        {error, closed},
        quicer:async_connect("localhost", 443, [{handle, Conn} | default_conn_opts(Config)])
    ).

tc_conn_reuse_concurrent_start(Config) ->
    run_conn_reuse_start(Config, true).

tc_conn_reuse_started(Config) ->
    run_conn_reuse_start(Config, false).

run_conn_reuse_start(Config, Reuse) ->
    Port = select_port(),
    Parent = self(),
    {Server, ServerRef} = spawn_monitor(fun() -> simple_conn_server(Parent, Config, Port) end),
    receive
        listener_ready -> ok
    after 1000 ->
        ct:fail(listener_timeout)
    end,
    Conn =
        case Reuse of
            true ->
                {ok, Opened} = quicer_nif:open_connection(maps:from_list(Config)),
                Results = run_start_race(
                    lists:duplicate(4, fun() ->
                        quicer:async_connect("localhost", Port, [
                            {handle, Opened} | default_conn_opts(Config)
                        ])
                    end)
                ),
                ?assertEqual(1, length([ok || {ok, C} <- Results, C =:= Opened])),
                ?assertEqual(3, length([ok || {error, invalid_state} <- Results])),
                Opened;
            false ->
                {ok, Fresh} = quicer:async_connect("localhost", Port, default_conn_opts(Config)),
                Fresh
        end,
    receive
        {quic, connected, Conn, _} -> ok
    after 5000 ->
        ct:fail(connect_timeout)
    end,
    %% Rejecting a second start must not replace configuration or tear down
    %% the successful connection, including when it was freshly allocated.
    ?assertEqual(
        {error, invalid_state},
        quicer:async_connect("localhost", Port, [{handle, Conn} | default_conn_opts(Config)])
    ),
    ?assertEqual({ok, self()}, quicer:get_conn_owner(Conn)),
    ?assertMatch({ok, _}, quicer:sockname(Conn)),
    ok = quicer:close_connection(Conn),
    Server ! done,
    ensure_server_exit_normal(ServerRef).

tc_conn_reuse_concurrent_failure(Config) ->
    {ok, Conn} = quicer_nif:open_connection(maps:from_list(Config)),
    Results = run_start_race(
        lists:duplicate(4, fun() ->
            quicer_nif:async_connect("localhost", 443, #{handle => Conn})
        end)
    ),
    ?assertEqual(1, length([ok || {error, alpn} <- Results])),
    ?assertEqual(3, length([ok || {error, closed} <- Results])),
    wait_conn_closed(Conn, 1000).

tc_conn_start_failure_with_stream(Config) ->
    {ok, Conn} = quicer_nif:open_connection(maps:from_list(Config)),
    {ok, Stream} = quicer:start_stream(Conn, [{active, false}]),
    %% Port zero forces synchronous ConnectionStart failure. The stream
    %% keeps its parent alive until shutdown, so failure must preserve both
    %% the native handle and owner rather than clearing/freeing them.
    ?assertEqual(
        {error, conn_start_error},
        quicer:async_connect("localhost", 0, [{handle, Conn} | default_conn_opts(Config)])
    ),
    ?assertEqual({ok, self()}, quicer:get_conn_owner(Conn)),
    ?assertEqual(
        {error, closed},
        quicer:async_connect("localhost", 443, [{handle, Conn} | default_conn_opts(Config)])
    ),
    wait_conn_closed(Stream, 1000),
    wait_conn_closed(Conn, 1000).

tc_conn_new_start_failure(_Config) ->
    {ok, Reg} = quicer:new_registration("failed-start", quic_execution_profile_low_latency),
    ?assertEqual(
        {error, conn_start_error},
        quicer:async_connect("localhost", 0, [{quic_registration, Reg} | default_conn_opts()])
    ),
    ?retry(10, 100, ?assertEqual(0, quicer:count_reg_conns(Reg))),
    ?retry(10, 100, ?assertEqual(1, quicer:get_registration_refcnt(Reg))),
    ok = quicer:close_registration(Reg).

tc_conn_start_shutdown(Config) ->
    %% GIVEN: The client queues shutdown on a connection it has yet to start.
    Path = filename:join(?config(priv_dir, Config), "start-shutdown.keys"),
    {ok, Conn} = quicer_nif:open_connection(maps:from_list(Config)),
    Opts = [{handle, Conn}, {sslkeylogfile, Path} | default_conn_opts(Config)],
    ok = quicer:async_shutdown_connection(Conn, 0, 0),
    %% WHEN: The client immediately tries to start the same connection.
    %% Setting the key log path calls SetParam with the mutex released,
    %% allowing shutdown to complete before async_connect takes the lock again.
    Start = quicer:async_connect("127.0.0.1", 443, Opts),
    %% THEN: Startup fails and the native handle is eventually released.
    ?assert(lists:member(Start, [{error, closed}, {error, conn_start_error}])),
    wait_conn_closed(Conn, 1000),
    ?assertEqual({ok, 0}, quicer:get_conn_rid(Conn)).

tc_conn_start_registration_shutdown(_Config) ->
    lists:foreach(
        fun(_) ->
            {ok, Reg} = quicer:new_registration(
                "start-shutdown", quic_execution_profile_low_latency
            ),
            {ok, Conn} = quicer_nif:open_connection(#{quic_registration => Reg}),
            [StartResult, ok] = run_start_race([
                fun() ->
                    quicer:async_connect("127.0.0.1", 443, [
                        {handle, Conn} | default_conn_opts()
                    ])
                end,
                fun() -> quicer:shutdown_registration(Reg) end
            ]),
            ?assert(
                lists:member(StartResult, [{ok, Conn}, {error, closed}, {error, conn_start_error}])
            ),
            wait_conn_closed(Conn, 1000),
            ?assertEqual(
                {error, closed},
                quicer:async_connect("localhost", 443, [{handle, Conn} | default_conn_opts()])
            ),
            ?retry(10, 100, ?assertEqual(0, quicer:count_reg_conns(Reg))),
            ?retry(10, 100, ?assertEqual(1, quicer:get_registration_refcnt(Reg))),
            ok = quicer:close_registration(Reg)
        end,
        lists:seq(1, 20)
    ).

run_start_race(Funs) ->
    Parent = self(),
    Workers = [
        spawn_monitor(fun() ->
            receive
                go -> Parent ! {start_result, self(), Fun()}
            end
        end)
     || Fun <- Funs
    ],
    lists:foreach(fun({Pid, _}) -> Pid ! go end, Workers),
    lists:map(
        fun({Pid, Ref}) ->
            Result =
                receive
                    {start_result, Pid, R} -> R;
                    {'DOWN', Ref, process, Pid, Reason} -> ct:fail({race_worker_failed, Reason})
                after 5000 ->
                    ct:fail(start_timeout)
                end,
            ensure_server_exit_normal(Ref),
            Result
        end,
        Workers
    ).

tc_stream_construction_shutdown(_Config) ->
    {ok, Reg} = quicer:new_registration("stream-construction", quic_execution_profile_low_latency),
    lists:foreach(
        fun(Kind) ->
            lists:foreach(
                fun(_) ->
                    {ok, Conn} = quicer_nif:open_connection(#{quic_registration => Reg}),
                    [Result, ok] = run_start_race([
                        fun() ->
                            case Kind of
                                start -> quicer:start_stream(Conn, [{active, false}]);
                                send -> quicer:async_csend(Conn, <<"test">>, [{active, false}], 0)
                            end
                        end,
                        fun() -> quicer:async_shutdown_connection(Conn, 0, 0) end
                    ]),
                    case Result of
                        {ok, Stream} ->
                            wait_conn_closed(Stream, 1000);
                        {error, closed} ->
                            ok;
                        {error, Reason, _} ->
                            ?assert(
                                lists:member(Reason, [
                                    stm_open_error, stm_start_error, stm_send_error
                                ])
                            )
                    end,
                    wait_conn_closed(Conn, 1000)
                end,
                lists:seq(1, 20)
            )
        end,
        [start, send]
    ),
    ?retry(10, 100, ?assertEqual(0, quicer:count_reg_conns(Reg))),
    ?retry(10, 100, ?assertEqual(1, quicer:get_registration_refcnt(Reg))),
    ok = quicer:close_registration(Reg).

tc_open_registration_shutdown(_Config) ->
    lists:foreach(
        fun(_) ->
            {ok, Reg} = quicer:new_registration(
                "open-shutdown", quic_execution_profile_low_latency
            ),
            [Result, ok] = run_start_race([
                fun() -> quicer_nif:open_connection(#{quic_registration => Reg}) end,
                fun() -> quicer:shutdown_registration(Reg) end
            ]),
            case Result of
                {ok, Conn} ->
                    quicer:async_shutdown_connection(Conn, 0, 0),
                    wait_conn_closed(Conn, 1000);
                {error, Reason} ->
                    ?assert(lists:member(Reason, [closed, invalid_state, aborted]))
            end,
            ?retry(10, 100, ?assertEqual(0, quicer:count_reg_conns(Reg))),
            ?retry(10, 100, ?assertEqual(1, quicer:get_registration_refcnt(Reg))),
            ok = quicer:close_registration(Reg)
        end,
        lists:seq(1, 20)
    ).

tc_conn_enumeration_ready(_Config) ->
    {ok, Reg} = quicer:new_registration("enumeration", quic_execution_profile_low_latency),
    {Pid, Ref} = spawn_monitor(fun() ->
        lists:foreach(
            fun(_) ->
                {ok, Conn} = quicer_nif:open_connection(#{quic_registration => Reg}),
                quicer:close_connection(Conn),
                wait_conn_closed(Conn, 1000)
            end,
            lists:seq(1, 100)
        )
    end),
    check_enumerated_owners(Reg, Pid, Ref),
    ?retry(10, 100, ?assertEqual(0, quicer:count_reg_conns(Reg))),
    ?retry(10, 100, ?assertEqual(1, quicer:get_registration_refcnt(Reg))),
    ok = quicer:close_registration(Reg).

tc_conn_peer_address_changed(Config) ->
    %% GIVEN: The client connects through a UDP relay on the loopback interface.
    {ok, Listener} = quicer:listen(0, default_listen_opts(Config)),
    {ok, {_, Port}} = quicer:sockname(Listener),
    Parent = self(),
    Relay = spawn_link(fun() -> udp_relay(Parent, Port) end),
    try
        RelayPort =
            receive
                {Relay, ready, P} -> P
            after 5000 -> ct:fail(relay_timeout)
            end,
        {Client, Server} = connect_to_listener(Listener, RelayPort, default_conn_opts(Config)),
        {ok, Server} = quicer:handshake(Server),
        ?assertEqual({ok, {{127, 0, 0, 1}, RelayPort}}, quicer:peername(Server)),
        %% WHEN: The relay switches source ports and the client sends data.
        Relay ! rebind,
        NewPort =
            receive
                {Relay, rebound, P1} -> P1
            after 5000 -> ct:fail(rebind_timeout)
            end,
        {ok, _} = quicer:async_csend(Client, <<"ping">>, [{active, true}], ?QUIC_SEND_FLAG_START),
        %% THEN: The server's peer_address_changed event and peername agree on the new port.
        receive
            {quic, peer_address_changed, Server, Address} ->
                ?assertEqual("127.0.0.1:" ++ integer_to_list(NewPort), Address)
        after 5000 -> ct:fail(peer_address_change_timeout)
        end,
        ?assertEqual({ok, {{127, 0, 0, 1}, NewPort}}, quicer:peername(Server)),
        ok = quicer:close_connection(Client),
        wait_conn_closed(Server, 1000)
    after
        Relay ! stop,
        ok = quicer:close_listener(Listener)
    end.

tc_conn_mask_streams_available(Config) ->
    %% GIVEN: The client masks streams_available notifications.
    {ok, Listener} = quicer:listen(0, default_listen_opts(Config)),
    {ok, {_, Port}} = quicer:sockname(Listener),
    try
        Opts = [
            {quic_event_mask, ?QUICER_CONNECTION_EVENT_MASK_NO_STREAMS_AVAILABLE}
            | default_conn_opts(Config)
        ],
        {Client, Server} = connect_to_listener(Listener, Port, Opts),
        %% WHEN: The handshake gives the client credit to open bidirectional streams.
        {ok, Server} = quicer:handshake(Server),
        ?assertMatch({ok, N} when N > 0, quicer:getopt(Client, local_bidi_stream_count)),
        ok = quicer:close_connection(Client),
        %% THEN: The client's mailbox contains no streams_available event after close.
        receive
            {quic, streams_available, Client, _} -> ct:fail(unexpected_streams_available)
        after 0 -> ok
        end,
        wait_conn_closed(Server, 1000)
    after
        ok = quicer:close_listener(Listener)
    end.

tc_conn_retry_handshake(Config) ->
    %% GIVEN: The server has accepted a connection and the handshake is pending.
    {ok, Listener} = quicer:listen(0, default_listen_opts(Config)),
    {ok, {_, Port}} = quicer:sockname(Listener),
    try
        {Client, Server} = connect_to_listener(Listener, Port, default_conn_opts(Config)),
        %% WHEN: The server passes the wrong handle or invalid options to async_handshake.
        ?assertEqual({error, badarg}, quicer:get_conn_rid(Listener)),
        ?assertEqual({error, badarg}, quicer:async_handshake(Listener)),
        ?assertEqual({error, param_error}, quicer:async_handshake(Server, invalid)),
        ?assertEqual({error, badarg}, quicer:async_handshake(Server, #{active => invalid})),
        %% The maximum ACK delay allowed by QUIC is 2^14 - 1 milliseconds.
        ?assertEqual(
            {error, invalid_parameter}, quicer:async_handshake(Server, #{max_ack_delay_ms => 16384})
        ),
        %% THEN: The same connection can still complete the handshake with valid options.
        {ok, Server} = quicer:handshake(Server),
        ok = quicer:close_connection(Client),
        wait_conn_closed(Server, 1000)
    after
        ok = quicer:close_listener(Listener)
    end.

tc_conn_dead_acceptor(Config) ->
    Reg = proplists:get_value(quic_registration, Config, global),
    {ok, Listener} = quicer:listen(0, default_listen_opts(Config)),
    {ok, {_, Port}} = quicer:sockname(Listener),
    try
        %% GIVEN: The listener's only acceptor exits while queued.
        {_, Ref} = spawn_monitor(fun() -> {ok, Listener} = quicer:async_accept(Listener, #{}) end),
        ensure_server_exit_normal(Ref),
        %% WHEN: A client connects to the listener.
        %% THEN: The client gets connection_refused and no connection remains registered.
        ?assertMatch(
            {error, transport_down, #{status := connection_refused}},
            quicer:connect("127.0.0.1", Port, default_conn_opts(Config), 5000)
        ),
        ?retry(10, 100, ?assertEqual([], quicer:get_connections(Reg)))
    after
        ok = quicer:close_listener(Listener)
    end,
    ?retry(10, 100, ?assertEqual(1, quicer:get_registration_refcnt(Reg))),
    ?assertEqual({error, closed}, quicer:sockname(Listener)).

tc_peer_stream_owner_exit(Config) ->
    Parent = self(),
    Port = select_port(),
    {ok, Listener} = quicer:listen(Port, default_listen_opts(Config)),
    {Client, ClientRef} = spawn_monitor(fun() ->
        {ok, Conn} = quicer:connect("localhost", Port, default_conn_opts(Config), 5000),
        receive
            go -> ok
        end,
        {ok, Stream} = quicer:start_stream(Conn, [{active, false}]),
        {ok, 4} = quicer:async_send(Stream, <<"test">>),
        receive
            done -> quicer:close_connection(Conn)
        after 5000 -> ct:fail(client_timeout)
        end
    end),
    {ok, Conn} = quicer:accept(Listener, [], 5000),
    {ok, Conn} = quicer:handshake(Conn),
    {Owner, OwnerRef} = spawn_monitor(fun() ->
        {ok, Conn} = quicer:async_accept_stream(Conn, [{active, false}]),
        Parent ! {acceptor_ready, self()},
        receive
            {quic, new_stream, Stream, _} -> Parent ! {forwarded_stream, Stream}
        after 5000 -> ct:fail(stream_timeout)
        end
    end),
    receive
        {acceptor_ready, Owner} -> Client ! go
    after 1000 -> ct:fail(acceptor_timeout)
    end,
    Stream =
        receive
            {forwarded_stream, S} -> S
        after 5000 -> ct:fail(forward_timeout)
        end,
    ensure_server_exit_normal(OwnerRef),
    wait_conn_closed(Stream, 1000),
    quicer:close_connection(Conn),
    quicer:close_listener(Listener),
    Client ! done,
    ensure_server_exit_normal(ClientRef).

check_enumerated_owners(Reg, Pid, Ref) ->
    receive
        {'DOWN', Ref, process, Pid, normal} -> ok;
        {'DOWN', Ref, process, Pid, Reason} -> ct:fail({construction_failed, Reason})
    after 0 ->
        lists:foreach(
            fun(Conn) ->
                ?assertEqual({ok, Pid}, quicer:get_conn_owner(Conn))
            end,
            quicer:get_connections(Reg)
        ),
        timer:sleep(1),
        check_enumerated_owners(Reg, Pid, Ref)
    end.

wait_conn_closed(_Conn, 0) ->
    ct:fail(connection_not_closed);
wait_conn_closed(Conn, Attempts) ->
    case quicer:peercert(Conn) of
        {error, closed} ->
            ok;
        _ ->
            timer:sleep(1),
            wait_conn_closed(Conn, Attempts - 1)
    end.

tc_dgram_closed_releases_payload(Config) ->
    {ok, Conn} = quicer_nif:open_connection(maps:from_list(Config)),
    %% Configuration failure closes the native handle without a network peer.
    ?assertEqual(
        {error, alpn},
        quicer_nif:async_connect("localhost", 443, #{handle => Conn})
    ),
    wait_conn_closed(Conn, 1000),
    Payload = crypto:strong_rand_bytes(65537),
    Size = byte_size(Payload),
    erlang:garbage_collect(),
    {binary, Before} = process_info(self(), binary),
    [{Address, Size, Refs}] = lists:usort([B || B = {_, N, _} <- Before, N =:= Size]),
    lists:foreach(
        fun(_) ->
            ?assertEqual({error, closed}, quicer_nif:send_dgram(Conn, Payload, 0))
        end,
        lists:seq(1, 100)
    ),
    erlang:garbage_collect(),
    {binary, After} = process_info(self(), binary),
    %% A leaked send environment retains one payload reference per call.
    ?assertEqual({Address, byte_size(Payload), Refs}, lists:keyfind(Address, 1, After)).

tc_conn_basic(Config) ->
    {Pid, Ref} = spawn_monitor(fun() -> run_tc_conn_basic(Config) end),
    receive
        {'DOWN', Ref, process, Pid, normal} ->
            ok;
        {'DOWN', Ref, process, Pid, Error} ->
            ct:fail({run_error, Error})
    after 10000 ->
        ct:fail("timeout waiting for DOWN from run process")
    end.

tc_closed_queues_release_payload(Config) ->
    {ok, Conn} = quicer_nif:open_connection(maps:from_list(Config)),
    {ok, Stream} = quicer:start_stream(Conn, [{active, false}]),
    Payload = crypto:strong_rand_bytes(65539),
    erlang:garbage_collect(),
    {binary, Before} = process_info(self(), binary),
    [{Address, Size, Refs}] = lists:usort([B || B = {_, 65539, _} <- Before]),
    ok = quicer_nif:enable_sig_buffer(Stream),
    ok = quicer_nif:mock_buffer_sig(Stream, self(), {buffered, Stream, Payload}),
    ok = quicer:async_shutdown_connection(Conn, 0, 0),
    receive
        {buffered, Stream, Payload} -> ok
    after 1000 -> ct:fail(buffer_timeout)
    end,
    wait_conn_closed(Stream, 1000),
    wait_conn_closed(Conn, 1000),
    lists:foreach(
        fun(_) ->
            ?assertEqual({error, closed}, quicer_nif:enable_sig_buffer(Stream)),
            ?assertEqual(
                {error, closed}, quicer_nif:mock_buffer_sig(Stream, self(), {Stream, Payload})
            ),
            ?assertEqual({error, closed}, quicer_nif:flush_stream_buffered_sigs(Stream)),
            ?assertEqual({error, closed}, quicer:async_accept_stream(Conn, [{active, false}]))
        end,
        lists:seq(1, 100)
    ),
    {ok, Listener} = quicer:listen(0, default_listen_opts(Config)),
    ok = quicer:close_listener(Listener),
    ?assertEqual({error, closed}, quicer:async_accept(Listener, #{})),
    erlang:garbage_collect(),
    {binary, After} = process_info(self(), binary),
    ?assertEqual({Address, Size, Refs}, lists:keyfind(Address, 1, After)),
    ?assertEqual(Size, byte_size(Payload)).

tc_handoff_shutdown_race(Config) ->
    {NewOwner, OwnerRef} = spawn_monitor(fun Drain() ->
        receive
            stop -> ok;
            _ -> Drain()
        end
    end),
    try
        lists:foreach(
            fun(_) ->
                {ok, Conn} = quicer_nif:open_connection(maps:from_list(Config)),
                {ok, Stream} = quicer:start_stream(Conn, [{active, false}]),
                {Closer, Ref} = spawn_monitor(fun() ->
                    ok = quicer:async_shutdown_connection(Conn, 0, 0)
                end),
                Result = quicer:handoff_stream(Stream, NewOwner),
                ?assert(lists:member(Result, [ok, {error, closed}])),
                receive
                    {'DOWN', Ref, process, Closer, normal} -> ok;
                    {'DOWN', Ref, process, Closer, Reason} -> ct:fail({close_failed, Reason})
                after 1000 -> ct:fail(close_timeout)
                end,
                wait_conn_closed(Stream, 1000),
                wait_conn_closed(Conn, 1000)
            end,
            lists:seq(1, 20)
        )
    after
        NewOwner ! stop,
        receive
            {'DOWN', OwnerRef, process, NewOwner, normal} -> ok
        after 1000 -> ct:fail(owner_timeout)
        end
    end.

tc_accept_shutdown_race(Config) ->
    lists:foreach(
        fun(_) ->
            {ok, Conn} = quicer_nif:open_connection(maps:from_list(Config)),
            Accept = fun() ->
                lists:foreach(
                    fun(_) ->
                        Result = quicer:async_accept_stream(Conn, [{active, false}]),
                        ?assert(lists:member(Result, [{ok, Conn}, {error, closed}]))
                    end,
                    lists:seq(1, 100)
                )
            end,
            ?assertEqual(
                [ok, ok, ok],
                run_start_race([
                    Accept,
                    Accept,
                    fun() -> quicer:async_shutdown_connection(Conn, 0, 0) end
                ])
            ),
            wait_conn_closed(Conn, 1000),
            ?assertEqual({error, closed}, quicer:async_accept_stream(Conn, [{active, false}]))
        end,
        lists:seq(1, 20)
    ).

tc_native_identity_during_close(Config) ->
    {ok, Conn} = quicer_nif:open_connection(maps:from_list(Config)),
    {ok, Stream} = quicer:start_stream(Conn, [{active, false}]),
    {ok, ConnId} = quicer:get_conn_rid(Conn),
    {ok, StreamId} = quicer:get_stream_rid(Stream),
    ?assert(ConnId =/= 0 andalso StreamId =/= 0),
    Read = fun() ->
        lists:foreach(
            fun(_) ->
                {ok, CId} = quicer:get_conn_rid(Conn),
                {ok, SId} = quicer:get_stream_rid(Stream),
                ?assert(lists:member(CId, [0, ConnId])),
                ?assert(lists:member(SId, [0, StreamId])),
                ?assert(
                    lists:member(
                        quicer:async_handshake(Conn),
                        [{error, invalid_state}, {error, closed}]
                    )
                )
            end,
            lists:seq(1, 1000)
        )
    end,
    ?assertEqual(
        [ok, ok, ok],
        run_start_race([
            Read,
            Read,
            fun() -> quicer:async_shutdown_connection(Conn, 0, 0) end
        ])
    ),
    wait_conn_closed(Stream, 1000),
    wait_conn_closed(Conn, 1000),
    ?assertEqual({ok, 0}, quicer:get_stream_rid(Stream)),
    ?assertEqual({ok, 0}, quicer:get_conn_rid(Conn)),
    ?assertEqual({error, closed}, quicer:async_shutdown_connection(Conn, 0, 0)).

tc_copy_stream_handle_closed(Config) ->
    {ok, Conn} = quicer_nif:open_connection(maps:from_list(Config)),
    {ok, Stream} = quicer:start_stream(Conn, [{active, false}]),
    ok = quicer_nif:copy_stream_handle(Stream),
    ?assertError(badarg, quicer_nif:copy_stream_handle(not_a_stream)),
    Copies = fun() ->
        lists:foreach(
            fun(_) ->
                ?assert(lists:member(quicer_nif:copy_stream_handle(Stream), [ok, {error, closed}]))
            end,
            lists:seq(1, 1000)
        )
    end,
    Results = run_start_race([
        Copies,
        Copies,
        Copies,
        fun() -> quicer:async_shutdown_connection(Conn, 0, 0) end
    ]),
    ?assertEqual([ok, ok, ok, ok], Results),
    wait_conn_closed(Stream, 1000),
    lists:foreach(
        fun(_) ->
            ?assertEqual({error, closed}, quicer_nif:copy_stream_handle(Stream))
        end,
        lists:seq(1, 100)
    ),
    wait_conn_closed(Conn, 1000).

tc_csend_stream_id_after_close(Config) ->
    {ok, Conn} = quicer_nif:open_connection(maps:from_list(Config)),
    %% The ID must survive close even without a start_complete subscription.
    {ok, Stream} = quicer:async_csend(Conn, <<"test">>, [{active, false}], 0),
    ?assertEqual({ok, 0}, quicer:get_stream_id(Stream)),
    ok = quicer:async_shutdown_connection(Conn, 0, 0),
    wait_conn_closed(Stream, 1000),
    ?assertEqual({ok, 0}, quicer:get_stream_id(Stream)),
    wait_conn_closed(Conn, 1000).

tc_stream_id_during_start(Config) ->
    Parent = self(),
    Port = select_port(),
    {Server, ServerRef} = spawn_monitor(fun() -> simple_conn_server(Parent, Config, Port) end),
    receive
        listener_ready -> ok
    after 1000 -> ct:fail(listener_timeout)
    end,
    {ok, Conn} = quicer_nif:open_connection(maps:from_list(Config)),
    {ok, Stream} = quicer:start_stream(Conn, [{active, false}]),
    Readers = [
        spawn_monitor(fun() ->
            Parent ! {reader_ready, self()},
            lists:foreach(
                fun(_) ->
                    case quicer:get_stream_id(Stream) of
                        {ok, 0} -> ok;
                        {error, invalid_state} -> ok
                    end
                end,
                lists:seq(1, 1000)
            )
        end)
     || _ <- lists:seq(1, 4)
    ],
    lists:foreach(
        fun({Pid, _}) ->
            receive
                {reader_ready, Pid} -> ok
            after 1000 -> ct:fail(reader_timeout)
            end
        end,
        Readers
    ),
    {ok, Conn} = quicer:connect(
        "localhost", Port, [{handle, Conn} | default_conn_opts(Config)], 5000
    ),
    lists:foreach(fun({_, Ref}) -> ensure_server_exit_normal(Ref) end, Readers),
    ?assertEqual({ok, 0}, quicer:get_stream_id(Stream)),
    ok = quicer:close_connection(Conn),
    wait_conn_closed(Stream, 1000),
    ?assertEqual({ok, 0}, quicer:get_stream_id(Stream)),
    Server ! done,
    ensure_server_exit_normal(ServerRef).

tc_owner_handoff_during_start(Config) ->
    Parent = self(),
    Port = select_port(),
    {Server, ServerRef} = spawn_monitor(fun() -> simple_conn_server(Parent, Config, Port) end),
    receive
        listener_ready -> ok
    after 1000 -> ct:fail(listener_timeout)
    end,
    {ok, Conn} = quicer_nif:open_connection(maps:from_list(Config)),
    {NextOwner, OwnerRef} = spawn_monitor(fun() -> handoff_owner_loop(Parent, Conn) end),
    {ok, Conn} = quicer:async_connect("localhost", Port, [
        {handle, Conn} | default_conn_opts(Config)
    ]),
    lists:foreach(
        fun(_) ->
            ok = quicer:controlling_process(Conn, NextOwner),
            NextOwner ! hand_back,
            receive
                handed_back -> ok
            after 1000 -> ct:fail(handoff_timeout)
            end,
            ?assertEqual({ok, Parent}, quicer:get_conn_owner(Conn))
        end,
        lists:seq(1, 100)
    ),
    NextOwner ! stop,
    ensure_server_exit_normal(OwnerRef),
    receive
        {quic, connected, Conn, _} -> ok
    after 5000 -> ct:fail(connect_timeout)
    end,
    {ok, Stream} = quicer:start_stream(Conn, [{active, false}]),
    Modes = [false, true, once, 1, 2],
    [ok, ok] = run_start_race([
        fun() ->
            lists:foreach(
                fun(_) ->
                    lists:foreach(fun(Mode) -> ok = quicer:setopt(Stream, active, Mode) end, Modes)
                end,
                lists:seq(1, 100)
            )
        end,
        fun() ->
            lists:foreach(
                fun(_) ->
                    {ok, Mode} = quicer:getopt(Stream, active),
                    %% Numeric active settings accumulate: 1 followed by 2 is 3.
                    ?assert(lists:member(Mode, [3 | Modes]))
                end,
                lists:seq(1, 1000)
            )
        end
    ]),
    ok = quicer:close_connection(Conn),
    wait_conn_closed(Stream, 1000),
    Server ! done,
    ensure_server_exit_normal(ServerRef).

handoff_owner_loop(Parent, Conn) ->
    receive
        hand_back ->
            ok = quicer:controlling_process(Conn, Parent),
            Parent ! handed_back,
            handoff_owner_loop(Parent, Conn);
        {quic, _, Conn, _} = Event ->
            Parent ! Event,
            handoff_owner_loop(Parent, Conn);
        stop ->
            ok
    after 10000 -> ct:fail(owner_timeout)
    end.

tc_listener_close_races(Config) ->
    Opts = default_listen_opts(Config),
    lists:foreach(
        fun(_) ->
            {ok, Listener} = quicer:listen(0, Opts),
            Results = run_start_race(
                lists:duplicate(
                    8,
                    fun() -> quicer_nif:close_listener(Listener) end
                )
            ),
            ?assertEqual([closed], [R || R <- Results, R =:= closed]),
            ?assertEqual(7, length([R || R <- Results, R =:= {error, closed}])),
            ?assertEqual({error, closed}, quicer:getopt(Listener, local_address)),
            {ok, Restarted} = quicer:listen(0, Opts),
            ok = quicer:stop_listener(Restarted),
            [Start, closed] = run_start_race([
                fun() -> quicer:start_listener(Restarted, 0, Opts) end,
                fun() -> quicer_nif:close_listener(Restarted) end
            ]),
            ?assert(lists:member(Start, [ok, {error, closed}])),
            ?assertEqual({error, closed}, quicer:start_listener(Restarted, 0, Opts))
        end,
        lists:seq(1, 20)
    ),
    Reg = proplists:get_value(quic_registration, Config, global),
    ?assertEqual([], quicer:get_listeners(Reg)).

tc_global_registration_lifecycle(_Config) ->
    Results = run_start_race(
        lists:duplicate(4, fun() ->
            lists:foreach(
                fun(_) ->
                    ok = quicer_nif:reg_open(),
                    Close = quicer_nif:reg_close(),
                    ?assert(Close =:= ok orelse is_integer(Close))
                end,
                lists:seq(1, 20)
            )
        end)
    ),
    ?assertEqual([ok, ok, ok, ok], Results),
    ok = quicer_nif:reg_open(),
    ?assertEqual([], quicer:get_connections()),
    ?assertEqual(0, quicer:count_reg_conns(global)).

tc_config_during_start(Config) ->
    Parent = self(),
    Port = select_port(),
    {Server, ServerRef} = spawn_monitor(fun() -> simple_conn_server(Parent, Config, Port) end),
    receive
        listener_ready -> ok
    after 1000 -> ct:fail(listener_timeout)
    end,
    {ok, Conn} = quicer_nif:open_connection(maps:from_list(Config)),
    {ok, Stream} = quicer:start_stream(Conn, [{active, false}]),
    lists:foreach(
        fun(Handle) ->
            ?assertEqual({error, not_found}, quicer:getopt(Handle, settings, quic_configuration)),
            ?assertEqual(
                {error, not_found}, quicer:setopt(Handle, settings, #{}, quic_configuration)
            )
        end,
        [Conn, Stream]
    ),
    ?assertEqual({error, invalid_state}, quicer:async_handshake(Conn)),
    Readers = [
        spawn_monitor(fun() ->
            Parent ! {reader_ready, self()},
            lists:foreach(
                fun(_) ->
                    case quicer:getopt(Handle, settings, quic_configuration) of
                        {error, not_found} -> ok;
                        {ok, _} -> ok
                    end,
                    ok = quicer:setopt(Conn, custom_verify, false),
                    ?assertEqual({ok, false}, quicer:getopt(Conn, custom_verify))
                end,
                lists:seq(1, 1000)
            )
        end)
     || Handle <- [Conn, Stream]
    ],
    lists:foreach(
        fun({Pid, _}) ->
            receive
                {reader_ready, Pid} -> ok
            after 1000 -> ct:fail(reader_timeout)
            end
        end,
        Readers
    ),
    KeyLog = filename:join(?config(priv_dir, Config), "s10-keys.log"),
    {ok, Conn} = quicer:connect(
        "localhost",
        Port,
        [{handle, Conn}, {sslkeylogfile, KeyLog} | default_conn_opts(Config)],
        5000
    ),
    lists:foreach(fun({_, Ref}) -> ensure_server_exit_normal(Ref) end, Readers),
    {ok, Settings} = quicer:getopt(Conn, settings, quic_configuration),
    ?assertEqual({ok, Settings}, quicer:getopt(Stream, settings, quic_configuration)),
    ok = quicer:close_connection(Conn),
    Server ! done,
    ensure_server_exit_normal(ServerRef),
    wait_conn_closed(Stream, 1000),
    {ok, KeyLogContents} = file:read_file(KeyLog),
    ?assertMatch({_, _}, binary:match(KeyLogContents, <<"CLIENT_TRAFFIC_SECRET_0">>)).

tc_peercert_during_handshake(Config) ->
    Parent = self(),
    Port = select_port(),
    {Server, ServerRef} = spawn_monitor(fun() -> simple_conn_server(Parent, Config, Port) end),
    receive
        listener_ready -> ok
    after 1000 -> ct:fail(listener_timeout)
    end,
    {ok, Conn} = quicer_nif:open_connection(maps:from_list(Config)),
    Readers = [
        spawn_monitor(fun() ->
            ?assertEqual({error, no_peercert}, quicer:peercert(Conn)),
            Parent ! {reader_ready, self()},
            cert_read_loop(Conn, false)
        end)
     || _ <- lists:seq(1, 4)
    ],
    lists:foreach(
        fun({Pid, _}) ->
            receive
                {reader_ready, Pid} -> ok
            after 1000 -> ct:fail(reader_timeout)
            end
        end,
        Readers
    ),
    {ok, Conn, {Cert, _}} = quicer:connect(
        "localhost",
        Port,
        [{handle, Conn}, {custom_verify, true} | default_conn_opts(Config)],
        5000
    ),
    ?assertEqual({ok, Cert}, quicer:peercert(Conn)),
    lists:foreach(fun({Pid, _}) -> Pid ! {expect_cert, Cert} end, Readers),
    lists:foreach(
        fun({Pid, _}) ->
            receive
                {cert_seen, Pid} -> ok
            after 1000 -> ct:fail(cert_timeout)
            end
        end,
        Readers
    ),
    ok = quicer:complete_cert_validation(Conn, true, ?QUIC_TLS_ALERT_CODE_SUCCESS),
    %% Wait for the server handshake too, not just the local verification call.
    Server ! peercert,
    receive
        {Server, peercert, _} -> ok
    after 5000 -> ct:fail(server_handshake_timeout)
    end,
    ok = quicer:close_connection(Conn),
    %% Part 1 still uses reference-only admission. Let polling readers
    %% quiesce so their overlapping references cannot delay native close.
    lists:foreach(fun({Pid, _}) -> Pid ! stop end, Readers),
    lists:foreach(fun({_, Ref}) -> ensure_server_exit_normal(Ref) end, Readers),
    wait_conn_closed(Conn, 1000),
    Server ! done,
    ensure_server_exit_normal(ServerRef).

cert_read_loop(Conn, Seen) ->
    receive
        stop ->
            ?assert(Seen);
        {expect_cert, Cert} ->
            ?assertEqual({ok, Cert}, quicer:peercert(Conn)),
            {ok, Owner} = quicer:get_conn_owner(Conn),
            Owner ! {cert_seen, self()},
            cert_read_loop(Conn, true)
    after 0 ->
        case quicer:peercert(Conn) of
            {error, closed} -> ?assert(Seen);
            {error, no_peercert} -> cert_read_loop(Conn, Seen);
            {ok, Der} when is_binary(Der) -> cert_read_loop(Conn, Seen)
        end
    end.

tc_peercert_stream_owner_exit(Config) ->
    Port = select_port(),
    Parent = self(),
    {Server, ServerRef} = spawn_monitor(fun() -> simple_conn_server(Parent, Config, Port) end),
    receive
        listener_ready -> ok
    after 1000 ->
        ct:fail(listener_timeout)
    end,
    {Owner, OwnerRef} = spawn_monitor(fun() ->
        {ok, Conn} = quicer:connect("localhost", Port, default_conn_opts(Config), 5000),
        {ok, Stream} = quicer:start_stream(Conn, [{active, false}]),
        Parent ! {stream, self(), Stream},
        receive
            stop -> ok
        after 10000 ->
            ct:fail(owner_timeout)
        end
    end),
    Stream =
        receive
            {stream, Owner, S} -> S
        after 6000 ->
            ct:fail(stream_timeout)
        end,
    %% Only the owner process retains the Erlang connection term. Readers
    %% retain the stream while owner exit tears down the native connection.
    Readers = [
        spawn_monitor(fun() ->
            ?assertEqual({error, no_peercert}, quicer:peercert(Stream)),
            Parent ! {reader_ready, self()},
            peercert_until_closed(Stream, 1000)
        end)
     || _ <- lists:seq(1, 4)
    ],
    lists:foreach(
        fun({Pid, _}) ->
            receive
                {reader_ready, Pid} -> ok
            after 1000 ->
                ct:fail(reader_timeout)
            end
        end,
        Readers
    ),
    Owner ! stop,
    ensure_server_exit_normal(OwnerRef),
    lists:foreach(fun({_, Ref}) -> ensure_server_exit_normal(Ref) end, Readers),
    ?assertEqual({error, closed}, quicer:peercert(Stream)),
    Server ! done,
    ensure_server_exit_normal(ServerRef).

peercert_until_closed(_Stream, 0) ->
    ct:fail(stream_not_closed);
peercert_until_closed(Stream, Attempts) ->
    case quicer:peercert(Stream) of
        {error, closed} ->
            ok;
        Result ->
            ?assertEqual({error, no_peercert}, Result),
            timer:sleep(1),
            peercert_until_closed(Stream, Attempts - 1)
    end.

run_tc_conn_basic(Config) ->
    Port = select_port(),
    Owner = self(),
    {SPid, Ref} = spawn_monitor(
        fun() ->
            simple_conn_server(Owner, Config, Port)
        end
    ),
    receive
        listener_ready ->
            {ok, Conn} = quicer:connect("localhost", Port, default_conn_opts(Config), 5000),
            {ok, {_, _}} = quicer:sockname(Conn),
            ct:pal("closing connection : ~p", [Conn]),
            ok = quicer:close_connection(Conn),
            SPid ! done,
            ensure_server_exit_normal(Ref)
    after 1000 ->
        ct:fail("timeout")
    end.

tc_conn_basic_slow_start(Config) ->
    Port = select_port(),
    Owner = self(),
    {SPid, Ref} = spawn_monitor(
        fun() ->
            simple_slow_conn_server(Owner, Config, Port)
        end
    ),
    receive
        listener_ready ->
            {ok, Conn} = quicer:connect("localhost", Port, default_conn_opts(Config), 5000),
            {ok, {_, _}} = quicer:sockname(Conn),
            ok = quicer:close_connection(Conn),
            SPid ! done,
            ensure_server_exit_normal(Ref)
    after 1000 ->
        ct:fail("timeout")
    end.

tc_conn_basic_verify_peer(Config) ->
    {ok, Conn} = quicer:connect(
        "google.com",
        443,
        [
            {verify, verify_peer},
            % {sslkeylogfile, "/tmp/SSLKEYLOGFILE"},
            {peer_unidi_stream_count, 3},
            {alpn, ["h3"]}
            | Config
        ],
        5000
    ),
    {ok, {_, _}} = quicer:sockname(Conn),
    {ok, Info} = quicer:getopt(Conn, handshake_info, quic_tls),
    ct:pal("Handshake Info with Google: ~p", [Info]),
    ok = quicer:close_connection(Conn),
    ok.

tc_conn_basic_verify_peer_no_cacert(Config) ->
    %% Verify that the connection handshake should fail if
    %% `verif_peer` is set but CA is unknown
    Port = select_port(),
    Owner = self(),
    {SPid, Ref} = spawn_monitor(
        fun() ->
            simple_slow_conn_server(Owner, Config, Port)
        end
    ),
    receive
        listener_ready -> ok
    after 1000 ->
        ct:fail("timeout waiting for listener_ready")
    end,

    %% ErrorCode is different per platform
    {error, transport_down, #{
        error := _ErrorCode,
        status := ErrorStatus
    }} =
        quicer:connect(
            "localhost",
            Port,
            [
                {verify, verify_peer},
                {peer_unidi_stream_count, 3},
                {alpn, ["sample"]}
                | Config
            ],
            5000
        ),

    ?assert(ErrorStatus =:= cert_untrusted_root orelse ErrorStatus =:= bad_certificate),

    receive
        {quic, closed, _, _} ->
            ct:fail("closed should be flushed")
    after 500 ->
        ok
    end,

    SPid ! done,
    ensure_server_exit_normal(Ref),
    ok.

tc_sslkeylog_when_verify_fail(Config) ->
    ServerTargetFName = "SSLKEYLOGFILE",
    file:delete(ServerTargetFName),
    ok = tc_conn_basic_verify_peer_no_cacert([{sslkeylogfile, ServerTargetFName} | Config]),
    {ok, #file_info{type = regular}} = file:read_file_info(ServerTargetFName).

tc_conn_timeout(Config) ->
    Port = select_port(),
    Owner = self(),
    TOut = 10,
    {SPid, Ref} = spawn_monitor(
        fun() ->
            simple_slow_conn_server(Owner, Config, Port, TOut * 5)
        end
    ),
    receive
        listener_ready ->
            {error, transport_down, #{error := 1, status := connection_idle}} =
                quicer:connect("localhost", Port, default_conn_opts(Config), TOut),
            SPid ! done,
            ensure_server_exit_normal(Ref)
    after 1000 ->
        ct:fail("timeout")
    end.

tc_async_conn_timeout(Config) ->
    Port = select_port(),
    Owner = self(),
    %% The value set here might not be the one actual in use
    %% because loss detection takes many facts into account
    %% A minimal value will be selected rather than this one
    %% for more, look for QuicLossDetectionComputeProbeTimeout
    Tout = 1000,
    {SPid, Ref} = spawn_monitor(
        fun() ->
            simple_slow_conn_server(Owner, Config, Port, Tout * 2)
        end
    ),
    receive
        listener_ready ->
            {ok, H} = quicer:async_connect("localhost", Port, [
                {handshake_idle_timeout_ms, Tout}
                | default_conn_opts(Config)
            ]),
            receive
                {quic, transport_shutdown, H, Reason} ->
                    %% silent local close
                    ?assertEqual(
                        #{
                            error => 1,
                            status => connection_idle
                        },
                        Reason
                    )
            after Tout * 10 ->
                ct:fail("conn didn't timeout")
            end,
            SPid ! done,
            ensure_server_exit_normal(Ref)
    after 1000 ->
        ct:fail("timeout")
    end.

tc_conn_double_close(Config) ->
    Port = select_port(),
    Owner = self(),
    {SPid, Ref} = spawn_monitor(
        fun() ->
            simple_conn_server(Owner, Config, Port)
        end
    ),
    receive
        listener_ready ->
            {ok, Conn} = quicer:connect("localhost", Port, default_conn_opts(Config), 5000),
            {ok, {_, _}} = quicer:sockname(Conn),
            ok = quicer:close_connection(Conn),
            SPid ! done,
            quicer:async_close_connection(Conn),
            %% Wait for it crash if it will
            timer:sleep(1000),
            ensure_server_exit_normal(Ref)
    after 1000 ->
        ct:fail("timeout")
    end.

tc_conn_other_port(Config) ->
    Port = select_port(),
    Owner = self(),
    {SPid, Ref} = spawn_monitor(fun() -> simple_conn_server(Owner, Config, Port) end),
    receive
        listener_ready ->
            {ok, Conn} = quicer:connect("localhost", Port, default_conn_opts(Config), 5000),
            ok = quicer:close_connection(Conn),
            SPid ! done,
            ok = ensure_server_exit_normal(Ref)
    after 1000 ->
        ct:fail("timeout")
    end.

tc_conn_with_localaddr(Config) ->
    Port = select_port(),
    Owner = self(),
    {SPid, Ref} = spawn_monitor(fun() -> simple_conn_server(Owner, Config, Port) end),

    {ok, CPort0} = gen_udp:open(0, [{ip, {127, 0, 0, 1}}]),
    {ok, {{127, 0, 0, 1}, PortX}} = inet:sockname(CPort0),
    ok = gen_udp:close(CPort0),
    receive
        listener_ready ->
            {ok, Conn} = quicer:connect(
                "127.0.0.1",
                Port,
                [
                    {local_address, "127.0.0.1:" ++ integer_to_list(PortX)}
                    | default_conn_opts(Config)
                ],
                5000
            ),
            ?assertEqual({ok, {{127, 0, 0, 1}, PortX}}, quicer:sockname(Conn)),
            ok = quicer:close_connection(Conn),
            SPid ! done,
            ok = ensure_server_exit_normal(Ref)
    after 1000 ->
        ct:fail("timeout")
    end.

tc_conn_custom_ca(Config) ->
    {Pid, Ref} = spawn_monitor(fun() -> run_tc_conn_custom_ca(Config) end),
    receive
        {'DOWN', Ref, process, Pid, normal} ->
            ok;
        {'DOWN', Ref, process, Pid, Error} ->
            ct:fail({run_error, Error})
    end.

run_tc_conn_custom_ca(Config) ->
    Port = select_port(),
    Owner = self(),
    {SPid, Ref} = spawn_monitor(
        fun() ->
            simple_conn_server(Owner, Config, Port)
        end
    ),
    receive
        listener_ready ->
            {ok, Conn} = quicer:connect(
                "localhost", Port, default_conn_opts_verify(Config, "ca"), 5000
            ),
            {ok, {_, _}} = quicer:sockname(Conn),
            ct:pal("closing connection : ~p", [Conn]),
            ok = quicer:close_connection(Conn),
            SPid ! done,
            ensure_server_exit_normal(Ref)
    after 1000 ->
        ct:fail("timeout")
    end.

tc_conn_custom_ca_other(Config) ->
    {Pid, Ref} = spawn_monitor(fun() -> run_tc_conn_custom_ca_other(Config) end),
    receive
        {'DOWN', Ref, process, Pid, normal} ->
            ok;
        {'DOWN', Ref, process, Pid, Error} ->
            ct:fail({run_error, Error})
    end.

run_tc_conn_custom_ca_other(Config) ->
    Port = select_port(),
    Owner = self(),
    {SPid, Ref} = spawn_monitor(
        fun() ->
            simple_conn_server_close(Owner, Config, Port)
        end
    ),
    receive
        listener_ready -> ok
    after 1000 ->
        ct:fail("timeout")
    end,

    Res = quicer:connect(
        "localhost",
        Port,
        default_conn_opts_verify(Config, "other-ca"),
        5000
    ),

    ?assertMatch(
        {error, transport_down, #{
            error := _ErrorCode,
            status := Status
        }} when
            Status =:= unknown_certificate;
            Status =:= handshake_failure;
            Status =:= bad_certificate;
            Status =:= cert_untrusted_root,
        Res
    ),
    SPid ! done,
    ensure_server_exit_normal(Ref).

tc_conn_client_cert(Config) ->
    {Pid, Ref} = spawn_monitor(fun() -> run_tc_conn_client_cert(Config) end),
    receive
        {'DOWN', Ref, process, Pid, normal} ->
            ok;
        {'DOWN', Ref, process, Pid, Error} ->
            ct:fail({run_error, Error})
    end.

run_tc_conn_client_cert(Config) ->
    Port = select_port(),
    Owner = self(),
    {SPid, Ref} = spawn_monitor(
        fun() ->
            simple_conn_server_client_cert(Owner, Config, Port)
        end
    ),
    receive
        listener_ready ->
            {ok, Conn} = quicer:connect(
                "localhost",
                Port,
                default_conn_opts_client_cert(Config, "ca"),
                5000
            ),
            {ok, {_, _}} = quicer:sockname(Conn),
            ct:pal("closing connection : ~p", [Conn]),
            ok = quicer:close_connection(Conn),
            SPid ! done,
            ensure_server_exit_normal(Ref)
    after 1000 ->
        ct:fail("timeout")
    end.

tc_conn_client_bad_cert(Config) ->
    {Pid, Ref} = spawn_monitor(fun() -> run_tc_conn_client_bad_cert(Config) end),
    receive
        {'DOWN', Ref, process, Pid, normal} ->
            ok;
        {'DOWN', Ref, process, Pid, Error} ->
            ct:fail({run_error, Error})
    end.

tc_datagram_disallowed(Config) ->
    Port = select_port(),
    ServerConnCallback = example_server_connection,
    ServerStreamCallback = example_server_stream,
    ListenerOpts = [{conn_acceptors, 4} | default_listen_opts(Config)],
    ConnectionOpts = [
        {conn_callback, ServerConnCallback},
        {stream_acceptors, 2}
        | default_conn_opts()
    ],
    StreamOpts = [
        {stream_callback, ServerStreamCallback},
        {disable_fpbuffer, true}
        | default_stream_opts()
    ],
    %% GIVEN: A listener with datagram_receive_enabled = false
    Options = {ListenerOpts, ConnectionOpts, StreamOpts},

    {ok, _} = quicer:spawn_listener(mqtt, Port, Options),
    %% WHEN: Client send dgram data
    {ok, Conn} = quicer:connect("localhost", Port, default_conn_opts(), 5000),
    %% THEN: It get an error
    ?assertEqual({error, dgram_send_error, invalid_state}, quicer:send_dgram(Conn, <<"dg_ping">>)),
    quicer:shutdown_connection(Conn),
    ok = quicer:terminate_listener(mqtt),
    ok.

tc_datagram_peer_allowed(Config) ->
    Port = select_port(),
    ServerConnCallback = example_server_connection,
    ServerStreamCallback = example_server_stream,
    %% GIVEN: A listener with datagram_receive_enabled = 1 (true)
    ListenerOpts = [
        {conn_acceptors, 4}, {datagram_receive_enabled, 1} | default_listen_opts(Config)
    ],
    ConnectionOpts = [
        {conn_callback, ServerConnCallback},
        {stream_acceptors, 2}
        | default_conn_opts()
    ],
    StreamOpts = [
        {stream_callback, ServerStreamCallback},
        {disable_fpbuffer, true}
        | default_stream_opts()
    ],
    Options = {ListenerOpts, ConnectionOpts, StreamOpts},

    {ok, _} = quicer:spawn_listener(mqtt, Port, Options),
    %% WHEN: A client send_dgram
    {ok, Conn} = quicer:connect("localhost", Port, default_conn_opts(), 5000),
    %% THEN: It should success
    ?assertEqual({ok, 7}, quicer:send_dgram(Conn, <<"dg_ping">>)),

    receive
        %% THEN: the client should not recv dgram from peer as the receiving is disabled
        {quic, Data, _Conn, _Flag} when is_binary(Data) ->
            ct:fail("client side dgram recv timeout")
    after 500 ->
        ok
    end,
    quicer:shutdown_connection(Conn),
    ok = quicer:terminate_listener(mqtt),
    ok.

tc_datagram_local_peer_allowed(Config) ->
    Port = select_port(),
    ServerConnCallback = example_server_connection,
    ServerStreamCallback = example_server_stream,
    %% GIVEN: A listener with datagram_receive_enabled = 1 (true)
    ListenerOpts = [
        {conn_acceptors, 4}, {datagram_receive_enabled, 1} | default_listen_opts(Config)
    ],
    ConnectionOpts = [
        {conn_callback, ServerConnCallback},
        {stream_acceptors, 2}
        | default_conn_opts()
    ],
    StreamOpts = [
        {stream_callback, ServerStreamCallback},
        {disable_fpbuffer, true}
        | default_stream_opts()
    ],
    Options = {ListenerOpts, ConnectionOpts, StreamOpts},

    {ok, _} = quicer:spawn_listener(mqtt, Port, Options),
    %% WHEN: Client connect with datagram_receive_enabled = 1 (true)
    {ok, Conn} = quicer:connect(
        "localhost", Port, [{datagram_receive_enabled, 1} | default_conn_opts()], 5000
    ),
    ?assertEqual({ok, 7}, quicer:send_dgram(Conn, <<"dg_ping">>)),
    receive
        %% THEN: the client is able to receive the dgram from server
        {quic, <<"dg_ping">>, Conn, Flag} ->
            ?assertEqual(0, Flag)
    after 1000 ->
        ct:fail("client side dgram recv timeout")
    end,
    quicer:shutdown_connection(Conn),
    ok.

run_tc_conn_client_bad_cert(Config) ->
    Port = select_port(),
    Owner = self(),
    {_SPid, Ref} = spawn_monitor(
        fun() ->
            simple_conn_server_client_bad_cert(Owner, Config, Port)
        end
    ),
    receive
        listener_ready ->
            {ok, Conn} = quicer:connect(
                "localhost",
                Port,
                default_conn_opts_bad_client_cert(Config, "ca"),
                5000
            ),
            case quicer:start_stream(Conn, []) of
                {error, stm_open_error, aborted} ->
                    %% Depending on the timing, connection open could fail already.
                    ok;
                {error, stm_start_error, aborted} ->
                    %% Depending on the timing, connection open could fail already.
                    ok;
                {ok, Stm} ->
                    case quicer:send(Stm, <<"ping">>) of
                        {ok, 4} -> ok;
                        {error, cancelled} -> ok;
                        {error, stm_send_error, aborted} -> ok;
                        {error, closed} -> ok
                    end,
                    receive
                        {quic, transport_shutdown, _Ref, #{
                            error := _ErrorCode, status := Status
                        }} when
                            Status =:= unknown_certificate;
                            Status =:= handshake_failure;
                            Status =:= bad_certificate;
                            Status =:= cert_untrusted_root
                        ->
                            %% Keep the server's DOWN message for the exit check.
                            ok
                    after 2000 ->
                        Other = flush([]),
                        ct:fail("Unexpected Msg ~p", [Other])
                    end;
                Error ->
                    ct:fail({start_stream_error, Error})
            end,
            ensure_server_exit_normal(Ref)
    after 1000 ->
        ct:fail("timeout")
    end.

%% @doc check old owner is demonitored.
tc_conn_controlling_process_demon(Config) ->
    Port = select_port(),
    Owner = self(),
    {SPid, Ref} = spawn_monitor(fun() -> echo_server(Owner, Config, Port) end),
    receive
        listener_ready ->
            Parent = self(),
            {OldOwner, MonRef} = spawn_monitor(
                fun() ->
                    {ok, Conn} = quicer:connect("localhost", Port, default_conn_opts(Config), 5000),
                    Res = quicer:controlling_process(Conn, Parent),
                    exit({Res, Conn})
                end
            ),
            Conn =
                receive
                    {'DOWN', MonRef, process, OldOwner, {Res, TheConn}} ->
                        ct:pal("Old Owner is down, mon res: ~p", [Res]),
                        TheConn
                end,
            %% Try set owner back to dead previous owner, should fail
            ?assertEqual({error, owner_dead}, quicer:controlling_process(Conn, OldOwner)),
            %% rollback to this owner.

            {ok, Stm} = quicer:start_stream(Conn, [{active, false}]),
            {ok, 11} = quicer:send(Stm, <<"ping_active">>),
            {ok, _} = quicer:recv(Stm, 11),
            SPid ! done,

            {NewOwner2, MonRef2} = spawn_monitor(fun() ->
                receive
                    stop -> ok
                end
            end),
            ok = quicer:controlling_process(Conn, NewOwner2),
            NewOwner2 ! stop,
            receive
                {'DOWN', MonRef2, process, NewOwner2, normal} -> ok
            end,
            ?assertNotMatch({ok, _}, quicer:send(Stm, <<"ping_active">>)),
            quicer:async_shutdown_connection(Conn, ?QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, 0),
            SPid ! done,
            ensure_server_exit_normal(Ref)
    after 6000 ->
        ct:fail("timeout")
    end.

tc_conn_controlling_process(Config) ->
    Port = select_port(),
    Owner = self(),
    {SPid, Ref} = spawn_monitor(fun() -> echo_server(Owner, Config, Port) end),
    receive
        listener_ready ->
            {ok, Conn} = quicer:connect("localhost", Port, default_conn_opts(Config), 5000),
            {ok, Stm} = quicer:start_stream(Conn, [{active, false}]),
            ok = quicer:controlling_process(Conn, self()),
            {ok, 11} = quicer:send(Stm, <<"ping_active">>),
            {ok, _} = quicer:recv(Stm, 11),
            {NewOwner, MonRef} = spawn_monitor(
                fun() ->
                    receive
                        {quic, closed, Conn, _Flags} ->
                            ok
                    end
                end
            ),
            ok = quicer:controlling_process(Conn, NewOwner),
            %% Trigger *async* connection shutdown since I am not the conn owner
            quicer:async_shutdown_connection(Conn, ?QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, 0),
            receive
                {'DOWN', MonRef, process, NewOwner, normal} ->
                    SPid ! done
            end,
            ensure_server_exit_normal(Ref)
    after 6000 ->
        ct:fail("timeout")
    end.

tc_conn_shutdown_error_code(Config) ->
    Port = select_port(),
    Owner = self(),
    ErrorCode = (1 bsl 62) - 1,
    {SPid, Ref} = spawn_monitor(
        fun() ->
            {ok, L} = quicer:listen(Port, default_listen_opts(Config)),
            Owner ! listener_ready,
            {ok, Conn} = quicer:accept(L, [], 5000),
            {ok, Conn} = quicer:handshake(Conn),
            ok = quicer:async_shutdown_connection(
                Conn, ?QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, ErrorCode
            ),
            receive
                done -> ok
            end,
            receive
                {quic, closed, Conn, _Flags} ->
                    ok
            after 1000 ->
                ok
            end,
            quicer:close_listener(L)
        end
    ),
    receive
        listener_ready ->
            {ok, Conn} = quicer:connect("localhost", Port, default_conn_opts(Config), 5000),
            receive
                {quic, shutdown, Conn, ErrorCode} ->
                    ok;
                {quic, shutdown, Conn, Other} ->
                    ct:fail("Unexpected ErrorCode ~p", [Other])
            after 5000 ->
                ct:fail("Timeout waiting for shutdown")
            end,
            SPid ! done,
            ensure_server_exit_normal(Ref)
    after 1000 ->
        ct:fail("timeout")
    end.

tc_conn_opt_ideal_processor(Config) ->
    Port = select_port(),
    Owner = self(),
    {SPid, _Ref} = spawn_monitor(fun() -> echo_server(Owner, Config, Port) end),
    receive
        listener_ready ->
            {ok, Conn} = quicer:connect("127.0.0.1", Port, default_conn_opts(Config), 5000),
            {ok, Stm} = quicer:start_stream(Conn, []),
            {ok, 4} = quicer:send(Stm, <<"ping">>),
            {ok, Processor} = quicer:getopt(Conn, ideal_processor),
            ?assert(is_integer(Processor)),
            ok = quicer:close_connection(Conn),
            SPid ! done
    after 5000 ->
        ct:fail("listener_timeout")
    end.

tc_conn_opt_share_udp_binding(Config) ->
    Port = select_port(),
    Owner = self(),
    {SPid, _Ref} = spawn_monitor(fun() -> echo_server(Owner, Config, Port) end),
    receive
        listener_ready ->
            {ok, Conn} = quicer:connect("127.0.0.1", Port, default_conn_opts(Config), 5000),
            {ok, Stm} = quicer:start_stream(Conn, []),
            {ok, 4} = quicer:send(Stm, <<"ping">>),
            {ok, IsShared} = quicer:getopt(Conn, share_udp_binding),
            ?assert(is_boolean(IsShared)),
            {error, invalid_state} = quicer:setopt(
                Conn, share_udp_binding, not IsShared
            ),
            {ok, IsShared} = quicer:getopt(Conn, share_udp_binding),
            ok = quicer:close_connection(Conn),
            SPid ! done
    after 5000 ->
        ct:fail("listener_timeout")
    end.

tc_conn_opt_local_bidi_stream_count(Config) ->
    Port = select_port(),
    Owner = self(),
    {SPid, _Ref} = spawn_monitor(fun() -> echo_server(Owner, Config, Port) end),
    receive
        listener_ready ->
            {ok, Conn} = quicer:connect("127.0.0.1", Port, default_conn_opts(Config), 5000),
            {ok, Stm} = quicer:start_stream(Conn, []),
            {ok, 4} = quicer:send(Stm, <<"ping">>),
            {ok, Cnt} = quicer:getopt(Conn, local_bidi_stream_count),
            ?assert(is_integer(Cnt)),
            {error, invalid_parameter} = quicer:setopt(
                Conn, local_bidi_stream_count, Cnt + 2
            ),
            ok = quicer:close_connection(Conn),
            SPid ! done
    after 5000 ->
        ct:fail("listener_timeout")
    end.

tc_conn_opt_local_uni_stream_count(Config) ->
    Port = select_port(),
    Owner = self(),
    {SPid, _Ref} = spawn_monitor(fun() -> echo_server(Owner, Config, Port) end),
    receive
        listener_ready ->
            {ok, Conn} = quicer:connect("127.0.0.1", Port, default_conn_opts(Config), 5000),
            {ok, Stm} = quicer:start_stream(Conn, []),
            {ok, 4} = quicer:send(Stm, <<"ping">>),
            {ok, Cnt} = quicer:getopt(Conn, local_unidi_stream_count),
            ?assert(is_integer(Cnt)),
            {error, invalid_parameter} = quicer:setopt(
                Conn, local_unidi_stream_count, Cnt + 2
            ),
            ok = quicer:close_connection(Conn),
            SPid ! done
    after 5000 ->
        ct:fail("listener_timeout")
    end.

tc_conn_list(Config) ->
    Port = select_port(),
    Owner = self(),
    {SPid, _Ref} = spawn_monitor(fun() -> echo_server(Owner, Config, Port) end),
    Reg = proplists:get_value(quic_registration, Config, undefined),
    receive
        listener_ready ->
            case Reg of
                undefined ->
                    ?assertEqual(0, length(quicer:get_connections()));
                Reg ->
                    ?assertEqual(0, length(quicer:get_connections(Reg)))
            end
    after 5000 ->
        ct:fail("listener_timeout")
    end,
    {ok, Conn} = quicer:connect("127.0.0.1", Port, default_conn_opts(Config), 5000),
    {ok, Stm} = quicer:start_stream(Conn, []),
    {ok, 4} = quicer:send(Stm, <<"ping">>),
    {ok, Cnt} = quicer:getopt(Conn, local_unidi_stream_count),
    ?assert(is_integer(Cnt)),
    Conns =
        case Reg of
            undefined ->
                quicer:get_connections();
            Reg ->
                quicer:get_connections(Reg)
        end,
    ?assertEqual(2, length(Conns)),

    {ok, ClientName} = quicer:sockname(Conn),
    ?assertMatch(
        [{ok, ClientName}, {ok, {_, Port}}],
        lists:map(fun quicer:peername/1, Conns)
    ),
    SPid ! done.

tc_get_conn_owner_client(_Config) ->
    {ok, Conn} = quicer:open_connection(),
    {ok, Pid} = quicer:get_conn_owner(Conn),
    quicer:close_connection(Conn),
    ?assertEqual(self(), Pid).

tc_get_conn_owner_server(Config) ->
    Port = select_port(),
    {ok, L} = quicer:listen(Port, default_listen_opts(Config)),
    {ok, L} = quicer:async_accept(L, #{}),
    {ClientPid, CMref} = erlang:spawn_monitor(fun() ->
        {ok, Conn} = quicer:connect("127.0.0.1", Port, default_conn_opts(), 1000),
        {ok, _Stm} = quicer:async_csend(Conn, <<"hello">>, [{active, true}], ?QUIC_SEND_FLAG_START),
        receive
            done ->
                quicer:connection_close(Conn),
                ok
        end
    end),
    receive
        {quic, new_conn, SConn, _} ->
            {error, badarg} = quicer:get_conn_owner(undefined),
            {ok, Pid} = quicer:get_conn_owner(SConn),
            ?assertEqual(self(), Pid),
            quicer:close_connection(SConn),
            quicer:close_listener(L),
            ClientPid ! done;
        {'DOWN', CMref, process, ClientPid, Reason} ->
            ct:fail({client_fail, Reason})
    end.

tc_shutdown_conn_before_handshake(Config) ->
    Port = select_port(),
    {ok, L} = quicer:listen(Port, default_listen_opts(Config)),
    {ok, L} = quicer:async_accept(L, #{}),
    CPid = spawn(fun() ->
        _ = quicer:connect("localhost", Port, default_conn_opts(), 1000),
        receive
            done -> ok
        end
    end),
    receive
        {quic, new_conn, Conn, _} ->
            Res = quicer:shutdown_connection(Conn),
            CPid ! done,
            ?assertEqual(ok, Res)
    after 1000 ->
        ct:fail("conn from client timeout")
    end,
    quicer:close_listener(L).

tc_conn_count_default(_Config) ->
    ?assertEqual(0, quicer:count_reg_conns(global)).

tc_conn_count_for_registered_listeners(Config) ->
    Port = select_port(),
    %% GIVEN: registrations are created for server listener and clients
    {ok, RegL} = quicer:new_registration(
        "listener", quic_execution_profile_max_throughput
    ),
    {ok, RegC} = quicer:new_registration(
        "clients", quic_execution_profile_max_throughput
    ),
    %% WHEN: there is no connections from clients.
    {ok, L} = quicer:listen(Port, default_listen_opts(Config ++ [{quic_registration, RegL}])),
    {ok, {_, _Port}} = quicer:sockname(L),
    %% THEN: The Listener registration has 0 connection
    ?assertEqual(0, quicer:count_reg_conns(RegL)),
    %% WHEN: N clients are connected
    NClients = 10,
    CPids = lists:map(
        fun(_) ->
            {ok, L} = quicer:async_accept(L, #{}),
            spawn(fun() ->
                {ok, CConn} = quicer:connect(
                    "localhost",
                    Port,
                    [{quic_registration, RegC} | default_conn_opts()],
                    1000
                ),
                receive
                    done ->
                        quicer:close_connection(CConn)
                end
            end)
        end,
        lists:seq(1, NClients)
    ),
    lists:foreach(
        fun(_) ->
            receive
                {quic, new_conn, Conn, _} ->
                    quicer:handshake(Conn)
            after 1000 ->
                ct:fail("conn from client timeout")
            end
        end,
        lists:seq(1, NClients)
    ),
    %% THEN: The Listener registration has N connections
    ?assertEqual(NClients, quicer:count_reg_conns(RegL)),
    %% THEN: The Client registration has N connections
    ?assertEqual(NClients, quicer:count_reg_conns(RegC)),
    %% THEN: The default global registration has 0 connections
    ?assertEqual(0, quicer:count_reg_conns(global)),

    lists:foreach(fun(Pid) -> Pid ! done end, CPids),
    ok = quicer:close_listener(L),
    ok = quicer:close_registration(RegL),
    ok = quicer:close_registration(RegC),
    ok.

tc_conn_custom_verify(Config) ->
    Port = select_port(),
    Owner = self(),
    %% GIVEN: A Server will accept the client's cert.
    {SPid, Ref} = spawn_monitor(
        fun() ->
            simple_conn_server_custom_verify(Owner, Config, Port)
        end
    ),
    receive
        listener_ready ->
            ConnOpts = default_conn_opts_client_cert(Config, "ca"),
            CaCertBin = quicer_test_lib:read_ca_cert_bin(proplists:get_value(cacertfile, ConnOpts)),
            %% WHEN: client connect with custom_verify
            {ok, Conn, {Cert, CertChainBin}} = quicer:connect(
                "localhost",
                Port,
                [{custom_verify, true} | ConnOpts],
                5000
            ),
            %% THEN: CaCert and PeerCert in the cert chain
            ?assert(lists:member(Cert, CertChainBin)),
            ?assert(lists:member(CaCertBin, CertChainBin)),

            %% WHEN: Performs a path validation
            ResPath = test_custom_verify(CaCertBin, {Cert, CertChainBin}),

            %% THEN: Path validation success
            ?assertMatch({ok, _}, ResPath),

            %% THEN: client could accept the cert.
            ok = quicer:complete_cert_validation(Conn, true, ?QUIC_TLS_ALERT_CODE_SUCCESS),
            {ok, {_, _}} = quicer:sockname(Conn),
            ct:pal("closing connection : ~p", [Conn]),
            %% THEN: connection could be closed
            ok = quicer:close_connection(Conn),
            SPid ! done,
            ensure_server_exit_normal(Ref)
    after 1000 ->
        ct:fail("timeout")
    end.

tc_conn_custom_verify_skip_complete_call(Config) ->
    Port = select_port(),
    Owner = self(),
    %% GIVEN: A Server will accept the client's cert.
    {SPid, Ref} = spawn_monitor(
        fun() ->
            simple_conn_server_custom_verify(Owner, Config, Port)
        end
    ),
    receive
        listener_ready ->
            ConnOpts = default_conn_opts_client_cert(Config, "ca"),
            CaCertBin = quicer_test_lib:read_ca_cert_bin(proplists:get_value(cacertfile, ConnOpts)),
            %% WHEN: client connect with custom_verify
            {ok, Conn, {Cert, CertChainBin}} = quicer:connect(
                "localhost",
                Port,
                [{custom_verify, true} | ConnOpts],
                5000
            ),
            %% THEN: CaCert and PeerCert in the cert chain
            ?assert(lists:member(Cert, CertChainBin)),
            ?assert(lists:member(CaCertBin, CertChainBin)),

            %% WHEN: Performs a path validation
            ResPath = test_custom_verify(CaCertBin, {Cert, CertChainBin}),

            %% THEN: Path validation success
            ?assertMatch({ok, _}, ResPath),

            %% WHEN: We SKIP complete_cert_validation call
            %%ok = quicer:complete_cert_validation(Conn, true, ?QUIC_TLS_ALERT_CODE_SUCCESS),
            {ok, {_, _}} = quicer:sockname(Conn),
            ct:pal("closing connection : ~p", [Conn]),
            %% WHEN: connection is closed
            ok = quicer:close_connection(Conn, ?QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, 777, 10_000),
            %% THEN: Conn is really closed
            ?assertMatch({error, _}, wait_for_closed_sockname(Conn, 100)),
            SPid ! done,
            ensure_server_exit_normal(Ref)
    after 1000 ->
        ct:fail("timeout")
    end.

tc_conn_custom_verify_fail(Config) ->
    Port = select_port(),
    Owner = self(),
    %% GIVEN: A Server won't accept the client's cert.
    {SPid, Ref} = spawn_monitor(
        fun() ->
            simple_conn_server_custom_verify_fail(Owner, Config, Port)
        end
    ),
    receive
        listener_ready ->
            %% WHEN: client connect with custom_verify
            {ok, Conn, {Cert, _}} = quicer:connect(
                "localhost", Port, [{custom_verify, true} | default_conn_opts(Config)], 5000
            ),
            %% THEN: client recvs a cert.
            _ = public_key:pkix_decode_cert(Cert, otp),
            %% THEN: client could reject the cert.
            ok = quicer:complete_cert_validation(Conn, false, ?QUIC_TLS_ALERT_CODE_BAD_CERTIFICATE),
            %% THEN: connection will be closed
            receive
                {quic, transport_shutdown, Conn, _Reason} ->
                    ok
            after 1000 ->
                ct:fail("client: transport_shutdown timeout")
            end,
            SPid ! done,
            ensure_server_exit_normal(Ref)
    after 1000 ->
        ct:fail("timeout")
    end.

tc_conn_custom_verify_bad_client_cert(Config) ->
    Port = select_port(),
    Owner = self(),
    {SPid, Ref} = spawn_monitor(
        fun() ->
            simple_conn_server_custom_verify(Owner, Config, Port)
        end
    ),
    receive
        listener_ready ->
            %% GIVEN: client connect with custom_verify but BAD client cert
            {ok, Conn, {Cert, _}} = quicer:connect(
                "localhost",
                Port,
                [{custom_verify, true} | default_conn_opts_bad_client_cert(Config, "ca")],
                5000
            ),
            _ = public_key:pkix_decode_cert(Cert, otp),
            %% WHEN: client accepts server's cert
            ok = quicer:complete_cert_validation(Conn, true, ?QUIC_TLS_ALERT_CODE_SUCCESS),
            %% THEN: the connection will still be closed by peer.
            receive
                {quic, transport_shutdown, Conn, Reason} ->
                    ct:pal("client: transport_shutdown ~p", [Reason]),
                    ?assertMatch(
                        #{error := Err} when Err == 304 orelse Err == 307 orelse Err == 302, Reason
                    ),
                    ok
            after 1000 ->
                ct:fail("client: transport_shutdown timeout")
            end,
            SPid ! done,
            ensure_server_exit_normal(Ref)
    after 1000 ->
        ct:fail("timeout")
    end.

tc_conn_custom_verify_bad_server_cert(Config) ->
    Port = select_port(),
    Owner = self(),
    %% GIVEN: Server has a bad cert.
    {SPid, Ref} = spawn_monitor(
        fun() ->
            simple_conn_server_custom_verify_bad_cert(Owner, Config, Port)
        end
    ),
    receive
        listener_ready ->
            {ok, Conn, {Cert, _}} = quicer:connect(
                "localhost", Port, [{custom_verify, true} | default_conn_opts(Config)], 5000
            ),
            _ = public_key:pkix_decode_cert(Cert, otp),
            %% WHEN: when client reject the cert
            ok = quicer:complete_cert_validation(Conn, false, ?QUIC_TLS_ALERT_CODE_BAD_CERTIFICATE),
            %% THEN: connection will be closed.
            receive
                {quic, transport_shutdown, Conn, Reason} ->
                    ct:pal("client: transport_shutdown ~p", [Reason]),
                    ?assertMatch(#{error := 298}, Reason),
                    ok
            after 1000 ->
                ct:fail("client: transport_shutdown timeout")
            end,
            SPid ! done,
            ensure_server_exit_normal(Ref)
    after 1000 ->
        ct:fail("timeout")
    end.

tc_invalid_conn_reg(_Config) ->
    %% GIVEN: An ordinary Erlang reference is passed as a registration handle.
    Reg = make_ref(),
    %% WHEN: The caller tries to open, list, count or connect using that reference.
    %% THEN: Open and connect return quic_registration, while list and count return badarg.
    ?assertEqual(
        {error, quic_registration}, quicer_nif:open_connection(#{quic_registration => Reg})
    ),
    ?assertEqual({error, badarg}, quicer:get_connections(Reg)),
    ?assertEqual({error, badarg}, quicer:count_reg_conns(Reg)),
    Opts = default_conn_opts() ++ [{quic_registration, Reg}],
    ?assertEqual({error, quic_registration}, quicer:connect("localhost", 443, Opts, 5000)).

tc_closed_conn_reg(_Config) ->
    %% GIVEN: The caller has closed a valid registration.
    {ok, ThisReg} = quicer:new_registration(
        atom_to_list(?FUNCTION_NAME), quic_execution_profile_max_throughput
    ),
    ok = quicer:close_registration(ThisReg),
    %% WHEN: The caller reuses the handle to open, list, count or connect.
    %% THEN: All four operations return {error, quic_registration}.
    ?assertEqual(
        {error, quic_registration}, quicer_nif:open_connection(#{quic_registration => ThisReg})
    ),
    ?assertEqual({error, quic_registration}, quicer:get_connections(ThisReg)),
    ?assertEqual({error, quic_registration}, quicer:count_reg_conns(ThisReg)),
    Opts = default_conn_opts() ++ [{quic_registration, ThisReg}],
    ?assertEqual({error, quic_registration}, quicer:connect("localhost", 443, Opts, 5000)).

tc_conn_probe(_) ->
    Opts = default_conn_opts() ++ [{datagram_receive_enabled, 1}],
    {ok, Conn} = quicer:async_connect("localhost", 65535, Opts),
    ?assertMatch(
        #probe_state{final_at = TS, final = ?QUIC_DATAGRAM_SEND_CANCELED} when
            TS =/= undefined,
        quicer:probe(Conn, 5000)
    ),
    ok.

%%%
%%% Helpers
%%%
select_port() ->
    select_free_port(quic).

connect_to_listener(Listener, Port, Opts) ->
    {ok, Listener} = quicer:async_accept(Listener, #{}),
    {ok, Client} = quicer:async_connect("127.0.0.1", Port, Opts),
    receive
        {quic, new_conn, Server, _} -> {Client, Server}
    after 5000 -> ct:fail(accept_timeout)
    end.

%% Simulate NAT rebinding. Only the server sees a change of source port.
udp_relay(Parent, ServerPort) ->
    IP = {127, 0, 0, 1},
    Opts = [binary, {ip, IP}, {active, true}],
    {ok, Front} = gen_udp:open(0, Opts),
    {ok, Port} = inet:port(Front),
    Parent ! {self(), ready, Port},
    Loop = fun Forward(Back, ClientPort) ->
        receive
            {udp, _, IP, ServerPort, Packet} ->
                ok = gen_udp:send(Front, IP, ClientPort, Packet),
                Forward(Back, ClientPort);
            {udp, Front, IP, From, Packet} ->
                ok = gen_udp:send(Back, IP, ServerPort, Packet),
                Forward(Back, From);
            rebind ->
                {ok, NewBack} = gen_udp:open(0, Opts),
                {ok, NewPort} = inet:port(NewBack),
                Parent ! {self(), rebound, NewPort},
                Forward(NewBack, ClientPort);
            stop ->
                ok
        end
    end,
    Loop(Front, undefined).

simple_conn_server(Owner, Config, Port) ->
    {ok, L} = quicer:listen(Port, default_listen_opts(Config)),
    Owner ! listener_ready,
    {ok, Conn} = quicer:accept(L, [], 1000),
    {ok, Conn} = quicer:handshake(Conn),
    simple_conn_server_loop(L, Conn, Owner).

simple_conn_server_loop(L, Conn, Owner) ->
    receive
        done ->
            quicer:close_connection(Conn),
            quicer:close_listener(L),
            ok;
        peercert ->
            CertResp = quicer:peercert(Conn),
            Owner ! {self(), peercert, CertResp},
            simple_conn_server_loop(L, Conn, Owner);
        {quic, shutdown, Conn, _ErrorCode} ->
            quicer:close_connection(Conn),
            quicer:close_listener(L)
    end.

simple_conn_server_custom_verify(Owner, Config, Port) ->
    LOpts = [
        {verify, verify_peer},
        {custom_verify, true}
        | default_listen_opts_client_cert(Config)
    ],
    {ok, L} = quicer:listen(Port, LOpts),
    Owner ! listener_ready,
    {ok, Conn} = quicer:accept(L, [], 1000),

    CaCertBin = quicer_test_lib:read_ca_cert_bin(proplists:get_value(cacertfile, LOpts)),
    case quicer:handshake(Conn, 3000) of
        {ok, Conn, {Cert, CertChain}} ->
            %% THEN: CaCert and PeerCert in the cert chain
            ?assert(lists:member(Cert, CertChain)),
            ?assert(lists:member(CaCertBin, CertChain)),
            case test_custom_verify(CaCertBin, {Cert, CertChain}) of
                {ok, _} ->
                    ok = quicer:complete_cert_validation(Conn, true, ?QUIC_TLS_ALERT_CODE_SUCCESS);
                _ ->
                    %% The ErrorCode is just for the test
                    ok = quicer:complete_cert_validation(
                        Conn, false, ?QUIC_TLS_ALERT_CODE_UNKNOWN_CA
                    )
            end,
            simple_conn_server_loop(L, Conn, Owner);
        {error, timeout} ->
            quicer:shutdown_connection(Conn),
            quicer:close_listener(L);
        {error, closed} ->
            quicer:close_listener(L);
        done ->
            quicer:close_listener(L)
    end.

simple_conn_server_custom_verify_fail(Owner, Config, Port) ->
    {ok, L} = quicer:listen(Port, [{custom_verify, true} | default_listen_opts(Config)]),
    Owner ! listener_ready,
    {ok, Conn} = quicer:accept(L, [], 1000),
    case quicer:handshake(Conn) of
        {ok, Conn, {Cert, _}} ->
            _ = public_key:pkix_decode_cert(Cert, otp),
            ok = quicer:complete_cert_validation(Conn, false, ?QUIC_TLS_ALERT_CODE_BAD_CERTIFICATE),
            receive
                {quic, transport_shutdown, Conn, _Reason} ->
                    ok
            after 1000 ->
                ct:fail("server: transport_shutdown timeout")
            end;
        {error, closed} ->
            ok
    end,
    quicer:close_listener(L).

simple_conn_server_custom_verify_bad_cert(Owner, Config, Port) ->
    {ok, L} = quicer:listen(Port, [{custom_verify, true} | default_listen_opts_bad_cert(Config)]),
    Owner ! listener_ready,
    {ok, Conn} = quicer:accept(L, [], 1000),
    case quicer:handshake(Conn) of
        {ok, Conn, Cert} ->
            _ = public_key:pkix_decode_cert(Cert, otp),
            ok = quicer:complete_cert_validation(Conn, true, ?QUIC_TLS_ALERT_CODE_SUCCESS);
        {error, closed} ->
            ok
    end,
    quicer:close_listener(L).

simple_conn_server_close(Owner, Config, Port) ->
    simple_conn_server_client_cert(Owner, Config, Port).

simple_conn_server_client_cert(Owner, Config, Port) ->
    {ok, L} = quicer:listen(Port, default_listen_opts_client_cert(Config)),
    Owner ! listener_ready,
    {ok, Conn} = quicer:accept(L, [], 1000),
    case quicer:handshake(Conn) of
        {ok, Conn} ->
            simple_conn_server_client_cert_loop(L, Conn, Owner);
        {error, closed} ->
            receive
                done ->
                    quicer:close_listener(L)
            end
    end.

simple_conn_server_client_cert_loop(L, Conn, Owner) ->
    receive
        done ->
            quicer:close_listener(L),
            ok;
        peercert ->
            {ok, PeerCert} = quicer:peercert(Conn),
            Owner ! {self(), peercert, PeerCert},
            simple_conn_server_client_cert_loop(L, Conn, Owner);
        {quic, shutdown, Conn, _ErrorCode} ->
            quicer:close_connection(Conn),
            quicer:close_listener(L)
    end.

simple_conn_server_client_bad_cert(Owner, Config, Port) ->
    {ok, L} = quicer:listen(Port, default_listen_opts_client_cert(Config)),
    Owner ! listener_ready,
    {ok, Conn} = quicer:accept(L, [], 1000),
    {error, closed} = quicer:handshake(Conn),
    quicer:close_listener(L).

simple_slow_conn_server(Owner, Config, Port) ->
    simple_slow_conn_server(Owner, Config, Port, 0).
simple_slow_conn_server(Owner, Config, Port, HandshakeDelay) ->
    {ok, L} = quicer:listen(Port, [
        {handshake_idle_timeout_ms, HandshakeDelay * 2 + 10}
        | default_listen_opts(Config)
    ]),
    Owner ! listener_ready,
    {ok, Conn} = quicer:accept(L, [], 5000),
    ct:pal("~p  new conn ~p", [?FUNCTION_NAME, Conn]),
    timer:sleep(HandshakeDelay),
    ok = quicer:async_handshake(Conn),
    ct:pal("~p  handshake ~p", [?FUNCTION_NAME, Conn]),
    receive
        {quic, connected, Conn, _} ->
            ct:pal("~p  Connected ~p", [?FUNCTION_NAME, Conn]),
            ok;
        {quic, closed, Conn, _Flags} ->
            %% for timeout test
            ct:pal("~p conn ~p closed", [?FUNCTION_NAME, Conn]),
            ok
    end,
    %% test what happens if handshake twice
    ?assertMatch(
        {error, Err} when Err == closed orelse Err == invalid_state, quicer:handshake(Conn)
    ),
    receive
        done ->
            quicer:close_listener(L),
            ok
    end.

default_conn_opts_verify(Config, Ca) ->
    DataDir = ?config(data_dir, Config),
    CACertFile = filename:join(DataDir, Ca) ++ ".pem",
    [
        {verify, verify_peer},
        {cacertfile, CACertFile}
        | tl(default_conn_opts())
    ].

default_conn_opts_client_cert(Config, Ca) ->
    DataDir = ?config(data_dir, Config),
    [
        {keyfile, filename:join(DataDir, "client.key")},
        {certfile, filename:join(DataDir, "client.pem")}
        | default_conn_opts_verify(Config, Ca)
    ].

default_conn_opts_bad_client_cert(Config, Ca) ->
    DataDir = ?config(data_dir, Config),
    [
        {keyfile, filename:join(DataDir, "other-client.key")},
        {certfile, filename:join(DataDir, "other-client.pem")}
        | default_conn_opts_verify(Config, Ca)
    ].

default_listen_opts_client_cert(Config) ->
    DataDir = ?config(data_dir, Config),
    [
        {cacertfile, filename:join(DataDir, "ca.pem")},
        {verify, verify_peer}
        | proplists:delete(verify, default_listen_opts(Config))
    ].

default_listen_opts_bad_cert(Config) ->
    DataDir = ?config(data_dir, Config),
    [
        {keyfile, filename:join(DataDir, "other-server.key")},
        {certfile, filename:join(DataDir, "other-server.pem")}
        | default_listen_opts(Config)
    ].

echo_server(Owner, Config, Port) ->
    put(echo_server_test_coordinator, Owner),
    case quicer:listen(Port, default_listen_opts(Config)) of
        {ok, L} ->
            Owner ! listener_ready,
            {ok, Conn} = quicer:accept(L, [], 5000),
            {ok, Conn} = quicer:async_accept_stream(Conn, []),
            {ok, Conn} = quicer:handshake(Conn),
            ct:pal("echo server conn accepted", []),
            receive
                {quic, new_stream, Stm, _Props} ->
                    {ok, Conn} = quicer:async_accept_stream(Conn, []);
                {flow_ctl, BidirCount, UniDirCount} ->
                    ct:pal("echo server stream flow control to bidirectional: ~p : ~p", [
                        BidirCount, UniDirCount
                    ]),
                    quicer:setopt(Conn, settings, #{
                        peer_bidi_stream_count => BidirCount,
                        peer_unidi_stream_count => UniDirCount
                    }),
                    receive
                        {quic, new_stream, Stm, _Props} ->
                            {ok, Conn} = quicer:async_accept_stream(Conn, [])
                    end
            end,
            ct:pal("echo server stream accepted", []),
            catch echo_server_stm_loop(L, Conn, [Stm]),
            quicer:close_listener(L);
        {error, listener_start_error, 200000002} ->
            ct:pal("echo_server: listener_start_error", []),
            timer:sleep(100),
            echo_server(Owner, Config, Port)
    end.

echo_server_stm_loop(L, Conn, Stms) ->
    receive
        {quic, <<"Abort">>, Stm, #{flags := _Flag}} ->
            quicer:async_shutdown_stream(Stm, ?QUIC_STREAM_SHUTDOWN_FLAG_ABORT, 1),
            echo_server_stm_loop(L, Conn, Stms);
        {quic, Bin, Stm, #{flags := Flag}} when is_binary(Bin) ->
            SendFlag =
                case (Flag band ?QUIC_RECEIVE_FLAG_FIN) > 0 of
                    true -> ?QUICER_SEND_FLAG_SYNC bor ?QUIC_SEND_FLAG_FIN;
                    false -> ?QUICER_SEND_FLAG_SYNC
                end,
            case quicer:send(Stm, Bin, SendFlag) of
                {error, stm_send_error, aborted} ->
                    ct:pal("echo server: send aborted: ~p ", [Bin]);
                {error, stm_send_error, invalid_state} ->
                    {ok, RetStream} =
                        quicer:start_stream(Conn, [
                            {open_flag, ?QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL}
                        ]),
                    quicer:send(RetStream, Bin);
                {error, cancelled} ->
                    ct:pal("echo server: send cancelled: ~p ", [Bin]),
                    cancelled;
                {error, closed} ->
                    closed;
                {ok, _} ->
                    ok
            end,
            echo_server_stm_loop(L, Conn, Stms);
        {quic, peer_send_aborted, Stm, _Error} ->
            ct:pal("echo server peer_send_aborted", []),
            quicer:close_stream(Stm),
            echo_server_stm_loop(L, Conn, Stms);
        {quic, peer_send_shutdown, Stm, undefined} ->
            ct:pal("echo server peer_send_shutdown", []),
            quicer:close_stream(Stm),
            echo_server_stm_loop(L, Conn, Stms);
        {quic, transport_shutdown, Conn, #{status := ErrorAtom}} ->
            ct:pal("echo server transport_shutdown due to ~p", [ErrorAtom]),
            get(echo_server_test_coordinator) ! {echo_server_transport_shutdown, ErrorAtom},
            echo_server_stm_loop(L, Conn, Stms);
        {quic, shutdown, Conn, ErrorCode} ->
            ct:pal("echo server conn shutdown ~p due to ~p", [Conn, ErrorCode]),
            quicer:close_connection(Conn),
            echo_server_stm_loop(L, Conn, Stms);
        {quic, closed, Conn, _Flags} ->
            ct:pal("echo server Conn closed", []),
            echo_server_stm_loop(L, Conn, Stms);
        {quic, stream_closed, Stm, Flag} ->
            ct:pal("echo server stream closed ~p", [Flag]),
            echo_server_stm_loop(L, Conn, Stms -- [Stm]);
        {set_stm_cnt, N} ->
            ct:pal("echo_server: set max stream count: ~p", [N]),
            ok = quicer:setopt(Conn, settings, #{peer_bidi_stream_count => N}),
            {ok, NewStm} = quicer:accept_stream(Conn, []),
            echo_server_stm_loop(L, Conn, [NewStm | Stms]);
        {peer_addr, From} ->
            From ! {peer_addr, quicer:peername(Conn)},
            echo_server_stm_loop(L, Conn, Stms);
        {flow_ctl, BidirCount, UniDirCount} ->
            ct:pal("echo server stream flow control to bidirectional: ~p : ~p", [
                BidirCount, UniDirCount
            ]),
            quicer:setopt(Conn, settings, #{
                peer_bidi_stream_count => BidirCount,
                peer_unidi_stream_count => UniDirCount
            }),
            {ok, Conn} = quicer:async_accept_stream(Conn, []),
            echo_server_stm_loop(L, Conn, Stms);
        {quic, new_stream, NewStm, #{flags := Flags}} ->
            NewStmList =
                case quicer:is_unidirectional(Flags) of
                    true ->
                        ct:pal("echo server: new incoming unidirectional stream"),
                        {ok, ReturnStm} = quicer:start_stream(Conn, [
                            {open_flag, ?QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL}
                        ]),
                        [{NewStm, ReturnStm} | Stms];
                    false ->
                        ct:pal("echo server: new incoming binary stream"),
                        [NewStm | Stms]
                end,
            echo_server_stm_loop(L, Conn, NewStmList);
        done ->
            ct:pal("echo server shutting down", []),
            quicer:async_close_connection(Conn)
    end.

default_conn_opts(Config) ->
    default_conn_opts() ++ Config.

test_custom_verify(CaCertBin, {_, Chain}) ->
    public_key:pkix_path_validation(CaCertBin, Chain, []).

wait_for_closed_sockname(Conn, 0) ->
    quicer:sockname(Conn);
wait_for_closed_sockname(Conn, Retries) ->
    case quicer:sockname(Conn) of
        {ok, _} ->
            timer:sleep(10),
            wait_for_closed_sockname(Conn, Retries - 1);
        {error, _} = Err ->
            Err
    end.
