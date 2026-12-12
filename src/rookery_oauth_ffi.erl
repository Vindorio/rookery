-module(rookery_oauth_ffi).

%% What sign-in for apps (OAuth) needs from Erlang directly: checking an
%% ES256 signature as JOSE writes it, fetching a client's metadata document
%% safely, and in-memory counters for rate limits.

-export([es256_verify/4, public_host/1, fetch/7,
         limiter_new/0, limiter_hit/4]).

%% --- ES256 ------------------------------------------------------------------

%% A JWS ES256 signature: 64 bytes, r then s, over the SHA-256 of Message,
%% by the P-256 key whose point is (X, Y). Unlike repository signatures,
%% either value of s is accepted: JOSE does not ask for the low one.
%% OpenSSL refuses a point that is not on the curve.
es256_verify(X, Y, Message, <<R:256, S:256>>)
  when byte_size(X) =:= 32, byte_size(Y) =:= 32, R > 0, S > 0 ->
    Point = <<4, X/binary, Y/binary>>,
    try
        crypto:verify(ecdsa, sha256, Message, der(R, S), [Point, prime256v1])
    catch
        _:_ -> false
    end;
es256_verify(_X, _Y, _Message, _Signature) ->
    false.

der(R, S) ->
    Body = <<(der_integer(R))/binary, (der_integer(S))/binary>>,
    <<16#30, (byte_size(Body)), Body/binary>>.

der_integer(Number) ->
    Bytes = case binary:encode_unsigned(Number) of
        <<1:1, _/bitstring>> = High -> <<0, High/binary>>;
        Low -> Low
    end,
    <<16#02, (byte_size(Bytes)), Bytes/binary>>.

%% --- addresses --------------------------------------------------------------

%% Does this host name resolve, and only to addresses on the public
%% internet? (From Vindor's `vindor_atproto_ffi:public_host`.)
public_host(Host) ->
    case addresses(binary_to_list(Host)) of
        [] -> false;
        Found -> lists:all(fun public_address/1, Found)
    end.

addresses(Name) ->
    Found = fun(Family) ->
        case inet:getaddrs(Name, Family) of
            {ok, List} -> List;
            _ -> []
        end
    end,
    Found(inet) ++ Found(inet6).

public_address({0, _, _, _}) -> false;
public_address({10, _, _, _}) -> false;
public_address({100, B, _, _}) when B >= 64, B =< 127 -> false;
public_address({127, _, _, _}) -> false;
public_address({169, 254, _, _}) -> false;
public_address({172, B, _, _}) when B >= 16, B =< 31 -> false;
public_address({192, 0, 0, _}) -> false;
public_address({192, 168, _, _}) -> false;
public_address({198, B, _, _}) when B =:= 18; B =:= 19 -> false;
public_address({A, _, _, _}) when A >= 224 -> false;
public_address({_, _, _, _}) -> true;
%% :: and ::1
public_address({0, 0, 0, 0, 0, 0, 0, _}) -> false;
%% IPv4 written as IPv6 (::ffff:a.b.c.d and 64:ff9b::a.b.c.d)
public_address({0, 0, 0, 0, 0, 16#ffff, H, L}) -> public_address(v4(H, L));
public_address({16#64, 16#ff9b, 0, 0, 0, 0, H, L}) -> public_address(v4(H, L));
%% fc00::/7 private, fe80::/10 link-local, ff00::/8 multicast
public_address({A, _, _, _, _, _, _, _}) when A band 16#fe00 =:= 16#fc00 -> false;
public_address({A, _, _, _, _, _, _, _}) when A band 16#ffc0 =:= 16#fe80 -> false;
public_address({A, _, _, _, _, _, _, _}) when A band 16#ff00 =:= 16#ff00 -> false;
public_address({_, _, _, _, _, _, _, _}) -> true.

v4(H, L) -> {H bsr 8, H band 255, L bsr 8, L band 255}.

%% --- fetching ---------------------------------------------------------------

%% GET http(s)://Host:Port/Path with a hard limit on size and time.
%%
%% The host is resolved once, here. Unless AllowPrivate (tests only) every
%% address it resolves to must be public, and the connection goes to one of
%% those same addresses, so a name cannot answer a public address to the
%% check and a private one to the connection. TLS still checks the
%% certificate against the host name. No redirects are followed.
%%
%% {ok, {Status, [{LowerName, Value}], Body}} or {error, Reason}.
fetch(Scheme, Host, Port, Path, AllowPrivate, MaxBytes, TimeoutMs) ->
    Deadline = erlang:monotonic_time(millisecond) + TimeoutMs,
    Name = binary_to_list(Host),
    Found = addresses(Name),
    Allowed = AllowPrivate orelse lists:all(fun public_address/1, Found),
    case {Found, Allowed} of
        {[], _} -> {error, <<"the host does not resolve">>};
        {_, false} -> {error, <<"the host is not on the public internet">>};
        {[Address | _], true} ->
            case connect(Scheme, Name, Address, Port, TimeoutMs) of
                {ok, Socket} ->
                    Request = [<<"GET ">>, Path, <<" HTTP/1.1\r\nHost: ">>, Host,
                               port_suffix(Scheme, Port),
                               <<"\r\nAccept: application/json\r\n"
                                 "User-Agent: rookery\r\n"
                                 "Connection: close\r\n\r\n">>],
                    Result = case send(Scheme, Socket, Request) of
                        ok -> receive_all(Scheme, Socket, <<>>, MaxBytes, Deadline);
                        {error, _} -> {error, <<"could not send the request">>}
                    end,
                    close(Scheme, Socket),
                    case Result of
                        {ok, Response} -> parse_response(Response, MaxBytes);
                        Error -> Error
                    end;
                {error, _} ->
                    {error, <<"could not connect">>}
            end
    end.

port_suffix(https, 443) -> <<>>;
port_suffix(http, 80) -> <<>>;
port_suffix(_, Port) -> [<<":">>, integer_to_binary(Port)].

connect(http, _Name, Address, Port, Timeout) ->
    gen_tcp:connect(Address, Port, [binary, {active, false}, {packet, raw}], Timeout);
connect(https, Name, Address, Port, Timeout) ->
    _ = application:ensure_all_started(ssl),
    Options = [binary, {active, false}, {packet, raw},
               {verify, verify_peer},
               {cacerts, public_key:cacerts_get()},
               {server_name_indication, Name},
               {customize_hostname_check,
                [{match_fun, public_key:pkix_verify_hostname_match_fun(https)}]}],
    case gen_tcp:connect(Address, Port, [binary, {active, false}, {packet, raw}], Timeout) of
        {ok, Tcp} ->
            case ssl:connect(Tcp, Options, Timeout) of
                {ok, Tls} -> {ok, Tls};
                Error -> gen_tcp:close(Tcp), Error
            end;
        Error -> Error
    end.

send(http, Socket, Data) -> gen_tcp:send(Socket, Data);
send(https, Socket, Data) -> ssl:send(Socket, Data).

close(http, Socket) -> gen_tcp:close(Socket);
close(https, Socket) -> ssl:close(Socket).

recv(http, Socket, Timeout) -> gen_tcp:recv(Socket, 0, Timeout);
recv(https, Socket, Timeout) -> ssl:recv(Socket, 0, Timeout).

%% Reads until the response is complete (by its length, its last chunk, or
%% the server closing), giving up past the deadline or once it is bigger
%% than the headers allowance plus MaxBytes.
receive_all(Scheme, Socket, Acc, MaxBytes, Deadline) ->
    case complete(Acc) of
        {done, Response} -> {ok, Response};
        {error, Reason} -> {error, Reason};
        more ->
            Left = Deadline - erlang:monotonic_time(millisecond),
            case Left =< 0 of
                true -> {error, <<"timed out">>};
                false -> receive_more(Scheme, Socket, Acc, MaxBytes, Deadline, Left)
            end
    end.

receive_more(Scheme, Socket, Acc, MaxBytes, Deadline, Left) ->
    case recv(Scheme, Socket, Left) of
        {ok, Data} ->
            Next = <<Acc/binary, Data/binary>>,
            case byte_size(Next) > MaxBytes + 16384 of
                true -> {error, <<"too large">>};
                false -> receive_all(Scheme, Socket, Next, MaxBytes, Deadline)
            end;
        {error, closed} ->
            case response(Acc, closed) of
                more -> {error, <<"the response ended early">>};
                Other -> Other
            end;
        {error, timeout} -> {error, <<"timed out">>};
        {error, _} -> {error, <<"could not read the response">>}
    end.

complete(Raw) -> response(Raw, open).

%% {done, {Status, Headers, Body}}, more, or {error, Reason}.
response(Raw, Connection) ->
    case erlang:decode_packet(http_bin, Raw, []) of
        {more, _} -> more;
        {ok, {http_response, _Version, Status, _Reason}, Rest} ->
            case headers(Rest, []) of
                more -> more;
                {ok, Headers, Body} ->
                    case body(Headers, Body, Connection) of
                        {ok, Whole} -> {done, {Status, Headers, Whole}};
                        Other -> Other
                    end;
                Error -> Error
            end;
        _ -> {error, <<"not an HTTP response">>}
    end.

parse_response({Status, Headers, Body}, MaxBytes) when byte_size(Body) =< MaxBytes ->
    {ok, {Status, Headers, Body}};
parse_response(_, _) ->
    {error, <<"too large">>}.

headers(Bin, Acc) ->
    case erlang:decode_packet(httph_bin, Bin, []) of
        {more, _} -> more;
        {ok, {http_header, _, Field, _, Value}, Rest} ->
            Name = string:lowercase(field_name(Field)),
            headers(Rest, [{Name, Value} | Acc]);
        {ok, http_eoh, Rest} -> {ok, lists:reverse(Acc), Rest};
        _ -> {error, <<"bad response headers">>}
    end.

field_name(Field) when is_atom(Field) -> atom_to_binary(Field);
field_name(Field) -> Field.

body(Headers, Body, Connection) ->
    Chunked = case lists:keyfind(<<"transfer-encoding">>, 1, Headers) of
        {_, Encoding} -> string:lowercase(Encoding) =:= <<"chunked">>;
        false -> false
    end,
    case {Chunked, lists:keyfind(<<"content-length">>, 1, Headers)} of
        {true, _} -> dechunk(Body, <<>>);
        {false, {_, Length}} ->
            case to_integer(string:trim(Length), 10) of
                N when is_integer(N), N >= 0, byte_size(Body) >= N ->
                    {ok, binary:part(Body, 0, N)};
                N when is_integer(N), N >= 0 -> more;
                _ -> {error, <<"bad content-length">>}
            end;
        {false, false} when Connection =:= closed -> {ok, Body};
        {false, false} -> more
    end.

dechunk(Bin, Acc) ->
    case binary:split(Bin, <<"\r\n">>) of
        [SizeLine, Rest] ->
            [SizeText | _] = binary:split(SizeLine, <<";">>),
            case to_integer(string:trim(SizeText), 16) of
                0 -> {ok, Acc};
                Size when is_integer(Size), Size > 0, byte_size(Rest) >= Size + 2 ->
                    case Rest of
                        <<Chunk:Size/binary, "\r\n", After/binary>> ->
                            dechunk(After, <<Acc/binary, Chunk/binary>>);
                        _ -> {error, <<"bad chunked body">>}
                    end;
                Size when is_integer(Size), Size > 0 -> more;
                _ -> {error, <<"bad chunked body">>}
            end;
        [_] -> more
    end.

to_integer(Text, Base) ->
    try binary_to_integer(Text, Base)
    catch _:_ -> error
    end.

%% --- rate limits ------------------------------------------------------------

%% A table of counters, one per {Key, Window start}. Public, so request
%% processes count without a round trip to an owner process; it lives as
%% long as the process that made it (the server's main process).
limiter_new() ->
    ets:new(rookery_rate_limits, [set, public, {write_concurrency, true}]).

%% Counts one attempt for Key in the window of WindowSeconds that Now
%% (seconds) falls in, and answers the count so far, this one included.
%% When a window starts, counters of windows that have ended are removed.
limiter_hit(Table, Key, WindowSeconds, Now) ->
    Start = Now - (Now rem WindowSeconds),
    Counter = {Key, WindowSeconds, Start},
    Count = ets:update_counter(Table, Counter, {2, 1}, {Counter, 0}),
    case Count of
        1 ->
            ets:select_delete(Table, [{{{'_', WindowSeconds, '$1'}, '_'},
                                       [{'<', '$1', Start}], [true]}]);
        _ -> ok
    end,
    Count.
