-module(support_ffi).

%% For `support`: which OS process this test run is, and whether another
%% run is still going.

-export([os_pid/0, is_running/1, free_port/0]).

os_pid() -> list_to_integer(os:getpid()).

%% `kill -0` sends nothing: it only asks whether the process exists. It
%% prints nothing when it does (and complains when it is another user's,
%% which also means it is running).
is_running(Pid) ->
    case os:cmd("kill -0 " ++ integer_to_list(Pid) ++ " 2>&1") of
        "" -> true;
        Output -> string:find(Output, "No such process") =:= nomatch
    end.

%% A TCP port that was free a moment ago, for a server whose public URL must
%% name its port before it starts.
free_port() ->
    {ok, Socket} = gen_tcp:listen(0, [{ip, {127, 0, 0, 1}}]),
    {ok, Port} = inet:port(Socket),
    ok = gen_tcp:close(Socket),
    Port.
