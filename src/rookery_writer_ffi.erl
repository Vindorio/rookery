-module(rookery_writer_ffi).

%% What the writer needs from Erlang directly: running a piece of work so
%% that a crash in it comes back as a value, and raising that crash again in
%% the process that asked for the work, exactly as it happened.

-export([rescue/1, reraise/1]).

rescue(Work) ->
    try
        {ok, Work()}
    catch
        Class:Reason:Stack -> {error, {Class, Reason, Stack}}
    end.

reraise({Class, Reason, Stack}) ->
    erlang:raise(Class, Reason, Stack).
