%% From Vindor's `vindor/server/src/vindor_atproto_ffi.erl` (commit a4182d4):
%% the four functions its `dpop` module calls, unchanged.
-module(vindor_atproto_ffi).
-export([generate_key/0, sign/2, sha256/1, random_bytes/1]).

%% A fresh P-256 key pair: {Private, X, Y}, with X and Y 32 bytes each.
generate_key() ->
    {<<4, X:32/binary, Y:32/binary>>, Private} =
        crypto:generate_key(ecdh, prime256v1),
    {Private, X, Y}.

%% ES256: ECDSA P-256 over SHA-256, returned as the 64-byte R || S that JWS
%% wants (OTP produces DER).
sign(Message, Private) ->
    Der = crypto:sign(ecdsa, sha256, Message, [Private, prime256v1]),
    {'ECDSA-Sig-Value', R, S} = public_key:der_decode('ECDSA-Sig-Value', Der),
    <<R:256/big-unsigned, S:256/big-unsigned>>.

sha256(Data) -> crypto:hash(sha256, Data).

random_bytes(N) -> crypto:strong_rand_bytes(N).
