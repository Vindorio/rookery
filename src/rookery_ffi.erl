-module(rookery_ffi).

%% The few things rookery needs from Erlang directly: the clock, and elliptic
%% curve signatures in the form atproto wants (64 bytes, r then s, low s),
%% and the time in the form atproto writes it.

-export([now_micros/0, datetime/1, generate_key/1, public_key/2, sign/3, verify/4]).

now_micros() -> os:system_time(microsecond).

%% --- keys -------------------------------------------------------------------

%% {Private (32 bytes), Public (33 bytes, compressed)}
generate_key(Curve) ->
    {Public, Private} = crypto:generate_key(ecdh, name(Curve)),
    {pad(Private), compress(Public)}.

%% The compressed public key of a private key, or an error for bytes that are
%% not a private key on this curve.
public_key(Curve, Private) when byte_size(Private) =:= 32 ->
    Number = binary:decode_unsigned(Private),
    case Number > 0 andalso Number < order(Curve) of
        true ->
            {Public, _} = crypto:generate_key(ecdh, name(Curve), Private),
            {ok, compress(Public)};
        false ->
            {error, nil}
    end;
public_key(_Curve, _Private) ->
    {error, nil}.

%% ECDSA over the SHA-256 of Message. Of the two valid values of s, atproto
%% accepts only the lower one, so the higher is swapped for its twin.
sign(Curve, Private, Message) ->
    Der = crypto:sign(ecdsa, sha256, Message, [Private, name(Curve)]),
    {R, S0} = der_to_rs(Der),
    N = order(Curve),
    S = case S0 > N div 2 of
        true -> N - S0;
        false -> S0
    end,
    <<R:256, S:256>>.

verify(Curve, Public, Message, <<R:256, S:256>>) ->
    N = order(Curve),
    LowS = R > 0 andalso S > 0 andalso S =< N div 2,
    case LowS andalso decompress(Curve, Public) of
        false ->
            false;
        error ->
            false;
        Point ->
            try
                crypto:verify(ecdsa, sha256, Message, rs_to_der(R, S), [Point, name(Curve)])
            catch
                _:_ -> false
            end
    end;
verify(_Curve, _Public, _Message, _Signature) ->
    false.

%% --- curves -----------------------------------------------------------------

name(secp256k1) -> secp256k1;
name(p256) -> prime256v1.

order(secp256k1) ->
    16#FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
order(p256) ->
    16#FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551.

%% The field prime, and a and b of y^2 = x^3 + ax + b.
field(secp256k1) ->
    {16#FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F, 0, 7};
field(p256) ->
    P = 16#FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    {P, P - 3, 16#5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B}.

pad(Bytes) when byte_size(Bytes) >= 32 -> Bytes;
pad(Bytes) -> pad(<<0, Bytes/binary>>).

compress(<<4, X:32/binary, Y:32/binary>>) ->
    Prefix = 2 + (binary:last(Y) band 1),
    <<Prefix, X/binary>>.

%% Both primes are 3 mod 4, so a square root is one power away.
decompress(Curve, <<Prefix, X:256>>) when Prefix =:= 2; Prefix =:= 3 ->
    {P, A, B} = field(Curve),
    case X < P of
        false ->
            error;
        true ->
            Square = (X * X * X + A * X + B) rem P,
            Root = binary:decode_unsigned(crypto:mod_pow(Square, (P + 1) div 4, P)),
            case (Root * Root) rem P =:= Square of
                false ->
                    error;
                true ->
                    Y = case Root band 1 =:= Prefix band 1 of
                        true -> Root;
                        false -> P - Root
                    end,
                    <<4, X:256, Y:256>>
            end
    end;
decompress(_Curve, _Other) ->
    error.

%% --- DER --------------------------------------------------------------------

%% A signature of a 256-bit curve is under 128 bytes, so every length is one byte.
der_to_rs(<<16#30, _Length, 16#02, RSize, R:RSize/unit:8, 16#02, SSize, S:SSize/unit:8>>) ->
    {R, S}.

rs_to_der(R, S) ->
    Body = <<(der_integer(R))/binary, (der_integer(S))/binary>>,
    <<16#30, (byte_size(Body)), Body/binary>>.

der_integer(Number) ->
    Bytes = case binary:encode_unsigned(Number) of
        <<1:1, _/bitstring>> = High -> <<0, High/binary>>;
        Low -> Low
    end,
    <<16#02, (byte_size(Bytes)), Bytes/binary>>.

%% --- time -------------------------------------------------------------------

%% An instant in RFC 3339 with milliseconds and a Z, as atproto writes it.
datetime(Micros) ->
    Text = calendar:system_time_to_rfc3339(
        Micros div 1000, [{unit, millisecond}, {offset, "Z"}]
    ),
    unicode:characters_to_binary(Text).
