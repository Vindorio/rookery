-module(rookery_accounts_ffi).

%% What accounts need from Erlang's crypto directly: sealing secrets with
%% AES-256-GCM, PBKDF2 for passwords, and a comparison that takes the same
%% time whether or not the inputs match.

-export([seal/2, unseal/2, pbkdf2/3, hash_equals/2]).

%% AES-256-GCM. The result is IV (12 bytes) || tag (16 bytes) || ciphertext.
seal(Key, Plain) ->
    IV = crypto:strong_rand_bytes(12),
    {Cipher, Tag} =
        crypto:crypto_one_time_aead(aes_256_gcm, Key, IV, Plain, <<>>, true),
    <<IV/binary, Tag/binary, Cipher/binary>>.

unseal(Key, <<IV:12/binary, Tag:16/binary, Cipher/binary>>) ->
    case crypto:crypto_one_time_aead(aes_256_gcm, Key, IV, Cipher, <<>>, Tag, false) of
        Plain when is_binary(Plain) -> {ok, Plain};
        _ -> {error, nil}
    end;
unseal(_Key, _Other) ->
    {error, nil}.

%% PBKDF2 with HMAC-SHA256, 32 bytes out.
pbkdf2(Password, Salt, Iterations) ->
    crypto:pbkdf2_hmac(sha256, Password, Salt, Iterations, 32).

%% Inputs of different lengths are simply unequal.
hash_equals(A, B) when byte_size(A) =:= byte_size(B) ->
    crypto:hash_equals(A, B);
hash_equals(_A, _B) ->
    false.
