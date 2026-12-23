# SCRAM-SHA-256 exchanges with a misbehaving server: a label, the
# server's steps joined by "|", and what libpq 18 does, "connected" or
# the message it fails with. test/scram_exchange_test.rb runs them
# through PgClientCore with a scripted server, and
# test/support/scram_oracle.rb through the pg gem with a fake one.
#
# "mechs:A,B" sends AuthenticationSASL offering A and B, "sasl" offers
# SCRAM-SHA-256, "cont:X" sends AuthenticationSASLContinue with X,
# "final:X" AuthenticationSASLFinal with X, "ok" AuthenticationOk and
# ReadyForQuery, "authok" AuthenticationOk alone, and "ready"
# ReadyForQuery alone. In a mechanism name, {C} is a comma. In X, {N} is
# the client nonce, {S} the salt, {SIG} the server signature for the
# salt, 4096 iterations and the latest server-first, {SIGNC} the same
# signature with different unused low bits in its last character, and
# {NUL} a NUL byte.
SCRAM_CASES = [
  "ok", "sasl|cont:r={N}srv,s={S},i=4096|final:v={SIG}|ok", "connected",

  # server-first
  "order", "sasl|cont:s={S},r={N}srv,i=4096", "malformed SCRAM message (attribute \"r\" expected)",
  "extension", "sasl|cont:m=x,r={N}srv,s={S},i=4096", "malformed SCRAM message (attribute \"r\" expected)",
  "r_no_eq", "sasl|cont:r{N}srv,s={S},i=4096", "malformed SCRAM message (expected character \"=\" for attribute \"r\")",
  "nonce_other", "sasl|cont:r=X{N},s={S},i=4096", "invalid SCRAM response (nonce mismatch)",
  "nonce_empty", "sasl|cont:r=,s={S},i=4096", "invalid SCRAM response (nonce mismatch)",
  "nonce_same", "sasl|cont:r={N},s={S},i=4096|final:v={SIG}|ok", "connected",
  "no_s", "sasl|cont:r={N}srv,i=4096", "malformed SCRAM message (attribute \"s\" expected)",
  "no_i", "sasl|cont:r={N}srv,s={S}", "malformed SCRAM message (attribute \"i\" expected)",
  "salt_char", "sasl|cont:r={N}srv,s=W22ZaJ0SNY7soEsUEjb6g*==,i=4096", "malformed SCRAM message (invalid salt)",
  "salt_no_pad", "sasl|cont:r={N}srv,s=W22ZaJ0SNY7soEsUEjb6gQ,i=4096", "malformed SCRAM message (invalid salt)",
  "salt_space", "sasl|cont:r={N}srv,s=W22ZaJ0SNY7soEsUEjb6gQ== ,i=4096", "malformed SCRAM message (invalid salt)",
  "salt_eq_group", "sasl|cont:r={N}srv,s=W22Z=J0SNY7soEsUEjb6gQ==,i=4096", "malformed SCRAM message (invalid salt)",
  "salt_pad_only", "sasl|cont:r={N}srv,s====,i=4096", "malformed SCRAM message (invalid salt)",
  # libpq decodes these to other salts, so the signature for {S} fails
  "salt_eq_mid", "sasl|cont:r={N}srv,s=W2=ZaJ0SNY7soEsUEjb6gQ==,i=4096|final:v={SIG}|ok", "incorrect server signature",
  "salt_after_pad", "sasl|cont:r={N}srv,s=W2==W22Z,i=4096|final:v={SIG}|ok", "incorrect server signature",
  "salt_empty", "sasl|cont:r={N}srv,s=,i=4096|final:v={SIG}|ok", "malformed SCRAM message (invalid salt)",
  "i_zero", "sasl|cont:r={N}srv,s={S},i=0", "malformed SCRAM message (invalid iteration count)",
  "i_negative", "sasl|cont:r={N}srv,s={S},i=-1", "malformed SCRAM message (invalid iteration count)",
  "i_letters", "sasl|cont:r={N}srv,s={S},i=abc", "malformed SCRAM message (invalid iteration count)",
  "i_suffix", "sasl|cont:r={N}srv,s={S},i=4096x", "malformed SCRAM message (invalid iteration count)",
  "i_trailing_space", "sasl|cont:r={N}srv,s={S},i=4096 ", "malformed SCRAM message (invalid iteration count)",
  "i_empty", "sasl|cont:r={N}srv,s={S},i=", "malformed SCRAM message (invalid iteration count)",
  "i_int_max_1", "sasl|cont:r={N}srv,s={S},i=2147483648", "malformed SCRAM message (invalid iteration count)",
  "i_wraps_to_1", "sasl|cont:r={N}srv,s={S},i=4294967297|final:v={SIG}|ok", "malformed SCRAM message (invalid iteration count)",
  "i_leading_space", "sasl|cont:r={N}srv,s={S},i= 4096|final:v={SIG}|ok", "connected",
  "i_plus", "sasl|cont:r={N}srv,s={S},i=+4096|final:v={SIG}|ok", "connected",
  "i_leading_zero", "sasl|cont:r={N}srv,s={S},i=04096|final:v={SIG}|ok", "connected",
  "first_extra", "sasl|cont:r={N}srv,s={S},i=4096,x=1|final:v={SIG}|ok", "connected",
  "first_empty", "sasl|cont:", "malformed SCRAM message (empty message)",
  "first_nul", "sasl|cont:r={N}srv,s={S},i=4096{NUL}x", "malformed SCRAM message (length mismatch)",

  # server-final
  "final_error", "sasl|cont:r={N}srv,s={S},i=4096|final:e=invalid-proof", "error received from server in SCRAM exchange: invalid-proof",
  "final_error_empty", "sasl|cont:r={N}srv,s={S},i=4096|final:e=", "error received from server in SCRAM exchange: ",
  "final_extra", "sasl|cont:r={N}srv,s={S},i=4096|final:v={SIG},x=1|ok", "connected",
  "final_unused_bits", "sasl|cont:r={N}srv,s={S},i=4096|final:v={SIGNC}|ok", "connected",
  "final_short", "sasl|cont:r={N}srv,s={S},i=4096|final:v=YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYQ==", "malformed SCRAM message (invalid server signature)",
  "final_bad_b64", "sasl|cont:r={N}srv,s={S},i=4096|final:v=!!!!", "malformed SCRAM message (invalid server signature)",
  "final_v_empty", "sasl|cont:r={N}srv,s={S},i=4096|final:v=", "malformed SCRAM message (invalid server signature)",
  "final_wrong", "sasl|cont:r={N}srv,s={S},i=4096|final:v=YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=", "incorrect server signature",
  "final_attr", "sasl|cont:r={N}srv,s={S},i=4096|final:x=1", "malformed SCRAM message (attribute \"v\" expected)",
  "final_empty", "sasl|cont:r={N}srv,s={S},i=4096|final:", "malformed SCRAM message (empty message)",
  "final_nul", "sasl|cont:r={N}srv,s={S},i=4096|final:v={SIG}{NUL}x", "malformed SCRAM message (length mismatch)",

  # message order
  "cont_first", "cont:r=x,s={S},i=4096", "fe_sendauth: invalid authentication request from server: AUTH_REQ_SASL_CONT without AUTH_REQ_SASL",
  "final_first", "final:v=x", "fe_sendauth: invalid authentication request from server: AUTH_REQ_SASL_CONT without AUTH_REQ_SASL",
  "sasl_twice", "sasl|sasl", "duplicate SASL authentication request",
  "sasl_after", "sasl|cont:r={N}srv,s={S},i=4096|final:v={SIG}|sasl", "duplicate SASL authentication request",
  "final_early", "sasl|final:v=x", "malformed SCRAM message (attribute \"r\" expected)",
  "final_as_first", "sasl|final:r={N}srv,s={S},i=4096", "AuthenticationSASLFinal received from server, but SASL authentication was not completed",
  "cont_twice", "sasl|cont:r={N}srv,s={S},i=4096|cont:r={N}srv,s={S},i=4096", "malformed SCRAM message (attribute \"v\" expected)",
  "cont_as_final", "sasl|cont:r={N}srv,s={S},i=4096|cont:v={SIG}|ok", "connected",
  "cont_after", "sasl|cont:r={N}srv,s={S},i=4096|final:v={SIG}|cont:r={N}srv,s={S},i=4096", "invalid SCRAM exchange state",
  "ready_after_cont", "sasl|cont:r={N}srv,s={S},i=4096|ready", "expected authentication request from server, but received Z",
  "ready_after_final", "sasl|cont:r={N}srv,s={S},i=4096|final:v={SIG}|ready", "expected authentication request from server, but received Z",
  "sasl_after_ok", "authok|sasl|cont:r={N}srv,s={S},i=4096|ready", "unexpected response from server; first received character was \"R\"",
  "ok_twice", "authok|authok|ready", "unexpected response from server; first received character was \"R\"",
  "final_twice", "sasl|cont:r={N}srv,s={S},i=4096|final:v={SIG}|final:v={SIG}|ok", "invalid SCRAM exchange state",

  # mechanisms
  "mech_other", "mechs:SCRAM-SHA-1", "none of the server's SASL authentication mechanisms are supported",
  "mech_none", "mechs:", "none of the server's SASL authentication mechanisms are supported",
  "mech_plus", "mechs:SCRAM-SHA-256-PLUS", "server offered SCRAM-SHA-256-PLUS authentication over a non-SSL connection",
  "mech_plus_first", "mechs:SCRAM-SHA-256-PLUS,SCRAM-SHA-256", "server offered SCRAM-SHA-256-PLUS authentication over a non-SSL connection",
  "mech_plus_last", "mechs:SCRAM-SHA-256,SCRAM-SHA-256-PLUS", "server offered SCRAM-SHA-256-PLUS authentication over a non-SSL connection",
  "mech_unknown_first", "mechs:FOO,SCRAM-SHA-256|cont:r={N}srv,s={S},i=4096|final:v={SIG}|ok", "connected",
  "mech_comma", "mechs:FOO{C}SCRAM-SHA-256", "none of the server's SASL authentication mechanisms are supported",
  "mech_empty_first", "mechs:,SCRAM-SHA-256", "none of the server's SASL authentication mechanisms are supported",
]

# Where libpq differs from SCRAM_CASES. libpq takes an empty salt, and
# keeps an iteration count past INT_MAX as its low 32 bits.
SCRAM_LIBPQ_DIFFERS = [
  "salt_empty", "incorrect server signature",
  "i_wraps_to_1", "incorrect server signature",
]
