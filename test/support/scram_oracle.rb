# Checks test/support/scram_cases.rb against libpq itself, through the
# pg gem, on CRuby. It loads the gem, not this package:
#
#   ruby test/support/scram_oracle.rb
#
# Each case runs against a fake server on a localhost port that plays
# the case's steps and reads what the client sends between them.
require "pg"
require "socket"
require "openssl"
require "base64"
require_relative "scram_cases"

PASSWORD = "pencil"
SALT = "W22ZaJ0SNY7soEsUEjb6gQ=="
B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

def be_msg(kind, body)
  kind + [body.bytesize + 4].pack("N") + body
end

def auth_msg(code, data)
  be_msg("R", [code].pack("N") + data)
end

# The next message from the client, or nil once it sends none for a moment.
def client_msg(s)
  return nil unless IO.select([s], nil, nil, 0.3)
  kind = s.read(1)
  return nil if kind.nil?
  len = s.read(4).unpack1("N")
  [kind, s.read(len - 4)]
end

def signature(client_first_bare, server_first, client_final)
  salted = OpenSSL::KDF.pbkdf2_hmac(PASSWORD, salt: Base64.strict_decode64(SALT), iterations: 4096, length: 32, hash: "sha256")
  key = OpenSSL::HMAC.digest("sha256", salted, "Server Key")
  without_proof = client_final.sub(/,p=[^,]*\z/, "")
  Base64.strict_encode64(OpenSSL::HMAC.digest("sha256", key, client_first_bare + "," + server_first + "," + without_proof))
end

def play(s, steps)
  len = s.read(4).unpack1("N")
  s.read(len - 4)
  nonce = ""
  first_bare = ""
  server_first = ""
  client_final = ""
  steps.split("|").each do |step|
    kind, text = step.split(":", 2)
    if kind == "sasl" || kind == "mechs"
      names = kind == "sasl" ? ["SCRAM-SHA-256"] : text.split(",", -1).map { |n| n.gsub("{C}", ",") }
      s.write(auth_msg(10, names.map { |n| n + "\0" }.join + "\0"))
      m = client_msg(s)
      if m && m[0] == "p"
        rest = m[1].split("\0", 2)[1]
        first_bare = rest[4, rest[0, 4].unpack1("N")].sub(/\An,,/, "")
        nonce = first_bare[/r=([^,]*)/, 1].to_s
      end
    elsif kind == "ok"
      s.write(auth_msg(0, "") + be_msg("Z", "I"))
    elsif kind == "ready"
      s.write(be_msg("Z", "I"))
    elsif kind == "authok"
      s.write(auth_msg(0, ""))
    else
      sig = signature(first_bare, server_first, client_final)
      last = B64.index(sig[42]) ^ 1
      payload = text.gsub("{N}", nonce).gsub("{S}", SALT).gsub("{SIGNC}", sig[0, 42] + B64[last] + sig[43..])
      payload = payload.gsub("{SIG}", sig).gsub("{NUL}", "\0")
      s.write(auth_msg(kind == "cont" ? 11 : 12, payload))
      server_first = payload if payload.start_with?("r=")
      m = client_msg(s)
      client_final = m[1] if m && m[0] == "p"
    end
  end
  sleep 0.2
end

def libpq_result(steps)
  server = TCPServer.new("127.0.0.1", 0)
  port = server.addr[1]
  thread = Thread.new do
    s = server.accept
    play(s, steps)
  rescue IOError, SystemCallError
    nil
  ensure
    s&.close
  end
  begin
    c = PG.connect(host: "127.0.0.1", port: port, user: "u", dbname: "d", password: PASSWORD,
                   sslmode: "disable", gssencmode: "disable", connect_timeout: 5)
    c.close
    "connected"
  rescue PG::ConnectionBad => e
    e.message.sub(/\Aconnection to server at "127\.0\.0\.1", port \d+ failed: /, "").chomp
  ensure
    # closing the listener ends an accept that libpq never connected to
    server.close
    thread.kill unless thread.join(5)
  end
end

differs = Hash[*SCRAM_LIBPQ_DIFFERS]
failed = 0
checked = 0
i = 0
while i < SCRAM_CASES.length
  label, steps, want = SCRAM_CASES[i, 3]
  want = differs.fetch(label, want)
  got = libpq_result(steps)
  checked += 1
  if got != want
    failed += 1
    puts "MISMATCH " + label + "\n  table:  " + want + "\n  libpq:  " + got
  end
  i += 3
end
puts "scram oracle: " + checked.to_s + " cases, " + failed.to_s + " mismatched (libpq " + PG.library_version.to_s + ", pg " + PG::VERSION + ")"
exit(failed == 0 ? 0 : 1)
