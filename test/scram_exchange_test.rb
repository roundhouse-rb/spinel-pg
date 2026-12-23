# SCRAM-SHA-256 exchanges with a misbehaving server, from
# test/support/scram_cases.rb, through PgClientCore with a scripted
# server: each connects or fails as libpq 18 does. Dual-runtime.
require "pg/wire"
require "pg/scram"
require "pg/client"
require_relative "support/scram_cases"

class ScramScript
  def initialize(chunks)
    @chunks = chunks
    @i = 0
  end

  def write(data)
    data.bytesize
  end

  def read_some(max)
    if @i >= @chunks.length
      return ""
    end
    c = @chunks[@i]
    @i = @i + 1
    c.b
  end

  def close
    0
  end
end

NONCE = "rOprNGfwEbeRWgbNEkqO"
SALT = "W22ZaJ0SNY7soEsUEjb6gQ=="
B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
NUL = [0].pack("C*")
SERVER_KEY = PgSha256.hmac(PgSha256.pbkdf2("pencil", PgBase64.decode(SALT), 4096), "Server Key")

def auth_msg(code, data)
  body = PgWire.be32(code) + data
  "R" + PgWire.be32(body.bytesize + 4) + body
end

def signature(server_first)
  snonce = PgScram.attr_of(server_first, "r")
  PgBase64.encode(PgSha256.hmac(SERVER_KEY, "n=,r=" + NONCE + "," + server_first + ",c=biws,r=" + snonce))
end

def payload_of(text, server_first)
  sig = signature(server_first)
  last = B64.index(sig.byteslice(42, 1)) ^ 1
  noncanon = sig.byteslice(0, 42) + B64.byteslice(last, 1) + sig.byteslice(43, sig.bytesize - 43)
  out = text.gsub("{N}", NONCE).gsub("{S}", SALT).gsub("{SIGNC}", noncanon).gsub("{SIG}", sig)
  parts = out.split("{NUL}")
  joined = parts[0].to_s
  k = 1
  while k < parts.length
    joined = joined + NUL + parts[k]
    k = k + 1
  end
  joined
end

def chunks_of(steps)
  chunks = []
  server_first = ""
  steps.split("|").each do |step|
    colon = step.index(":")
    kind = colon.nil? ? step : step.byteslice(0, colon)
    text = colon.nil? ? "" : step.byteslice(colon + 1, step.bytesize - colon - 1)
    if kind == "sasl" || kind == "mechs"
      names = kind == "sasl" ? "SCRAM-SHA-256" : text
      list = ""
      names.split(",").each { |n| list = list + n.gsub("{C}", ",") + NUL }
      chunks.push(auth_msg(10, list + NUL))
    elsif kind == "ok"
      chunks.push(auth_msg(0, "") + "Z" + PgWire.be32(5) + "I")
    elsif kind == "ready"
      chunks.push("Z" + PgWire.be32(5) + "I")
    elsif kind == "authok"
      chunks.push(auth_msg(0, ""))
    else
      payload = payload_of(text, server_first)
      chunks.push(auth_msg(kind == "cont" ? 11 : 12, payload))
      if payload.start_with?("r=")
        server_first = payload
      end
    end
  end
  chunks
end

def client_result(steps)
  c = PgClientCore.new(ScramScript.new(chunks_of(steps)), "user", "db", "pencil", NONCE)
  begin
    c.connect!
    c.ready? ? "connected" : "not ready"
  rescue PG::ConnectionBad => e
    msg = e.message
    msg.start_with?("pg: ") ? msg.byteslice(4, msg.bytesize - 4) : msg
  end
end

i = 0
while i < SCRAM_CASES.length
  label = SCRAM_CASES[i]
  want = SCRAM_CASES[i + 2]
  got = client_result(SCRAM_CASES[i + 1])
  if got != want
    raise "failed: " + label + "\n  want: " + want + "\n  got:  " + got
  end
  puts label + " " + (got == want).to_s
  i = i + 3
end
