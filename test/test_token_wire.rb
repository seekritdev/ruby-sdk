# frozen_string_literal: true
require "json"
require "socket"
$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "seekrit/sdk"
v = JSON.parse(File.read(File.expand_path("../testdata/vectors.json", __dir__)))
auth = Seekrit::Crypto.service_token_auth(v["token"])
raise "wrong auth" unless auth == v["authToken"]
def resolve_from_env(token, response)
  previous = ENV["SEEKRIT_TOKEN"]
  ENV["SEEKRIT_TOKEN"] = token
  server = TCPServer.new("127.0.0.1", 0)
  thread = Thread.new do
    socket = server.accept
    request = +""
    request << socket.read(1) until request.end_with?("\r\n\r\n")
    body = JSON.generate(response)
    socket.write("HTTP/1.1 200 OK\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
    socket.close
    request
  end
  values = Seekrit::Client.new(api_url: "http://127.0.0.1:#{server.addr[1]}").resolve
  [values, thread.value]
ensure
  ENV["SEEKRIT_TOKEN"] = previous
  server&.close
end

values, received = resolve_from_env(v["token"], v["resolve"])
raise "wrong legacy values" unless values == v["expectedManagedValues"]
raise "wrong header" unless received.include?("Bearer #{auth}\r\n")
raise "private key sent" if received.include?(v["token"].split(".")[2])

mixed = JSON.parse(File.read(File.expand_path("../testdata/ml-kem-1024.json", __dir__)))
values, = resolve_from_env(mixed["token"], v["resolve"])
raise "upgraded token lost legacy access" unless values == v["expectedManagedValues"]
raise "legacy-only resolve loaded Wasm" if defined?(Seekrit::PostQuantum)
values, received = resolve_from_env(mixed["token"], mixed["resolve"])
raise "wrong mixed values" unless values["RESULT"] == "postgres://group/db|from-mlkem-branch"
raise "missing grant negotiation" unless received.include?("grants=ml-kem-1024")
raise "wrong upgraded credential" unless received.include?("Bearer #{auth}\r\n")
raise "private key sent" if mixed["token"].split(".").last(2).any? { |part| received.include?(part) }
begin
  Seekrit::Crypto::TokenKey.parse(auth)
  raise "auth credential accepted as a private key"
rescue Seekrit::CryptoError
end
legacy = v["tokenId"] + "_" + v["token"].split(".")[2]
Seekrit::Crypto::TokenKey.parse(legacy)
begin
  Seekrit::Client.new(token: legacy)
  raise "legacy accepted for network use"
rescue Seekrit::CryptoError
end
puts "ok: legacy and mixed resolve from SEEKRIT_TOKEN, v2 auth only on HTTP, offline legacy key readable"
