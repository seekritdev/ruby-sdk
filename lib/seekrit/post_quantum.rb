# frozen_string_literal: true

require "json"
require "wasmtime"

module Seekrit
  # Compile the bundled reader once. Every call gets private memory and no host imports.
  module PostQuantum
    ENGINE = Wasmtime::Engine.new
    READER = Wasmtime::Module.from_file(ENGINE, File.join(__dir__, "resolve.wasm"))

    def self.unwrap_grants(token_id, seed, org_id, layers)
      grants = layers.map { |layer| layer.slice("environmentId", "keyGeneration", "recipient", "wrappedDek") }
      payload = JSON.generate(tokenId: token_id, seed: seed, orgId: org_id, grants: grants)
      instance = Wasmtime::Instance.new(Wasmtime::Store.new(ENGINE), READER, [])
      memory = instance.export("memory").to_memory
      memory.write(instance.invoke("seekrit_prepare", payload.bytesize), payload)
      length = instance.invoke("seekrit_unwrap_grants")
      raise CryptoError, "environment grant authentication failed" unless length == grants.size * 32

      ptr = instance.invoke("seekrit_output")
      keys = Array.new(grants.size) { |index| memory.read(ptr + index * 32, 32) }
      instance.invoke("seekrit_prepare", 0)
      keys
    rescue Wasmtime::Error
      raise CryptoError, "could not unwrap environment keys"
    end
  end
end
