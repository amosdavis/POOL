Feature: POOL Browser Extension
  As a user without the pool kernel modules installed
  I want a browser extension that enables POOL for HTTP traffic
  So that my HTTP traffic gets POOL's authentication and encryption
  And reaches only gateways that prove their POOL address

  Background:
    Given the extension source tree is present
    And the extension protocol constants match the kernel

  @extension
  Scenario: Extension manifest is valid
    When the manifest is parsed
    Then the manifest version is "3"
    And the manifest declares a service worker
    And the manifest declares a popup
    And the manifest declares a content script

  @extension
  Scenario: Fixed crypto suite with no fallback
    Given the extension crypto module is loaded
    When the crypto suite capability check runs
    Then only X25519, Ed25519, ChaCha20-Poly1305, HMAC-SHA256 and HKDF-SHA256 are used
    And no cipher fallback or negotiation code exists

  @extension
  Scenario: Packet header wire format matches the kernel
    Given the extension protocol module is loaded
    When a pool header is encoded with known values
    Then the wire format is exactly 80 bytes
    And the field layout matches linux/pool.h

  @extension
  # L3-09 removed the third HKDF expansion ("pool-seq-key") from the kernel,
  # so the extension must derive exactly the two labels the kernel derives.
  # The step asserts against the harness's own derived labels, not against a
  # grep of the source: the previous form matched the string inside the
  # comment explaining the removal, so it stayed green while asserting nothing.
  Scenario: HKDF key derivation matches the kernel labels
    Given the extension crypto module is loaded
    When keys are derived from a known shared secret
    Then the session, HMAC and sequence keys match the kernel derivation
    And the extension derives exactly the kernel's HKDF labels

  @extension
  Scenario: AEAD nonce construction matches the kernel C01 rule
    Given the extension crypto module is loaded
    When a nonce is constructed from an HMAC key prefix and sequence number
    Then the nonce is hmac_key[0..3] followed by the big-endian sequence

  @extension
  Scenario: The extension reproduces the shared protocol version 2 vectors
    Given the extension crypto module is loaded
    When the extension harness runs "hs2-vectors"
    Then the harness reports "hs2-vectors" passed

  @extension
  Scenario: Handshake completes against a kernel-faithful mock server
    Given a mock POOL server with kernel-identical handshake behavior
    When the extension client connects and performs the handshake
    Then the client reaches the ESTABLISHED state
    And the client solved the proof-of-work puzzle
    And the client proof is bound to the handshake transcript

  @extension @identity
  Scenario: A gateway that proves the expected POOL address is accepted
    Given a mock POOL server with kernel-identical handshake behavior
    When the extension harness runs "expected-address"
    Then the harness reports "expected-address" passed

  @extension @identity
  Scenario: A gateway that is not the expected POOL address is refused before any puzzle work
    Given a mock POOL server with kernel-identical handshake behavior
    When the extension harness runs "wrong-address"
    Then the harness reports "wrong-address" passed

  @extension @identity
  Scenario: A tampered key event log is refused before any puzzle work
    Given a mock POOL server with kernel-identical handshake behavior
    When the extension harness runs "tampered-kel"
    Then the harness reports "tampered-kel" passed

  @extension @identity
  Scenario: A puzzle seed not sealed by the certified handshake key is refused before solving
    Given a mock POOL server with kernel-identical handshake behavior
    When the extension harness runs "bad-seal"
    Then the harness reports "bad-seal" passed

  @extension @identity
  Scenario: A wrong ACK confirmation is refused
    Given a mock POOL server with kernel-identical handshake behavior
    When the extension harness runs "bad-confirm"
    Then the harness reports "bad-confirm" passed

  @extension @identity
  Scenario: A gateway refusal surfaces its reason
    Given a mock POOL server with kernel-identical handshake behavior
    When the extension harness runs "close-reason"
    Then the harness reports "close-reason" passed

  @extension @identity
  Scenario: A long key event log arrives in chunks without amplification
    Given a mock POOL server with kernel-identical handshake behavior
    When the extension harness runs "kel-chunking"
    Then the harness reports "kel-chunking" passed

  @extension @identity
  Scenario: A rotated key keeps the same POOL address
    Given a mock POOL server with kernel-identical handshake behavior
    When the extension harness runs "rotation"
    Then the harness reports "rotation" passed

  @extension @identity
  Scenario: A key event log rolled back to an older key is refused
    Given a mock POOL server with kernel-identical handshake behavior
    When the extension harness runs "stale-kel"
    Then the harness reports "stale-kel" passed

  @extension @identity
  Scenario: A gateway URL pinned to one address refuses another identity
    Given a mock POOL server with kernel-identical handshake behavior
    When the extension harness runs "pin-mismatch"
    Then the harness reports "pin-mismatch" passed

  @extension
  Scenario: Established session exchanges authenticated encrypted data
    Given a mock POOL server with kernel-identical behavior
    And the extension client is connected
    When data is sent over the POOL session
    Then every data packet carries a valid HMAC
    And every data packet payload is encrypted with ChaCha20-Poly1305
    And the server receives the exact plaintext bytes

  @extension
  Scenario: Tampered packets are rejected
    Given a mock POOL server with kernel-identical behavior
    And the extension client is connected
    When a packet is modified in flight
    Then the client detects the HMAC verification failure
    And the session does not deliver the tampered payload

  @extension
  Scenario: Replayed packets are rejected
    Given a mock POOL server with kernel-identical behavior
    And the extension client is connected
    When the same data packet is delivered twice
    Then the second delivery is rejected by the replay window

  @extension
  Scenario: Large messages are fragmented and reassembled
    Given a mock POOL server with kernel-identical behavior
    And the extension client is connected
    When a 100 KB message is sent over the session
    Then the message is split into POOL fragments
    And the receiver reassembles the exact original bytes

  @extension
  Scenario: HTTP requests are proxied over POOL
    Given a mock POOL server with kernel-identical behavior
    And the extension client is connected
    When an HTTP request is fetched through the POOL session
    Then the request is serialized as HTTP/1.1 origin-form
    And the response is parsed from the POOL channel data
    And the fetched status code and body match the server response

  @extension
  Scenario: Gateway failure surfaces an error
    Given the extension client is configured
    When the gateway is unreachable
    Then the connection attempt fails with a gateway error
    And no fallback to plaintext TCP occurs
