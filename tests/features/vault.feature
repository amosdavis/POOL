@vault
Feature: POOL Vault File Transfer
  The pool_vault application moves files between a directory one node
  serves and the nodes it admits, over POOL sessions. A server admits
  only the POOL addresses its rules name, as the handshake proved them,
  and a client names the address the server must prove. It must handle
  push/pull, error conditions and refusals correctly.

  Background:
    Given the POOL kernel module is loaded
    And a POOL listener is started on port 9253

  # 4.1 CRITICAL — Basic push and pull
  @critical
  Scenario: Push a file to a vault server and pull it back
    Given a vault server is serving directory "/tmp/pool_vault_test"
    When I push a 1024-byte test file to the vault server
    Then the push completes successfully
    And the file exists on the vault server at the expected path
    When I pull the file back from the vault server
    Then the pull completes successfully
    And the pulled file matches the original byte-for-byte

  # 4.2 CRITICAL — Large file transfer
  @critical
  Scenario: Push a large file requiring multiple chunks
    Given a vault server is serving directory "/tmp/pool_vault_test"
    When I push a 1048576-byte test file to the vault server
    Then the push completes successfully
    And the file exists on the vault server at the expected path

  # 4.3 HIGH — File not found on pull
  @high
  Scenario: Pull a nonexistent file returns an error
    Given a vault server is serving directory "/tmp/pool_vault_test"
    When I attempt to pull a nonexistent file "/no_such_file.dat"
    Then the pull fails with an error message
    And no partial file is created locally

  # 4.4 HIGH — Permission denied on push
  @high
  Scenario: Push to a read-only directory returns an error
    Given a vault server is serving directory "/tmp/pool_vault_readonly"
    And the vault serve directory is read-only
    When I attempt to push a file to the vault server
    Then the push fails with a permission error

  # 4.5 HIGH — Zero-byte file
  @high
  Scenario: Push and pull a zero-byte file
    Given a vault server is serving directory "/tmp/pool_vault_test"
    When I push a 0-byte test file to the vault server
    Then the push completes successfully
    When I pull the file back from the vault server
    Then the pull completes successfully
    And the pulled file is empty

  # 4.6 MEDIUM — Status command
  @medium
  Scenario: Vault status reports security guarantees
    When I run pool_vault status
    Then the output includes "ChaCha20-Poly1305"
    And the output includes "ML-KEM-768"
    And the output includes "X25519"

  # 4.7 HIGH — Deny by default
  @high
  Scenario: A vault server with no allow rule refuses to start
    When I start a vault server on directory "/tmp/pool_vault_test" with no allow rule
    Then the vault server refuses to start because no peer is allowed

  # 4.8 HIGH — A peer no rule names is refused
  @high
  Scenario: A node the rules do not name cannot push
    Given a vault server is serving directory "/tmp/pool_vault_test" to another node only
    When I attempt to push a file to the vault server
    Then the push fails because the server ended the session

  # 4.9 HIGH — Read-only access
  @high
  Scenario: A node allowed read-only can pull but not push
    Given a vault server is serving directory "/tmp/pool_vault_test" read-only to this node
    And the serve directory holds a 512-byte file "/shared.dat"
    When I attempt to push a file to the vault server
    Then the push fails with a permission error
    When I pull "/shared.dat" from the vault server
    Then the pull completes successfully
    And the pulled file matches the original byte-for-byte
