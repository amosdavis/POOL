Feature: POOL Behavioral Numbers
  As a POOL operator
  I need to compute Behavioral Numbers (BNs) for POOL cryptographic primitives
  So that I can verify function behavior, not just binary structure, per Tenets T2 and T5

  # A Behavioral Number is:
  #   BN(f, V) = hex( SHA-256( f(v₁) ‖ f(v₂) ‖ … ‖ f(vₙ) ) )
  # i.e. exactly 64 lowercase hex characters. Comparison is case-insensitive.

  Background:
    Given the pool_behavioral_number tool is built

  # ---- Output validity ----

  @behavioral-number @charset
  Scenario: HMAC BN contains only lowercase hex digits
    When I compute the behavioral number for "hmac"
    Then the bn field should contain only lowercase hex characters
    And the bn field length should be exactly 64

  @behavioral-number @charset
  Scenario: AEAD BN contains only lowercase hex digits
    When I compute the behavioral number for "aead"
    Then the bn field should contain only lowercase hex characters
    And the bn field length should be exactly 64

  @behavioral-number @charset
  Scenario: HKDF BN contains only lowercase hex digits
    When I compute the behavioral number for "hkdf"
    Then the bn field should contain only lowercase hex characters
    And the bn field length should be exactly 64

  @behavioral-number @charset
  Scenario: ECDH BN contains only lowercase hex digits
    When I compute the behavioral number for "ecdh"
    Then the bn field should contain only lowercase hex characters
    And the bn field length should be exactly 64

  # ---- Reference values (RFC test vectors) ----

  @behavioral-number @reference
  Scenario: HMAC BN matches RFC 4231 Test Case 2 reference value
    When I compute the behavioral number for "hmac"
    Then the output hex should be "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    And the bn field should be "86ea816be859ea16764f6371c1b0e0b5577efb5e6e72b20ed5f683c503f8e80f"

  @behavioral-number @reference
  Scenario: AEAD BN matches RFC 7539 Section 2.8.2 reference value
    When I compute the behavioral number for "aead"
    Then the bn field should be "4e54427e462f3beb69677d39865c5da8d57f603a85f7bf71368dce8ec9b9933c"

  @behavioral-number @reference
  Scenario: HKDF BN matches RFC 5869 Test Case 1 reference value
    When I compute the behavioral number for "hkdf"
    Then the bn field should be "b421bf493199866037dfe54b7dc67467326bad6055cdb78e48525eb1db5841a8"

  @behavioral-number @reference
  Scenario: ECDH BN matches RFC 7748 Section 6.1 reference value
    When I compute the behavioral number for "ecdh"
    Then the output hex should be "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    And the bn field should be "dead45a1d43d6902aa9240b43c0d75a0b5fc750660590d6d45461cbfc4010684"

  # ---- Determinism ----

  @behavioral-number @determinism
  Scenario: HMAC BN is identical on repeated runs
    When I compute the behavioral number for "hmac"
    And I compute the behavioral number for "hmac" again
    Then both bn fields should be identical

  @behavioral-number @determinism
  Scenario: All primitive BNs are identical on repeated runs
    When I compute the behavioral number for "all"
    And I compute the behavioral number for "all" again
    Then all bn fields from both runs should be identical

  # ---- Self-consistency: bn is SHA-256 of the printed output ----

  @behavioral-number @consistency
  Scenario: HMAC BN is the SHA-256 of the output field
    When I compute the behavioral number for "hmac"
    Then the bn field should equal the SHA-256 of the output field

  @behavioral-number @consistency
  Scenario: ECDH BN is the SHA-256 of the output field
    When I compute the behavioral number for "ecdh"
    Then the bn field should equal the SHA-256 of the output field

  # ---- all subcommand ----

  @behavioral-number @all
  Scenario: all subcommand produces exactly four primitives
    When I compute the behavioral number for "all"
    Then the output should contain entries for "hmac", "aead", "hkdf", and "ecdh"

  @behavioral-number @all
  Scenario: all subcommand primitive BNs match individual runs
    When I compute the behavioral number for "all"
    And I separately compute the behavioral number for "hmac"
    Then the hmac bn from the "all" run should match the individual "hmac" bn

  # ---- --verify flag ----

  @behavioral-number @verify
  Scenario: verify exits zero when the expected BN matches
    When I verify the behavioral number for "hmac" with the correct expected BN
    Then the exit code should be 0

  @behavioral-number @verify
  Scenario: verify is case-insensitive
    When I verify the behavioral number for "hmac" with the correct expected BN in uppercase
    Then the exit code should be 0

  @behavioral-number @verify
  Scenario: verify exits non-zero when the expected BN does not match
    When I verify the behavioral number for "hmac" with an incorrect expected BN "deadbeef"
    Then the exit code should be non-zero
    And stderr should contain "VERIFY FAILED"
