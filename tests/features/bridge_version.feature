@bridge_version @cross_version @D
Feature: pool_bridge protocol version flag
  As a POOL operator bridging TCP clients onto POOL
  I want pool_bridge's --pool-version flag to name the one version POOL speaks
  So that a bridge never asks for a suite the endpoints do not use

  POOL speaks one wire version, POOL_VERSION 5: X25519 with ML-KEM-768 in the
  handshake and per-direction ChaCha20-Poly1305 keys after it. Nothing is
  negotiated, so the flag accepts that version and nothing else, and the
  module refuses any other.

  Background:
    Given the pool_bridge binary is built

  @smoke
  Scenario: Default pool_bridge version is the current POOL_VERSION
    When I run pool_bridge with no --pool-version flag
    Then the POOL connect request uses protocol version 5

  @smoke
  Scenario: --pool-version 5 explicitly requests the current version
    When I run pool_bridge with "--pool-version 5"
    Then the POOL connect request uses protocol version 5
    And no warning is emitted about unsupported versions

  Scenario Outline: --pool-version <version> is rejected
    When I run pool_bridge with "--pool-version <version>"
    Then pool_bridge exits with a non-zero status
    And the error output contains "--pool-version must be 5"

    Examples:
      | version |
      | 0       |
      | 1       |
      | 3       |
      | 4       |
      | 99      |

  @kernel_validation
  Scenario: Kernel refuses a connect request with a version above POOL_VERSION
    Given the POOL kernel module is loaded
    When a POOL_IOC_CONNECT ioctl is issued with pool_version = 6
    Then the ioctl returns -EPROTONOSUPPORT

  @kernel_validation
  Scenario: Kernel accepts connect request with version = 0 (the default)
    Given the POOL kernel module is loaded
    When a POOL_IOC_CONNECT ioctl is issued with pool_version = 0
    Then the ioctl does not refuse the version

  @kernel_validation
  Scenario: Kernel accepts connect request with version = 5 (POOL_VERSION)
    Given the POOL kernel module is loaded
    When a POOL_IOC_CONNECT ioctl is issued with pool_version = 5
    Then the ioctl does not refuse the version

  @kernel_validation
  Scenario Outline: Kernel refuses the retired version <version>
    Given the POOL kernel module is loaded
    When a POOL_IOC_CONNECT ioctl is issued with pool_version = <version>
    Then the ioctl returns -EPROTONOSUPPORT

    Examples:
      | version |
      | 1       |
      | 2       |
      | 3       |
      | 4       |

  Scenario: usage output documents --pool-version flag
    When I run pool_bridge with no arguments
    Then the usage text contains "--pool-version"
    And the usage text names the current version and its suite

  @backward_compatibility
  Scenario: Existing pool_bridge invocations without --pool-version continue to work
    Given I have a pool_bridge invocation without --pool-version
    When I run it
    Then pool_bridge starts normally with version 5
    And the behavior is identical to the previous release
