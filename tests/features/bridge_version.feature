@bridge_version @cross_version @D
Feature: pool_bridge Cross-Version Protocol Adapter
  As a POOL operator bridging different protocol versions
  I want pool_bridge to support a --pool-version flag
  So that TCP clients can be forwarded to POOL endpoints using the current version or reserved PQC v3

  Background:
    Given the pool_bridge binary is built

  @smoke
  Scenario: Default pool_bridge version is the current POOL_VERSION
    When I run pool_bridge with no --pool-version flag
    Then the POOL connect request uses protocol version 4

  @smoke
  Scenario: --pool-version 4 explicitly requests the current version
    When I run pool_bridge with "--pool-version 4"
    Then the POOL connect request uses protocol version 4
    And no warning is emitted about unsupported versions

  Scenario: --pool-version 3 requests the post-quantum v3 suite
    When I run pool_bridge with "--pool-version 3"
    Then the POOL connect request uses protocol version 3
    And a log message is emitted indicating PQC mode

  Scenario: --pool-version 0 is rejected
    When I run pool_bridge with "--pool-version 0"
    Then pool_bridge exits with a non-zero status
    And the error output contains "--pool-version must be 4"

  Scenario: --pool-version 1 is rejected
    When I run pool_bridge with "--pool-version 1"
    Then pool_bridge exits with a non-zero status
    And the error output contains "--pool-version must be 4"

  Scenario: --pool-version 99 is rejected
    When I run pool_bridge with "--pool-version 99"
    Then pool_bridge exits with a non-zero status
    And the error output contains "--pool-version must be 4"

  @kernel_validation
  Scenario: Kernel rejects connect request with version > POOL_VERSION
    Given the POOL kernel module is loaded
    When a POOL_IOC_CONNECT ioctl is issued with pool_version = 5
    Then the ioctl returns -EINVAL

  @kernel_validation
  Scenario: Kernel accepts connect request with version = 0 (the default)
    Given the POOL kernel module is loaded
    When a POOL_IOC_CONNECT ioctl is issued with pool_version = 0
    Then the ioctl does not return -EINVAL due to version

  @kernel_validation
  Scenario: Kernel accepts connect request with version = 2
    Given the POOL kernel module is loaded
    When a POOL_IOC_CONNECT ioctl is issued with pool_version = 2
    Then the ioctl does not return -EINVAL due to version

  @kernel_validation
  Scenario: Kernel refuses removed version 1 and unbuilt PQC version 3
    Given the POOL kernel module is loaded
    When a POOL_IOC_CONNECT ioctl is issued with pool_version = 3
    Then the ioctl returns -EPROTONOSUPPORT

  Scenario: usage output documents --pool-version flag
    When I run pool_bridge with no arguments
    Then the usage text contains "--pool-version"
    And the usage text describes version 2 and version 3

  @backward_compatibility
  Scenario: Existing pool_bridge invocations without --pool-version continue to work
    Given I have a pool_bridge invocation without --pool-version
    When I run it
    Then pool_bridge starts normally with version 2
    And the behavior is identical to the previous release
