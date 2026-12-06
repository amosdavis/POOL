Feature: Phase 1 fixes
  # The highest-value Linux core fixes that landed with no behavioural coverage.
  #
  # Each scenario here names the fix it pins. They were written after the fact,
  # which is the point: a fix merged into a green suite is indistinguishable
  # from a fix that was never needed until something asserts on it. Every step
  # body below reads the Linux source and fails when the fix is reverted, so
  # reverting a fix turns the run red rather than leaving it silently green.
  #
  #   L1-03   linux/pool_data.c   fragment budget clamps in uint32
  #   MISC-01 linux/pool_journal.c 0xA5 degraded sentinel on unhashed entries
  #   L5-02   relay/pool_relay.c  -EMSGSIZE drained from the forward path
  #   L5-02b  relay/pool_relay.c  a forward larger than the forward buffer
  #   L5-03   relay/pool_relay.c  state file magic / version / SHA-256 header
  #   SESS-04 linux/pool_session.c pool_session_install_keys + POOL_STATE_REKEYING

  @phase1 @linux
  Scenario: L1-03 - A fragment budget below the header size fails, not wraps
    Given a POOL data path with a path MTU below the fragment header
    When the fragment loop computes its payload budget
    Then the budget is clamped to the path MTU
    And a zero budget fails with EMSGSIZE rather than truncating
    And the data MTU floor is an unsigned quantity

  @phase1 @linux
  Scenario: MISC-01 - A journal entry nobody hashed is marked, not zeroed
    Given a POOL journal whose SHA-256 transform has failed
    When an entry is appended
    Then the unhashed journal entry carries the degraded sentinel
    And the degraded marker is published to procfs

  @phase1 @linux
  Scenario: L5-02 - The relay drains a forward that reports EMSGSIZE
    Given a running POOL relay with a bounded forward buffer
    When a forward reports EMSGSIZE
    Then the relay drains the EMSGSIZE report
    And the peer channel keeps draining

  # L5-02's drain is only exercised by a forward the ordinary buffer cannot
  # hold. Without this scenario the -EMSGSIZE branch is dead code as far as the
  # suite is concerned: RELAY_BUF_SIZE is 4096 and a peer's data_len is a
  # uint16_t, so anything above 4096 and up to POOL_MAX_PAYLOAD arrives here
  # and must be drained rather than wedging the peer's channel forever.
  @phase1 @linux
  Scenario: L5-02b - A forward larger than the forward buffer is drained
    Given a relay forward buffer bounded by RELAY_BUF_SIZE
    When a peer queues a message larger than that buffer
    Then the relay re-issues the receive into a drain buffer
    And the drain buffer holds any message the module can queue
    And the oversized message is discarded, not forwarded truncated

  @phase1 @linux
  Scenario: L5-03 - The relay state file proves itself before it is trusted
    Given a POOL relay state file on disk
    When load_state reads it
    Then the relay state file carries a magic, a version and a SHA-256
    And load_state refuses the file unless all three agree

  @phase1 @linux
  # The last step is worded for the Linux engine deliberately: the same
  # sentence in failure_modes.feature (RT-K05) is registered against the
  # Windows driver's window, and godog takes the first registered definition
  # for a step text. Two engines, two step texts, both asserted.
  Scenario: SESS-04 - Both halves of a rekey run through one install helper
    Given a POOL session in the established state
    When the rekey helper installs fresh keys
    Then pool_session_install_keys derives and installs the new keys
    And the Linux receive window is wiped with the new keys

  @phase1 @linux
  Scenario: L3-01 - POOL_STATE_REKEYING is a state the session reaches
    Given a POOL session that has just installed rekeyed keys
    When the peer answers under the new keys
    Then the session returns to ESTABLISHED once the peer answers
    And a rekey is only started from an established session
