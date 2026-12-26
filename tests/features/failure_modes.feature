Feature: POOL Failure Mode Mitigations
  As a POOL implementer
  I need all 52 identified failure modes to be properly mitigated
  So that POOL is secure and robust for ubiquitous deployment

  # ---- Category 1: Cryptography (C01-C07) ----

  @crypto
  Scenario: C01 - Nonce uses session-unique prefix instead of zeros
    Given a POOL session with established crypto state
    When the nonce is constructed for encryption
    Then bytes 0-3 of the nonce should contain the traffic key's own prefix, not zeros
    And bytes 4-11 should contain the big-endian sequence number

  @crypto
  Scenario: C02 - ECDH without curve25519 KPP fails hard
    Given a POOL crypto context with no hardware ECDH
    When the ECDH function is called
    Then it should return an error refusing to proceed
    And no SHA256 downgrade and no reduced-security cipher is used

  @crypto
  Scenario: C03 - HKDF rejects invalid output lengths
    Given a POOL HKDF context
    When HKDF is called with okm_len 0
    Then it should return EINVAL
    When HKDF is called with okm_len exceeding 255 times 32
    Then it should return EINVAL

  @crypto
  Scenario: C04 - Rekey triggers after packet threshold
    Given a POOL session with established crypto state
    When packets_since_rekey reaches POOL_REKEY_PACKETS
    Then a rate-limited rekey info message should be logged

  @crypto
  Scenario: C05 - PQC CBD uses aligned memory access
    Given a POOL PQC context
    When the noise sampler processes an input buffer
    Then it should read each 32-bit word without a pointer cast
    And it should not cause unaligned access faults on ARM

  @crypto
  Scenario: C06 - PQC operations propagate their error codes
    Given a POOL PQC context
    When the RNG fails during ML-KEM key generation
    Then the error code should be propagated to the caller
    When the RNG fails during ML-KEM encapsulation
    Then the error code should be propagated to the caller

  @crypto
  Scenario: C07 - PQC keygen fails if its workspace allocation fails
    Given a POOL PQC context
    When the workspace allocation fails during keygen
    Then keygen should return the allocation error code
    And no partial secret key should be generated

  # ---- Category 2: Network Transport (N01-N07) ----

  @network
  Scenario: N01 - TCP connect has 10-second timeout
    Given a POOL node attempting TCP connection
    When connecting to an unreachable peer
    Then the connection attempt should timeout within 10 seconds
    And not block indefinitely

  @network
  Scenario: N02 - Sequence replay outside window is discarded
    Given a POOL session with established crypto state
    And the highest received sequence is 100
    When a packet with sequence number 30 arrives
    Then the packet should be silently discarded as outside replay window
    When a packet with sequence number 80 arrives
    Then the packet should be accepted as within replay window

  @network
  Scenario: N03 - Source IP validation on raw socket
    Given a POOL raw transport session with peer IP 192.168.1.1
    When a packet arrives from IP 192.168.1.2 matching the session ID
    Then the packet should be rejected with a rate-limited warning
    And not delivered to the session RX queue

  @network
  Scenario: N04 - RX queue depth limited to POOL_RX_QUEUE_MAX
    Given a POOL raw transport session
    When the RX queue contains POOL_RX_QUEUE_MAX entries
    And another packet arrives for the session
    Then the packet should be dropped with a rate-limited warning
    And the queue depth should not exceed POOL_RX_QUEUE_MAX

  @network
  Scenario: N05 - Session lookup under mutex protection
    Given a POOL raw transport listener
    When looking up sessions by session ID
    Then the sessions_lock mutex should be held during iteration
    And no use-after-free is possible from concurrent session deletion

  @network
  Scenario: N06 - Peer table uses LRU eviction when full
    Given a POOL peer discovery table with 256 active peers
    When a new peer announces itself
    Then the oldest non-static peer should be evicted
    And the new peer should be added to the table

  @network
  Scenario: N07 - Announce processing is rate-limited
    Given a POOL peer discovery listener
    When announces arrive faster than every 100 milliseconds
    Then excess announces should be silently dropped
    And the peer table should not churn excessively

  # ---- Category 3: Session / Data Path (S01-S06) ----

  @session
  Scenario: S01 - kthread failure does not leak session resources
    Given a POOL session being established
    When kthread_run fails for the rx_thread
    Then pool_session_free should be called
    And all session resources should be released

  @session
  Scenario: S02 - Fragment cleanup holds rx_lock
    Given a POOL session with active fragment reassembly
    When pool_session_free is called
    Then the rx_lock should be held while freeing fragment buffers
    And no race with concurrent rx_thread fragment writes

  @session
  Scenario: S03 - Fragment reassembly validates bounds
    Given a POOL session receiving fragmented data
    When a fragment with offset plus length exceeding total_len arrives
    Then the fragment should be rejected
    And no heap overflow should occur

  @session
  Scenario: S04 - Fragment slots use LRU eviction when full
    Given a POOL session with all 16 fragment slots occupied
    When a new fragment sequence begins
    Then the oldest incomplete fragment should be evicted
    And the new fragment should use the freed slot

  @session
  Scenario: S05 - Config operations use mutex protection
    Given a POOL config subsystem
    When concurrent CONFIG packets arrive from different sessions
    Then config_lock mutex should serialize all config operations
    And no race condition on current_config

  @session
  Scenario: S06 - MTU binary search handles lo equals hi
    Given a POOL session performing MTU discovery
    When the probe range collapses to lo equals hi
    Then MTU discovery should declare complete
    And no further probes should be sent

  # ---- Category 4: Module Lifecycle (M01-M05) ----

  @lifecycle
  Scenario: M01 - Sessions closed before workqueue flush
    Given a POOL kernel module shutting down
    When pool_exit is called
    Then all sessions should be closed first
    And then the workqueue should be flushed
    And no flushed work should reference freed sessions

  @lifecycle
  Scenario: M02 - Channel ioctl validates bounds
    Given a POOL session with channel subscriptions
    When a CHANNEL ioctl requests channel 256
    Then it should return EINVAL
    And no out-of-bounds write should occur

  @lifecycle
  Scenario: M03 - Ioctl acquires module reference
    Given a POOL kernel module
    When an ioctl is called
    Then try_module_get should be called first
    And module_put should be called on all exit paths
    And ioctl during module unload should return ENODEV

  @lifecycle
  Scenario: M04 - procfs reader holds sessions_lock
    Given a POOL kernel module with active sessions
    When /proc/pool/sessions is read
    Then sessions_lock should be held during iteration
    And no use-after-free from concurrent session deletion

  @lifecycle
  Scenario: M05 - Heartbeat waits for sessions_ready
    Given a POOL kernel module initializing
    When the heartbeat thread starts before session_init completes
    Then the heartbeat should wait for sessions_ready flag
    And not access uninitialized session data

  # ---- Category 5: Platform (W01-W04, D01-D03) ----

  @platform @windows
  Scenario: W01 - Windows fails hard when ChaCha20-Poly1305 unavailable
    Given a POOL Windows node on pre-1903 Windows
    When BCrypt ChaCha20-Poly1305 is unavailable
    Then the implementation should fail with an error
    And no fallback cipher should be used

  @platform @windows
  Scenario: W02 - Windows uses real X25519 ECDH
    Given a POOL Windows node
    When X25519 shared secret is computed
    Then BCrypt ECDH with Curve25519 should be used
    And not SHA-256 hash of sorted keys

  @platform @windows
  Scenario: W03 - Windows named pipe has DACL restricting access
    Given a POOL Windows service with control pipe
    When the named pipe is created
    Then a DACL should restrict access to SYSTEM and Administrators
    And local unprivileged users should not be able to connect

  @platform @windows
  Scenario: W04 - Windows pipe validates command length
    Given a POOL Windows service receiving pipe commands
    When a command with len exceeding bytes_read arrives
    Then the command should be rejected
    And no buffer overflow should occur

  @platform @macos
  Scenario: D01 - macOS uses OpenSSL ChaCha20-Poly1305
    Given a POOL macOS node
    When AEAD encryption is performed
    Then OpenSSL EVP ChaCha20-Poly1305 should be used
    And not the XOR-based placeholder

  @platform @macos
  Scenario: D02 - macOS uses OpenSSL X25519
    Given a POOL macOS node
    When X25519 keypair is generated
    Then OpenSSL EVP_PKEY X25519 should be used
    And not CC_SHA256 derivation

  @platform @macos
  Scenario: D03 - macOS daemon validates command length
    Given a POOL macOS daemon receiving socket commands
    When a command with len exceeding bytes_read arrives
    Then the command should be rejected
    And no buffer overflow should occur

  # ---- Category 6: Userspace Tools (U01-U07) ----

  @userspace
  Scenario: U01 - Vault rejects path traversal attempts
    Given a POOL vault server serving a directory
    When a client requests path "../../etc/passwd"
    Then the request should be rejected
    And the response should indicate path traversal denied

  @userspace
  Scenario: U02 - Vault validates path length against buffer
    Given a POOL vault server serving a directory
    When a client sends a path exceeding VAULT_MAX_PATH
    Then the request should be rejected before buffer copy
    And no stack buffer overflow should occur

  @userspace
  Scenario: U03 - Bridge shutdown collects threads before join
    Given a POOL bridge with active bidirectional threads
    When the bridge shuts down
    Then thread handles should be collected under lock
    And lock should be released before joining threads
    And no use-after-free should occur

  @userspace
  Scenario: U04 - Bridge allocation uses safe slot selection
    Given a POOL bridge with concurrent connection attempts
    When two connections try to allocate the same slot
    Then only one should succeed
    And no double allocation should occur

  @userspace
  Scenario: U05 - Relay uses properly sized buffer
    Given a POOL relay forwarding packets
    When a packet of 109 bytes is received
    Then the receive buffer should be at least 4096 bytes
    And no stack overflow should occur

  @userspace
  Scenario: U06 - Relay state access is mutex-protected
    Given a POOL relay with concurrent connections
    When state is accessed from multiple threads
    Then pthread_mutex_lock should protect all state access
    And no data race should occur

  @userspace
  Scenario: U07 - Shim logs warning for out-of-bounds FD
    Given a POOL shim intercepting socket calls
    When a file descriptor exceeding POOL_SHIM_MAX_FDS is returned
    Then a warning should be logged
    And the FD should not be stored in the tracking array

  # ---- Category 7: Protocol / Spec (P01-P13) ----

  @protocol
  Scenario: P01 - Nonce construction prevents collision
    Given the POOL protocol specification
    Then section 13.1 should mandate a per-key prefix in nonce bytes 0-3
    And rekeying before sequence counter reaches 2^63

  @protocol
  Scenario: P02 - Challenge secret rotates every 5 minutes
    Given a POOL server
    When the challenge secret is 300 seconds old
    Then it should be rotated
    And the previous secret should remain valid for 600 seconds

  @protocol
  Scenario: P03 - HMAC uses constant-time comparison
    Given the POOL protocol specification
    Then section 13.3 should mandate crypto_memneq for HMAC verification
    And prohibit standard memcmp for authentication tags

  @protocol
  Scenario: P04 - Fragment limits are specified
    Given the POOL protocol specification
    Then section 13.4 should specify max 16 concurrent fragment slots
    And 5-second timeout per incomplete fragment
    And LRU eviction when slots are full

  @protocol
  Scenario: P05 - MTU probes are rate-limited
    Given the POOL protocol specification
    Then section 13.5 should limit probes to 1 per second per peer
    And require authentication on probe responses

  @protocol
  Scenario: P06 - Rekey tie-breaking is deterministic
    Given the POOL protocol specification
    Then section 13.6 should define lower session_id wins rekey tie
    And include monotonic epoch numbers

  @protocol
  Scenario: P07 - Config silence means confirmation
    Given the POOL protocol specification
    Then section 13.7 should treat silence as config confirmation
    And require 3 retry attempts with exponential backoff

  @protocol
  Scenario: P08 - Compression oracle risk is documented
    Given the POOL protocol specification
    Then section 13.10 should document CRIME-style attack risk
    And recommend disabling compression for sensitive data

  @protocol
  Scenario: P09 - CRC32 birthday bound is documented
    Given the POOL protocol specification
    Then section 13.11 should document the 2^16 collision bound
    And recommend SHA-256 truncated for large deployments

  @protocol
  Scenario: P10 - INIT packets require timestamps
    Given the POOL protocol specification
    Then section 13.8 should require 64-bit timestamps in INIT
    And reject timestamps outside 30-second window

  @protocol
  Scenario: P11 - Minimum puzzle difficulty is enforced
    Given the POOL protocol specification
    Then section 13.8 should require minimum puzzle difficulty of 16

  @protocol
  Scenario: P12 - Cipher agility roadmap exists
    Given the POOL security specification
    Then section 8 should define cipher suite identifiers
    And negotiation rules for future cipher suites
    And emergency cipher rotation procedure

  @protocol
  Scenario: P13 - Version downgrade prevention
    Given the POOL protocol specification
    Then section 13.9 should require recording peer max version
    And rejecting connections at lower version from known peers

  # ---- Forward-compatibility robustness (unknown codes) ----
  # As the protocol advances and IANA registries for packet types, flags,
  # and error codes are established (Section 16), implementations must
  # handle unknown values gracefully rather than crashing. These scenarios
  # verify the state machine's allowlist approach and defensive parsing.

  @protocol @robustness
  Scenario: ROB-01 - Unknown packet types are rejected by the state machine allowlist
    Given the POOL state machine definition
    When an unknown packet type is evaluated against the valid-packet allowlist
    Then pool_state_valid_packet should return false for any type not in the allowlist
    And the session state should not change on an unknown type

  @protocol @robustness
  Scenario: ROB-02 - Packet type range is bounded and documented
    Given the POOL protocol definitions
    Then the maximum defined packet type should be POOL_PKT_JOURNAL 0xB
    And packet type values 0xC through 0xFF should not appear in the valid-packet allowlist

  @protocol @robustness
  Scenario: ROB-03 - Reserved flag bits are documented
    Given the POOL protocol definitions
    Then the flag field definition should document reserved bits
    And reserved bits should be ignored or rejected per the specification

  @protocol @robustness
  Scenario: ROB-04 - Error code table is bounded
    Given the POOL protocol definitions
    Then the maximum defined error code should be POOL_ERR_VERSION_MISMATCH 0x0A
    And unknown error code values should be handled without crashing

  @protocol @robustness
  Scenario: ROB-05 - Unknown codes are counted as protocol errors
    Given the POOL state machine definition
    When an unknown packet type is received in any state
    Then it should be counted as a protocol error via telemetry
    And no crash or memory corruption should occur

  # ---- Category 8: Windows kernel path (RT-K01 - RT-K09) ----
  #
  # W01-W04 above all target pool_service.exe, the userspace service. Nothing
  # in this file used to touch pool.sys, so the Windows *kernel* path had no
  # failure-mode coverage at all. The RT-K family (spec/RUNTIME_INTEGRITY.md
  # section 2.6) is the Windows analogue of the RT-C/RT-S/RT-A families: each
  # mode below is asserted against windows/driver/, not against a binary that
  # may not be built on the host running the suite.

  @platform @windows @kernel @rtk
  Scenario: RT-K01 - Driver unload order frees what an IRP still uses
    Given the POOL Windows kernel driver pool.sys
    When the RT-K01 driver is unloaded
    Then the unloading flag is set before any pool is freed
    And the open handle and IRP counts are drained to zero first
    And WFP, sessions, WSK and crypto are torn down last

  @platform @windows @kernel @rtk
  Scenario: RT-K02 - WFP callout fails closed when it has no flow context
    Given the POOL Windows kernel driver pool.sys
    When a stream callout runs without a flow context
    Then the connection is dropped rather than passed through
    And the ALE callout rejects rather than silently accepts

  @platform @windows @kernel @rtk
  Scenario: RT-K02 - The interception port list is configurable, not fixed
    Given the POOL Windows kernel driver pool.sys
    When the driver reads its interception ports
    Then the list comes from the POOLDriver Parameters registry value
    And a missing or malformed value falls back to the default port
    And each entry is preferred for POOL with plain TCP left as the fallback
    And the MSI writes that value at install

  @platform @windows @kernel @rtk
  Scenario: RT-K02 - The port-list parse is run, not merely described
    Given the POOL Windows kernel driver pool.sys
    When the parse that reads the list is run on its own cases
    Then a comma inside one element yields two ports
    And a value that wraps 2^32 is not taken for a port
    And a list longer than the array says how much was lost

  @platform @windows @kernel @rtk
  Scenario: RT-K03 - Every allocation is non-paged and memory-bounded
    Given the POOL Windows kernel driver pool.sys
    When a received payload is charged against the session limits
    Then the allocation is NonPagedPoolNx
    And the queue is bounded by bytes, not by packet count

  @platform @windows @kernel @rtk
  Scenario: RT-K04 - The buffered IOCTL boundary validates every length
    Given the POOL Windows kernel driver pool.sys
    When an IOCTL dispatches with an oversized payload
    Then the request fails with EMSGSIZE rather than being truncated
    And every case validates inLen and outLen against its struct

  @platform @windows @kernel @rtk
  Scenario: RT-K05 - Per-key replay windows are selected by AEAD key
    Given the POOL Windows kernel driver pool.sys
    When a packet arrives during a rekey
    Then the packet is matched against the window of the receiving key that opens it
    And the new receiving key's window starts empty when it is staged

  @platform @windows @kernel @rtk
  Scenario: RT-K06 - The handshake replay cache fails closed when full
    Given the POOL Windows kernel driver pool.sys
    When the handshake replay cache is full
    Then a new handshake is refused with NOSPC rather than evicting a slot
    And a live tag match returns CONNRESET

  @platform @windows @kernel @rtk
  Scenario: RT-K07 - The driver attests its own loaded image
    Given the POOL Windows kernel driver pool.sys
    When the integrity tick runs
    Then the loaded image's executable sections are re-hashed with SHA-256
    And a mismatch fails the integrity latch
    And the comparison is constant time

  @platform @windows @kernel @rtk
  Scenario: RT-K08 - A degraded Windows journal is distinguishable
    Given the POOL Windows kernel driver pool.sys
    When the journal SHA-256 transform fails
    Then the chain head is not published as a meaningful value
    And the degraded marker survives publication to the peer

  @platform @windows @kernel @rtk
  Scenario: RT-K09 - The RNG failure count is a window, not a lifetime total
    Given the POOL Windows kernel driver pool.sys
    When the integrity tick reads the RNG failure count
    Then the read clears the counter for the next tick
    And a single transient failure does not latch permanently on the count alone

  # ---- Category 9: the Linux takeover path (RT-T01 - RT-T06) ----
  #
  # RT-K* above names pool.sys and the user-mode engine. Nothing here used to
  # touch linux/pool_takeover.c, the 1,475 lines that let POOL front any TCP
  # port a userspace listener owns. That path is different in kind from every
  # family in this file: its decision is made per connection, at runtime, from
  # bytes the peer chose -- so a wrong answer is a wrong answer about *this*
  # stream, and nothing above would have noticed.
  #
  # RT-T01's decision table is RUN rather than described:
  # tests/unit/test_tko_verdict.c includes linux/pool_takeover.c and calls
  # pool_tko_verdict(), the same distinction that makes the RT-K02
  # port-list scenario worth having over the print-only harness it replaced.
  # The other five modes are source assertions, because what they describe --
  # a reference taken in one function and dropped in another -- is not
  # reachable from a hosted toolchain.

  @platform @linux @kernel @rtt
  Scenario: RT-T01 - The per-connection verdict is the module's own listener's
    Given the POOL Linux takeover path
    When the verdict is run against its own decision table
    Then the verdict is one predicate, not a second weaker one on this path
    And a version 4 INIT inside the payload bounds and the P10 window is POOL
    And anything else is plain TCP, consuming none of the application's bytes

  @platform @linux @kernel @rtt
  Scenario: RT-T02 - The sniff bound is finite and re-tested at every exit
    Given the POOL Linux takeover path
    When a blocking read finds only part of an INIT header
    Then the wait is bounded by POOL_TKO_SNIFF_MS
    And the deadline is armed at the first partial observation and latched
    And a decision made elsewhere, or a cleared parameter, wakes the waiter

  @platform @linux @kernel @rtt
  Scenario: RT-T03 - A socket that already carries a ULP is never watched
    Given the POOL Linux takeover path
    When a listener's child is probed at LISTEN to SYN_RECV
    Then a child that already carries a ULP is left alone
    And the "pool" ULP is installed by the module, not by setsockopt
    And the refusal is silent, so the limit is documented rather than counted

  @platform @linux @kernel @rtt
  Scenario: RT-T04 - Every reference the takeover path takes has a drop site
    Given the POOL Linux takeover path
    When the module is unloaded with a takeover socket open
    Then exit waits on the call count every proto hook increments
    And a queued handshake reuses the reference its queue site took
    And the ksock pins the module because it has no struct file
    And the ULP's module reference is put by tcp_cleanup_ulp, not twice

  @platform @linux @kernel @rtt
  Scenario: RT-T05 - The takeover parameter is re-read at every decision
    Given the POOL Linux takeover path
    When the takeover parameter is cleared
    Then a connection being sniffed is downgraded at once, not at its deadline
    And new children are not watched any more
    And sessions already carrying POOL are left to close

  @platform @linux @kernel @rtt
  Scenario: RT-T06 - A closed takeover session keeps its slot until close
    Given the POOL Linux takeover path
    When pool_session_close runs on a takeover session
    Then the session ends and the slot is not freed
    And the device answers EBUSY rather than driving the application's stream
    And module exit frees every takeover slot nothing else would
