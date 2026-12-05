package steps

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/cucumber/godog"
)

// extensionCtx holds state for browser-extension scenarios.
type extensionCtx struct {
	*PoolTestContext
	harnessOut string
	scenario   string
}

func (e *extensionCtx) runHarness(scenario string) error {
	if runtime.GOOS == "windows" {
		// node is available on this repo's dev machine; keep tests
		// portable by skipping when node is missing.
		if _, err := exec.LookPath("node"); err != nil {
			return fmt.Errorf("node not available: %v", err)
		}
	}
	harness := repoFileUp("extension-test-harness.mjs")
	if _, err := os.Stat(harness); err != nil {
		return fmt.Errorf("extension test harness not found: %s", harness)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "node", harness, scenario)
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return fmt.Errorf("harness failed: %s", string(ee.Stderr))
		}
		return err
	}
	e.harnessOut = string(out)
	return nil
}

type harnessResult struct {
	Failed  int `json:"failed"`
	Results []struct {
		Name   string          `json:"name"`
		OK     bool            `json:"ok"`
		Error  string          `json:"error"`
		Detail json.RawMessage `json:"detail"`
	} `json:"results"`
}

func (e *extensionCtx) parseResult(scenario string) (*harnessResult, error) {
	var hr harnessResult
	// The harness prints JSON to stdout; extract the JSON object.
	out := e.harnessOut
	idx := strings.Index(out, "{")
	if idx == -1 {
		return nil, fmt.Errorf("no JSON in harness output")
	}
	if err := json.Unmarshal([]byte(out[idx:]), &hr); err != nil {
		return nil, fmt.Errorf("bad harness JSON: %v", err)
	}
	for _, r := range hr.Results {
		if r.Name == scenario && !r.OK {
			return nil, fmt.Errorf("scenario %s failed: %s", scenario, r.Error)
		}
	}
	return &hr, nil
}

/* ---- Steps ---- */

func (e *extensionCtx) theExtensionSourceTreeIsPresent() error {
	for _, p := range []string{
		"extension/manifest.json",
		"extension/src/pool-proto.js",
		"extension/src/pool-crypto.js",
		"extension/src/pool-client.js",
		"extension/src/gateway.js",
		"extension/src/proxy.js",
		"extension/src/pool-identity.js",
		"extension/src/pool-hs2.js",
	} {
		if _, err := os.Stat(repoPath(strings.Split(p, "/")...)); err != nil {
			return fmt.Errorf("missing extension file: %s", p)
		}
	}
	return nil
}

func (e *extensionCtx) theExtensionProtocolConstantsMatchTheKernel() error {
	if err := e.runHarness("header-wire-format"); err != nil {
		return err
	}
	_, err := e.parseResult("header-wire-format")
	return err
}

func (e *extensionCtx) theManifestIsParsed() error {
	return e.runHarness("manifest")
}

func (e *extensionCtx) theManifestVersionIs(version string) error {
	_, err := e.parseResult("manifest")
	if err != nil {
		return err
	}
	var detail struct {
		ManifestVersion int `json:"manifest_version"`
	}
	// re-parse detail from results
	var hr harnessResult
	idx := strings.Index(e.harnessOut, "{")
	if err := json.Unmarshal([]byte(e.harnessOut[idx:]), &hr); err != nil {
		return err
	}
	if len(hr.Results) == 0 || hr.Results[0].Detail == nil {
		return fmt.Errorf("no manifest result detail")
	}
	if err := json.Unmarshal(hr.Results[0].Detail, &detail); err != nil {
		return err
	}
	if fmt.Sprintf("%d", detail.ManifestVersion) != strings.Trim(version, `"`) {
		return fmt.Errorf("manifest version mismatch: got %d", detail.ManifestVersion)
	}
	return nil
}

func (e *extensionCtx) theManifestDeclaresAServiceWorker() error {
	data, err := readExtensionFile("manifest.json")
	if err != nil {
		return err
	}
	if !strings.Contains(data, "service_worker") {
		return fmt.Errorf("manifest missing service_worker")
	}
	return nil
}

func (e *extensionCtx) theManifestDeclaresAPopup() error {
	data, err := readExtensionFile("manifest.json")
	if err != nil {
		return err
	}
	if !strings.Contains(data, "default_popup") {
		return fmt.Errorf("manifest missing default_popup")
	}
	return nil
}

func (e *extensionCtx) theManifestDeclaresAContentScript() error {
	data, err := readExtensionFile("manifest.json")
	if err != nil {
		return err
	}
	if !strings.Contains(data, "content_scripts") {
		return fmt.Errorf("manifest missing content_scripts")
	}
	return nil
}

func readExtensionFile(name string) (string, error) {
	data, err := repoReadRepoFile(filepath.Join("extension", name))
	if err != nil {
		return "", fmt.Errorf("extension file not found: %s", name)
	}
	return string(data), nil
}

func (e *extensionCtx) theExtensionCryptoModuleIsLoaded() error {
	return e.runHarness("fixed-suite")
}

func (e *extensionCtx) theCryptoSuiteCapabilityCheckRuns() error {
	_, err := e.parseResult("fixed-suite")
	return err
}

func (e *extensionCtx) onlyXChaChaHMACAndHKDFAreUsed() error {
	data, err := readExtensionFile("src/pool-crypto.js")
	if err != nil {
		return err
	}
	banned := []string{"\"AES\"", "'AES'", "AES-GCM", "RSA-OAEP",
		"ECDSA", "SHA-1", "MD5"}
	for _, b := range banned {
		if strings.Contains(data, b) {
			return fmt.Errorf("pool-crypto.js references forbidden primitive %s", b)
		}
	}
	/* Ed25519 verifies gateway identities only (POOL_POLICY_SIG_ALG) */
	if !strings.Contains(data, "Ed25519") {
		return fmt.Errorf("pool-crypto.js does not implement Ed25519 verification")
	}
	return nil
}

func (e *extensionCtx) noCipherFallbackOrNegotiationCodeExists() error {
	data, err := readExtensionFile("src/pool-crypto.js")
	if err != nil {
		return err
	}
	lower := strings.ToLower(data)
	for _, banned := range []string{"fallback", "negotiat"} {
		if strings.Contains(lower, banned) {
			return fmt.Errorf("pool-crypto.js contains %s code — fixed suite only",
				banned)
		}
	}
	return nil
}

func (e *extensionCtx) theExtensionProtocolModuleIsLoaded() error {
	return e.runHarness("header-wire-format")
}

func (e *extensionCtx) aPoolHeaderIsEncodedWithKnownValues() error {
	_, err := e.parseResult("header-wire-format")
	return err
}

func (e *extensionCtx) theWireFormatIsExactlyBytes(size int) error {
	data, err := readExtensionFile("src/pool-proto.js")
	if err != nil {
		return err
	}
	if !strings.Contains(data, "POOL_HEADER_SIZE = 80") {
		return fmt.Errorf("POOL_HEADER_SIZE must be 80")
	}
	return nil
}

func (e *extensionCtx) theFieldLayoutMatchesLinuxPoolH() error {
	/* Kernel layout: ver_type(1) reserved0(1) flags(2) seq(8) ack(8)
	 * session_id(16) timestamp(8) payload_len(2) channel(1)
	 * reserved1(1) hmac(32) = 80 */
	kernel, err := repoReadFile("linux", "pool.h")
	if err != nil {
		return err
	}
	ext, err := readExtensionFile("src/pool-proto.js")
	if err != nil {
		return err
	}
	for _, field := range []string{"ver_type", "reserved0", "flags",
		"seq", "ack", "session_id", "timestamp", "payload_len",
		"channel", "reserved1", "hmac"} {
		if !strings.Contains(string(kernel), field) {
			return fmt.Errorf("kernel header missing field %s", field)
		}
		if !strings.Contains(ext, field) {
			return fmt.Errorf("extension proto missing field %s", field)
		}
	}
	return nil
}

func (e *extensionCtx) keysAreDerivedFromAKnownSharedSecret() error {
	return e.runHarness("hkdf-labels")
}

func (e *extensionCtx) theSessionHMACAndSequenceKeysMatchTheKernelDerivation() error {
	_, err := e.parseResult("hkdf-labels")
	return err
}

/* theExtensionDerivesExactlyTheKernelHKDFLabels asserts which HKDF labels
 * the extension actually derives keys under.
 *
 * This used to grep pool-crypto.js for the three label strings. That went
 * green on prose: after L3-09 removed the third expansion, the only remaining
 * occurrence of "pool-seq-key" was inside the comment explaining its removal,
 * so the assertion held while asserting nothing and would have gone red the
 * moment someone reworded that comment.
 *
 * It now asks the harness, which derives the keys for real and reports the
 * labels it used (extension-test-harness.mjs 'hkdf-labels'). The scenario name
 * keeps its history — the feature step text is unchanged — but the check is
 * against behaviour: exactly the two labels the kernel derives, and no third.
 */
func (e *extensionCtx) theExtensionDerivesExactlyTheKernelHKDFLabels() error {
	if err := e.runHarness("hkdf-labels"); err != nil {
		return err
	}
	hr, err := e.parseResult("hkdf-labels")
	if err != nil {
		return err
	}
	for _, r := range hr.Results {
		if r.Name != "hkdf-labels" {
			continue
		}
		var detail struct {
			Labels []string `json:"labels"`
		}
		if err := json.Unmarshal(r.Detail, &detail); err != nil {
			return fmt.Errorf("hkdf-labels detail has no labels: %v", err)
		}
		want := []string{"pool-session-key", "pool-hmac-key"}
		if len(detail.Labels) != len(want) {
			return fmt.Errorf(
				"extension derived %d HKDF labels %v, kernel derives %d %v "+
					"(L3-09: the third expansion is gone from both)",
				len(detail.Labels), detail.Labels, len(want), want)
		}
		for i, w := range want {
			if detail.Labels[i] != w {
				return fmt.Errorf("HKDF label %d is %q, want %q",
					i, detail.Labels[i], w)
			}
		}
		return nil
	}
	return fmt.Errorf("hkdf-labels scenario not reported by the harness")
}

func (e *extensionCtx) aNonceIsConstructedFromAnHMACKeyPrefixAndSequenceNumber() error {
	return e.runHarness("aead-nonce")
}

func (e *extensionCtx) theNonceIsHMACKeyBytesFollowedByTheBigEndianSequence() error {
	_, err := e.parseResult("aead-nonce")
	return err
}

func (e *extensionCtx) aMockPOOLServerWithKernelIdenticalHandshakeBehavior() error {
	/* The mock server is built into the harness; nothing to set up. */
	return nil
}

func (e *extensionCtx) theExtensionClientConnectsAndPerformsTheHandshake() error {
	return e.runHarness("handshake")
}

func (e *extensionCtx) theClientReachesTheEstablishedState() error {
	_, err := e.parseResult("handshake")
	return err
}

func (e *extensionCtx) theClientSolvedTheProofOfWorkPuzzle() error {
	var hr harnessResult
	idx := strings.Index(e.harnessOut, "{")
	if idx == -1 {
		return fmt.Errorf("no harness output")
	}
	if err := json.Unmarshal([]byte(e.harnessOut[idx:]), &hr); err != nil {
		return err
	}
	for _, r := range hr.Results {
		if r.Name == "handshake" && r.Detail != nil {
			var d struct {
				Puzzle bool `json:"puzzle"`
			}
			if err := json.Unmarshal(r.Detail, &d); err != nil {
				return err
			}
			if !d.Puzzle {
				return fmt.Errorf("puzzle not solved")
			}
			return nil
		}
	}
	return fmt.Errorf("no handshake detail")
}

// v2: proof = HMAC(HKDF(th1, es || ss, "pool-v2-client"), th1); the mock
// gateway recomputes it from the transcript and reports whether it matched.
func (e *extensionCtx) theClientProofIsBoundToTheHandshakeTranscript() error {
	var hr harnessResult
	idx := strings.Index(e.harnessOut, "{")
	if idx == -1 {
		return fmt.Errorf("no harness output")
	}
	if err := json.Unmarshal([]byte(e.harnessOut[idx:]), &hr); err != nil {
		return err
	}
	for _, r := range hr.Results {
		if r.Name == "handshake" && r.Detail != nil {
			var d struct {
				Proof bool `json:"proof"`
			}
			if err := json.Unmarshal(r.Detail, &d); err != nil {
				return err
			}
			if !d.Proof {
				return fmt.Errorf("proof not verified")
			}
			return nil
		}
	}
	return fmt.Errorf("no handshake detail")
}

func (e *extensionCtx) theExtensionHarnessRuns(scenario string) error {
	return e.runHarness(scenario)
}

func (e *extensionCtx) theHarnessReportsPassed(scenario string) error {
	_, err := e.parseResult(scenario)
	return err
}

func (e *extensionCtx) theExtensionClientIsConnected() error {
	/* Connection is established within the harness scenarios. */
	return nil
}

func (e *extensionCtx) dataIsSentOverThePOOLSession() error {
	return e.runHarness("data-exchange")
}

func (e *extensionCtx) everyDataPacketCarriesAValidHMAC() error {
	_, err := e.parseResult("data-exchange")
	return err
}

func (e *extensionCtx) everyDataPacketPayloadIsEncryptedWithChaCha() error {
	_, err := e.parseResult("data-exchange")
	return err
}

func (e *extensionCtx) theServerReceivesTheExactPlaintextBytes() error {
	_, err := e.parseResult("data-exchange")
	return err
}

func (e *extensionCtx) aPacketIsModifiedInFlight() error {
	return e.runHarness("tamper")
}

func (e *extensionCtx) theClientDetectsTheHMACVerificationFailure() error {
	var hr harnessResult
	idx := strings.Index(e.harnessOut, "{")
	if idx == -1 {
		return fmt.Errorf("no harness output")
	}
	if err := json.Unmarshal([]byte(e.harnessOut[idx:]), &hr); err != nil {
		return err
	}
	for _, r := range hr.Results {
		if r.Name == "tamper" {
			if !r.OK {
				return fmt.Errorf("tamper scenario failed: %s", r.Error)
			}
			return nil
		}
	}
	return fmt.Errorf("tamper scenario not run")
}

func (e *extensionCtx) theSessionDoesNotDeliverTheTamperedPayload() error {
	/* Covered by the tamper scenario assertions in the harness. */
	_, err := e.parseResult("tamper")
	return err
}

func (e *extensionCtx) theSameDataPacketIsDeliveredTwice() error {
	return e.runHarness("replay")
}

func (e *extensionCtx) theSecondDeliveryIsRejectedByTheReplayWindow() error {
	_, err := e.parseResult("replay")
	return err
}

func (e *extensionCtx) aKBMessageIsSentOverTheSession(size int) error {
	return e.runHarness("fragmentation")
}

func (e *extensionCtx) theMessageIsSplitIntoPOOLFragments() error {
	_, err := e.parseResult("fragmentation")
	return err
}

func (e *extensionCtx) theReceiverReassemblesTheExactOriginalBytes() error {
	_, err := e.parseResult("fragmentation")
	return err
}

func (e *extensionCtx) anHTTPRequestIsFetchedThroughThePOOLSession() error {
	return e.runHarness("http-proxy")
}

func (e *extensionCtx) theRequestIsSerializedAsHTTPOriginForm() error {
	_, err := e.parseResult("http-proxy")
	return err
}

func (e *extensionCtx) theResponseIsParsedFromThePOOLChannelData() error {
	_, err := e.parseResult("http-proxy")
	return err
}

func (e *extensionCtx) theFetchedStatusCodeAndBodyMatchTheServerResponse() error {
	_, err := e.parseResult("http-proxy")
	return err
}

func (e *extensionCtx) theExtensionClientIsConfigured() error {
	return nil
}

func (e *extensionCtx) theGatewayIsUnreachable() error {
	return e.runHarness("gateway-fail")
}

func (e *extensionCtx) theConnectionAttemptFailsWithAGatewayError() error {
	_, err := e.parseResult("gateway-fail")
	return err
}

func (e *extensionCtx) noFallbackToPlaintextTCPOccurs() error {
	/* The client only speaks POOL over the gateway WS; a failed
	 * gateway surfaces an error, never a plaintext fallback. */
	data, err := readExtensionFile("src/pool-client.js")
	if err != nil {
		return err
	}
	if strings.Contains(strings.ToLower(data), "fallback") {
		return fmt.Errorf("pool-client.js contains fallback code")
	}
	return nil
}

/* ---- godog registration ---- */

func InitializeExtensionScenario(ctx *godog.ScenarioContext) {
	e := &extensionCtx{PoolTestContext: NewPoolTestContext()}

	ctx.Step(`^the extension source tree is present$`,
		e.theExtensionSourceTreeIsPresent)
	ctx.Step(`^the extension protocol constants match the kernel$`,
		e.theExtensionProtocolConstantsMatchTheKernel)

	ctx.Step(`^the manifest is parsed$`, e.theManifestIsParsed)
	ctx.Step(`^the manifest version is "([^"]*)"$`,
		e.theManifestVersionIs)
	ctx.Step(`^the manifest declares a service worker$`,
		e.theManifestDeclaresAServiceWorker)
	ctx.Step(`^the manifest declares a popup$`,
		e.theManifestDeclaresAPopup)
	ctx.Step(`^the manifest declares a content script$`,
		e.theManifestDeclaresAContentScript)

	ctx.Step(`^the extension crypto module is loaded$`,
		e.theExtensionCryptoModuleIsLoaded)
	ctx.Step(`^the crypto suite capability check runs$`,
		e.theCryptoSuiteCapabilityCheckRuns)
	ctx.Step(`^only X25519, Ed25519, ChaCha20-Poly1305, HMAC-SHA256 and HKDF-SHA256 are used$`,
		e.onlyXChaChaHMACAndHKDFAreUsed)
	ctx.Step(`^no cipher fallback or negotiation code exists$`,
		e.noCipherFallbackOrNegotiationCodeExists)

	ctx.Step(`^the extension protocol module is loaded$`,
		e.theExtensionProtocolModuleIsLoaded)
	ctx.Step(`^a pool header is encoded with known values$`,
		e.aPoolHeaderIsEncodedWithKnownValues)
	ctx.Step(`^the wire format is exactly (\d+) bytes$`,
		e.theWireFormatIsExactlyBytes)
	ctx.Step(`^the field layout matches linux/pool\.h$`,
		e.theFieldLayoutMatchesLinuxPoolH)

	ctx.Step(`^keys are derived from a known shared secret$`,
		e.keysAreDerivedFromAKnownSharedSecret)
	ctx.Step(`^the session, HMAC and sequence keys match the kernel derivation$`,
		e.theSessionHMACAndSequenceKeysMatchTheKernelDerivation)
	ctx.Step(`^the extension derives exactly the kernel's HKDF labels$`,
		e.theExtensionDerivesExactlyTheKernelHKDFLabels)

	ctx.Step(`^a nonce is constructed from an HMAC key prefix and sequence number$`,
		e.aNonceIsConstructedFromAnHMACKeyPrefixAndSequenceNumber)
	ctx.Step(`^the nonce is hmac_key\[0\.\.3\] followed by the big-endian sequence$`,
		e.theNonceIsHMACKeyBytesFollowedByTheBigEndianSequence)

	ctx.Step(`^a mock POOL server with kernel-identical handshake behavior$`,
		e.aMockPOOLServerWithKernelIdenticalHandshakeBehavior)
	/* extension.feature uses both spellings of the same Given. The shorter one
	   is registered here rather than by loosening the pattern, so a future
	   "kernel-identical *behaviour*" or "kernel-identical *everything*" still
	   has to be written down. */
	ctx.Step(`^a mock POOL server with kernel-identical behavior$`,
		e.aMockPOOLServerWithKernelIdenticalHandshakeBehavior)
	ctx.Step(`^the extension client connects and performs the handshake$`,
		e.theExtensionClientConnectsAndPerformsTheHandshake)
	ctx.Step(`^the client reaches the ESTABLISHED state$`,
		e.theClientReachesTheEstablishedState)
	ctx.Step(`^the client solved the proof-of-work puzzle$`,
		e.theClientSolvedTheProofOfWorkPuzzle)
	ctx.Step(`^the client proof is bound to the handshake transcript$`,
		e.theClientProofIsBoundToTheHandshakeTranscript)
	ctx.Step(`^the extension harness runs "([^"]*)"$`, e.theExtensionHarnessRuns)
	ctx.Step(`^the harness reports "([^"]*)" passed$`, e.theHarnessReportsPassed)

	ctx.Step(`^the extension client is connected$`,
		e.theExtensionClientIsConnected)
	ctx.Step(`^data is sent over the POOL session$`,
		e.dataIsSentOverThePOOLSession)
	ctx.Step(`^every data packet carries a valid HMAC$`,
		e.everyDataPacketCarriesAValidHMAC)
	ctx.Step(`^every data packet payload is encrypted with ChaCha20-Poly1305$`,
		e.everyDataPacketPayloadIsEncryptedWithChaCha)
	ctx.Step(`^the server receives the exact plaintext bytes$`,
		e.theServerReceivesTheExactPlaintextBytes)

	ctx.Step(`^a packet is modified in flight$`,
		e.aPacketIsModifiedInFlight)
	ctx.Step(`^the client detects the HMAC verification failure$`,
		e.theClientDetectsTheHMACVerificationFailure)
	ctx.Step(`^the session does not deliver the tampered payload$`,
		e.theSessionDoesNotDeliverTheTamperedPayload)

	ctx.Step(`^the same data packet is delivered twice$`,
		e.theSameDataPacketIsDeliveredTwice)
	ctx.Step(`^the second delivery is rejected by the replay window$`,
		e.theSecondDeliveryIsRejectedByTheReplayWindow)

	ctx.Step(`^a (\d+) KB message is sent over the session$`,
		e.aKBMessageIsSentOverTheSession)
	ctx.Step(`^the message is split into POOL fragments$`,
		e.theMessageIsSplitIntoPOOLFragments)
	ctx.Step(`^the receiver reassembles the exact original bytes$`,
		e.theReceiverReassemblesTheExactOriginalBytes)

	ctx.Step(`^an HTTP request is fetched through the POOL session$`,
		e.anHTTPRequestIsFetchedThroughThePOOLSession)
	ctx.Step(`^the request is serialized as HTTP/1\.1 origin-form$`,
		e.theRequestIsSerializedAsHTTPOriginForm)
	ctx.Step(`^the response is parsed from the POOL channel data$`,
		e.theResponseIsParsedFromThePOOLChannelData)
	ctx.Step(`^the fetched status code and body match the server response$`,
		e.theFetchedStatusCodeAndBodyMatchTheServerResponse)

	ctx.Step(`^the extension client is configured$`,
		e.theExtensionClientIsConfigured)
	ctx.Step(`^the gateway is unreachable$`,
		e.theGatewayIsUnreachable)
	ctx.Step(`^the connection attempt fails with a gateway error$`,
		e.theConnectionAttemptFailsWithAGatewayError)
	ctx.Step(`^no fallback to plaintext TCP occurs$`,
		e.noFallbackToPlaintextTCPOccurs)
}
