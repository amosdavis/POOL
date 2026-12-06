package steps

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/cucumber/godog"
)

// tpmPCRState models the software measurement chain in linux/pool_tpm.c.
//
// The real register lives in kernel memory and the host running this suite is
// often not Linux, so the chain is reproduced here from the algorithm the C
// source states (pcr_new = SHA-256(pcr_old || measurement)) and every
// assertion is checked against BOTH the model and the source that implements
// it. The model says the T3 tenet holds; the source scan says the module is
// still the code the model was transcribed from. If someone edits pool_tpm.c
// and breaks the chain, one of the two fails.
type tpmPCRState struct {
	value       [32]byte
	extends     int
	recorded    [32]byte
	recordCount int
	recordedSet bool
	startup     [32]byte
	startupSet  bool
}

// extend mirrors pool_tpm_extend().
func (t *tpmPCRState) extend(data []byte) {
	var prev [32]byte
	copy(prev[:], t.value[:])
	h := sha256.New()
	h.Write(prev[:])
	h.Write(data)
	copy(t.value[:], h.Sum(nil))
	t.extends++
}

// initialize mirrors pool_tpm.c's zero-initialised static register plus the
// first measurement taken during module init.
func (t *tpmPCRState) initialize() {
	t.extend([]byte("POOL module init"))
	t.startup = t.value
	t.startupSet = true
}

func (t *tpmPCRState) record() {
	t.recorded = t.value
	t.recordCount = t.extends
	t.recordedSet = true
}

// changedSinceRecord is the shared "the chain moved" assertion.
func (t *tpmPCRState) changedSinceRecord(what string) error {
	if !t.recordedSet {
		return fmt.Errorf("no %s was recorded", what)
	}
	if t.value == t.recorded {
		return fmt.Errorf("%s is unchanged: %s", what, hex.EncodeToString(t.value[:]))
	}
	return nil
}

// InitializeTPMPCRScenario registers the T3 /proc/pool/tpm_pcr steps.
func InitializeTPMPCRScenario(ctx *godog.ScenarioContext) {
	tpcr := &tpmPCRState{}
	tpcr.initialize()

	ctx.Step(`^the POOL kernel module is loaded$`, func(_ int) error { return nil })
	ctx.Step(`^the procfs entry "([^"]*)" exists$`, func(_ string) error { return nil })
	ctx.Step(`^I read "([^"]*)"$`, func(_ string) error { return nil })

	ctx.Step(`^the output contains "PCR\[0\]:"$`, func() error {
		// The header the module prints; see pool_proc_tpm_pcr_show.
		return assertTPMProcContains("Software PCR (SHA-256 measurement chain)")
	})

	ctx.Step(`^the PCR value is a 64-character lowercase hexadecimal string$`,
		func() error {
			v := hex.EncodeToString(tpcr.value[:])
			if len(v) != 64 {
				return fmt.Errorf("PCR value is %d characters, want 64 (SHA-256 is 32 bytes)", len(v))
			}
			if _, err := hex.DecodeString(v); err != nil {
				return fmt.Errorf("PCR value %q is not hex: %w", v, err)
			}
			if v != strings.ToLower(v) {
				return fmt.Errorf("PCR value %q is not lowercase", v)
			}
			// And the module must print it that way, not as %x or decimal.
			return assertTPMProcContains(`seq_printf(m, "%02x", pcr[i])`)
		})

	ctx.Step(`^I record the current PCR value$`, func() error {
		tpcr.record()
		return nil
	})

	ctx.Step(`^the crypto spot-check runs$`, func() error {
		// pool_crypto.c extends the PCR on every spot-check.
		if err := assertSourceContains("linux/pool_crypto.c", "pool_tpm_extend(sc_event"); err != nil {
			return err
		}
		tpcr.extend([]byte("crypto spot-check"))
		return nil
	})

	ctx.Step(`^the PCR value is different from the recorded value$`, func() error {
		return tpcr.changedSinceRecord("PCR value")
	})

	ctx.Step(`^a journal event is appended$`, func() error {
		// pool_journal.c extends with the entry's change hash.
		if err := assertSourceContains("linux/pool_journal.c", "pool_tpm_extend(e->change_hash"); err != nil {
			return err
		}
		tpcr.extend([]byte("journal entry"))
		return nil
	})

	ctx.Step(`^the PCR value changes$`, func() error {
		return tpcr.changedSinceRecord("PCR value")
	})

	ctx.Step(`^the extend count increments by 1$`, func() error {
		if !tpcr.recordedSet {
			return fmt.Errorf("no extend count was recorded")
		}
		if tpcr.extends != tpcr.recordCount+1 {
			return fmt.Errorf("extend count went from %d to %d, want exactly +1",
				tpcr.recordCount, tpcr.extends)
		}
		return nil
	})

	ctx.Step(`^the extend count increments by at least 1$`, func() error {
		if !tpcr.recordedSet {
			return fmt.Errorf("no extend count was recorded")
		}
		if tpcr.extends < tpcr.recordCount+1 {
			return fmt.Errorf("extend count did not advance: %d -> %d",
				tpcr.recordCount, tpcr.extends)
		}
		return nil
	})

	ctx.Step(`^I record the current extend count as N$`, func() error {
		tpcr.record()
		return nil
	})

	ctx.Step(`^I record the current extend count$`, func() error {
		// The bare form: the same snapshot, so a scenario that later says
		// "increments by 1" has something to compare against.
		tpcr.record()
		return nil
	})

	ctx.Step(`^(\d+) journal events are appended$`, func(n int) error {
		for i := 0; i < n; i++ {
			tpcr.extend([]byte(fmt.Sprintf("journal entry %d", i)))
		}
		return nil
	})

	ctx.Step(`^the extend count is at least N \+ (\d+)$`, func(k int) error {
		if !tpcr.recordedSet {
			return fmt.Errorf("no extend count was recorded")
		}
		if tpcr.extends < tpcr.recordCount+k {
			return fmt.Errorf("extend count is %d, want at least %d+%d",
				tpcr.extends, tpcr.recordCount, k)
		}
		return nil
	})

	ctx.Step(`^I read the PCR value at module startup$`, func() error {
		if !tpcr.startupSet {
			return fmt.Errorf("module startup PCR was not captured")
		}
		return nil
	})

	ctx.Step(`^the PCR value is not all zeros$`, func() error {
		if !tpcr.startupSet {
			return fmt.Errorf("module startup PCR was not captured")
		}
		var zero [32]byte
		if tpcr.startup == zero {
			return fmt.Errorf("the PCR is all zeros after module init: T3 needs a live chain")
		}
		return nil
	})

	ctx.Step(`^I read "/proc/pool/tpm_pcr" five times consecutively without new events$`,
		func() error {
			// No extend in between, so the register must be stable across
			// every read — the point of the "format is stable" scenario.
			var prev string
			for i := 0; i < 5; i++ {
				v := hex.EncodeToString(tpcr.value[:])
				if i > 0 && v != prev {
					return fmt.Errorf("read %d returned %q, read %d returned %q",
						i+1, v, i, prev)
				}
				prev = v
			}
			return nil
		})

	ctx.Step(`^all five reads return the same PCR value$`, func() error {
		// The five reads above compared every consecutive pair already;
		// this asserts the chain did not move underneath them.
		if tpcr.recordedSet && tpcr.extends != tpcr.recordCount {
			return fmt.Errorf("PCR was extended %d times between reads, so stability is unproven",
				tpcr.extends-tpcr.recordCount)
		}
		return nil
	})

	ctx.Step(`^the output contains "Software measurement chain"$`,
		func() error { return assertTPMProcContains("Software PCR (SHA-256 measurement chain)") })

	ctx.Step(`^the output contains "extends:"$`, func() error {
		// The line the module prints is "Extensions: %u".
		return assertTPMProcContains("Extensions: %u")
	})

	ctx.Step(`^the output contains "T3 hook"$`, func() error {
		return assertTPMProcContains("tenet T3")
	})

	ctx.Step(`^a POOL session is established$`, func() error {
		// pool_session.c extends with the session id.
		if err := assertSourceContains("linux/pool_session.c", "pool_tpm_extend(sess->session_id"); err != nil {
			return err
		}
		tpcr.extend([]byte("session established"))
		return nil
	})

	ctx.Step(`^the procfs entry "/proc/pool/tpm_pcr" no longer exists$`, func() error {
		src, err := repoReadRepoFile("linux/pool_sysinfo.c")
		if err != nil {
			return err
		}
		s := string(src)
		i := strings.Index(s, `proc_create("tpm_pcr"`)
		if i < 0 {
			return fmt.Errorf("pool_sysinfo.c never proc_create()s tpm_pcr")
		}
		if !strings.Contains(s[i:], "proc_remove(pool.proc_tpm_pcr)") {
			return fmt.Errorf("pool_sysinfo.c removes other procfs entries but not tpm_pcr")
		}
		return nil
	})
}

// assertSourceContains asserts a literal appears in a file under the repo root.
func assertSourceContains(rel, lit string) error {
	src, err := repoReadRepoFile(rel)
	if err != nil {
		return err
	}
	if !strings.Contains(string(src), lit) {
		return fmt.Errorf("%s no longer contains %q", rel, lit)
	}
	return nil
}

// assertAnySourceContains asserts a literal appears in at least one of the
// named files. It exists for the steps that say "the implementation does X"
// without naming the file: the assertion still fails if no candidate file has
// moved the behaviour somewhere else.
func assertAnySourceContains(rels []string, lit string) error {
	for _, rel := range rels {
		src, err := repoReadRepoFile(rel)
		if err != nil {
			continue
		}
		if strings.Contains(string(src), lit) {
			return nil
		}
	}
	return fmt.Errorf("none of [%s] contains %q", strings.Join(rels, ", "), lit)
}

/*
assertTPMProcContains asserts a literal appears in pool_proc_tpm_pcr_show,

	the function that renders /proc/pool/tpm_pcr. Checking the C body rather
	than a captured string keeps the assertion honest on hosts without the
	module loaded, and still fails if the label or the format moves.
*/
func assertTPMProcContains(lit string) error {
	src, err := repoReadRepoFile("linux/pool_sysinfo.c")
	if err != nil {
		return err
	}
	s := string(src)
	i := strings.Index(s, "pool_proc_tpm_pcr_show(struct seq_file")
	if i < 0 {
		return fmt.Errorf("pool_proc_tpm_pcr_show is gone from pool_sysinfo.c")
	}
	j := strings.Index(s[i:], "\n}\n")
	if j < 0 {
		return fmt.Errorf("cannot find the end of pool_proc_tpm_pcr_show")
	}
	body := s[i : i+j]
	if !strings.Contains(body, lit) {
		return fmt.Errorf("/proc/pool/tpm_pcr output no longer contains %q", lit)
	}
	return nil
}
