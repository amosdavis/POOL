package steps

/*
 * procSessionsText returns /proc/pool/sessions on Linux and, when that is not
 * available, the kernel's procfs writer in linux/pool_sysinfo.c. The second
 * form is not a substitute for a live file — it is the only way a non-Linux
 * host can assert anything about what the kernel prints, and it is what makes
 * the S10 column pin possible at all.
 *
 * The bool is whether the file was real: "live" means an actual /proc read
 * succeeded, "not live" means the source was used as a stand-in.
 */
func procSessionsText() (string, bool, error) {
	if out, err := RunCommand("cat", "/proc/pool/sessions"); err == nil {
		return out, true, nil
	}
	data, err := repoReadFile("linux", "pool_sysinfo.c")
	if err != nil {
		return "", false, err
	}
	return string(data), false, nil
}
