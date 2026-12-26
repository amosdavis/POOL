package steps

import (
	"testing"
	"unsafe"
)

/* The ioctl mirrors in pool_steps_common.go against linux/pool.h. The sizes
 * and offsets are gcc's (offsetof/sizeof on x86_64): the ioctl number encodes
 * the argument's size, and POOL_IOC_SESSIONS checks info_size, so a mirror
 * that drifts is ENOTTY or EINVAL at run time; this says which field moved. */
func TestIoctlMirrorsMatchPoolH(t *testing.T) {
	var info poolSessionInfo
	for _, c := range []struct {
		name      string
		got, want uintptr
	}{
		{"sizeof(pool_connect_req)", unsafe.Sizeof(poolConnectReq{}), 56},
		{"pool_connect_req.flags", unsafe.Offsetof(poolConnectReq{}.Flags), 20},
		{"pool_connect_req.expect_addr", unsafe.Offsetof(poolConnectReq{}.ExpectAddr), 24},
		{"sizeof(pool_session_list)", unsafe.Sizeof(poolSessionList{}), 24},
		{"sizeof(pool_session_info)", unsafe.Sizeof(info), 184},
		{"pool_session_info.session_id", unsafe.Offsetof(info.SessionID), 24},
		{"pool_session_info.bytes_sent", unsafe.Offsetof(info.BytesSent), 40},
		{"pool_session_info.rekey_count", unsafe.Offsetof(info.RekeyCount), 72},
		{"pool_session_info.telemetry", unsafe.Offsetof(info.Telemetry), 76},
		{"pool_session_info.peer_node_addr", unsafe.Offsetof(info.PeerNodeAddr), 132},
		{"pool_session_info.peer_kel_sn", unsafe.Offsetof(info.PeerKelSn), 168},
		{"pool_session_info.role", unsafe.Offsetof(info.Role), 176},
		{"pool_session_info.service_port", unsafe.Offsetof(info.ServicePort), 178},
		{"pool_session_info.owned", unsafe.Offsetof(info.Owned), 180},
	} {
		if c.got != c.want {
			t.Errorf("%s is %d in the Go mirror, %d in linux/pool.h", c.name, c.got, c.want)
		}
	}
}
