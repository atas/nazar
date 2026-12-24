//go:build darwin

package pipes

import "golang.org/x/sys/unix"

// Generation is the macOS ProcessRef generation of the process k
// describes: its start time in microseconds, from sysctl KERN_PROC_PID
// (core/platform ProcessRef).
func Generation(k *unix.KinfoProc) uint64 {
	st := k.Proc.P_starttime
	return uint64(st.Sec)*1_000_000 + uint64(st.Usec)
}
