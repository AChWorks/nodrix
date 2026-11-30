package evidence

import (
	"math"

	"golang.org/x/sys/unix"
)

// BootTimeNS reads the local Linux elapsed clock, including suspend.
// Values are comparable only in the same established native clock domain.
func BootTimeNS() (int64, bool) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil || ts.Sec < 0 ||
		ts.Nsec < 0 || ts.Nsec >= 1e9 || ts.Sec > (math.MaxInt64-ts.Nsec)/1e9 {
		return 0, false
	}
	return ts.Sec*1e9 + ts.Nsec, true
}
