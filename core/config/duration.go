package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// maxDays bounds the "Nd" form so a day count can never overflow a Duration
// (about 106751 days fit) and an expire of years is caught as a typo.
const maxDays = 3650

// ParseDuration accepts Go durations ("90s", "8h", "1h30m") and whole days
// ("7d", up to 3650). The result is always positive; surrounding whitespace,
// fractions of a day and mixed forms such as "1d1h" are refused.
func ParseDuration(s string) (time.Duration, error) {
	if strings.HasSuffix(s, "d") {
		n, err := strconv.ParseUint(strings.TrimSuffix(s, "d"), 10, 32) // refuses signs, unlike Atoi
		if err != nil || n == 0 || n > maxDays {
			return 0, fmt.Errorf("invalid duration %q (days are 1d to %dd)", s, maxDays)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	if d <= 0 {
		return 0, fmt.Errorf("duration %q must be positive", s)
	}
	return d, nil
}
