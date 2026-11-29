package guard_bouncer

import "strings"

var highConfidenceProbes = []string{
	"/.env",
	"/.git/",
	"/wp-config.php",
	"/phpinfo",
	"../",
	"${jndi:",
}

// isHighConfidenceProbe checks path and rawQuery in RAM using simple lowercase
// substring matching (Yaegi-safe, zero regex backtracking). rawQuery is never logged or sent.
func isHighConfidenceProbe(path, rawQuery string) bool {
	if path != "" {
		lowPath := strings.ToLower(path)
		for _, sig := range highConfidenceProbes {
			if strings.Contains(lowPath, sig) {
				return true
			}
		}
	}
	if rawQuery != "" {
		lowQuery := strings.ToLower(rawQuery)
		for _, sig := range highConfidenceProbes {
			if strings.Contains(lowQuery, sig) {
				return true
			}
		}
	}
	return false
}
