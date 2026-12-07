package compiler

import (
	"strconv"
	"strings"
)

func extractWorkloadMemoryGiB(clause string) (int, bool) {
	for _, loc := range reMemGiB.FindAllStringSubmatchIndex(clause, -1) {
		if len(loc) < 4 || loc[2] < 0 || loc[3] <= loc[2] {
			continue
		}
		matchedLow := strings.ToLower(clause[loc[0]:loc[1]])
		if !strings.Contains(matchedLow, "ram") && !strings.Contains(matchedLow, "mem") {
			after := strings.TrimSpace(clause[loc[1]:])
			if fields := strings.Fields(after); len(fields) > 0 {
				nextWord := trimCreateTokenSuffix(fields[0])
				if parsed, exp, _ := parseKindNoun(nextWord); exp && parsed == KindVolume {
					continue
				}
			}
		}
		if n, err := strconv.Atoi(clause[loc[2]:loc[3]]); err == nil && n > 0 {
			return n, true
		}
	}
	return 0, false
}
