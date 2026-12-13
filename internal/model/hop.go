package model

import (
	"fmt"
	"strconv"
	"strings"
)

type PortRange struct{ Start, End int }

func (p PortRange) String() string { return strconv.Itoa(p.Start) + "-" + strconv.Itoa(p.End) }
func (p PortRange) NFT() string {
	if p.Start == p.End {
		return strconv.Itoa(p.Start)
	}
	return p.String()
}

// HopRanges keeps the same bounded port budget across all consumers. Require
// ascending disjoint ranges so every client and the firewall see identical sets.
func HopRanges(value string) ([]PortRange, error) {
	if value == "" {
		return nil, nil
	}
	if len(value) > 32*12 {
		return nil, fmt.Errorf("hop: at most 32 ranges")
	}
	parts := strings.Split(value, ",")
	if len(parts) > 32 {
		return nil, fmt.Errorf("hop: at most 32 ranges")
	}
	total, prev := 0, 0
	ranges := make([]PortRange, 0, len(parts))
	for _, part := range parts {
		lo, hi, err := HopRange(part)
		if err != nil {
			return nil, err
		}
		if lo <= prev {
			return nil, fmt.Errorf("hop ranges must be nonempty, ascending and non-overlapping")
		}
		total += hi - lo + 1
		if total > 4096 {
			return nil, fmt.Errorf("hop ranges exceed 4096 ports in total")
		}
		prev = hi
		ranges = append(ranges, PortRange{lo, hi})
	}
	return ranges, nil
}
