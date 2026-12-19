package control

import (
	"os"
	"strconv"
	"strings"
)

type NodeResources struct {
	CPUPercent      *float64 `json:"cpu_percent,omitempty"`
	MemoryTotal     uint64   `json:"memory_total"`
	MemoryAvailable uint64   `json:"memory_available"`
	Load1           float64  `json:"load_1"`
}
type cpuSample struct{ total, idle uint64 }

// Missing Linux /proc counters remain unavailable on other platforms.
func sampleResources(previous *cpuSample) *NodeResources {
	stat, err := os.ReadFile("/proc/stat")
	if err != nil {
		return nil
	}
	line := strings.Fields(strings.SplitN(string(stat), "\n", 2)[0])
	if len(line) < 5 || line[0] != "cpu" {
		return nil
	}
	var current cpuSample
	for index, field := range line[1:] {
		if index >= 8 {
			break
		}
		v, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return nil
		}
		current.total += v
		if index == 3 || index == 4 {
			current.idle += v
		}
	}
	result := &NodeResources{}
	if previous.total > 0 && current.total > previous.total && current.idle >= previous.idle && current.idle-previous.idle <= current.total-previous.total {
		percent := 100 * (1 - float64(current.idle-previous.idle)/float64(current.total-previous.total))
		result.CPUPercent = &percent
	}
	*previous = current
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			value, _ := strconv.ParseUint(f[1], 10, 64)
			switch f[0] {
			case "MemTotal:":
				result.MemoryTotal = value * 1024
			case "MemAvailable:":
				result.MemoryAvailable = value * 1024
			}
		}
	}
	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(data))
		if len(f) > 0 {
			result.Load1, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	return result
}
