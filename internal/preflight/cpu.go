package preflight

import (
	"fmt"
	"io/fs"
	"strconv"
	"strings"
)

// checkCPU warns about a CPU limit below one CPU (cpus: in Compose). After a
// host reboot Docker starts every container in the namespace with this one, so
// piavpn must close the network before the others send. It needs little
// CPU time for that, but a small quota spreads it over many periods: the kernel
// stops the process for the rest of each one.
//
// It is a warning, not an error: with the network closed, a slow piavpn is
// safe. Without a limit, or where the files are not there, there is nothing to say.
func checkCPU(sys System) []Problem {
	cpus, limited := cpuLimit(sys.FS)
	if !limited || cpus >= 1 {
		return nil
	}
	return []Problem{{Warning, "cpu", fmt.Sprintf(
		"the container may use only %.2g of a CPU; after a host reboot, piavpn may then not close the network before other "+
			"containers in it send their first packets; remove the limit (cpus) from the vpn service, or set it to 1 or more", cpus)}}
}

// cpuLimit is the container's CPU quota as a number of CPUs, from cgroup v2
// or v1. limited is false if there is none, or it cannot be read.
func cpuLimit(root fs.FS) (cpus float64, limited bool) {
	var fields []string
	if data, err := fs.ReadFile(root, "sys/fs/cgroup/cpu.max"); err == nil {
		fields = strings.Fields(string(data)) // "max 100000", or "50000 100000"
	} else {
		for _, name := range []string{"quota", "period"} { // a quota of -1: no limit
			data, err := fs.ReadFile(root, "sys/fs/cgroup/cpu/cpu.cfs_"+name+"_us")
			if err != nil {
				return 0, false
			}
			fields = append(fields, strings.TrimSpace(string(data)))
		}
	}
	if len(fields) != 2 {
		return 0, false
	}
	quota, qerr := strconv.ParseFloat(fields[0], 64)
	period, perr := strconv.ParseFloat(fields[1], 64)
	if qerr != nil || perr != nil || quota <= 0 || period <= 0 {
		return 0, false
	}
	return quota / period, true
}
