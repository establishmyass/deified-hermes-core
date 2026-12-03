package ops

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"
)

type Metrics struct {
	Load1           float64 `json:"load_1m"`
	Load5           float64 `json:"load_5m"`
	Load15          float64 `json:"load_15m"`
	Uptime          float64 `json:"uptime_sec"`
	MemoryTotal     uint64  `json:"memory_total_bytes"`
	MemoryAvailable uint64  `json:"memory_available_bytes"`
	DiskTotal       uint64  `json:"disk_total_bytes"`
	DiskAvailable   uint64  `json:"disk_available_bytes"`
}

func metrics() (Metrics, error) {
	var disk syscall.Statfs_t
	if err := syscall.Statfs("/", &disk); err != nil {
		return Metrics{}, err
	}
	return readMetrics(os.DirFS("/proc"), disk)
}

func readMetrics(proc fs.FS, disk syscall.Statfs_t) (Metrics, error) {
	var m Metrics
	load, err := fs.ReadFile(proc, "loadavg")
	if err != nil {
		return m, err
	}
	if _, err = fmt.Fscan(bytes.NewReader(load), &m.Load1, &m.Load5, &m.Load15); err != nil {
		return m, err
	}
	uptime, err := fs.ReadFile(proc, "uptime")
	if err != nil {
		return m, err
	}
	if _, err = fmt.Fscan(bytes.NewReader(uptime), &m.Uptime); err != nil {
		return m, err
	}
	mem, err := fs.ReadFile(proc, "meminfo")
	if err != nil {
		return m, err
	}
	found := 0
	for _, line := range strings.Split(string(mem), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || (f[0] != "MemTotal:" && f[0] != "MemAvailable:") {
			continue
		}
		kib, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil || f[2] != "kB" {
			return m, errors.New("invalid memory accounting")
		}
		if f[0] == "MemTotal:" {
			m.MemoryTotal = kib * 1024
		} else {
			m.MemoryAvailable = kib * 1024
		}
		found++
	}
	if found != 2 {
		return m, errors.New("incomplete memory accounting")
	}
	m.DiskTotal = disk.Blocks * uint64(disk.Bsize)
	m.DiskAvailable = disk.Bavail * uint64(disk.Bsize)
	return m, nil
}
