// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpfcommon // import "go.opentelemetry.io/obi/pkg/ebpf/common"

import (
	"bufio"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
)

const kallsymsPath = "/proc/kallsyms"

// KernelFunctions returns the address of each of the named kernel functions. It
// leaves out those that the kernel does not have, or does not show to this
// process: callers read 0 for them.
func KernelFunctions(log *slog.Logger, names ...string) map[string]uint64 {
	f, err := os.Open(kallsymsPath)
	if err != nil {
		log.Debug("kernel symbols are not readable", "error", err)
		return nil
	}
	defer f.Close()

	return readKernelFunctions(f, names...)
}

func readKernelFunctions(symbols io.Reader, names ...string) map[string]uint64 {
	wanted := make(map[string]struct{}, len(names))
	for _, name := range names {
		wanted[name] = struct{}{}
	}
	found := make(map[string]uint64, len(names))
	lines := bufio.NewScanner(symbols)
	for lines.Scan() && len(wanted) > 0 {
		// address, type, name, and the module of those that have one
		fields := strings.Fields(lines.Text())
		if len(fields) != 3 || !strings.EqualFold(fields[1], "t") {
			continue
		}
		if _, ok := wanted[fields[2]]; !ok {
			continue
		}
		if addr, err := strconv.ParseUint(fields[0], 16, 64); err == nil && addr != 0 {
			found[fields[2]] = addr
		}
		delete(wanted, fields[2])
	}

	return found
}
