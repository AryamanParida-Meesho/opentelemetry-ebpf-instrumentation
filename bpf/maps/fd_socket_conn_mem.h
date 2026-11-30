// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>

#include <common/connection_info.h>
#include <common/scratch_mem.h>

SCRATCH_MEM_TYPED(fd_socket_conn, connection_info_t);
