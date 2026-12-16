// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <common/skip_loopback.h>

static void set_v4(u8 *addr, u8 a, u8 b, u8 c, u8 d) {
    memset(addr, 0, IP_V6_ADDR_LEN);
    addr[10] = 0xff;
    addr[11] = 0xff;
    addr[12] = a;
    addr[13] = b;
    addr[14] = c;
    addr[15] = d;
}

static u16 ports[k_skip_loopback_ports_max];

static void check(const char *name, bool want, const connection_info_t *conn) {
    if (is_skipped_loopback(ports, conn) != want) {
        fprintf(stderr, "FAIL: %s: want %d\n", name, want);
        exit(1);
    }
}

int main(void) {
    connection_info_t conn = {.s_port = 41234, .d_port = 9002};
    set_v4(conn.s_addr, 127, 0, 0, 1);
    set_v4(conn.d_addr, 127, 0, 0, 1);
    check("no port configured", false, &conn);

    ports[0] = 18000;
    ports[1] = 9002;
    check("a configured port on loopback", true, &conn);

    connection_info_t server = conn;
    server.s_port = 9002;
    server.d_port = 41234;
    check("the server's end of it", true, &server);

    connection_info_t other = conn;
    other.d_port = 8080;
    check("another port on loopback", false, &other);

    connection_info_t remote = conn;
    set_v4(remote.s_addr, 10, 2, 3, 4);
    set_v4(remote.d_addr, 10, 2, 3, 5);
    check("the same port on another pod", false, &remote);

    connection_info_t v6 = conn;
    memset(v6.s_addr, 0, IP_V6_ADDR_LEN);
    memset(v6.d_addr, 0, IP_V6_ADDR_LEN);
    check("unspecified addresses", false, &v6);
    v6.s_addr[15] = 1;
    v6.d_addr[15] = 1;
    check("::1", true, &v6);

    printf("bpf_skip_loopback: all tests passed\n");
    return 0;
}
