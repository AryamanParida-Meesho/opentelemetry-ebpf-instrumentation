package goexec

import (
	"debug/elf"
	"os"
	"strings"
	"testing"
)

// TestCallSiteReturnsOnBinary prints the call sites found in CALLSITE_BIN (skipped when unset).
func TestCallSiteReturnsOnBinary(t *testing.T) {
	bin := os.Getenv("CALLSITE_BIN")
	if bin == "" {
		t.Skip("CALLSITE_BIN not set")
	}
	f, err := elf.Open(bin)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(callSiteReturnsEnv, os.Getenv("CALLSITE_FUNCS"))
	in := newInspection(f)
	names := []string{"runtime.newproc1", "net/http.Header.writeSubset",
		"golang.org/x/net/http2.(*Framer).WriteHeaders", "golang.org/x/net/http2.(*Framer).WriteContinuation",
		"google.golang.org/grpc/internal/transport.(*http2Client).createHeaderFields",
		"github.com/redis/go-redis/v9.(*baseClient)._process", "net/http.(*persistConn).roundTrip", "net/http.(*response).finishRequest", "google.golang.org/grpc.(*Server).handleStream", "net/http.(*Transport).roundTrip", "google.golang.org/grpc.(*ClientConn).Invoke", "google.golang.org/grpc.(*ClientConn).NewStream", "google.golang.org/grpc/internal/transport.(*http2Client).NewStream", "net/http.(*conn).readRequest", "net/textproto.readMIMEHeader", "net/http.(*http2ClientConn).RoundTrip", "google.golang.org/grpc/internal/transport.(*loopyWriter).clientHeaderHandler", "google.golang.org/grpc/internal/transport.(*loopyWriter).originateStream"}
	if want := os.Getenv("CALLSITE_FUNCS"); want != "" {
		names = strings.Split(want, ",")
	}
	offs, err := in.instrumentationPoints(names)
	if err != nil {
		t.Fatal(err)
	}
	for name, list := range offs {
		for _, o := range list {
			t.Logf("%s start=%#x rets=%d sites=%+v", name, o.Start, len(o.Returns), o.CallSites)
		}
	}
}
