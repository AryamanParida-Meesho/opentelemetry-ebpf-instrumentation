// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package traces // import "go.opentelemetry.io/obi/pkg/internal/traces"

import (
	"context"
	"log/slog"
	"strconv"

	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/internal/traces/hostname"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

func rlog() *slog.Logger {
	return slog.With("component", "traces.ReadDecorator")
}

// ReadDecorator is the input node of the processing graph. The eBPF tracers will send their
// traces to the ReadDecorator's TracesInput, and the ReadDecorator will decorate the traces with some
// basic information (e.g. instance ID) and forward them to the next pipeline stage
type ReadDecorator struct {
	TracesInput     *msg.Queue[[]request.Span]
	DecoratedTraces *msg.Queue[[]request.Span]

	InstanceID config.InstanceIDConfig
}

func ReadFromChannel(r *ReadDecorator) swarm.InstanceFunc {
	decorate := HostNamePIDDecorator(&r.InstanceID)
	tracesInput := r.TracesInput.Subscribe(msg.SubscriberName("traces.ReadDecorator"))
	return swarm.DirectInstance(func(ctx context.Context) {
		// output channel must be closed so later stages in the pipeline can finish in cascade
		defer r.DecoratedTraces.Close()
		cancelChan := ctx.Done()
		out := r.DecoratedTraces
		for {
			select {
			case traces, ok := <-tracesInput:
				if ok {
					for i := range traces {
						decorate(&traces[i].Service, int(traces[i].Pid.HostPID))
					}
					out.SendCtx(ctx, traces)
				} else {
					rlog().Debug("input channel closed. Exiting traces input loop")
					return
				}
			case <-cancelChan:
				rlog().Debug("context canceled. Exiting traces input loop")
				return
			}
		}
	})
}

// Decorator modifies a []request.Span slice to fill it with extra information that is not provided
// by the tracers (for example, the instance ID)
type Decorator func(s *svc.Attrs, pid int)

// HostInstance carries the resolved hostname used to compose service instance IDs.
type HostInstance struct {
	HostName string
}

func NewHostInstance(cfg *config.InstanceIDConfig) HostInstance {
	resolver := hostname.CreateResolver(cfg.OverrideHostname, cfg.HostnameDNSResolution)
	fullHostName, err := resolver.Query()
	log := rlog().With("function", "instance_ID_hostNamePIDDecorator")
	if err != nil {
		log.Warn("can't read hostname. Leaving empty. Consider overriding"+
			" the OTEL_EBPF_HOSTNAME property", "error", err)
	} else {
		log.Info("using hostname", "hostname", fullHostName)
	}
	return HostInstance{HostName: fullHostName}
}

func (h HostInstance) ComposeInstance(hostPID int) string {
	return h.HostName + ":" + strconv.Itoa(hostPID)
}

// maxCachedInstances bounds the instance IDs a decorator keeps: past it, the
// cache starts again empty.
const maxCachedInstances = 4096

// HostNamePIDDecorator returns a Decorator that sets the instance ID and host
// name. The decorator keeps each process's instance ID, so a span reuses the
// string its process's previous spans got; it is called from one goroutine.
func HostNamePIDDecorator(cfg *config.InstanceIDConfig) Decorator {
	hi := NewHostInstance(cfg)
	instances := map[int]string{}
	return func(s *svc.Attrs, hostPID int) {
		instance, ok := instances[hostPID]
		if !ok {
			if len(instances) >= maxCachedInstances {
				clear(instances)
			}
			instance = hi.ComposeInstance(hostPID)
			instances[hostPID] = instance
		}
		s.UID.Instance = instance
		s.HostName = hi.HostName
	}
}
