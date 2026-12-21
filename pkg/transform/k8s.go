// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package transform // import "go.opentelemetry.io/obi/pkg/transform"

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"sync"
	"time"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/appolly/app/request"
	"go.opentelemetry.io/obi/pkg/appolly/app/svc"
	"go.opentelemetry.io/obi/pkg/appolly/discover/exec"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/internal/helpers/container"
	maps2 "go.opentelemetry.io/obi/pkg/internal/helpers/maps"
	isync "go.opentelemetry.io/obi/pkg/internal/helpers/sync"
	ikube "go.opentelemetry.io/obi/pkg/internal/kube"
	"go.opentelemetry.io/obi/pkg/internal/transform/route/catalog"
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/kube/kubecache"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/meta"
	"go.opentelemetry.io/obi/pkg/kube/kubeflags"
	"go.opentelemetry.io/obi/pkg/metadata"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/pipe/swarm/swarms"
)

var containerInfoForPID = container.InfoForPID

var errProcEventDecoratorStopped = errors.New("process event metadata decorator stopped")

// podEventsBatchSize limits how many pod events are handled before the decorator loop
// gets back to its other sources.
const podEventsBatchSize = 64

func klog() *slog.Logger {
	return slog.With("component", "transform.KubernetesDecorator")
}

type KubernetesDecorator struct {
	Enable kubeflags.EnableFlag `yaml:"enable" env:"OTEL_EBPF_KUBE_METADATA_ENABLE" validate:"oneof=true false autodetect"`

	// ClusterName overrides cluster name. If empty, OBI will try to retrieve it from node labels,
	// the OpenShift Infrastructure CR, or cloud provider metadata (EC2, GCP, Azure),
	// and leave it empty if all fail.
	ClusterName string `yaml:"cluster_name" env:"OTEL_EBPF_KUBE_CLUSTER_NAME"`

	// KubeconfigPath specifies the path to the kubeconfig file. If unset, it will look in the usual location.
	KubeconfigPath string `yaml:"kubeconfig_path" env:"KUBECONFIG" validate:"omitempty,filepath"`

	// InformersSyncTimeout specifies the timeout for waiting for informers to sync on startup.
	InformersSyncTimeout time.Duration `yaml:"informers_sync_timeout" env:"OTEL_EBPF_KUBE_INFORMERS_SYNC_TIMEOUT" validate:"gt=0"`

	// ReconnectInitialInterval specifies the time to wait before reconnecting to the Kubernetes API after a connection loss.
	ReconnectInitialInterval time.Duration `yaml:"reconnect_initial_interval" env:"OTEL_EBPF_KUBE_RECONNECT_INITIAL_INTERVAL" validate:"gt=0"`

	// InformersResyncPeriod defaults to 30m. Higher values will reduce the load on the Kube API.
	InformersResyncPeriod time.Duration `yaml:"informers_resync_period" env:"OTEL_EBPF_KUBE_INFORMERS_RESYNC_PERIOD" validate:"gte=0"`

	// DropExternal will drop, in NetO11y component, any flow where the source or destination
	// IPs are not matched to any kubernetes entity, assuming they are cluster-external
	DropExternal bool `yaml:"drop_external" env:"OTEL_EBPF_NETWORK_DROP_EXTERNAL" validate:"boolean"`

	// DisableInformers allows selectively disabling some informers. Accepted value is a list
	// that might contain node or service. Disabling any of them
	// will cause metadata to be incomplete but will reduce the load of the Kube API.
	// Pods informer can't be disabled. For that purpose, you should disable the whole
	// kubernetes metadata decoration.
	DisableInformers []string `yaml:"disable_informers" env:"OTEL_EBPF_KUBE_DISABLE_INFORMERS"`

	// MetaCacheAddress specifies the host:port address of the obi-k8s-cache service instance
	MetaCacheAddress string `yaml:"meta_cache_address" env:"OTEL_EBPF_KUBE_META_CACHE_ADDRESS"`

	// MetaCacheTLS is only settable through config v2, since v1 receives no new features
	MetaCacheTLS kubecache.ClientTLSConfig `yaml:"-" env:"-" jsonschema:"-" validate:"-"`

	// MetaRestrictLocalNode will download only the metadata from the Pods that are located in the same
	// node as the OBI instance. It will also restrict the Node information to the local node.
	MetaRestrictLocalNode bool `yaml:"meta_restrict_local_node" env:"OTEL_EBPF_KUBE_META_RESTRICT_LOCAL_NODE" validate:"boolean"`

	// MetaSourceLabels allows OBI overriding the service name and namespace of an application from
	// the given labels.
	//
	// Deprecated: kept for backwards-compatibility with Beyla 1.9
	MetaSourceLabels kube.MetaSourceLabels `yaml:"meta_source_labels"`

	// ResourceLabels allows OBI overriding the OTEL Resource attributes from a map of user-defined labels.
	ResourceLabels kube.ResourceLabels `yaml:"resource_labels"`

	// ServiceNameTemplate allows to override the service.name with a custom value. Uses the go template language.
	ServiceNameTemplate string `yaml:"service_name_template" env:"OTEL_EBPF_SERVICE_NAME_TEMPLATE"`
}

const (
	clusterMetadataRetries       = 5
	clusterMetadataFailRetryTime = 500 * time.Millisecond
)

func KubeDecoratorProvider(
	ctxInfo *global.ContextInfo,
	cfg *KubernetesDecorator,
	input, output *msg.Queue[[]request.Span],
) swarm.InstanceFunc {
	return KubeDecoratorProviderWithMetadataProvider(&metadata.MetadataProvider{
		K8sInformer:   ctxInfo.K8sInformer,
		CloudMetadata: metadata.CloudMetadataConfig{DetectionEnabled: true},
	}, cfg, input, output)
}

// KubeDecoratorProviderWithMetadataProvider applies the provider's cloud detection settings
// when looking up the cluster name.
func KubeDecoratorProviderWithMetadataProvider(
	provider *metadata.MetadataProvider,
	cfg *KubernetesDecorator,
	input, output *msg.Queue[[]request.Span],
) swarm.InstanceFunc {
	return func(ctx context.Context) (swarm.RunFunc, error) {
		if !provider.K8sInformer.IsKubeEnabled() {
			// if kubernetes decoration is disabled, we just bypass the node
			return swarm.Bypass(input, output)
		}
		store, err := provider.K8sInformer.Get(ctx)
		if err != nil {
			return nil, fmt.Errorf("initializing KubeDecoratorProvider: %w", err)
		}
		decorator := &metadataDecorator{
			store:       store,
			clusterName: KubeClusterNameWithMetadataProvider(ctx, cfg, provider),
			input:       input.Subscribe(msg.SubscriberName("transform.KubeDecorator")),
			output:      output,
		}
		return decorator.nodeLoop, nil
	}
}

func KubeProcessEventDecoratorProvider(
	ctxInfo *global.ContextInfo,
	cfg *KubernetesDecorator,
	input, output *msg.Queue[exec.ProcessEvent],
	opts ...ProcEventOption,
) swarm.InstanceFunc {
	return KubeProcessEventDecoratorProviderWithMetadataProvider(&metadata.MetadataProvider{
		K8sInformer:   ctxInfo.K8sInformer,
		CloudMetadata: metadata.CloudMetadataConfig{DetectionEnabled: true},
	}, cfg, input, output, opts...)
}

// ProcEventOption adds an optional feature to the Kubernetes process event decorator.
type ProcEventOption func(*procEventMetadataDecorator)

// WithRouteCatalog makes the decorator follow every process with a pod by the
// pod's service and env labels, so the route catalog client keeps that
// service's routes (routes.catalog) on the process while it runs. It takes the
// routes configuration as is: a nil config, or one without a catalog URL,
// leaves the decorator unchanged.
func WithRouteCatalog(rc *RoutesConfig) ProcEventOption {
	return func(md *procEventMetadataDecorator) {
		if rc == nil || !rc.Catalog.Enabled() {
			return
		}
		md.routeCatalog = rc.Catalog.client()
		md.catalogServiceLabel, md.catalogEnvLabel = rc.Catalog.labels()
	}
}

// KubeProcessEventDecoratorProviderWithMetadataProvider applies the provider's cloud detection
// settings when looking up the cluster name.
func KubeProcessEventDecoratorProviderWithMetadataProvider(
	provider *metadata.MetadataProvider,
	cfg *KubernetesDecorator,
	input, output *msg.Queue[exec.ProcessEvent],
	opts ...ProcEventOption,
) swarm.InstanceFunc {
	return func(ctx context.Context) (swarm.RunFunc, error) {
		if !provider.K8sInformer.IsKubeEnabled() {
			return swarm.Bypass(input, output)
		}
		store, err := provider.K8sInformer.Get(ctx)
		if err != nil {
			return nil, fmt.Errorf("initializing KubeDecoratorProvider: %w", err)
		}

		decorator := &procEventMetadataDecorator{
			log:                 slog.With("component", "transform.KubeProcessEventDecoratorProvider"),
			store:               store,
			clusterName:         KubeClusterNameWithMetadataProvider(ctx, cfg, provider),
			input:               input.Subscribe(msg.SubscriberName("transform.KubeProcessEventDecorator")),
			output:              output,
			podEvents:           isync.NewQueue[Event[*informer.ObjectMeta]](),
			podEventsReady:      make(chan struct{}, 1),
			observerDone:        make(chan struct{}),
			subscribeObserver:   store.Subscribe,
			unsubscribeObserver: store.Unsubscribe,
			tracker:             newPidContainerTracker(),
		}
		for _, opt := range opts {
			opt(decorator)
		}

		decorator.log.Debug("starting KubeDecoratorProvider")
		return decorator.k8sLoop, nil
	}
}

type metadataDecorator struct {
	store       *kube.Store
	clusterName string
	input       <-chan []request.Span
	output      *msg.Queue[[]request.Span]
	// attrs is read and written only by nodeLoop's goroutine
	attrs kubeAttrsCache
}

func (md *metadataDecorator) nodeLoop(ctx context.Context) {
	// output channel must be closed so later stages in the pipeline can finish in cascade
	defer md.output.Close()
	swarms.ForEachInput(ctx, md.input, klog().Debug, func(spans []request.Span) {
		// in-place decoration and forwarding
		var memo decorateMemo
		for i := range spans {
			md.decorate(&spans[i], &memo)
		}
		md.output.SendCtx(ctx, spans)
	})
}

func (md *metadataDecorator) do(span *request.Span) {
	var memo decorateMemo
	md.decorate(span, &memo)
}

// decorate decorates the span, asking the store only what memo does not
// already hold.
func (md *metadataDecorator) decorate(span *request.Span, memo *decorateMemo) {
	if podMeta, containerName := memo.podContainer(md.store, span.Pid.Namespace, span.Pid.HostPID); podMeta != nil {
		md.applyCached(&span.Service, podMeta, containerName)
	} else if span.Service.Metadata == nil {
		// do not leave the service attributes map as nil
		span.Service.Metadata = map[attr.Name]string{}
	}
	// override the peer and host names from Kubernetes metadata, if found
	if span.Host != "" {
		if name := memo.serviceName(md.store, span.Host); name != "" {
			span.HostName = name
		}
	}
	if span.Peer != "" {
		if name := memo.serviceName(md.store, span.Peer); name != "" {
			span.PeerName = name
		}
	}
}

// decorateMemo holds the store's answers for one batch of spans: a batch's
// spans mostly come from the same few processes and talk to the same few
// peers, and a batch is decorated in one go, so each question is asked of the
// store once per batch.
type decorateMemo struct {
	pidKnown  bool
	pidNs     uint32
	hostPID   app.PID
	podMeta   *ikube.CachedObjMeta
	container string

	ips    [8]ipServiceName
	ipsLen int
	ipNext int
}

type ipServiceName struct {
	ip, name string
}

// podContainer is store.PodContainerByPIDNs, answered once per process.
func (m *decorateMemo) podContainer(store *kube.Store, pidNs uint32, hostPID app.PID) (*ikube.CachedObjMeta, string) {
	if !m.pidKnown || m.pidNs != pidNs || m.hostPID != hostPID {
		m.podMeta, m.container = store.PodContainerByPIDNs(pidNs, hostPID)
		m.pidKnown, m.pidNs, m.hostPID = true, pidNs, hostPID
	}
	return m.podMeta, m.container
}

// serviceName is the name store.ServiceNameNamespaceForIP gives the address,
// answered once per address among the last few the batch asked about.
func (m *decorateMemo) serviceName(store *kube.Store, ip string) string {
	for i := 0; i < m.ipsLen; i++ {
		if m.ips[i].ip == ip {
			return m.ips[i].name
		}
	}
	name, _, _ := store.ServiceNameNamespaceForIP(ip)
	m.ips[m.ipNext] = ipServiceName{ip: ip, name: name}
	m.ipNext = (m.ipNext + 1) % len(m.ips)
	if m.ipsLen < len(m.ips) {
		m.ipsLen++
	}
	return name
}

type PodEventType int

const (
	EventCreated = PodEventType(iota)
	EventDeleted
	EventInstanceDeleted
)

type Event[T any] struct {
	Type PodEventType
	Obj  T
}

type procEventMetadataDecorator struct {
	log                 *slog.Logger
	store               *kube.Store
	clusterName         string
	input               <-chan exec.ProcessEvent
	output              *msg.Queue[exec.ProcessEvent]
	podEvents           *isync.Queue[Event[*informer.ObjectMeta]]
	podEventsReady      chan struct{}
	observerDone        chan struct{}
	subscribeObserver   func(meta.Observer)
	unsubscribeObserver func(meta.Observer)
	tracker             *pidContainerTracker

	// routeCatalog is nil unless routes.catalog is set
	routeCatalog        *catalog.Client
	catalogServiceLabel string
	catalogEnvLabel     string
}

type pidContainerTracker struct {
	missedPods    maps2.Map2[string, app.PID, *exec.ProcessEvent]
	missedPodsMux sync.Mutex
	missedPodPids map[app.PID]string
}

func newPidContainerTracker() *pidContainerTracker {
	return &pidContainerTracker{
		missedPods:    maps2.Map2[string, app.PID, *exec.ProcessEvent]{},
		missedPodsMux: sync.Mutex{},
		missedPodPids: map[app.PID]string{},
	}
}

func (t *pidContainerTracker) track(containerID string, pe *exec.ProcessEvent) {
	if pe == nil {
		return
	}
	t.missedPodsMux.Lock()
	defer t.missedPodsMux.Unlock()
	pid := pe.File.Pid()
	t.missedPods.Put(containerID, pid, pe)
	t.missedPodPids[pid] = containerID
}

func (t *pidContainerTracker) remove(pid app.PID) {
	t.missedPodsMux.Lock()
	defer t.missedPodsMux.Unlock()
	if containerID, ok := t.missedPodPids[pid]; ok {
		t.missedPods.Delete(containerID, pid)
	}
	delete(t.missedPodPids, pid)
}

func (t *pidContainerTracker) removeAll(containerID string) {
	t.missedPodsMux.Lock()
	defer t.missedPodsMux.Unlock()

	if pids, exists := t.missedPods[containerID]; exists {
		for pid := range pids {
			delete(t.missedPodPids, pid)
		}
	}

	t.missedPods.DeleteAll(containerID)
}

func (t *pidContainerTracker) info(containerID string) (map[app.PID]*exec.ProcessEvent, bool) {
	t.missedPodsMux.Lock()
	defer t.missedPodsMux.Unlock()

	m, ok := t.missedPods[containerID]

	return m, ok
}

func (md *procEventMetadataDecorator) ID() string { return "unique-proc-event-metadata-decorator-id" }

func (md *procEventMetadataDecorator) On(event *informer.Event) error {
	select {
	case <-md.observerDone:
		return errProcEventDecoratorStopped
	default:
	}

	// ignoring updates on non-pod resources
	if event.Resource == nil || event.GetResource().GetPod() == nil {
		return nil
	}
	var podEvent Event[*informer.ObjectMeta]
	switch event.Type {
	case informer.EventType_CREATED, informer.EventType_UPDATED:
		podEvent = Event[*informer.ObjectMeta]{Type: EventCreated, Obj: event.Resource}
	case informer.EventType_DELETED:
		podEvent = Event[*informer.ObjectMeta]{Type: EventDeleted, Obj: event.Resource}
	default:
		return nil
	}

	md.podEvents.Enqueue(podEvent)
	md.signalPodEvents()
	return nil
}

func (md *procEventMetadataDecorator) k8sLoop(ctx context.Context) {
	md.log.Debug("starting kubernetes process event decoration loop")
	defer md.log.Debug("stopping kubernetes process event decoration loop")
	md.subscribeObserver(md)
	defer func() {
		close(md.observerDone)
		md.unsubscribeObserver(md)
	}()
	// output channel must be closed so later stages in the pipeline can finish in cascade
	defer md.output.Close()

	if md.routeCatalog != nil {
		go md.routeCatalog.Run(ctx)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case pe, ok := <-md.input:
			if !ok {
				return
			}
			md.handleProcessEvent(pe)
		case <-md.podEventsReady:
			if !md.drainPodEvents(ctx) {
				return
			}
		}
	}
}

// drainPodEvents handles up to podEventsBatchSize queued pod events. If there might be more,
// it signals podEventsReady so the loop serves its other sources before coming back.
// It returns false if the context is done before the batch is drained.
func (md *procEventMetadataDecorator) drainPodEvents(ctx context.Context) bool {
	for range podEventsBatchSize {
		if ctx.Err() != nil {
			return false
		}
		podEvent, ok := md.podEvents.TryDequeue()
		if !ok {
			return true
		}
		md.handlePodEvent(podEvent)
	}
	md.signalPodEvents()
	return true
}

func (md *procEventMetadataDecorator) signalPodEvents() {
	select {
	case md.podEventsReady <- struct{}{}:
	default:
	}
}

func (md *procEventMetadataDecorator) handleProcessEvent(pe exec.ProcessEvent) {
	md.log.Debug("annotating process event", "event", pe)

	podMeta, containerName := md.store.PodContainerByPIDNs(pe.File.Ns(), pe.File.Pid())
	md.followRouteCatalog(pe, podMeta)
	if podMeta != nil {
		AppendKubeMetadata(md.store, pe.File, podMeta, md.clusterName, containerName)
	} else {
		// do not leave the service attributes map as nil
		pe.File.SetMetadata(map[attr.Name]string{})

		md.log.Debug("no metadata for event", "event", pe)

		if pe.Type == exec.ProcessEventCreated {
			if containerInfo, err := md.getContainerInfo(pe.File.Pid()); err == nil {
				md.log.Debug("storing pid info", "pid", pe.File.Pid(), "containerId", containerInfo.ContainerID)
				md.tracker.track(containerInfo.ContainerID, &pe)
			}
		} else {
			md.tracker.remove(pe.File.Pid())
		}
	}

	// in-place decoration and forwarding
	md.output.Send(pe)
}

func (md *procEventMetadataDecorator) handlePodEvent(podEvent Event[*informer.ObjectMeta]) {
	switch podEvent.Type {
	case EventCreated:
		md.log.Debug("created pod event", "pod", podEvent.Obj.Name, "namespace", podEvent.Obj.Namespace)
		md.handlePodUpdateEvent(podEvent.Obj)
	case EventDeleted:
		md.cleanupPodData(podEvent.Obj)
		md.log.Debug("deleted pod event", "pod", podEvent.Obj.Name, "namespace", podEvent.Obj.Namespace)
	}
}

func (md *procEventMetadataDecorator) getContainerInfo(pid app.PID) (container.Info, error) {
	cntInfo, err := containerInfoForPID(pid)
	if err != nil {
		return container.Info{}, err
	}
	return cntInfo, nil
}

func (md *procEventMetadataDecorator) handlePodUpdateEvent(pod *informer.ObjectMeta) {
	md.log.Debug("pod update event", "pod", pod.Name, "namespace", pod.Namespace)
	for _, cnt := range pod.Pod.Containers {
		md.log.Debug("looking up running process for pod container", "container", cnt.Id)
		if peMap, ok := md.tracker.info(cnt.Id); ok {
			md.log.Debug("found missed pid info", "containerId", cnt.Id)
			for _, pe := range peMap {
				if podMeta, containerName := md.store.PodContainerByPIDNs(pe.File.Ns(), pe.File.Pid()); podMeta != nil {
					md.log.Debug("resubmitting process event", "event", pe)
					md.followRouteCatalog(*pe, podMeta)
					AppendKubeMetadata(md.store, pe.File, podMeta, md.clusterName, containerName)
					md.output.Send(*pe)
				}
			}
			md.tracker.removeAll(cnt.Id)
		}
	}
}

// followRouteCatalog attaches a starting process to its service's route list,
// keyed by its pod's service and env labels, and detaches an exiting one. A
// pod without the service label is not looked up.
func (md *procEventMetadataDecorator) followRouteCatalog(pe exec.ProcessEvent, podMeta *ikube.CachedObjMeta) {
	if md.routeCatalog == nil || pe.File == nil {
		return
	}
	if pe.Type != exec.ProcessEventCreated {
		md.routeCatalog.Forget(pe.File.Pid())
		return
	}
	if podMeta == nil || podMeta.Meta == nil {
		return
	}
	labels := podMeta.Meta.GetLabels()
	key := catalog.Key{Service: labels[md.catalogServiceLabel], Env: labels[md.catalogEnvLabel]}
	if key.Service == "" {
		return
	}
	md.routeCatalog.Follow(pe.File.Pid(), key, pe.File)
}

func (md *procEventMetadataDecorator) cleanupPodData(pod *informer.ObjectMeta) {
	for _, cnt := range pod.Pod.Containers {
		md.log.Debug("deleting info for pod container", "container", cnt.Id)
		md.tracker.removeAll(cnt.Id)
	}
}

// AppendKubeMetadata populates some metadata values in the passed svc.Attrs.
// This method should be invoked by any entity willing to follow a common policy for
// setting metadata attributes. For example this metadataDecorator or the survey informer
func AppendKubeMetadata(store *kube.Store, fi *exec.FileInfo, meta *ikube.CachedObjMeta, clusterName, containerName string) {
	snap := fi.ServiceAttrs()
	if !applyKubeMetadata(store, &snap, meta, clusterName, containerName) {
		return
	}
	fi.SetUID(snap.UID)
	fi.SetMetadata(snap.Metadata)
	fi.SetHostName(snap.HostName)
}

func applyKubeMetadata(store *kube.Store, s *svc.Attrs, meta *ikube.CachedObjMeta, clusterName, containerName string) bool {
	if meta.Meta.Pod == nil {
		// if this message happen, there is a bug
		klog().Debug("pod metadata for is nil. Ignoring decoration", "meta", meta)
		return false
	}
	applyKubeIdentity(store, s, meta, containerName)
	// Service Instance ID follows OTEL collector conventions (grafana/k8s-monitoring-helm#942)
	s.UID.Instance = meta.Meta.Namespace + "." + meta.Meta.Name + "." + containerName
	s.Metadata = kubeMetadataMap(s.Metadata, meta, clusterName, containerName)
	return true
}

// applyCached decorates like applyKubeMetadata, sharing one attribute map
// (and instance name) among all the spans of a container.
func (md *metadataDecorator) applyCached(s *svc.Attrs, meta *ikube.CachedObjMeta, containerName string) {
	if meta.Meta.Pod == nil {
		klog().Debug("pod metadata for is nil. Ignoring decoration", "meta", meta)
		return
	}
	e := md.attrs.get(s.Metadata, meta, md.clusterName, containerName, func() (string, string) {
		return md.store.ServiceNameNamespaceForMetadata(meta.Meta, containerName)
	})
	setKubeIdentity(s, meta, e.name, e.namespace)
	s.UID.Instance, s.Metadata = e.instance, e.built
}

// applyKubeIdentity sets the service name, namespace and host name from the pod.
func applyKubeIdentity(store *kube.Store, s *svc.Attrs, meta *ikube.CachedObjMeta, containerName string) {
	name, namespace := store.ServiceNameNamespaceForMetadata(meta.Meta, containerName)
	setKubeIdentity(s, meta, name, namespace)
}

func setKubeIdentity(s *svc.Attrs, meta *ikube.CachedObjMeta, name, namespace string) {
	if s.AutoName() {
		s.UID.Name = name
	}
	if s.UID.Namespace == "" || s.AutoNamespace() {
		s.UID.Namespace = namespace
	}
	s.HostName = meta.Meta.Name
}

// kubeMetadataMap returns a new map with the process attributes in src plus the
// pod, container, owner and resource attributes.
func kubeMetadataMap(src map[attr.Name]string, meta *ikube.CachedObjMeta, clusterName, containerName string) map[attr.Name]string {
	topOwner := ikube.TopOwner(meta.Meta.Pod)
	// sized for the pod and owner entries below, so it is built without growing
	m := make(map[attr.Name]string, len(src)+len(meta.OTELResourceMeta)+12)
	maps.Copy(m, src)
	m[attr.K8sNamespaceName] = meta.Meta.Namespace
	m[attr.K8sPodName] = meta.Meta.Name
	m[attr.K8sContainerName] = containerName
	m[attr.K8sNodeName] = meta.Meta.Pod.NodeName
	m[attr.K8sPodUID] = meta.Meta.Pod.Uid
	m[attr.K8sPodStartTime] = meta.Meta.Pod.StartTimeStr
	m[attr.K8sClusterName] = clusterName

	// ownerKind could be also "Pod", but we won't insert it as "owner" label to avoid
	// growing cardinality
	if topOwner != nil {
		m[attr.K8sOwnerName] = topOwner.Name
		m[attr.K8sKind] = topOwner.Kind
	}

	for _, owner := range meta.Meta.Pod.Owners {
		if _, ok := m[attr.K8sKind]; !ok {
			m[attr.K8sKind] = owner.Kind
		}
		if kindLabel := OwnerLabelName(owner.Kind); kindLabel != "" {
			m[kindLabel] = owner.Name
		}
	}

	maps.Copy(m, meta.OTELResourceMeta)
	return m
}

// kubeAttrsMax bounds the containers kubeAttrsCache remembers: a node runs far
// fewer, and the cache starts over when pod churn fills it.
const kubeAttrsMax = 2048

// kubeAttrsCache keeps, for each container, the attribute map, instance name and
// service name and namespace its spans get. Each map is built once from the pod
// record and the process attributes, and shared read-only by those spans: no
// later pipeline stage writes into a span's service metadata. The service name
// of a pod record depends only on that record and the container name. A pod
// change brings a new pod record, and a process attribute change a new or
// longer map, so either builds anew.
type kubeAttrsCache struct {
	entries map[kubeAttrsKey]kubeAttrsEntry
}

type kubeAttrsKey struct {
	meta      *ikube.CachedObjMeta
	container string
}

type kubeAttrsEntry struct {
	src       map[attr.Name]string
	srcLen    int
	cluster   string
	instance  string
	built     map[attr.Name]string
	name      string
	namespace string
}

// get returns the container's entry, building it on a miss with serviceName
// giving the service name and namespace.
func (c *kubeAttrsCache) get(src map[attr.Name]string, meta *ikube.CachedObjMeta, clusterName, containerName string, serviceName func() (string, string)) kubeAttrsEntry {
	k := kubeAttrsKey{meta: meta, container: containerName}
	if e, ok := c.entries[k]; ok && sameMap(e.src, src) && e.srcLen == len(src) && e.cluster == clusterName {
		return e
	}
	if c.entries == nil || len(c.entries) >= kubeAttrsMax {
		c.entries = make(map[kubeAttrsKey]kubeAttrsEntry, 64)
	}
	e := kubeAttrsEntry{
		src: src, srcLen: len(src), cluster: clusterName,
		instance: meta.Meta.Namespace + "." + meta.Meta.Name + "." + containerName,
		built:    kubeMetadataMap(src, meta, clusterName, containerName),
	}
	e.name, e.namespace = serviceName()
	c.entries[k] = e
	return e
}

// sameMap tells whether a and b are the same map (not just equal contents).
func sameMap(a, b map[attr.Name]string) bool {
	return reflect.ValueOf(a).UnsafePointer() == reflect.ValueOf(b).UnsafePointer()
}

func OwnerLabelName(kind string) attr.Name {
	switch kind {
	case "Deployment":
		return attr.K8sDeploymentName
	case "StatefulSet":
		return attr.K8sStatefulSetName
	case "DaemonSet":
		return attr.K8sDaemonSetName
	case "ReplicaSet":
		return attr.K8sReplicaSetName
	case "Job":
		return attr.K8sJobName
	case "CronJob":
		return attr.K8sCronJobName
	default:
		return ""
	}
}

func KubeClusterName(ctx context.Context, cfg *KubernetesDecorator, k8sInformer *kube.MetadataProvider) string {
	return KubeClusterNameWithMetadataProvider(ctx, cfg, &metadata.MetadataProvider{
		K8sInformer:   k8sInformer,
		CloudMetadata: metadata.CloudMetadataConfig{DetectionEnabled: true},
	})
}

// KubeClusterNameWithMetadataProvider applies the provider's cloud detection settings
// when looking up the cluster name.
func KubeClusterNameWithMetadataProvider(ctx context.Context, cfg *KubernetesDecorator, provider *metadata.MetadataProvider) string {
	log := klog().With("func", "KubeClusterName")
	if cfg.ClusterName != "" {
		log.Debug("using cluster name from configuration", "cluster_name", cfg.ClusterName)
		return cfg.ClusterName
	}
	retries := 0
	for retries < clusterMetadataRetries {
		if clusterName := fetchClusterName(ctx, provider); clusterName != "" {
			return clusterName
		}
		retries++
		log.Debug("retrying cluster name fetching in 500 ms...")
		select {
		case <-ctx.Done():
			log.Debug("context canceled before starting the kubernetes decorator node")
			return ""
		case <-time.After(clusterMetadataFailRetryTime):
			// retry or end!
		}
	}
	log.Warn("can't fetch Kubernetes Cluster Name." +
		" Network metrics won't contain k8s.cluster.name attribute unless you explicitly set " +
		" the OTEL_EBPF_KUBE_CLUSTER_NAME environment variable")
	return ""
}
