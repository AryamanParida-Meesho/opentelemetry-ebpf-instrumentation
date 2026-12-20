// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package transform

import (
	"testing"

	"github.com/stretchr/testify/require"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	ikube "go.opentelemetry.io/obi/pkg/internal/kube"
	"go.opentelemetry.io/obi/pkg/kube/kubecache/informer"
)

func testPodRecord(label string) *ikube.CachedObjMeta {
	return &ikube.CachedObjMeta{
		Meta: &informer.ObjectMeta{
			Name: "pod-1", Namespace: "ns", Labels: map[string]string{"l": label},
			Pod: &informer.PodInfo{
				NodeName: "node", Uid: "uid-1", StartTimeStr: "t0",
				Owners: []*informer.Owner{{Kind: "Deployment", Name: "dep"}},
			},
		},
		OTELResourceMeta: map[attr.Name]string{"res": label},
	}
}

func TestKubeAttrsCache_OneMapPerContainerWithTheSameContents(t *testing.T) {
	pod := testPodRecord("a")
	proc := map[attr.Name]string{"proc": "1"}
	var c kubeAttrsCache

	inst1, m1 := c.get(proc, pod, "cl", "c1")
	inst2, m2 := c.get(proc, pod, "cl", "c1")
	require.True(t, sameMap(m1, m2), "a container's spans share one map")
	require.Equal(t, "ns.pod-1.c1", inst1)
	require.Equal(t, inst1, inst2)
	require.Equal(t, kubeMetadataMap(proc, pod, "cl", "c1"), m1)
	require.Equal(t, "dep", m1[attr.K8sDeploymentName])
	require.Equal(t, "a", m1["res"])
	require.Equal(t, "1", m1["proc"])

	inst3, m3 := c.get(proc, pod, "cl", "c2")
	require.False(t, sameMap(m1, m3))
	require.Equal(t, "ns.pod-1.c2", inst3)
	require.Equal(t, "c2", m3[attr.K8sContainerName])
	require.Equal(t, "c1", m1[attr.K8sContainerName], "another container's map leaves this one as it was")
}

func TestKubeAttrsCache_BuildsAnewWhenThePodOrProcessChanges(t *testing.T) {
	pod := testPodRecord("a")
	proc := map[attr.Name]string{"proc": "1"}
	var c kubeAttrsCache
	_, m1 := c.get(proc, pod, "cl", "c1")

	proc["service.version"] = "2"
	_, m2 := c.get(proc, pod, "cl", "c1")
	require.False(t, sameMap(m1, m2), "a process attribute added in place")
	require.Equal(t, "2", m2["service.version"])

	other := map[attr.Name]string{"proc": "other", "service.version": "2"}
	_, m3 := c.get(other, pod, "cl", "c1")
	require.Equal(t, "other", m3["proc"], "another process map of the same length")

	updated := testPodRecord("b")
	_, m4 := c.get(other, updated, "cl", "c1")
	require.Equal(t, "b", m4["res"], "a pod update brings a new record")

	_, m5 := c.get(other, updated, "cl2", "c1")
	require.Equal(t, "cl2", m5[attr.K8sClusterName])
}

func TestKubeAttrsCache_StartsOverWhenFull(t *testing.T) {
	proc := map[attr.Name]string{}
	var c kubeAttrsCache
	for i := range kubeAttrsMax + 10 {
		_, m := c.get(proc, testPodRecord("x"), "cl", "c")
		require.Equal(t, "x", m["res"], i)
	}
	require.LessOrEqual(t, len(c.entries), kubeAttrsMax)
}

func TestApplyKubeMetadata_SameResultAsTheSharedMap(t *testing.T) {
	pod := testPodRecord("a")
	var md metadataDecorator
	shared := struct {
		inst string
		m    map[attr.Name]string
	}{}
	shared.inst, shared.m = md.attrs.get(map[attr.Name]string{"proc": "1"}, pod, "cl", "c1")
	want := kubeMetadataMap(map[attr.Name]string{"proc": "1"}, pod, "cl", "c1")
	require.Equal(t, want, shared.m)
	require.Equal(t, "ns.pod-1.c1", shared.inst)
}
