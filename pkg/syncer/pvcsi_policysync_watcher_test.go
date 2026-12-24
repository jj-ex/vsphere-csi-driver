/*
Copyright 2026 The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package syncer

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/informers"
	clientset "k8s.io/client-go/kubernetes"
	kubefake "k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	apis "sigs.k8s.io/vsphere-csi-driver/v3/pkg/apis/cnsoperator"
	policy "sigs.k8s.io/vsphere-csi-driver/v3/pkg/apis/cnsoperator/cnsvolumepolicysync/v1alpha1"
	crdconfig "sigs.k8s.io/vsphere-csi-driver/v3/pkg/apis/cnsoperator/config"
	cnsconfig "sigs.k8s.io/vsphere-csi-driver/v3/pkg/common/config"
	"sigs.k8s.io/vsphere-csi-driver/v3/pkg/common/runtimeconfig"
	k8s "sigs.k8s.io/vsphere-csi-driver/v3/pkg/kubernetes"
)

type guestWatchClient struct {
	client.WithWatch
	listed, watched atomic.Bool
	forbidden       bool
}

func (c *guestWatchClient) IsWatchListSemanticsUnSupported() bool { return true }

func (c *guestWatchClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	o := (&client.ListOptions{}).ApplyOptions(opts)
	c.listed.Store(o.Namespace == "supervisor-ns" && o.LabelSelector.String() == policy.LabelGuestCluster+"=vks")
	if c.forbidden {
		return apierrors.NewForbidden(apis.Resource(apis.CnsVolumePolicySyncItemPlural), "", errors.New("no grant"))
	}
	return c.WithWatch.List(ctx, list, opts...)
}

func (c *guestWatchClient) Watch(ctx context.Context, list client.ObjectList,
	opts ...client.ListOption) (watch.Interface, error) {
	o := (&client.ListOptions{}).ApplyOptions(opts)
	c.watched.Store(o.Namespace == "supervisor-ns" && o.LabelSelector.String() == policy.LabelGuestCluster+"=vks")
	return c.WithWatch.Watch(ctx, list, opts...)
}

func (f *guestPolicySyncFixture) sharedInformers(t *testing.T) (*k8s.InformerManager, func()) {
	ctx, cancel := context.WithCancel(t.Context())
	factory := informers.NewSharedInformerFactory(f.guest, 0)
	shared := k8s.NewInformerFromFactory(ctx, f.guest, factory)
	shared.GetPVInformer()
	shared.GetPVCInformer()
	t.Cleanup(func() { cancel(); factory.Shutdown() })
	return shared, func() { factory.Start(ctx.Done()) }
}

func (f *guestPolicySyncFixture) waitPhase(t *testing.T, phase policy.GuestSyncPhase) {
	t.Helper()
	require.Eventually(t, func() bool {
		var live policy.CnsVolumePolicySyncItem
		err := f.cns.Get(t.Context(), f.key.ObjectKey, &live)
		return err == nil && live.Status.Guest != nil && live.Status.Guest.Phase == phase
	}, 8*time.Second, 10*time.Millisecond)
}

func TestGuestPolicySyncRequiresBothFeatureGates(t *testing.T) {
	for _, gates := range [][2]bool{{false, false}, {true, false}, {false, true}} {
		ran := false
		stop := startGuestPolicySync(t.Context(), nil, gates[0], gates[1], func(context.Context) { ran = true })
		stop()
		require.False(t, ran)
	}
}

func TestGuestPolicySyncStartupReloadAndShutdown(t *testing.T) {
	f := newGuestPolicySyncFixture(t)
	shared, start := f.sharedInformers(t)
	cfg := &cnsconfig.Config{}
	cfg.GC.TanzuKubernetesClusterUID = "old-uid"
	denied := &guestWatchClient{WithWatch: f.cns, forbidden: true}
	// Simulate an older installation without the item grant.
	cfg.GC.TanzuKubernetesClusterName = "vks"
	syncer := &metadataSyncInformer{guestClient: f.guest, supervisorClient: kubefake.NewClientset(),
		cnsOperatorClient: denied,
		configInfo:        cnsconfig.NewConfigurationInfo(cfg), k8sInformerManager: shared}
	sharedStop := make(chan struct{})
	probes := 0
	done := make(chan struct{})
	stop := startGuestPolicySync(t.Context(), sharedStop, true, true, func(ctx context.Context) {
		defer close(done)
		runGuestPolicySync(ctx, syncer, func(context.Context, clientset.Interface) (bool, error) {
			probes++
			switch probes {
			case 1:
				return false, errors.New("temporary discovery failure")
			case 2:
				return false, nil
			default:
				return true, nil
			}
		}, func(context.Context) (string, error) { return f.backing.Namespace, nil }, time.Millisecond)
	})
	defer stop()
	require.Eventually(t, denied.listed.Load, 5*time.Second, 10*time.Millisecond)
	reload := func(c client.WithWatch) {
		defer runtimeconfig.LockReload()()
		updated := &cnsconfig.Config{}
		updated.GC.TanzuKubernetesClusterName = f.w.clusterName
		updated.GC.TanzuKubernetesClusterUID = f.w.clusterUID
		syncer.replaceGuestSupervisorClients(updated, f.supervisor, c)
	}
	granted := &guestWatchClient{WithWatch: f.cns}
	reload(granted)
	require.Eventually(t, granted.watched.Load, 5*time.Second, 10*time.Millisecond)
	require.True(t, granted.listed.Load())
	require.Zero(t, countPolicySyncPVCPatches(f.guest.Actions()), "must wait for both guest caches")
	start()
	f.waitPhase(t, policy.GuestSyncPhaseApplied)
	// Reconstruct active work from the initial list after another client reload.
	restarted := &guestWatchClient{WithWatch: f.cns}
	reload(restarted)
	require.Eventually(t, restarted.watched.Load, 5*time.Second, 10*time.Millisecond)
	pvc := f.guestPVC(t)
	pvc.Status.ModifyVolumeStatus = &corev1.ModifyVolumeStatus{
		TargetVolumeAttributesClassName: policySyncTestGuestVAC, Status: corev1.PersistentVolumeClaimModifyVolumeInfeasible}
	_, err := f.guest.CoreV1().PersistentVolumeClaims(pvc.Namespace).UpdateStatus(t.Context(), pvc, metav1.UpdateOptions{})
	require.NoError(t, err)
	f.waitPhase(t, policy.GuestSyncPhaseFailed)
	close(sharedStop)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("watcher failed to join on shutdown")
	}
	require.GreaterOrEqual(t, probes, 5)
	require.Equal(t, 1, countPolicySyncPVCPatches(f.guest.Actions()))
}

// Exercise the same typed list/watch and optimistic patches used in production.
// Only the item CRD is installed. All core objects are isolated in the two fakes.
func TestGuestPolicySyncAPIServer(t *testing.T) {
	bin := os.Getenv("KUBEBUILDER_ASSETS")
	if bin == "" {
		t.Skip("set KUBEBUILDER_ASSETS to run a local API server")
	}
	env := &envtest.Environment{BinaryAssetsDirectory: bin, UseExistingCluster: new(bool), ErrorIfCRDPathMissing: true,
		CRDDirectoryPaths: []string{"../apis/cnsoperator/config/" + crdconfig.EmbedCnsVolumePolicySyncItemCRFileName}}
	cfg, err := env.Start()
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, env.Stop()) })
	f := newGuestPolicySyncFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	core, err := clientset.NewForConfig(cfg)
	require.NoError(t, err)
	_, err = core.CoreV1().Namespaces().Create(ctx,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: f.backing.Namespace}}, metav1.CreateOptions{})
	require.NoError(t, err)
	api, err := k8s.NewClientForGroup(ctx, cfg, apis.GroupName)
	require.NoError(t, err)
	f.cns = api.(client.WithWatch)
	f.w.items = f.cns
	item := f.item.DeepCopy()
	item.ResourceVersion = ""
	item.UID = ""
	item.Status.State = policy.VolumeSyncStatePlanned
	require.NoError(t, api.Create(ctx, item))
	shared, start := f.sharedInformers(t)
	start()
	done := make(chan error, 1)
	go func() { done <- f.w.run(ctx, shared) }()
	defer func() { cancel(); assert.NoError(t, <-done) }()
	stale := item.DeepCopy()
	item.Status.State = policy.VolumeSyncStateAwaitingGuest
	require.NoError(t, api.Update(ctx, item))
	f.waitPhase(t, policy.GuestSyncPhaseApplied)
	err = f.w.fail(ctx, stale, policy.ReasonGuestOptedOut, "stale item version")
	require.True(t, apierrors.IsConflict(err), "%v", err)
	require.Equal(t, 1, countPolicySyncPVCPatches(f.guest.Actions()))
}
