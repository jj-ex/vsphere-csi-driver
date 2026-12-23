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

package admissionhandler

import (
	"encoding/pem"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	apis "sigs.k8s.io/vsphere-csi-driver/v3/pkg/apis/cnsoperator"
	policy "sigs.k8s.io/vsphere-csi-driver/v3/pkg/apis/cnsoperator/cnsvolumepolicysync/v1alpha1"
	crdconfig "sigs.k8s.io/vsphere-csi-driver/v3/pkg/apis/cnsoperator/config"
)

func TestPolicySyncAPIServer(t *testing.T) {
	bin := os.Getenv("KUBEBUILDER_ASSETS")
	if bin == "" {
		t.Skip("set KUBEBUILDER_ASSETS to run with a local kube-apiserver and etcd")
	}
	// Isolate this test from feature-gate changes in other admission tests.
	origByok, origTKGSHa := featureGateByokEnabled, featureGateTKGSHaEnabled
	origVsanFileService, origSnapshot := featureIsVsanFileVolumeServiceEnabled, featureGateBlockVolumeSnapshotEnabled
	t.Cleanup(func() {
		featureGateByokEnabled, featureGateTKGSHaEnabled = origByok, origTKGSHa
		featureIsVsanFileVolumeServiceEnabled, featureGateBlockVolumeSnapshotEnabled = origVsanFileService, origSnapshot
	})
	featureGateByokEnabled, featureGateTKGSHaEnabled = false, false
	featureIsVsanFileVolumeServiceEnabled, featureGateBlockVolumeSnapshotEnabled = false, false
	const crdDir = "../../apis/cnsoperator/config/"
	env := &envtest.Environment{
		BinaryAssetsDirectory: bin, UseExistingCluster: new(bool), ErrorIfCRDPathMissing: true,
		CRDDirectoryPaths: []string{
			crdDir + crdconfig.EmbedCnsVolumePolicySyncCRFileName,
			crdDir + crdconfig.EmbedCnsVolumePolicySyncItemCRFileName,
		},
	}
	cfg, err := env.Start()
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, env.Stop()) })
	ctx := t.Context()
	scheme, err := supervisorWebhookScheme(false)
	require.NoError(t, err)
	as := func(user string) client.Client {
		config := rest.CopyConfig(cfg)
		config.Impersonate.UserName = user
		c, err := client.New(config, client.Options{Scheme: scheme})
		require.NoError(t, err)
		return c
	}
	admin := as("")
	owner := as(policyOwner)
	other := as("system:serviceaccount:team-a:other-pvcsi")
	controller := as(policyController)
	m := readPolicyManifest(t, "1.36")
	require.NoError(t, admin.Create(ctx, &m.role))
	require.NoError(t, admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team-a"}}))

	// Give both guests and the controller the same patch access so only admission
	// can distinguish their writes. No guest can read the parent.
	role := &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: "item-writer", Namespace: "team-a"},
		Rules: []rbacv1.PolicyRule{{
			APIGroups: []string{apis.GroupName}, Resources: []string{apis.CnsVolumePolicySyncItemPlural},
			Verbs: []string{"get", "list", "watch", "patch"},
		}},
	}
	require.NoError(t, admin.Create(ctx, role))
	require.NoError(t, admin.Create(ctx, &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: role.Name, Namespace: role.Namespace},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: role.Name},
		Subjects: []rbacv1.Subject{
			{Kind: "ServiceAccount", Name: "prod-pvcsi", Namespace: "team-a"},
			{Kind: "ServiceAccount", Name: "other-pvcsi", Namespace: "team-a"},
			{Kind: "ServiceAccount", Name: "vsphere-csi-controller", Namespace: "vmware-system-csi"},
		},
	}))

	h := &CSISupervisorWebhook{apiReader: as("system:serviceaccount:vmware-system-csi:vsphere-csi-webhook")}
	server := httptest.NewTLSServer(&admission.Webhook{Handler: h})
	t.Cleanup(server.Close)
	url := server.URL + ValidationWebhookPath
	m.config.Webhooks[0].ClientConfig = admissionregistrationv1.WebhookClientConfig{
		URL: &url, CABundle: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}),
	}
	require.NoError(t, admin.Create(ctx, &m.config))

	sweep := policySweep()
	sweep.UID = ""
	status := sweep.Status
	require.NoError(t, admin.Create(ctx, sweep))
	sweep.Status = status
	require.NoError(t, admin.Status().Update(ctx, sweep))
	item := policyItem(sweep)
	require.NoError(t, admin.Create(ctx, item))
	err = owner.Get(ctx, client.ObjectKeyFromObject(sweep), &policy.CnsVolumePolicySync{})
	require.True(t, apierrors.IsForbidden(err), "guest sweep read returned %v", err)

	patch := func(c client.Client, base, next *policy.CnsVolumePolicySyncItem, opts ...client.PatchOption) error {
		diff := client.MergeFromWithOptions(base, client.MergeFromWithOptimisticLock{})
		return c.Patch(ctx, next, diff, opts...)
	}
	// Wait for both the role binding and webhook configuration to propagate.
	prepared := item.DeepCopy()
	prepared.Status.Guest = policyGuest(policy.GuestSyncPhasePrepared)
	require.Eventually(t, func() bool {
		err := patch(other, item, prepared.DeepCopy(), client.DryRunAll)
		return err != nil && strings.Contains(err.Error(), "pvCSI does not own")
	}, 10*time.Second, 100*time.Millisecond)
	mixed := prepared.DeepCopy()
	mixed.Labels["extra"] = "forbidden"
	require.ErrorContains(t, patch(owner, item, mixed), "only change status.guest")
	// Without the webhook's own cluster role binding, even the owner must fail closed.
	require.ErrorContains(t, patch(owner, item, prepared.DeepCopy()), "cannot get resource")

	// Item-specific authorization failures must not block ordinary PVC traffic.
	// Historical sweep annotations also must not interfere with a restored PVC.
	claim := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name: "restored", Namespace: item.Namespace,
			Annotations: map[string]string{"cns.vmware.com/policy-sync-target": "historical"},
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("1Gi")},
			},
		},
	}
	require.NoError(t, admin.Create(ctx, claim))
	require.Equal(t, "historical", claim.Annotations["cns.vmware.com/policy-sync-target"])
	claim.Labels = map[string]string{"restored": "true"}
	require.NoError(t, admin.Update(ctx, claim))
	require.NoError(t, admin.Delete(ctx, claim, client.DryRunAll))

	require.NoError(t, admin.Create(ctx, &m.binding))
	require.Eventually(t, func() bool {
		return h.apiReader.Get(ctx, client.ObjectKeyFromObject(sweep), &policy.CnsVolumePolicySync{}) == nil
	}, 10*time.Second, 100*time.Millisecond)
	require.NoError(t, patch(owner, item, prepared, client.FieldOwner("prod-pvcsi")))
	require.Equal(t, item.Generation+1, prepared.Generation)
	require.NotEqual(t, item.ManagedFields, prepared.ManagedFields)

	// The API server permits explicit managedFields resets. A reset must never
	// let a guest change a protected field value along with a valid response.
	resetAndEdit := jsonOf(t, map[string]any{
		"metadata": map[string]any{
			"resourceVersion": prepared.ResourceVersion,
			"managedFields":   []any{map[string]any{}},
			"labels":          map[string]string{"extra": "forbidden"},
		},
		"status": map[string]any{"guest": map[string]any{"phase": "Applied"}},
	})
	require.ErrorContains(t, owner.Patch(ctx, prepared.DeepCopy(),
		client.RawPatch(types.MergePatchType, resetAndEdit)), "only change status.guest")

	// InProgress is observation only, even if a malformed controller update
	// put the item in this state before Applied.
	inProgress := prepared.DeepCopy()
	inProgress.Status.State = policy.VolumeSyncStateInProgress
	inProgress.Labels[policy.LabelState] = string(policy.VolumeSyncStateInProgress)
	require.NoError(t, patch(controller, prepared, inProgress))
	earlyApplied := inProgress.DeepCopy()
	earlyApplied.Status.Guest.Phase = policy.GuestSyncPhaseApplied
	require.ErrorContains(t, patch(owner, inProgress, earlyApplied), "invalid status.guest transition")
	// Restore the fixture to the valid state for the remaining lifecycle.
	awaiting := inProgress.DeepCopy()
	awaiting.Status.State = policy.VolumeSyncStateAwaitingGuest
	awaiting.Labels[policy.LabelState] = string(policy.VolumeSyncStateAwaitingGuest)
	require.NoError(t, patch(controller, inProgress, awaiting))
	prepared = awaiting

	// A competing controller update must force a fresh read before Applied.
	updated := prepared.DeepCopy()
	updated.Status.GuestPVCName = "data"
	require.NoError(t, patch(controller, prepared, updated))
	stale := prepared.DeepCopy()
	stale.Status.Guest.Phase = policy.GuestSyncPhaseApplied
	err = patch(owner, prepared, stale)
	require.True(t, apierrors.IsConflict(err), "stale patch returned %v", err)
	applied := updated.DeepCopy()
	applied.Status.Guest.Phase = policy.GuestSyncPhaseApplied
	require.NoError(t, patch(owner, updated, applied))
	require.Equal(t, "data", applied.Status.GuestPVCName)
	require.NoError(t, admin.Delete(ctx, sweep))
	failed := applied.DeepCopy()
	failed.Status.Guest = policyGuest(policy.GuestSyncPhaseFailed)
	require.ErrorContains(t, patch(owner, applied, failed), "no longer authorizing")

	// The existing shared endpoint fails closed for ordinary PVC writes too.
	// The policy sync rule introduces no dependency for PVC status updates.
	server.Close()
	require.ErrorContains(t, patch(owner, applied, failed), "failed calling webhook")
	pvcUpdate := claim.DeepCopy()
	pvcUpdate.Labels["outage"] = "true"
	require.ErrorContains(t, admin.Update(ctx, pvcUpdate), "failed calling webhook")
	claim.Status.Phase = corev1.ClaimPending
	require.NoError(t, admin.Status().Update(ctx, claim))
}
