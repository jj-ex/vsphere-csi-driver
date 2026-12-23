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
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	apis "sigs.k8s.io/vsphere-csi-driver/v3/pkg/apis/cnsoperator"
	policy "sigs.k8s.io/vsphere-csi-driver/v3/pkg/apis/cnsoperator/cnsvolumepolicysync/v1alpha1"
)

const (
	policyOwner      = "system:serviceaccount:team-a:prod-pvcsi"
	policyController = "system:serviceaccount:vmware-system-csi:vsphere-csi-controller"
)

func policySweep() *policy.CnsVolumePolicySync {
	return &policy.CnsVolumePolicySync{
		ObjectMeta: metav1.ObjectMeta{Name: "sweep", UID: "sweep-uid", Finalizers: []string{"cns.vmware.com/test"}},
		Spec:       policy.CnsVolumePolicySyncSpec{AllVolumes: true},
		Status: policy.CnsVolumePolicySyncStatus{
			Phase: policy.SyncPhaseModifying,
			Conditions: []metav1.Condition{{
				Type: policy.ConditionScanComplete, Status: metav1.ConditionTrue,
				Reason: policy.ReasonScanned, LastTransitionTime: metav1.Now(),
			}},
		},
	}
}

func policyItem(sweep *policy.CnsVolumePolicySync) *policy.CnsVolumePolicySyncItem {
	now := metav1.Now()
	owner := metav1.NewControllerRef(sweep, apis.SchemeGroupVersion.WithKind("CnsVolumePolicySync"))
	return &policy.CnsVolumePolicySyncItem{
		ObjectMeta: metav1.ObjectMeta{
			Name: policy.ItemName(string(sweep.UID), "claim-uid"), Namespace: "team-a",
			OwnerReferences: []metav1.OwnerReference{*owner},
			Labels:          map[string]string{policy.LabelGuestCluster: "prod", policy.LabelState: "AwaitingGuest"},
		},
		Spec: policy.CnsVolumePolicySyncItemSpec{
			SyncName: sweep.Name, SyncUID: string(sweep.UID), PVCName: "claim", PVCUID: "claim-uid",
			GuestCluster: "prod", GuestClusterID: "prod-id", GuestPVCUID: "guest-uid",
			TargetVAC: "sv-gold", ToStoragePolicyID: "gold-id",
		},
		Status: policy.CnsVolumePolicySyncItemStatus{
			State: policy.VolumeSyncStateAwaitingGuest, LastTransitionTime: now, GuestRequestedTime: &now,
		},
	}
}

func policyGuest(phase policy.GuestSyncPhase) *policy.GuestSyncStatus {
	if phase == "" {
		return nil
	}
	guest := &policy.GuestSyncStatus{
		Phase: phase, PVUID: "pv", PVCResourceVersion: "opaque", TargetVAC: "gold", TargetVACUID: "vac",
		LastTransitionTime: metav1.Now(),
	}
	if phase == policy.GuestSyncPhaseFailed {
		guest.Reason = policy.ReasonInfeasible
	}
	return guest
}

func policyRequest(t *testing.T, old, next *policy.CnsVolumePolicySyncItem, user string) admission.Request {
	return admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{
		Kind:      metav1.GroupVersionKind{Group: apis.GroupName, Version: apis.Version, Kind: "CnsVolumePolicySyncItem"},
		Operation: admissionv1.Update, Name: old.Name, Namespace: old.Namespace,
		UserInfo:  authenticationv1.UserInfo{Username: user},
		OldObject: runtime.RawExtension{Raw: jsonOf(t, old)}, Object: runtime.RawExtension{Raw: jsonOf(t, next)},
	}}
}

func policyWebhook(t *testing.T, sweep *policy.CnsVolumePolicySync) *CSISupervisorWebhook {
	scheme, err := supervisorWebhookScheme(false)
	require.NoError(t, err)
	reader := fake.NewClientBuilder().WithScheme(scheme)
	if sweep != nil {
		reader.WithObjects(sweep)
	}
	return &CSISupervisorWebhook{apiReader: reader.Build()}
}

func TestPolicySyncWebhookScheme(t *testing.T) {
	for _, byok := range []bool{false, true} {
		scheme, err := supervisorWebhookScheme(byok)
		require.NoError(t, err)
		for _, obj := range []runtime.Object{&corev1.PersistentVolumeClaim{}, policySweep(), policyItem(policySweep())} {
			_, _, err = scheme.ObjectKinds(obj)
			require.NoError(t, err)
		}
	}
}

func TestPolicySyncGuestTransitions(t *testing.T) {
	sweep := policySweep()
	h := policyWebhook(t, sweep)
	const (
		prepared = policy.GuestSyncPhasePrepared
		applied  = policy.GuestSyncPhaseApplied
		failed   = policy.GuestSyncPhaseFailed
	)
	phases := []policy.GuestSyncPhase{"", prepared, applied, failed}
	for _, state := range []policy.VolumeSyncState{policy.VolumeSyncStateAwaitingGuest, policy.VolumeSyncStateInProgress} {
		for _, from := range phases {
			for _, to := range phases {
				t.Run(fmt.Sprintf("%s/%s-to-%s", state, from, to), func(t *testing.T) {
					old := policyItem(sweep)
					old.Status.State, old.Status.Guest = state, policyGuest(from)
					next := old.DeepCopy()
					next.Status.Guest = policyGuest(to)
					want := (from == "" && state == policy.VolumeSyncStateAwaitingGuest && (to == prepared || to == failed)) ||
						(from == prepared && (to == applied || to == failed)) || (from == applied && to == failed)
					for user, allowed := range map[string]bool{
						policyOwner: want, policyController: true,
						"system:serviceaccount:team-a:other-pvcsi": false,
						"system:serviceaccount:team-b:prod-pvcsi":  false,
					} {
						resp := h.Handle(t.Context(), policyRequest(t, old, next, user))
						require.Equal(t, allowed, resp.Allowed, "%s: %v", user, resp.Result)
					}
				})
			}
		}
	}
}

func TestPolicySyncGuestPreconditions(t *testing.T) {
	sweep := policySweep()
	h := policyWebhook(t, sweep)
	old := policyItem(sweep)
	next := old.DeepCopy()
	for _, reason := range append([]string{"", policy.ReasonGuestNotResponding, policy.ReasonPatchFailed},
		policy.GuestFailureReasons...) {
		next.Status.Guest = &policy.GuestSyncStatus{
			Phase: policy.GuestSyncPhaseFailed, Reason: policy.GuestFailureReason(reason), LastTransitionTime: metav1.Now(),
		}
		resp := h.Handle(t.Context(), policyRequest(t, old, next, policyOwner))
		want := reason != "" && reason != policy.ReasonGuestNotResponding && reason != policy.ReasonPatchFailed
		require.Equal(t, want, resp.Allowed, "preflight reason %q", reason)
	}
	for name, change := range map[string]func(*policy.GuestSyncStatus){
		"PV UID":      func(g *policy.GuestSyncStatus) { g.PVUID = "" },
		"PVC version": func(g *policy.GuestSyncStatus) { g.PVCResourceVersion = "" },
		"target":      func(g *policy.GuestSyncStatus) { g.TargetVAC = "" },
		"target UID":  func(g *policy.GuestSyncStatus) { g.TargetVACUID = "" },
		"timestamp":   func(g *policy.GuestSyncStatus) { g.LastTransitionTime = metav1.Time{} },
		"reason":      func(g *policy.GuestSyncStatus) { g.Reason = policy.ReasonAttached },
		"phase":       func(g *policy.GuestSyncStatus) { g.Phase = "Unknown" },
	} {
		next.Status.Guest = policyGuest(policy.GuestSyncPhasePrepared)
		change(next.Status.Guest)
		require.False(t, h.Handle(t.Context(), policyRequest(t, old, next, policyOwner)).Allowed, name)
	}

	for _, phase := range []policy.GuestSyncPhase{policy.GuestSyncPhasePrepared, policy.GuestSyncPhaseApplied} {
		old.Status.Guest = policyGuest(phase)
		for name, change := range map[string]func(*policy.GuestSyncStatus){
			"PV UID":      func(g *policy.GuestSyncStatus) { g.PVUID = "other" },
			"PVC version": func(g *policy.GuestSyncStatus) { g.PVCResourceVersion = "new" },
			"previous":    func(g *policy.GuestSyncStatus) { g.PreviousVAC = "silver" },
			"target":      func(g *policy.GuestSyncStatus) { g.TargetVAC = "other" },
			"target UID":  func(g *policy.GuestSyncStatus) { g.TargetVACUID = "other" },
		} {
			next.Status.Guest = policyGuest(policy.GuestSyncPhaseFailed)
			change(next.Status.Guest)
			require.False(t, h.Handle(t.Context(), policyRequest(t, old, next, policyOwner)).Allowed, name)
		}
	}
}

func TestPolicySyncRejectsMixedUpdates(t *testing.T) {
	sweep := policySweep()
	h := policyWebhook(t, sweep)
	old := policyItem(sweep)
	for name, change := range map[string]func(*policy.CnsVolumePolicySyncItem){
		"label":      func(i *policy.CnsVolumePolicySyncItem) { i.Labels[policy.LabelState] = "Succeeded" },
		"annotation": func(i *policy.CnsVolumePolicySyncItem) { i.Annotations = map[string]string{"key": "value"} },
		"owner":      func(i *policy.CnsVolumePolicySyncItem) { i.OwnerReferences = nil },
		"finalizer":  func(i *policy.CnsVolumePolicySyncItem) { i.Finalizers = []string{"test"} },
		"version":    func(i *policy.CnsVolumePolicySyncItem) { i.ResourceVersion = "other" },
		"spec":       func(i *policy.CnsVolumePolicySyncItem) { i.Spec.GuestCluster = "other" },
		"state":      func(i *policy.CnsVolumePolicySyncItem) { i.Status.State = policy.VolumeSyncStateInProgress },
		"time":       func(i *policy.CnsVolumePolicySyncItem) { i.Status.GuestRequestedTime = nil },
		"display":    func(i *policy.CnsVolumePolicySyncItem) { i.Status.GuestPVCName = "other" },
		"native":     func(i *policy.CnsVolumePolicySyncItem) { i.Status.NativePatch = &policy.NativePatchStatus{} },
	} {
		next := old.DeepCopy()
		next.Status.Guest = policyGuest(policy.GuestSyncPhasePrepared)
		change(next)
		require.False(t, h.Handle(t.Context(), policyRequest(t, old, next, policyOwner)).Allowed, name)
	}

	// A newer Supervisor may have added fields the webhook cannot decode yet.
	next := old.DeepCopy()
	next.Status.Guest = policyGuest(policy.GuestSyncPhasePrepared)
	req := policyRequest(t, old, next, policyOwner)
	var raw map[string]any
	require.NoError(t, json.Unmarshal(req.Object.Raw, &raw))
	raw["status"].(map[string]any)["futureField"] = "guest edit"
	req.Object.Raw = jsonOf(t, raw)
	require.False(t, h.Handle(t.Context(), req).Allowed)
}

func TestPolicySyncRejectsInvalidAuthority(t *testing.T) {
	sweep := policySweep()
	h := policyWebhook(t, sweep)
	now := metav1.Now()
	request := func(old *policy.CnsVolumePolicySyncItem) admission.Request {
		next := old.DeepCopy()
		next.Status.Guest = policyGuest(policy.GuestSyncPhasePrepared)
		return policyRequest(t, old, next, policyOwner)
	}
	for name, change := range map[string]func(*policy.CnsVolumePolicySyncItem){
		"native":          func(i *policy.CnsVolumePolicySyncItem) { i.Spec.GuestCluster = "" },
		"cluster ID":      func(i *policy.CnsVolumePolicySyncItem) { i.Spec.GuestClusterID = "" },
		"claim UID":       func(i *policy.CnsVolumePolicySyncItem) { i.Spec.GuestPVCUID = "" },
		"target":          func(i *policy.CnsVolumePolicySyncItem) { i.Spec.TargetVAC = "" },
		"native intent":   func(i *policy.CnsVolumePolicySyncItem) { i.Status.NativePatch = &policy.NativePatchStatus{} },
		"item name":       func(i *policy.CnsVolumePolicySyncItem) { i.Name = "other" },
		"deleting":        func(i *policy.CnsVolumePolicySyncItem) { i.DeletionTimestamp = &now },
		"missing owner":   func(i *policy.CnsVolumePolicySyncItem) { i.OwnerReferences = nil },
		"owner UID":       func(i *policy.CnsVolumePolicySyncItem) { i.OwnerReferences[0].UID = "other" },
		"owner kind":      func(i *policy.CnsVolumePolicySyncItem) { i.OwnerReferences[0].Kind = "Other" },
		"planned":         func(i *policy.CnsVolumePolicySyncItem) { i.Status.State = policy.VolumeSyncStatePlanned },
		"terminal":        func(i *policy.CnsVolumePolicySyncItem) { i.Status.State = policy.VolumeSyncStateSucceeded },
		"missing request": func(i *policy.CnsVolumePolicySyncItem) { i.Status.GuestRequestedTime = nil },
	} {
		old := policyItem(sweep)
		change(old)
		require.False(t, h.Handle(t.Context(), request(old)).Allowed, name)
	}
	req := request(policyItem(sweep))
	for name, change := range map[string]func(*policy.CnsVolumePolicySync){
		"recreated":  func(s *policy.CnsVolumePolicySync) { s.UID = "other" },
		"deleting":   func(s *policy.CnsVolumePolicySync) { s.DeletionTimestamp = &now },
		"dry run":    func(s *policy.CnsVolumePolicySync) { s.Spec.DryRun = true },
		"terminal":   func(s *policy.CnsVolumePolicySync) { s.Status.Phase = policy.SyncPhaseCompleted },
		"incomplete": func(s *policy.CnsVolumePolicySync) { s.Status.Conditions = nil },
	} {
		parent := sweep.DeepCopy()
		change(parent)
		require.False(t, policyWebhook(t, parent).Handle(t.Context(), req).Allowed, name)
	}
	require.False(t, policyWebhook(t, nil).Handle(t.Context(), req).Allowed)
	for name, change := range map[string]func(*admission.Request){
		"missing user":      func(r *admission.Request) { r.UserInfo.Username = "" },
		"missing namespace": func(r *admission.Request) { r.Namespace = "" },
		"missing old":       func(r *admission.Request) { r.OldObject.Raw = nil },
		"malformed new":     func(r *admission.Request) { r.Object.Raw = []byte("{") },
		"malformed account": func(r *admission.Request) { r.UserInfo.Username = "system:serviceaccount:prod-pvcsi" },
	} {
		bad := req
		change(&bad)
		require.False(t, h.Handle(t.Context(), bad).Allowed, name)
	}
}
