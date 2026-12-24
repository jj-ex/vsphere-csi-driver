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
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	policy "sigs.k8s.io/vsphere-csi-driver/v3/pkg/apis/cnsoperator/cnsvolumepolicysync/v1alpha1"
	"sigs.k8s.io/vsphere-csi-driver/v3/pkg/common/cns-lib/crypto"
	"sigs.k8s.io/vsphere-csi-driver/v3/pkg/csi/service/common"
)

// A definitive rejection is reported on the item. Transport, discovery and
// authorization failures leave the item retryable.
type guestRejection struct{ reason, message string }

func (r *guestRejection) Error() string { return r.message }

func (w *guestPolicySyncWatcher) readItem(ctx context.Context, key guestItemKey) (
	*policy.CnsVolumePolicySyncItem, error) {
	item := &policy.CnsVolumePolicySyncItem{}
	if err := w.items.Get(ctx, key.ObjectKey, item); err != nil {
		return nil, client.IgnoreNotFound(err)
	}
	if item.UID != key.uid || item.ResourceVersion == "" || !w.active(item) {
		return nil, nil
	}
	return item, nil
}

// Patch only the guest block on the main resource. On a conflict or an
// ambiguous reply the queue starts over from the live item, never local intent.
func (w *guestPolicySyncWatcher) report(ctx context.Context, item *policy.CnsVolumePolicySyncItem,
	next policy.GuestSyncStatus) error {
	next.LastTransitionTime = metav1.NewTime(time.Now().UTC().Truncate(time.Second))
	next.Message = policy.TruncateMessage(next.Message)
	patch, err := json.Marshal(map[string]any{
		"metadata": map[string]any{"uid": item.UID, "resourceVersion": item.ResourceVersion},
		"status":   map[string]any{"guest": next},
	})
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return w.items.Patch(ctx, item.DeepCopy(), client.RawPatch(types.MergePatchType, patch))
}

func (w *guestPolicySyncWatcher) reconcile(ctx context.Context, key guestItemKey) error {
	item, err := w.readItem(ctx, key)
	if err != nil || item == nil {
		return err
	}
	if g := item.Status.Guest; g != nil && g.Phase == policy.GuestSyncPhaseApplied {
		return w.observeApplied(ctx, item)
	}
	if item.Status.Guest == nil {
		if err := w.checkBacking(ctx, item); err != nil {
			return w.handleGuestError(ctx, item, err)
		}
		_, prepared, err := w.preflight(ctx, item)
		if err != nil {
			return w.handleGuestError(ctx, item, err)
		}
		if err := w.report(ctx, item, prepared); err != nil {
			return err
		}
		// Even a successful PATCH is not permission to use our local copy.
		item, err = w.readItem(ctx, key)
		if err != nil || item == nil {
			return err
		}
		if item.Status.Guest == nil {
			return errors.New("guest preparation was not persisted")
		}
		if item.Status.Guest.Phase != policy.GuestSyncPhasePrepared {
			return nil
		}
	}
	return w.handleGuestError(ctx, item, w.applyPrepared(ctx, key, item))
}

func (w *guestPolicySyncWatcher) handleGuestError(ctx context.Context, item *policy.CnsVolumePolicySyncItem,
	err error) error {
	var rejected *guestRejection
	if !errors.As(err, &rejected) {
		return err
	}
	return w.fail(ctx, item, rejected.reason, rejected.message)
}

func (w *guestPolicySyncWatcher) fail(ctx context.Context, item *policy.CnsVolumePolicySyncItem,
	reason, message string) error {
	next := ptr.Deref(item.Status.Guest, policy.GuestSyncStatus{})
	next.Phase = policy.GuestSyncPhaseFailed
	next.Reason = policy.GuestFailureReason(reason)
	next.Message = message
	return w.report(ctx, item, next)
}

func (w *guestPolicySyncWatcher) applyPrepared(ctx context.Context, key guestItemKey,
	item *policy.CnsVolumePolicySyncItem) error {
	// Re-run mutable checks on restart and after recording Prepared. A newer
	// version can only acknowledge the target, never authorize another patch.
	pvc, _, err := w.preflight(ctx, item)
	if err != nil {
		return err
	}
	if err := w.checkBacking(ctx, item); err != nil {
		return err
	}
	prepared := *item.Status.Guest
	if err := w.checkTarget(ctx, item, prepared); err != nil {
		return err
	}
	live, err := w.readItem(ctx, key)
	if err != nil || live == nil {
		return err
	}
	if live.ResourceVersion != item.ResourceVersion || live.Status.Guest == nil || *live.Status.Guest != prepared ||
		live.Status.State != policy.VolumeSyncStateAwaitingGuest {
		return errors.New("policy sync item changed during guest preflight")
	}
	if ptr.Deref(pvc.Spec.VolumeAttributesClassName, "") != prepared.TargetVAC {
		pvc, err = w.patchGuestVAC(ctx, item, pvc)
		if err != nil {
			return err
		}
		if err := w.checkTarget(ctx, item, prepared); err != nil {
			return err
		}
	}
	if failure := guestModifyFailure(item, pvc); failure != nil {
		return failure
	}
	prepared.Phase = policy.GuestSyncPhaseApplied
	return w.report(ctx, item, prepared)
}

func (w *guestPolicySyncWatcher) checkBacking(ctx context.Context, item *policy.CnsVolumePolicySyncItem) error {
	s := item.Spec
	pvc, err := w.supervisor.CoreV1().PersistentVolumeClaims(item.Namespace).Get(ctx, s.PVCName, metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	if apierrors.IsNotFound(err) || string(pvc.UID) != s.PVCUID || pvc.DeletionTimestamp != nil ||
		pvc.Status.Phase != corev1.ClaimBound || pvc.Spec.VolumeName == "" {
		return &guestRejection{policy.ReasonStaleRequest, "Supervisor PVC no longer has the scanned identity and binding"}
	}
	vac := ptr.Deref(pvc.Spec.VolumeAttributesClassName, "")
	if vac != s.PreviousVAC && vac != s.TargetVAC {
		return &guestRejection{policy.ReasonStaleRequest, "Supervisor PVC no longer requests the previous or target VAC"}
	}
	status := pvc.Status.ModifyVolumeStatus
	if (status != nil && status.TargetVolumeAttributesClassName != s.TargetVAC) ||
		(vac != s.TargetVAC && (status != nil || crypto.IsVACChangePending(pvc) ||
			pvc.Annotations[common.AnnMigrationCRKind] != "" || pvc.Annotations[common.AnnMigrationCRName] != "")) {
		return &guestRejection{policy.ReasonModifyInProgress, "Supervisor PVC has a competing modification or migration"}
	}
	return nil
}

func (w *guestPolicySyncWatcher) preflight(ctx context.Context, item *policy.CnsVolumePolicySyncItem) (
	*corev1.PersistentVolumeClaim, policy.GuestSyncStatus, error) {
	var next policy.GuestSyncStatus
	pv, pvc, err := w.readGuestBinding(ctx, item)
	if err != nil {
		return nil, next, err
	}
	s, g := item.Spec, item.Status.Guest
	current := ptr.Deref(pvc.Spec.VolumeAttributesClassName, "")
	if g != nil && current != g.TargetVAC && (g.PVCResourceVersion != pvc.ResourceVersion || g.PreviousVAC != current) {
		return nil, next, &guestRejection{policy.ReasonStaleRequest, "guest PVC changed after preparation"}
	}
	// A new request must honor opt-out even when the tenant already chose the
	// target. A committed change with a lost response still needs acknowledgment.
	if g == nil || current != g.TargetVAC {
		if err := w.checkGuestOptOut(ctx, pvc); err != nil {
			return nil, next, err
		}
	}
	selection, err := w.vacLists.read(ctx, s.TargetVAC, w.listGuestVACs)
	if err != nil {
		return nil, next, err
	}
	target := selection.vac
	if g != nil && (target == nil || target.Name != g.TargetVAC || string(target.UID) != g.TargetVACUID) {
		return nil, next, &guestRejection{policy.ReasonStaleRequest, "guest target VAC changed after preparation"}
	}
	if selection.reason != "" {
		return nil, next, &guestRejection{selection.reason, fmt.Sprintf("no unique guest VAC mapping for %q", s.TargetVAC)}
	}
	next = policy.GuestSyncStatus{Phase: policy.GuestSyncPhasePrepared, PVUID: string(pv.UID),
		PVCResourceVersion: pvc.ResourceVersion, PreviousVAC: current,
		TargetVAC: target.Name, TargetVACUID: string(target.UID)}
	// No mutation is needed, including when a previous patch lost its reply.
	if current == target.Name {
		return pvc, next, nil
	}
	if err := w.checkGuestChange(ctx, pvc, s.PreviousVAC); err != nil {
		return nil, next, err
	}
	return pvc, next, nil
}

func (w *guestPolicySyncWatcher) checkGuestOptOut(ctx context.Context, pvc *corev1.PersistentVolumeClaim) error {
	ns, err := w.guest.CoreV1().Namespaces().Get(ctx, pvc.Namespace, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if pvc.Annotations[common.AnnPolicySyncOptOut] == common.PolicySyncOptOutDisabled ||
		ns.Annotations[common.AnnPolicySyncOptOut] == common.PolicySyncOptOutDisabled {
		return &guestRejection{policy.ReasonGuestOptedOut, "policy sync is disabled on the guest PVC or its namespace"}
	}
	return nil
}

func (w *guestPolicySyncWatcher) checkGuestChange(ctx context.Context, pvc *corev1.PersistentVolumeClaim,
	previous string) error {
	attached, err := w.attachmentLists.read(ctx, pvc.Spec.VolumeName, w.listGuestAttachments)
	if err != nil {
		return err
	}
	if attached {
		return &guestRejection{policy.ReasonAttached, "guest PV has a VolumeAttachment"}
	}
	if pvc.Status.ModifyVolumeStatus != nil || crypto.IsVACChangePending(pvc) {
		return &guestRejection{policy.ReasonModifyInProgress, "guest PVC has a pending modification"}
	}
	if current := ptr.Deref(pvc.Spec.VolumeAttributesClassName, ""); current != "" {
		vac, err := w.guest.StorageV1().VolumeAttributesClasses().Get(ctx, current, metav1.GetOptions{})
		if err != nil && !apierrors.IsNotFound(err) {
			return err
		}
		if previous == "" || apierrors.IsNotFound(err) || guestSupervisorVAC(vac) != previous {
			return &guestRejection{policy.ReasonStaleRequest, "guest VAC does not map to the previous Supervisor VAC"}
		}
	}
	return nil
}

func (w *guestPolicySyncWatcher) checkTarget(ctx context.Context, item *policy.CnsVolumePolicySyncItem,
	prepared policy.GuestSyncStatus) error {
	vac, err := w.guest.StorageV1().VolumeAttributesClasses().Get(ctx, prepared.TargetVAC, metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	if apierrors.IsNotFound(err) || string(vac.UID) != prepared.TargetVACUID ||
		guestSupervisorVAC(vac) != item.Spec.TargetVAC {
		return &guestRejection{policy.ReasonStaleRequest, "guest target VAC identity or mapping changed"}
	}
	return nil
}

func (w *guestPolicySyncWatcher) patchGuestVAC(ctx context.Context, item *policy.CnsVolumePolicySyncItem,
	pvc *corev1.PersistentVolumeClaim) (*corev1.PersistentVolumeClaim, error) {
	g := item.Status.Guest
	data, err := json.Marshal(map[string]any{
		"metadata": map[string]any{"uid": item.Spec.GuestPVCUID, "resourceVersion": g.PVCResourceVersion,
			"annotations": map[string]string{common.AnnVolumePolicySync: item.Spec.SyncName,
				common.AnnVolumePolicySyncPreviousVAC: g.PreviousVAC}},
		"spec": map[string]string{"volumeAttributesClassName": g.TargetVAC},
	})
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	updated, err := w.guest.CoreV1().PersistentVolumeClaims(pvc.Namespace).Patch(ctx, pvc.Name, types.MergePatchType,
		data, metav1.PatchOptions{})
	if err != nil {
		if guestWebhookDenied(err) {
			return nil, &guestRejection{policy.ReasonGuestWebhookDenied, err.Error()}
		}
		return nil, err
	}
	if updated.UID != pvc.UID || ptr.Deref(updated.Spec.VolumeAttributesClassName, "") != g.TargetVAC {
		return nil, errors.New("guest PVC update did not retain the requested VAC")
	}
	if w.recorder != nil {
		w.recorder.Eventf(updated, corev1.EventTypeNormal, "PolicySyncApplied",
			"Requested VolumeAttributesClass %q for policy sync sweep %q", g.TargetVAC, item.Spec.SyncName)
	}
	return updated, nil
}

func guestWebhookDenied(err error) bool {
	if !apierrors.IsForbidden(err) && !apierrors.IsInvalid(err) && !apierrors.IsBadRequest(err) {
		return false
	}
	_, denial, ok := strings.Cut(err.Error(), `admission webhook "`)
	_, reason, denied := strings.Cut(denial, `" denied the request`)
	// validatePVCForCluster and validateGuestPVCVACChange in admissionhandler/validatepvc.go
	// also deny when discovery or the compatibility lookup is temporarily unavailable.
	return ok && denied &&
		!strings.Contains(reason, "cannot verify that the VolumeAttributesClass API is served") &&
		!strings.Contains(reason, "the host-local storage policy compatibility check could not be completed")
}

// Once Applied, only a matching modify failure can change the guest record.
func (w *guestPolicySyncWatcher) observeApplied(ctx context.Context, item *policy.CnsVolumePolicySyncItem) error {
	_, pvc, err := w.readGuestBinding(ctx, item)
	var rejected *guestRejection
	if errors.As(err, &rejected) {
		return nil
	}
	if err != nil {
		return err
	}
	if failure := guestModifyFailure(item, pvc); failure != nil {
		// The fast lookup above may have missed a newly created static alias.
		match, err := w.pvLists.read(ctx, item.Spec.PVCName, w.listGuestPVs)
		if err != nil {
			return err
		}
		if match.duplicate || match.pv == nil || string(match.pv.UID) != item.Status.Guest.PVUID {
			return nil
		}
		if err := w.checkTarget(ctx, item, *item.Status.Guest); err != nil {
			if errors.As(err, &rejected) {
				return nil
			}
			return err
		}
		return w.fail(ctx, item, failure.reason, failure.message)
	}
	return nil
}

func guestModifyFailure(item *policy.CnsVolumePolicySyncItem, pvc *corev1.PersistentVolumeClaim) *guestRejection {
	target, status := item.Status.Guest.TargetVAC, pvc.Status.ModifyVolumeStatus
	if status == nil || status.Status != corev1.PersistentVolumeClaimModifyVolumeInfeasible ||
		status.TargetVolumeAttributesClassName != target || ptr.Deref(pvc.Spec.VolumeAttributesClassName, "") != target {
		return nil
	}
	failure := &guestRejection{policy.ReasonInfeasible, "guest PVC modification became infeasible"}
	for _, c := range pvc.Status.Conditions {
		if c.Type != corev1.PersistentVolumeClaimVolumeModifyVolumeError || c.Status != corev1.ConditionTrue ||
			c.Message == "" || c.LastTransitionTime.Before(item.Status.GuestRequestedTime) {
			continue
		}
		failure.message = c.Message
		// ControllerModifyVolume prefixes every Forbidden response with "storage quota".
		// Require the actual update webhook denial and its insufficient-quota explanation.
		_, denial, ok := strings.Cut(c.Message, `admission webhook "`)
		if ok && strings.HasPrefix(denial, `validate-quota-on-update.k8s.io" denied the request`) &&
			strings.Contains(strings.ToLower(denial), "insufficient storage quota") {
			failure.reason = policy.ReasonQuotaExceeded
		}
		break
	}
	return failure
}
