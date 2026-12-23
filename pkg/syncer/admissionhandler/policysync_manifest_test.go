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
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	apis "sigs.k8s.io/vsphere-csi-driver/v3/pkg/apis/cnsoperator"
)

type policyManifest struct {
	config  admissionregistrationv1.ValidatingWebhookConfiguration
	role    rbacv1.ClusterRole
	binding rbacv1.ClusterRoleBinding
	admin   rbacv1.ClusterRole
}

func readPolicyManifest(t *testing.T, version string) policyManifest {
	t.Helper()
	raw, err := os.ReadFile("../../../manifests/supervisorcluster/" + version + "/cns-csi.yaml")
	require.NoError(t, err)
	var m policyManifest
	for _, doc := range yamlDocumentSeparator.Split(string(raw), -1) {
		var meta metav1.PartialObjectMetadata
		if yaml.Unmarshal([]byte(doc), &meta) != nil {
			continue
		}
		switch meta.Name {
		case "vmware-system-csi-validating-webhook-configuration":
			require.NoError(t, yaml.Unmarshal([]byte(doc), &m.config))
		case "vsphere-csi-webhook-cluster-role":
			require.NoError(t, yaml.Unmarshal([]byte(doc), &m.role))
		case "vsphere-csi-webhook-cluster-role-binding":
			require.NoError(t, yaml.Unmarshal([]byte(doc), &m.binding))
		case "vsphere-admin-csi-role":
			require.NoError(t, yaml.Unmarshal([]byte(doc), &m.admin))
		}
	}
	return m
}

func TestPolicySyncAdmissionManifests(t *testing.T) {
	checked := 0
	for _, manifest := range supervisorManifests(t) {
		version := filepath.Base(filepath.Dir(manifest))
		minor, err := strconv.Atoi(strings.TrimPrefix(version, "1."))
		require.NoError(t, err, version)
		if minor < 34 {
			continue
		}
		checked++
		t.Run(version, func(t *testing.T) {
			m := readPolicyManifest(t, version)
			require.Len(t, m.config.Webhooks, 1)
			hook := m.config.Webhooks[0]
			require.Equal(t, "validation.csi.vsphere.vmware.com", hook.Name)
			require.Equal(t, ValidationWebhookPath, *hook.ClientConfig.Service.Path)
			require.Equal(t, admissionregistrationv1.Fail, *hook.FailurePolicy)
			require.True(t, hook.MatchPolicy == nil || *hook.MatchPolicy == admissionregistrationv1.Equivalent)
			require.Empty(t, hook.MatchConditions)
			require.Nil(t, hook.NamespaceSelector)
			require.Nil(t, hook.ObjectSelector)
			found := false
			for _, rule := range hook.Rules {
				require.NotContains(t, rule.Resources, "persistentvolumeclaims/status")
				if slices.Contains(rule.Resources, apis.CnsVolumePolicySyncItemPlural) {
					require.Equal(t, []string{apis.GroupName}, rule.APIGroups)
					require.Equal(t, []string{apis.Version}, rule.APIVersions)
					require.Equal(t, []string{apis.CnsVolumePolicySyncItemPlural}, rule.Resources)
					require.Equal(t, admissionregistrationv1.NamespacedScope, *rule.Scope)
					require.Equal(t, []admissionregistrationv1.OperationType{admissionregistrationv1.Update}, rule.Operations)
					found = true
				}
			}
			require.True(t, found)
			require.Equal(t, m.role.Name, m.binding.RoleRef.Name)
			require.Equal(t, []rbacv1.Subject{{
				Kind: "ServiceAccount", Namespace: "vmware-system-csi", Name: "vsphere-csi-webhook",
			}}, m.binding.Subjects)
			require.Contains(t, m.role.Rules, rbacv1.PolicyRule{
				APIGroups: []string{apis.GroupName}, Resources: []string{apis.CnsVolumePolicySyncPlural},
				Verbs: []string{"get"},
			})
			require.Contains(t, m.admin.Rules, rbacv1.PolicyRule{
				APIGroups: []string{apis.GroupName}, Resources: []string{apis.CnsVolumePolicySyncItemPlural},
				Verbs: []string{"get", "list", "watch"},
			})
		})
	}
	require.Positive(t, checked, "no Supervisor manifests support policy sync")
}
