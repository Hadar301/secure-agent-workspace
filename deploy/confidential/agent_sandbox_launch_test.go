// SPDX-License-Identifier: Apache-2.0
// Copy into the source-locked Agent Sandbox controllers package for its native test.
package controllers

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	sandboxv1beta1 "sigs.k8s.io/agent-sandbox/api/v1beta1"
)

func TestSAWManualLaunchAnnotationOwnership(t *testing.T) {
	const initdata = "io.katacontainers.config.hypervisor.cc_init_data"
	const targets = "io.confidentialcontainers.org.peerpodvolumes.target_path"
	for _, inTemplate := range []bool{true, false} {
		name := "pod-only-annotation-survives"
		if inTemplate {
			name = "template-overwrites-staged-annotation"
		}
		t.Run(name, func(t *testing.T) {
			sandbox := &sandboxv1beta1.Sandbox{}
			if inTemplate {
				sandbox.Spec.PodTemplate.ObjectMeta.Annotations = map[string]string{initdata: "reservation"}
			}
			pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "notebook"}, Spec: corev1.PodSpec{
				SchedulingGates: []corev1.PodSchedulingGate{{Name: "saw.redhat.com/confidential-launch"}},
			}}
			r := &SandboxReconciler{}
			r.updatePodMetadata(context.Background(), pod, sandbox, "exact-slot")
			pod.Annotations[initdata] = "reviewed-pod-specific-data"
			pod.Annotations[targets] = "reviewed-actual-pod-targets"
			for range 3 {
				r.updatePodMetadata(context.Background(), pod, sandbox, "exact-slot")
			}
			expected := "reviewed-pod-specific-data"
			if inTemplate {
				expected = "reservation"
			}
			if pod.Annotations[initdata] != expected {
				t.Fatal("unexpected init-data ownership")
			}
			if pod.Annotations[targets] != "reviewed-actual-pod-targets" {
				t.Fatal("untracked targets changed")
			}
			if len(pod.Spec.SchedulingGates) != 1 || pod.Spec.SchedulingGates[0].Name != "saw.redhat.com/confidential-launch" {
				t.Fatal("metadata reconciliation changed the launch gate")
			}
		})
	}
}
