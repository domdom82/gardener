// SPDX-FileCopyrightText: Contributors to the Gardener project
//
// SPDX-License-Identifier: Apache-2.0

package udpmux_test

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"

	resourcesv1alpha1 "github.com/gardener/gardener/pkg/apis/resources/v1alpha1"
	"github.com/gardener/gardener/pkg/client/kubernetes"
	"github.com/gardener/gardener/pkg/component/networking/vpn/udpmux"
	"github.com/gardener/gardener/pkg/utils/retry"
	retryfake "github.com/gardener/gardener/pkg/utils/retry/fake"
	"github.com/gardener/gardener/pkg/utils/test"
)

var _ = Describe("UDPMux", func() {
	var (
		ctx    context.Context
		c      client.Client
		values udpmux.Values
		comp   udpmux.Interface
	)

	BeforeEach(func() {
		ctx = context.Background()
		values = udpmux.Values{
			Image:     "some-image:tag",
			Namespace: "vpn-ingress",
			Replicas:  2,
			LoadBalancerAnnotations: map[string]string{
				"service.beta.kubernetes.io/aws-load-balancer-type": "external",
			},
		}
		c = fakeclient.NewClientBuilder().WithScheme(kubernetes.SeedScheme).Build()
		comp = udpmux.New(c, values)
	})

	Describe("#Deploy", func() {
		var manifests []string

		JustBeforeEach(func() {
			Expect(comp.Deploy(ctx)).To(Succeed())

			mr := &resourcesv1alpha1.ManagedResource{}
			Expect(c.Get(ctx, client.ObjectKey{Name: "udp-mux", Namespace: values.Namespace}, mr)).To(Succeed())

			secret := &corev1.Secret{}
			Expect(c.Get(ctx, client.ObjectKey{Name: mr.Spec.SecretRefs[0].Name, Namespace: values.Namespace}, secret)).To(Succeed())

			var err error
			manifests, err = test.ExtractManifestsFromManagedResourceData(secret.Data)
			Expect(err).NotTo(HaveOccurred())
		})

		It("should create a Namespace with vpn-ingress GardenRole label", func() {
			ns := &corev1.Namespace{}
			Expect(c.Get(ctx, client.ObjectKey{Name: values.Namespace}, ns)).To(Succeed())
			Expect(ns.Labels).To(HaveKeyWithValue("gardener.cloud/role", "vpn-ingress"))
		})

		It("should include a Deployment manifest", func() {
			Expect(manifests).To(ContainElement(And(
				ContainSubstring("kind: Deployment"),
				ContainSubstring("name: udp-mux"),
				ContainSubstring("image: some-image:tag"),
			)))
		})

		It("should include a LoadBalancer Service manifest", func() {
			Expect(manifests).To(ContainElement(And(
				ContainSubstring("kind: Service"),
				ContainSubstring("type: LoadBalancer"),
				ContainSubstring("aws-load-balancer-type: external"),
				ContainSubstring("protocol: UDP"),
			)))
		})

		It("should include an HPA manifest", func() {
			Expect(manifests).To(ContainElement(And(
				ContainSubstring("kind: HorizontalPodAutoscaler"),
				ContainSubstring("name: udp-mux"),
				ContainSubstring("maxReplicas: 16"),
				ContainSubstring("averageUtilization: 75"),
			)))
		})

		It("should include a VPA manifest", func() {
			Expect(manifests).To(ContainElement(And(
				ContainSubstring("kind: VerticalPodAutoscaler"),
				ContainSubstring("name: udp-mux-vpa"),
				ContainSubstring("updateMode: Recreate"),
				ContainSubstring("controlledValues: RequestsOnly"),
			)))
		})

		It("should include network policy labels on the Deployment pod template", func() {
			Expect(manifests).To(ContainElement(And(
				ContainSubstring("kind: Deployment"),
				ContainSubstring("to-all-shoots-vpn-seed-server-udp-1194: allowed"),
			)))
		})
	})

	Describe("#Destroy", func() {
		It("should succeed even when the ManagedResource does not exist", func() {
			Expect(comp.Destroy(ctx)).To(Succeed())
		})

		It("should delete the ManagedResource", func() {
			Expect(comp.Deploy(ctx)).To(Succeed())

			mr := &resourcesv1alpha1.ManagedResource{}
			Expect(c.Get(ctx, client.ObjectKey{Name: "udp-mux", Namespace: values.Namespace}, mr)).To(Succeed())

			Expect(comp.Destroy(ctx)).To(Succeed())
			Expect(c.Get(ctx, client.ObjectKey{Name: "udp-mux", Namespace: values.Namespace}, mr)).To(MatchError(ContainSubstring("not found")))
		})
	})

	Context("waiting functions", func() {
		var (
			fakeOps   *retryfake.Ops
			resetVars func()
		)

		BeforeEach(func() {
			fakeOps = &retryfake.Ops{MaxAttempts: 1}
			resetVars = test.WithVars(
				&retry.Until, fakeOps.Until,
				&retry.UntilTimeout, fakeOps.UntilTimeout,
			)
		})

		AfterEach(func() {
			resetVars()
		})

		Describe("#Wait", func() {
			It("should fail because reading the ManagedResource fails", func() {
				Expect(comp.Wait(ctx)).To(MatchError(ContainSubstring("not found")))
			})
		})

		Describe("#WaitCleanup", func() {
			It("should return nil as the ManagedResource does not exist", func() {
				Expect(comp.WaitCleanup(ctx)).To(Succeed())
			})
		})
	})

	Describe("#GetLoadBalancerAddress", func() {
		It("should return empty string when service has no LB ingress", func() {
			Expect(c.Create(ctx, &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Name: "udp-mux", Namespace: values.Namespace},
			})).To(Succeed())
			addr, err := comp.GetLoadBalancerAddress(ctx)
			Expect(err).NotTo(HaveOccurred())
			Expect(addr).To(BeEmpty())
		})

		It("should return the hostname when service has LB ingress with hostname", func() {
			Expect(c.Create(ctx, &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Name: "udp-mux", Namespace: values.Namespace},
				Status: corev1.ServiceStatus{LoadBalancer: corev1.LoadBalancerStatus{
					Ingress: []corev1.LoadBalancerIngress{{Hostname: "my.lb.host"}},
				}},
			})).To(Succeed())
			addr, err := comp.GetLoadBalancerAddress(ctx)
			Expect(err).NotTo(HaveOccurred())
			Expect(addr).To(Equal("my.lb.host"))
		})
	})
})
