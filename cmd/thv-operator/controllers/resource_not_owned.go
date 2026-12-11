// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/log"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	ctrlutil "github.com/stacklok/toolhive/cmd/thv-operator/pkg/controllerutil"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/kubernetes/ownership"
	"github.com/stacklok/toolhive/cmd/thv-operator/pkg/virtualmcpserverstatus"
)

// The handlers in this file record an *ownership.NotControlledError: a child
// object with the wanted name exists but the resource does not control it, so
// the operator leaves it alone. Each sets Phase=Failed and Ready=False with
// reason ResourceNotOwned, then requeues after ownership.RequeueAfter, because
// removing the conflicting object does not enqueue the resource.

// resourceNotOwnedCondition builds the Ready condition for an ownership conflict.
func resourceNotOwnedCondition(generation int64, err error) metav1.Condition {
	return metav1.Condition{
		Type:               mcpv1beta1.ConditionTypeReady,
		Status:             metav1.ConditionFalse,
		ObservedGeneration: generation,
		Reason:             mcpv1beta1.ConditionReasonResourceNotOwned,
		Message:            err.Error(),
	}
}

func (r *MCPServerReconciler) handleResourceNotOwned(
	ctx context.Context, mcpServer *mcpv1beta1.MCPServer, err error,
) (ctrl.Result, error) {
	log.FromContext(ctx).Info("Not updating an object the MCPServer does not control", "reason", err.Error())
	if statusErr := ctrlutil.MutateAndPatchStatus(ctx, r.Client, mcpServer, func(m *mcpv1beta1.MCPServer) {
		m.Status.Phase = mcpv1beta1.MCPServerPhaseFailed
		m.Status.Message = err.Error()
		m.Status.ObservedGeneration = m.Generation
		meta.SetStatusCondition(&m.Status.Conditions, resourceNotOwnedCondition(m.Generation, err))
	}); statusErr != nil {
		return ctrl.Result{}, statusErr
	}
	return ctrl.Result{RequeueAfter: ownership.RequeueAfter}, nil
}

func (r *MCPRemoteProxyReconciler) handleResourceNotOwned(
	ctx context.Context, proxy *mcpv1beta1.MCPRemoteProxy, err error,
) (ctrl.Result, error) {
	log.FromContext(ctx).Info("Not updating an object the MCPRemoteProxy does not control", "reason", err.Error())
	if statusErr := ctrlutil.MutateAndPatchStatus(ctx, r.Client, proxy, func(p *mcpv1beta1.MCPRemoteProxy) {
		p.Status.Phase = mcpv1beta1.MCPRemoteProxyPhaseFailed
		p.Status.Message = err.Error()
		p.Status.ObservedGeneration = p.Generation
		meta.SetStatusCondition(&p.Status.Conditions, resourceNotOwnedCondition(p.Generation, err))
	}); statusErr != nil {
		return ctrl.Result{}, statusErr
	}
	return ctrl.Result{RequeueAfter: ownership.RequeueAfter}, nil
}

func (r *EmbeddingServerReconciler) handleResourceNotOwned(
	ctx context.Context, embedding *mcpv1beta1.EmbeddingServer, err error,
) (ctrl.Result, error) {
	log.FromContext(ctx).Info("Not updating an object the EmbeddingServer does not control", "reason", err.Error())
	if statusErr := ctrlutil.MutateAndPatchStatus(ctx, r.Client, embedding, func(e *mcpv1beta1.EmbeddingServer) {
		e.Status.Phase = mcpv1beta1.EmbeddingServerPhaseFailed
		e.Status.Message = err.Error()
		e.Status.ObservedGeneration = e.Generation
		meta.SetStatusCondition(&e.Status.Conditions, resourceNotOwnedCondition(e.Generation, err))
	}); statusErr != nil {
		return ctrl.Result{}, statusErr
	}
	return ctrl.Result{RequeueAfter: ownership.RequeueAfter}, nil
}

func (r *VirtualMCPServerReconciler) handleResourceNotOwned(
	ctx context.Context,
	vmcp *mcpv1beta1.VirtualMCPServer,
	statusManager virtualmcpserverstatus.StatusManager,
	err error,
) (ctrl.Result, error) {
	log.FromContext(ctx).Info("Not updating an object the VirtualMCPServer does not control", "reason", err.Error())
	statusManager.SetPhase(mcpv1beta1.VirtualMCPServerPhaseFailed)
	statusManager.SetMessage(err.Error())
	statusManager.SetReadyCondition(mcpv1beta1.ConditionReasonResourceNotOwned, err.Error(), metav1.ConditionFalse)
	statusManager.SetObservedGeneration(vmcp.Generation)
	if statusErr := r.applyStatusUpdates(ctx, vmcp, statusManager); statusErr != nil {
		return ctrl.Result{}, statusErr
	}
	return ctrl.Result{RequeueAfter: ownership.RequeueAfter}, nil
}
