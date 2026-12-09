# MCPServer workloads

An operator-managed `MCPServer` is two Kubernetes workloads, not one.

| Object | Kind | What it runs |
| --- | --- | --- |
| `<name>` | Deployment | Proxy-runner (`thv` / HTTP listener). This is what the Service targets. |
| `<name>` | StatefulSet | The MCP process itself (image, `npx`, `uvx`, …). |

`kubectl get pods` therefore shows two pods per stdio server. The StatefulSet
pod is not leftover. Do not delete it.

## Who creates the StatefulSet

The operator creates the StatefulSet, and for SSE and streamable-HTTP the
`mcp-<name>` and `mcp-<name>-headless` Services, before the proxy-runner
starts. They begin as placeholders: the StatefulSet has zero replicas and the
`mcpserver.toolhive.stacklok.dev/workload-placeholder` annotation. The
proxy-runner then applies the real spec onto them, which removes both. The
proxy-runner's Role can read and patch only these named objects, and delete
only the two Services, which it needs to move their owner reference to a
recreated StatefulSet. It cannot create StatefulSets or Services.

The placeholder's pod template carries the fields that admission policies on
StatefulSet pod templates (for example Kyverno or Gatekeeper) usually check,
with the values the proxy-runner will apply: the pod and `mcp` container
security contexts (from `spec.podTemplateSpec`, with the platform defaults
filling unset fields), and the `mcp` container's resources and the image pull
secrets from `spec.podTemplateSpec`. Such a policy therefore accepts the
placeholder whenever it accepts the proxy-runner's own spec. If the operator
cannot create the placeholders, the `MCPServer` goes to `Failed` with
`Ready=False` and the error in its status message.

The operator never changes an existing StatefulSet or Service of those names
when it creates them.

## Recreate if the StatefulSet is deleted

The operator owns that StatefulSet. If it is missing, the next reconcile
recreates it as a placeholder and bounces the proxy Deployment so the runner
re-applies it, and the `MCPServer` stays `Pending` until the runner has applied
it.

Do **not** delete the `MCPServer` custom resource just to recover a missing
StatefulSet.

### Services after an orphaning delete

`kubectl delete statefulset <name> --cascade=orphan` (or a StatefulSet deleted
and recreated before the garbage collector has processed its Services) leaves
`mcp-<name>` and `mcp-<name>-headless` with no owner reference, or with one to
the old StatefulSet. The operator does not modify existing Services; when it
recreates the StatefulSet, the proxy-runner's next apply sets the Services'
owner reference to the new StatefulSet. Under the
`OwnerReferencesPermissionEnforcement` admission plugin (on by default on
OpenShift) changing an owner reference needs `delete` on the object, which is
why the proxy-runner Role grants `delete` on exactly these two Services.

If the proxy-runner's apply fails with `cannot set an ownerRef on a resource
you can't delete` (a Role from an operator version without that grant), delete
the two Services. The operator recreates them, owned by the current
StatefulSet, on its next reconcile, and the restarted proxy-runner applies onto
them:

```bash
kubectl -n <namespace> delete service mcp-<name> mcp-<name>-headless
```

## Supported bounce

See [restart-annotation.md](./restart-annotation.md). Prefer:

```bash
kubectl annotate mcpserver <name> \
  mcpserver.toolhive.stacklok.dev/restarted-at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
```

Do not delete the StatefulSet to bounce the server; the operator will
treat that as a missing workload and recreate it.
