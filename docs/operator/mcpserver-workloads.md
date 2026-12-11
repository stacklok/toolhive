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

The placeholder's pod template is built by the proxy-runner's own code from
the same pod template patch the operator passes the runner (`spec.podTemplateSpec`
plus the backend service account and secret environment variables), so it has
the same labels, annotations, service account settings, probes, security
contexts (with the platform defaults filling unset fields), resources, image
pull secrets and so on. Only the `mcp` container's command, environment from
the RunConfig and ports are left out. Admission policies on StatefulSet pod
templates (for example Kyverno or Gatekeeper) see the same values they would
on the runner's spec, so they accept the placeholder whenever they accept the
runner's. If the operator
cannot create the placeholders, the `MCPServer` goes to `Failed` with
`Ready=False` and the error in its status message.

The operator never changes an existing StatefulSet or Service of those names
when it creates them.

## Choosing a namespace

Kubernetes RBAC cannot limit `list` and `watch` by object name, so the
proxy-runner's Role can read every pod in its namespace, not only its own.
Every MCPServer's proxy-runner can therefore see the specs of the other pods
there, including environment variables set as literal values. Values taken
from a Secret through `secretKeyRef` are not visible this way.

Put MCPServers that should not see each other's pods, for example those of
different teams or with different trust levels, in separate namespaces. For
the same reason, prefer a namespace of their own over the operator's
namespace.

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

The orphaned MCP server pods do not keep serving across this. The operator
recreates the StatefulSet as a placeholder with zero replicas, so the
StatefulSet controller adopts the orphaned `<name>-N` pods and stops them, and
the bounced proxy-runner's apply then starts them again from its full spec.
Expect a short backend restart. A placeholder with replicas would instead roll
the adopted pods onto its partial template, which has no MCP command,
environment or ports.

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
