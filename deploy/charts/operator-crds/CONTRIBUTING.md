# Contributing to Operator-CRDs Chart

Before making a contribution to the Operator-CRDs Chart you will need to ensure the following steps have been done:
- [Sign your commits](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits)
- Run `helm template` on the changes you're making to ensure they are correctly rendered into Kubernetes manifests.
- Lint tests has been run for the Chart using the [Chart Testing](https://github.com/helm/chart-testing) tool and the `ct lint` command.
- Ensure variables are documented in `values.yaml` and the [pre-commit](https://pre-commit.com/) hook has been run with `pre-commit run --all-files` to generate the `README.md` documentation. To preview the content, use `helm-docs --dry-run`.

## How the CRD templates are generated

`task operator-manifests` writes full CRDs (with all descriptions) to `files/crds`. That directory is the source of truth for the release tarball and the API compatibility check. The files in `templates/` are built from a copy of it in which descriptions are removed from deprecated versions other than the preferred version (for example `v1alpha1`), by `cmd/thv-operator/crd-strip-descriptions`. This keeps the Helm release under the 1 MiB Secret limit. Do not edit `templates/` by hand.

This buys headroom but does not remove the limit: the CRDs keep growing, and the deprecated versions still carry a full copy of the schema structure. Once `v1alpha1` is no longer served and is removed from the CRDs, the release roughly halves and this step has nothing left to strip.

`hack/check-release-size.sh` computes the size Helm would store and fails above 90% of the limit. CI runs it in the Helm charts workflow.
