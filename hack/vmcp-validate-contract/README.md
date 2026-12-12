<!-- SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# vMCP validation contract proposal

This opt-in check accompanies [ToolHive #7390](https://github.com/stacklok/toolhive/issues/7390).
It runs both CLI executables on the same local fixtures, with no changes to either
command and no new CI requirement. The earlier prototype in
[#6381](https://github.com/stacklok/toolhive/pull/6381) motivated a metadata
summary; the choices below are examples for discussion, not an approved API.

Build both binaries with `task build build-vmcp`. The check needs Python 3 and
does not start a ToolHive daemon, container, or backend.

```sh
# Existing text mode: should pass on main.
python3 hack/vmcp-validate-contract/check.py --thv bin/thv --vmcp bin/vmcp

# Invariants for both entry points; deliberately red until JSON is implemented.
python3 hack/vmcp-validate-contract/check.py --thv bin/thv --vmcp bin/vmcp --json

# Choose one shape on each axis to evaluate a candidate; never require both.
python3 hack/vmcp-validate-contract/check.py --thv bin/thv --vmcp bin/vmcp \
  --json --success minimal --failure flat
python3 hack/vmcp-validate-contract/check.py --thv bin/thv --vmcp bin/vmcp \
  --json --success counts --failure list
```

Add `.exe` to the binary paths on Windows. The flags can be mixed: a count
summary does not require a list of errors. The checker reads both exit statuses
and compares the decoded JSON objects, without treating key order or whitespace
as part of the contract. It rejects duplicate keys and additional JSON documents.
Text mode only checks validation outcomes and key diagnostics, not logger
formatting.

| Case | Shared JSON behavior |
| --- | --- |
| Valid config (with and without debug); zero- and two-backend configs | Exit zero, exactly one stdout JSON object, `valid: true`. |
| Missing file or malformed YAML | Exit nonzero, exactly one stdout JSON object, `valid: false`. |
| Parsed config missing a required field | Same exit and stdout requirements as a load failure. Optional shapes distinguish their phases. |
| Explicit `--format text` | Same validation outcome and diagnostic meaning as default mode. |
| Unsupported format | Usage error with no validation result on stdout, even for a missing config file. |
| Every JSON case | Same decoded result from both entry points; no fixture names, URLs, header/environment values, or file paths on either output stream. |

| Decision | Alternatives |
| --- | --- |
| Successful output | **minimal:** only `{"valid":true}`. **counts:** additionally `summary` with `backend_count` and `backend_auth_override_count`. The fixtures cover zero counts and two backends with one override, so omitting zeroes or confusing the two counts changes the result. |
| Failed output | **flat:** `{"valid":false,"code":"load_error"}`. **list:** `{"valid":false,"errors":[{"code":"load_error"}]}`. Use `validation_error` for a semantic failure. No raw error text in either shape. |

CLI usage mistakes are not config validation results. The proposal only checks unsupported format values, not every argument error.
Shell completion, warnings, more metadata, and field-level validation error
paths are outside this proposal. Use the common invariants first; once a
contract is approved, keep the tests of the chosen shape rather than keeping
mutually exclusive expectations indefinitely.
