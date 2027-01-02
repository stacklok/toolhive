// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package instructions

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigApply(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mode   Mode
		server string
		want   string
	}{
		{name: "replace with server instructions", mode: ModeReplace, server: "server", want: "policy"},
		{name: "replace without server instructions", mode: ModeReplace, server: "", want: "policy"},
		{name: "append with server instructions", mode: ModeAppend, server: "server", want: "server\n\npolicy"},
		{name: "append without server instructions", mode: ModeAppend, server: "", want: "policy"},
		{name: "prepend with server instructions", mode: ModePrepend, server: "server", want: "policy\n\nserver"},
		{name: "prepend without server instructions", mode: ModePrepend, server: "", want: "policy"},
		{name: "empty mode appends", mode: "", server: "server", want: "server\n\npolicy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			// The value as a file or a YAML block holds it: white space
			// around it is dropped.
			cfg := &Config{Mode: tt.mode, Value: "\n  policy\n"}
			assert.Equal(t, tt.want, cfg.Apply(tt.server))
		})
	}
}

func TestConfigApplyWithoutValue(t *testing.T) {
	t.Parallel()

	for _, mode := range []Mode{"", ModeAppend, ModePrepend} {
		cfg := &Config{Mode: mode, Forward: &Forward{}}
		assert.Equal(t, "server", cfg.Apply("server"), "mode %q", mode)
		assert.Empty(t, cfg.Apply(""), "mode %q", mode)
	}
}

func TestConfigApplyTrimsASCIIWhiteSpaceOnly(t *testing.T) {
	t.Parallel()

	cfg := &Config{Mode: ModeReplace, Value: "\t\u00a0policy\u00a0\r\n"}
	assert.Equal(t, "\u00a0policy\u00a0", cfg.Apply("server"))
}

func TestConfigValidate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		cfg     *Config
		wantErr string
	}{
		{name: "replace", cfg: &Config{Mode: ModeReplace, Value: "policy"}},
		{name: "append", cfg: &Config{Mode: ModeAppend, Value: "policy"}},
		{name: "prepend", cfg: &Config{Mode: ModePrepend, Value: "policy"}},
		{name: "empty mode", cfg: &Config{Value: "policy"}},
		{name: "nil", cfg: nil, wantErr: "required"},
		{name: "unknown mode", cfg: &Config{Mode: "Append", Value: "policy"}, wantErr: `invalid instructions mode "Append"`},
		{name: "empty value", cfg: &Config{Mode: ModeAppend}, wantErr: "must not be empty"},
		{name: "white space only", cfg: &Config{Value: " \n\t\f\r"}, wantErr: "only white space"},
		// The CRD's \S pattern, checked with RE2, treats only ASCII as white
		// space, so Validate does too.
		{name: "no-break spaces only", cfg: &Config{Value: "\u00a0\u00a0"}},
		{name: "longest value", cfg: &Config{Value: strings.Repeat("é", MaxValueLength)}},
		{name: "value too long", cfg: &Config{Value: strings.Repeat("a", MaxValueLength+1)}, wantErr: "more than the 65536 allowed"},
		{name: "forward without value", cfg: &Config{Forward: &Forward{}}},
		{name: "forward and append", cfg: &Config{Mode: ModeAppend, Value: "policy", Forward: &Forward{}}},
		{name: "forward and prepend", cfg: &Config{Mode: ModePrepend, Value: "policy", Forward: &Forward{}}},
		{name: "forward and replace", cfg: &Config{Mode: ModeReplace, Value: "policy", Forward: &Forward{}},
			wantErr: `mode "replace" cannot be combined with forward`},
		{name: "forward and replace without value", cfg: &Config{Mode: ModeReplace, Forward: &Forward{}},
			wantErr: `mode "replace" cannot be combined with forward`},
		{name: "forward and unknown mode", cfg: &Config{Mode: "after", Forward: &Forward{}},
			wantErr: `invalid instructions mode "after"`},
		{name: "forward and a blank value", cfg: &Config{Value: " \n", Forward: &Forward{}}, wantErr: "only white space"},
		{name: "forward and a value too long", cfg: &Config{Value: strings.Repeat("a", MaxValueLength+1), Forward: &Forward{}},
			wantErr: "more than the 65536 allowed"},
		{name: "shortest forward", cfg: &Config{Forward: &Forward{MaxLength: 1}}},
		{name: "longest forward", cfg: &Config{Forward: &Forward{MaxLength: MaxForwardLength}}},
		{name: "forward too long", cfg: &Config{Forward: &Forward{MaxLength: MaxForwardLength + 1}},
			wantErr: "maxLength 65537 must be between 1 and 65536"},
		{name: "negative forward", cfg: &Config{Forward: &Forward{MaxLength: -1}},
			wantErr: "maxLength -1 must be between 1 and 65536"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.cfg.Validate()
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestForwardText(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		maxLength   int
		byBackend   map[string]string
		want        string
		wantLeftOut []string
	}{
		{name: "no backend"},
		{name: "one backend", byBackend: map[string]string{"git": "Use git."}, want: "[git]\nUse git."},
		{
			name:      "backends in the order of their names",
			byBackend: map[string]string{"jira": "Use jira.", "git": "Use git.", "dbs": "Use dbs."},
			want:      "[dbs]\nUse dbs.\n\n[git]\nUse git.\n\n[jira]\nUse jira.",
		},
		{
			name:      "blank instructions add nothing",
			byBackend: map[string]string{"dbs": "", "git": "Use git.", "jira": " \r\n\t"},
			want:      "[git]\nUse git.",
		},
		{
			name:      "only ASCII white space around the instructions is dropped",
			byBackend: map[string]string{"git": "\n\u00a0Use  git.\n\nOften.\u00a0\n"},
			want:      "[git]\n\u00a0Use  git.\n\nOften.\u00a0",
		},
		// "[a]\n12345" has 9 characters, and the blank line before a second
		// block takes 2 more.
		{name: "text as long as allowed", maxLength: 9, byBackend: map[string]string{"a": "12345"}, want: "[a]\n12345"},
		{name: "text one too long", maxLength: 8, byBackend: map[string]string{"a": "12345"}, wantLeftOut: []string{"a"}},
		{
			name: "two blocks as long as allowed", maxLength: 20, byBackend: map[string]string{"a": "12345", "b": "12345"},
			want: "[a]\n12345\n\n[b]\n12345",
		},
		{
			name: "two blocks one too long", maxLength: 19, byBackend: map[string]string{"a": "12345", "b": "12345"},
			want: "[a]\n12345", wantLeftOut: []string{"b"},
		},
		{
			name: "a later block that fits is kept", maxLength: 20,
			byBackend: map[string]string{"a": "12345", "b": "123456", "c": "12345", "d": "1"},
			want:      "[a]\n12345\n\n[c]\n12345", wantLeftOut: []string{"b", "d"},
		},
		{
			name: "a left-out first block takes no room", maxLength: 9, byBackend: map[string]string{"a": "123456", "b": "12345"},
			want: "[b]\n12345", wantLeftOut: []string{"a"},
		},
		{
			name: "characters count, not bytes", maxLength: 9, byBackend: map[string]string{"a": "\u00e9\u00e9\u4e16\u754c\U0001f600"},
			want: "[a]\n\u00e9\u00e9\u4e16\u754c\U0001f600",
		},
		{
			name:      "default length",
			byBackend: map[string]string{"a": strings.Repeat("x", DefaultForwardLength-len("[a]\n"))},
			want:      "[a]\n" + strings.Repeat("x", DefaultForwardLength-len("[a]\n")),
		},
		{
			name:        "one more than the default length",
			byBackend:   map[string]string{"a": strings.Repeat("x", DefaultForwardLength-len("[a]\n")+1)},
			wantLeftOut: []string{"a"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			text, leftOut := (&Forward{MaxLength: tt.maxLength}).Text(tt.byBackend)
			assert.Equal(t, tt.want, text)
			assert.Equal(t, tt.wantLeftOut, leftOut)
		})
	}
}
