package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The image's pinned ogen: the Dockerfile and the version fngogen reports.

// TestOgenVersion_MatchesGoMod: fngogen's pinned ogen is recorded twice, as
// the tool directive in go.mod (which Dependabot bumps, and the Dockerfile
// installs) and as ogenVersion (which entry-point.sh reads through `fngogen
// --ogen-version`). They must agree. See kdex-tech/fngogen#16.
func TestOgenVersion_MatchesGoMod(t *testing.T) {
	goMod, err := os.ReadFile("../go.mod")
	require.NoError(t, err)
	assert.Regexp(t, `(?m)^tool github\.com/ogen-go/ogen/cmd/ogen$`, string(goMod))
	m := regexp.MustCompile(`(?m)^\s*github\.com/ogen-go/ogen (v\S+)`).FindStringSubmatch(string(goMod))
	require.NotNil(t, m, "go.mod requires no github.com/ogen-go/ogen")
	assert.Equal(t, m[1], ogenVersion, "bump ogenVersion with the ogen tool in go.mod")
}

// TestDockerfile_PinsOgen: the image builds the pinned ogen as
// ogen-<version> from fngogen's own module, so go.sum gates it, never
// @latest, and the build fails when the binary isn't there: the RUN stops at
// the first failing command, refuses an empty version and ends by checking
// the binary. Without that, a failed install left an image that silently fell
// back to `go run ogen@<version>` over the network. See kdex-tech/fngogen#16.
func TestDockerfile_PinsOgen(t *testing.T) {
	raw, err := os.ReadFile("../Dockerfile")
	require.NoError(t, err)
	dockerfile := string(raw)
	assert.NotContains(t, dockerfile, "@latest")

	// Each RUN instruction on one line, continuations joined.
	var install string
	for _, line := range strings.Split(strings.ReplaceAll(dockerfile, "\\\n", " "), "\n") {
		if strings.HasPrefix(line, "RUN ") && strings.Contains(line, "OGEN_VERSION") {
			install = strings.TrimPrefix(line, "RUN ")
		}
	}
	require.NotEmpty(t, install, "no RUN installs ogen")
	assert.NotContains(t, install, "go install", "go install pkg@version ignores go.sum")
	assert.True(t, strings.HasPrefix(install, "set -eux;"), "the ogen RUN must stop at the first failure: %s", install)
	assert.Contains(t, install, `OGEN_VERSION="$(go list -m -f '{{.Version}}' github.com/ogen-go/ogen)"`)
	assert.Contains(t, install, `test -n "${OGEN_VERSION}"`)
	assert.Contains(t, install, `go build -mod=readonly -o "/usr/local/bin/ogen-${OGEN_VERSION}" github.com/ogen-go/ogen/cmd/ogen`)
	assert.Regexp(t, `test -x "/usr/local/bin/ogen-\$\{OGEN_VERSION\}"\s*$`, install, "the ogen RUN must end by checking the binary")
}

// TestDockerfile_RunsUnprivileged: the binaries are 0755 (root-owned, not
// world-writable: a writable entry point lets any process in the container
// rewrite what the next generation runs), only the caches stay writable, and
// the image runs as 65532:65532, the UID and GID the codegen Job's
// PSS-restricted pod already sets, after the last RUN.
func TestDockerfile_RunsUnprivileged(t *testing.T) {
	raw, err := os.ReadFile("../Dockerfile")
	require.NoError(t, err)
	dockerfile := string(raw)
	assert.NotRegexp(t, `chmod (-R )?0?777 /usr/local/bin`, dockerfile)
	assert.Contains(t, dockerfile, "chmod 0755 /usr/local/bin/fngogen")
	assert.Contains(t, dockerfile, "chmod 0755 /usr/local/bin/entry-point.sh")

	lines := strings.Split(dockerfile, "\n")
	user, lastRun, entry := -1, -1, -1
	for i, line := range lines {
		switch {
		case strings.HasPrefix(line, "USER "):
			user = i
			assert.Equal(t, "USER 65532:65532", line)
		case strings.HasPrefix(line, "RUN "):
			lastRun = i
		case strings.HasPrefix(line, "ENTRYPOINT "):
			entry = i
		}
	}
	require.NotEqual(t, -1, user, "no USER instruction")
	assert.Greater(t, user, lastRun, "USER must follow the last RUN, which needs root")
	assert.Less(t, user, entry, "USER must precede ENTRYPOINT")
}
