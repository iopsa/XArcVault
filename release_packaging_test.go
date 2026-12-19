package main

import (
	"os"
	"strings"
	"testing"
)

// TestDockerfileStaticPermissions guards the restrictive-umask
// regression: COPY preserves build-context modes, so a repo checked
// out 660/770 produced an image whose static/ the xarcvault user
// could not read. The Dockerfile must chown the copied tree and
// chmod it world-readable regardless of the builder's umask.
func TestDockerfileStaticPermissions(t *testing.T) {
	data, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	dockerfile := string(data)
	for _, want := range []string{
		// Round 35: the image ships the minified stage output,
		// still chowned + chmodded below.
		"COPY --from=minify --chown=xarcvault:xarcvault /static-min /app/static",
		"sh scripts/minify-static.sh static /static-min",
		"chmod -R a+rX /app",
		"chmod 755 /usr/local/bin/xarcvault",
	} {
		if !strings.Contains(dockerfile, want) {
			t.Errorf("Dockerfile missing %q: static/binary permissions must not depend on the builder's umask", want)
		}
	}
}

// TestReleaseTarballContents guards the tarball completeness
// regression: a release tarball must carry deploy/xarcvault.service
// and scripts/ so the README systemd install works from the tarball
// alone, without a source checkout. It also pins the supported
// target set: Windows builds are explicitly dropped.
func TestReleaseTarballContents(t *testing.T) {
	data, err := os.ReadFile("scripts/build-release.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(data)
	for _, want := range []string{
		"cp deploy/xarcvault.service",
		"scripts/build.sh",
		"scripts/build-release.sh",
		// Round 35: tarball static/ is minified by this script;
		// it must ship so the process is repeatable/documented.
		"scripts/minify-static.sh",
		`./scripts/minify-static.sh static "${stage}/static"`,
		`"linux/amd64"`,
		`"linux/arm64"`,
		`"darwin/arm64"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("scripts/build-release.sh missing %q", want)
		}
	}
	if strings.Contains(script, "windows/") {
		t.Error("scripts/build-release.sh must not build Windows targets: Windows is explicitly unsupported")
	}
}
