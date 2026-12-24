package main

import (
	"os"
	"strings"
	"testing"
)

// TestDockerfileStaticPermissions guards the restrictive-umask
// regression: COPY preserves build-context modes, so a repo checked
// out 660/770 produced an image whose static/ the drivestash user
// could not read. The Dockerfile must chmod the copied tree
// world-readable regardless of the builder's umask. Infra audit
// low: the binary and static/ must also be root-owned and
// read-only for the service user (only /data is writable), so a
// compromised panel process cannot rewrite its own code.
func TestDockerfileStaticPermissions(t *testing.T) {
	data, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	dockerfile := string(data)
	for _, want := range []string{
		// Round 35: the image ships the minified stage output.
		"COPY --from=minify /static-min /app/static",
		"COPY --from=build /drivestash /usr/local/bin/drivestash",
		"sh scripts/minify-static.sh static /static-min",
		"chown -R root:root /app /usr/local/bin/drivestash",
		"chmod -R a+rX,a-w /app",
		"chmod 755 /usr/local/bin/drivestash",
		// VERSION is validated (dev or vX.Y.Z) before stamping.
		"VERSION '$VERSION' is invalid",
	} {
		if !strings.Contains(dockerfile, want) {
			t.Errorf("Dockerfile missing %q: static/binary must be root-owned, world-readable and not service-writable", want)
		}
	}
	if strings.Contains(dockerfile, "--chown=drivestash") {
		t.Error("Dockerfile chowns the binary/static to the service user: they must stay root-owned read-only")
	}
}

// TestInfraAuditUnitAndScripts pins the infra/config audit
// fixes: upload staging on disk under the systemd state
// directory (never the PrivateTmp tmpfs counted against
// MemoryMax), VERSION validation in both build scripts,
// build.sh staging minified assets like the release path,
// and minify-static.sh refusing dot-entries while covering
// .JS/.mjs spellings.
func TestInfraAuditUnitAndScripts(t *testing.T) {
	read := func(name string) string {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	unit := read("deploy/drivestash.service")
	for _, want := range []string{
		"StateDirectory=drivestash drivestash/tmp-uploads",
		"Environment=UPLOAD_TMP_DIR=/var/lib/drivestash/tmp-uploads",
		"ReadWritePaths=/var/lib/drivestash",
		"MemoryMax=512M",
		"PrivateTmp=yes",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("deploy/drivestash.service missing %q: upload staging must be disk-backed under the state dir", want)
		}
	}
	build := read("scripts/build.sh")
	for _, want := range []string{
		`./scripts/minify-static.sh static "$stage_tmp/static"`,
		`STAGE_OUT="dist-manual"`,
		"VERSION '$VERSION' is invalid",
	} {
		if !strings.Contains(build, want) {
			t.Errorf("scripts/build.sh missing %q: manual builds must stage minified assets and validate VERSION", want)
		}
	}
	release := read("scripts/build-release.sh")
	if !strings.Contains(release, "VERSION '$VERSION' is invalid") {
		t.Error("scripts/build-release.sh does not validate VERSION as vX.Y.Z semver")
	}
	minify := read("scripts/minify-static.sh")
	for _, want := range []string{
		"find \"$src_abs\" -mindepth 1 -name '.*'",
		"*.[jJ][sS]|*.[mM][jJ][sS]|*.[cC][jJ][sS]) minify_js",
		"*.[cC][sS][sS]) minify_css",
	} {
		if !strings.Contains(minify, want) {
			t.Errorf("scripts/minify-static.sh missing %q: dot-entries must be refused and .JS/.mjs/.CSS minified", want)
		}
	}
	readme := read("README.md")
	for _, want := range []string{
		"Cloudflare Tunnel with `cloudflared` on the same computer (loopback peer)",
		"`UPLOAD_TMP_DIR`",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.md missing %q: CF trust topology and upload staging must be documented accurately", want)
		}
	}
	if strings.Contains(readme, "only** when Cloudflare itself terminates") {
		t.Error("README.md still implies direct Cloudflare-to-origin proxying enables CF-Connecting-IP trust")
	}
}

// TestReleaseTarballContents guards the tarball completeness
// regression: a release tarball must carry deploy/drivestash.service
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
		"cp deploy/drivestash.service",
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
