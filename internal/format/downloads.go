package format

import (
	"path"
	"strings"

	"github.com/stowhouse/stowhouse/internal/config"
)

// CountsAsDownload reports whether a completed download of file, by its
// name or path, is a download of the version it belongs to (ADR 0081). A
// version of several files counts those a client takes one of to use it,
// not those a client reads beside them or to resolve dependencies, which
// would count one installation several times:
//
//   - Maven: not the POM, Gradle's module metadata, signatures, or the
//     sources and javadoc jars.
//   - Go: the zip, not go.mod.
//   - PyPI: a distribution, not its core metadata.
//   - Helm: the chart, not its provenance file.
//   - apt: a binary package, and of a source package the .dsc.
//   - rpm: a package, not a repository document.
//   - Terraform: a provider's zip or a module's archive, not a list of
//     checksums.
//   - Composer: the zip, which is its only file.
//   - Conan: the conanfile.py, which a client takes once of a recipe
//     revision whichever binaries it takes.
//
// Every file of another format counts: a client takes one of the two files
// a conda build may have, and a gem or an .apk is one file.
func CountsAsDownload(ecosystem, file string) bool {
	name := path.Base(file)
	switch ecosystem {
	case config.FormatMaven:
		return !hasAnySuffix(name, ".pom", ".module", ".asc", ".sig", ".sigstore", ".sigstore.json", "-sources.jar", "-javadoc.jar")
	case config.FormatGo:
		return strings.HasSuffix(name, ".zip")
	case config.FormatPyPI:
		return !strings.HasSuffix(name, ".metadata")
	case config.FormatHelm:
		return !strings.HasSuffix(name, ".prov")
	case config.FormatApt:
		return hasAnySuffix(name, ".deb", ".udeb", ".ddeb", ".dsc")
	case config.FormatRPM:
		return hasAnySuffix(name, ".rpm", ".drpm")
	case config.FormatTerraform:
		return hasAnySuffix(name, ".zip", ".tar.gz")
	case config.FormatComposer:
		return strings.HasSuffix(name, ".zip")
	case config.FormatConan:
		return name == "conanfile.py" && !strings.Contains(file, "metadata/")
	}
	return true
}

func hasAnySuffix(s string, suffixes ...string) bool {
	for _, x := range suffixes {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}
