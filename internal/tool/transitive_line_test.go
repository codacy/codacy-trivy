package tool

import (
	"os"
	"path/filepath"
	"testing"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/stretchr/testify/assert"
)

const transitiveTestPom = `<project>
    <dependencies>
        <dependency>
            <groupId>com.fasterxml.jackson.core</groupId>
            <artifactId>jackson-databind</artifactId>
            <version>2.14.2</version>
        </dependency>
        <dependency>
            <groupId>org.apache.logging.log4j</groupId>
            <artifactId>log4j-core</artifactId>
            <version>2.17.0</version>
        </dependency>
    </dependencies>
</project>`

func writeTestPom(t *testing.T) string {
	t.Helper()
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "pom.xml"), []byte(transitiveTestPom), 0o600); err != nil {
		assert.FailNow(t, "Failed to write pom.xml", err.Error())
	}
	return srcDir
}

// graph builds packages where each child points at its parents, as Trivy's DependsOn does inversely.
func graph(packages ...ftypes.Package) (map[string]ftypes.Package, map[string][]string) {
	return buildPackageGraph(packages)
}

func TestFindLineForVulnerablePackage(t *testing.T) {
	jacksonCore := ftypes.Package{ID: "jackson-core", Name: "com.fasterxml.jackson.core:jackson-core"}
	jacksonDatabind := ftypes.Package{
		ID: "jackson-databind", Name: "com.fasterxml.jackson.core:jackson-databind",
		DependsOn: []string{"jackson-core"},
	}

	t.Run("declared package uses its own line", func(t *testing.T) {
		srcDir := writeTestPom(t)
		pkgByID, parentsByID := graph(jacksonDatabind)

		line := findLineForVulnerablePackage(srcDir, "pom.xml", "jackson-databind", "com.fasterxml.jackson.core:jackson-databind", pkgByID, parentsByID)

		assert.Equal(t, 5, line)
	})

	t.Run("transitive package uses the line of its declared direct dependency", func(t *testing.T) {
		srcDir := writeTestPom(t)
		// jackson-core is not declared in the pom; jackson-databind (declared on line 5) pulls it in.
		// Trivy's DependsOn lists children, so the parent is the package that depends on jackson-core.
		parent := ftypes.Package{ID: "jackson-databind", Name: "com.fasterxml.jackson.core:jackson-databind", DependsOn: []string{"jackson-core"}}
		pkgByID, parentsByID := graph(parent, jacksonCore)

		line := findLineForVulnerablePackage(srcDir, "pom.xml", "jackson-core", "com.fasterxml.jackson.core:jackson-core", pkgByID, parentsByID)

		assert.Equal(t, 5, line)
	})

	t.Run("nearest declared ancestor wins over a farther one", func(t *testing.T) {
		srcDir := writeTestPom(t)
		// vuln -> middle (not declared) -> log4j-core (declared on line 10) -> jackson-databind (declared on line 5)
		vuln := ftypes.Package{ID: "vuln", Name: "org.example:vuln", DependsOn: nil}
		middle := ftypes.Package{ID: "middle", Name: "org.example:middle", DependsOn: []string{"vuln"}}
		log4j := ftypes.Package{ID: "log4j-core", Name: "org.apache.logging.log4j:log4j-core", DependsOn: []string{"middle"}}
		databind := ftypes.Package{ID: "jackson-databind", Name: "com.fasterxml.jackson.core:jackson-databind", DependsOn: []string{"log4j-core"}}
		pkgByID, parentsByID := graph(vuln, middle, log4j, databind)

		line := findLineForVulnerablePackage(srcDir, "pom.xml", "vuln", "org.example:vuln", pkgByID, parentsByID)

		assert.Equal(t, 10, line)
	})

	t.Run("no declared package or ancestor returns zero", func(t *testing.T) {
		srcDir := writeTestPom(t)
		vuln := ftypes.Package{ID: "not-in-file", Name: "org.example:not-in-file"}
		parent := ftypes.Package{ID: "also-not-in-file", Name: "org.example:also-not-in-file", DependsOn: []string{"not-in-file"}}
		pkgByID, parentsByID := graph(vuln, parent)

		line := findLineForVulnerablePackage(srcDir, "pom.xml", "not-in-file", "org.example:not-in-file", pkgByID, parentsByID)

		assert.Equal(t, 0, line)
	})

	t.Run("cycles do not loop forever", func(t *testing.T) {
		srcDir := writeTestPom(t)
		a := ftypes.Package{ID: "a", Name: "org.example:a", DependsOn: []string{"b"}}
		b := ftypes.Package{ID: "b", Name: "org.example:b", DependsOn: []string{"a"}}
		pkgByID, parentsByID := graph(a, b)

		line := findLineForVulnerablePackage(srcDir, "pom.xml", "a", "org.example:a", pkgByID, parentsByID)

		assert.Equal(t, 0, line)
	})
}

func TestFindLineForVulnerablePackage_SkipsRootProject(t *testing.T) {
	// The pom declares the project's own artifactId on line 3 (inside <project>, before any dependency).
	// A transitive vuln whose direct parent is not declared in this file must not be attributed to the project's line.
	pom := `<project>
    <modelVersion>4.0.0</modelVersion>
    <artifactId>my-app</artifactId>
    <dependencies>
    </dependencies>
</project>`
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "pom.xml"), []byte(pom), 0o600); err != nil {
		assert.FailNow(t, "Failed to write pom.xml", err.Error())
	}
	root := ftypes.Package{ID: "root", Name: "com.example:my-app", Relationship: ftypes.RelationshipRoot, DependsOn: []string{"direct"}}
	direct := ftypes.Package{ID: "direct", Name: "com.example:direct", DependsOn: []string{"vuln"}}
	vuln := ftypes.Package{ID: "vuln", Name: "com.example:vuln"}
	pkgByID, parentsByID := graph(root, direct, vuln)

	line := findLineForVulnerablePackage(srcDir, "pom.xml", "vuln", "com.example:vuln", pkgByID, parentsByID)

	assert.Equal(t, 0, line)
}
