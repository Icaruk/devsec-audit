// Pure parsing of a JetBrains plugin descriptor (META-INF/plugin.xml):
// <idea-plugin><id>XMLID</id><version>2.50.0</version>...</idea-plugin>.
package jetbrains

import (
	"encoding/xml"

	"github.com/devsec-audit/devsec-audit/internal/extract"
)

// ParsePluginXML extracts the plugin's Marketplace id and version. A
// descriptor without both contributes nothing: a partial identity cannot
// be checked against the feed.
func ParsePluginXML(b []byte) (extract.Package, bool) {
	var doc struct {
		XMLName xml.Name `xml:"idea-plugin"`
		ID      string   `xml:"id"`
		Version string   `xml:"version"`
	}
	if err := xml.Unmarshal(b, &doc); err != nil || doc.ID == "" || doc.Version == "" {
		return extract.Package{}, false
	}
	return extract.Package{Name: doc.ID, Version: doc.Version, Ecosystem: "jetbrains"}, true
}
