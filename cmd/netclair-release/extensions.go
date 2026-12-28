package main

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"netclair/internal/rules"
)

const malextSource = "https://github.com/toborrm9/malicious_extension_sentry"

// Removal reasons kept from MalExt Sentry, with the French name of the family.
// The other ones, such as a policy violation, say little about the extension.
var malextReasons = []struct{ name, reasons string }{
	{"Extension publicitaire", "Adware"},
	{"Extension qui détourne la recherche", "Search Hijacking"},
	{"Extension malveillante", "Malware"},
	{"Extension espionne", "Spyware"},
	{"Extension indésirable", "Bundling Unwanted Software|Potentially Unwanted Software|Potentially Unwanted"},
}

var extensionID = regexp.MustCompile(`^[a-p]{32}$`)

// importExtensions turns the CSV file of MalExt Sentry into rules. They are
// never marked as verified: the project warns of false positives.
func importExtensions(csvFile, out string) error {
	f, err := os.Open(csvFile)
	if err != nil {
		return err
	}
	defer f.Close()
	r := csv.NewReader(f)
	head, err := r.Read()
	if err != nil {
		return err
	}
	head[0] = strings.TrimPrefix(head[0], "\ufeff")
	id, reason := slices.Index(head, "extension_id"), slices.Index(head, "reason")
	if id < 0 || reason < 0 {
		return fmt.Errorf("colonnes inattendues : %v", head)
	}
	found := make([][]string, len(malextReasons))
	total, skipped := 0, 0
	for {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		for i, m := range malextReasons {
			if !slices.Contains(strings.Split(m.reasons, "|"), row[reason]) {
				continue
			}
			if !extensionID.MatchString(row[id]) {
				skipped++
				continue
			}
			found[i] = append(found[i], row[id])
			total++
		}
	}
	// A truncated or reorganized file must not silently empty the rules.
	if total < 3000 {
		return fmt.Errorf("seulement %d extensions trouvées : fichier incomplet ou format modifié", total)
	}
	families := []rules.Family{}
	for i, m := range malextReasons {
		slices.Sort(found[i])
		families = append(families, rules.Family{
			Name:       m.name + " (MalExt Sentry)",
			Sources:    []string{malextSource, "https://creativecommons.org/licenses/by/4.0/"},
			Extensions: slices.Compact(found[i]),
		})
	}
	b, err := json.MarshalIndent(families, "", " ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("%d extensions importées dans %s (%d identifiants ignorés)\n", total, out, skipped)
	return nil
}
