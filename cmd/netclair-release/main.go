// netclair-release prepares the files that NetClair downloads to update itself.
//
//	netclair-release keygen -key FILE
//	netclair-release pubkey -key FILE
//	netclair-release sign -key FILE -version 1.2.3 -dist DIR
//	netclair-release extensions -csv FILE
package main

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"netclair/internal/rules"
	"netclair/internal/update"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "Erreur :", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("commande attendue : keygen, pubkey, sign ou extensions")
	}
	fs := flag.NewFlagSet(args[0], flag.ExitOnError)
	keyFile := fs.String("key", "", "clé privée")
	version := fs.String("version", "", "version du programme, comme 1.2.3")
	csvFile := fs.String("csv", "", "fichier malicious_extensions_detailed.csv de MalExt Sentry")
	dist := fs.String("dist", "dist", "dossier des programmes NetClair-windows-*.exe")
	fs.Parse(args[1:])
	if args[0] == "extensions" {
		return importExtensions(*csvFile, "internal/rules/malext.json")
	}
	if *keyFile == "" {
		return errors.New("-key est obligatoire")
	}
	switch args[0] {
	case "keygen":
		return keygen(*keyFile)
	case "pubkey":
		key, err := load(*keyFile)
		if err != nil {
			return err
		}
		fmt.Println(base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()))
		return nil
	case "sign":
		return sign(*keyFile, *version, *dist)
	}
	return fmt.Errorf("commande inconnue : %s", args[0])
}

func keygen(file string) error {
	key, err := mldsa.GenerateKey(update.Algorithm())
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	// O_EXCL: losing a key in use would cut every installed copy from updates.
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(base64.StdEncoding.EncodeToString(key.Bytes()) + "\n")
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	fmt.Println("Clé privée créée :", file)
	fmt.Println("Sauvegardez-la en lieu sûr et ne la publiez jamais.")
	return nil
}

func load(file string) (*mldsa.PrivateKey, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("%s n'est pas une clé NetClair", file)
	}
	return mldsa.NewPrivateKey(update.Algorithm(), seed)
}

func sign(keyFile, version, dist string) error {
	key, err := load(keyFile)
	if err != nil {
		return err
	}
	if _, err := update.Newer(version, "0.0.0"); err != nil {
		return err
	}
	set := rules.Default()
	b, err := json.Marshal(set)
	if err != nil {
		return err
	}
	if _, err := rules.Parse(b); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dist, "rules.json"), b, 0o644); err != nil {
		return err
	}
	m := update.Manifest{Issued: time.Now().UTC().Truncate(time.Second)}
	m.Rules.Version, m.Rules.File = set.Version, update.Describe("rules.json", b)
	m.App.Version, m.App.Builds = version, map[string]update.File{}
	programs, err := filepath.Glob(filepath.Join(dist, "NetClair-windows-*.exe"))
	if err != nil {
		return err
	}
	if len(programs) == 0 {
		return fmt.Errorf("aucun programme NetClair-windows-*.exe dans %s", dist)
	}
	for _, p := range programs {
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		name := filepath.Base(p)
		platform := strings.TrimSuffix(strings.TrimPrefix(name, "NetClair-"), ".exe")
		m.App.Builds[platform] = update.Describe(name, b)
	}
	out, err := update.Sign(key, m)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dist, "latest.json"), out, 0o644); err != nil {
		return err
	}
	fmt.Printf("Version %s, règles v%d, %d programme(s) signés dans %s\n", version, set.Version, len(programs), dist)
	return nil
}
