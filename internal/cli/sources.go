package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/r3oof-900/darb/internal/app"
	"github.com/r3oof-900/darb/internal/serve"
)

// The sources of darb serve's live scans: names only. The AWS profiles and
// regions come from the AWS config file, never the credentials file; the
// contexts from the kubeconfig, of which only the names are returned.

// maxConfig bounds the AWS config file read.
const maxConfig = 1 << 20

// readSources reads the names a live scan may use; extra are the regions
// of darb serve --aws-region (already checked).
func readSources(env *Env, extra []string) (*serve.Sources, error) {
	profiles, regions, err := awsConfigNames(env)
	if err != nil {
		return nil, err
	}
	// default is always offered: its credentials may be in the credentials
	// file or the environment only, which are not read here; the AWS SDK
	// resolves them as usual. The name alone is no secret.
	if !slices.Contains(profiles, "default") {
		profiles = append([]string{"default"}, profiles...)
	}
	more := append([]string{env.getenv("AWS_REGION"), env.getenv("AWS_DEFAULT_REGION")}, extra...)
	for _, r := range more {
		if regionName(r) && !slices.Contains(regions, r) {
			regions = append(regions, r)
		}
	}
	slices.Sort(regions)
	contexts, err := app.KubeContexts()
	if err != nil {
		return nil, err
	}
	// A context named with "=" cannot be given to --live-k8s
	// (CONTEXT[=CLUSTER]); nor can a name with a space or a control
	// character be shown safely: they are left out.
	contexts = slices.DeleteFunc(contexts, func(c string) bool { return !sourceName(c) })
	return &serve.Sources{AWSProfiles: profiles, K8sContexts: contexts, Regions: regions}, nil
}

// awsConfigFile: AWS_CONFIG_FILE, else ~/.aws/config (as the AWS SDK).
func awsConfigFile(env *Env) (string, error) {
	if p := env.getenv("AWS_CONFIG_FILE"); p != "" {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("AWS config: %w", err)
	}
	return filepath.Join(home, ".aws", "config"), nil
}

// awsConfigNames reads the profile names ([default], [profile NAME]) and
// the regions (region = R) of the AWS config file; no other value is kept.
// No file: no names.
func awsConfigNames(env *Env) (profiles, regions []string, err error) {
	path, err := awsConfigFile(env)
	if err != nil {
		return nil, nil, err
	}
	file, err := os.Open(path) //nolint:gosec // G304: the AWS config file, as the AWS SDK reads it.
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("AWS config: %w", err)
	}
	defer func() { _ = file.Close() }()
	profiles, regions = parseAWSConfig(io.LimitReader(file, maxConfig))
	return profiles, regions, nil
}

// parseAWSConfig: the profiles in the file's order (each once) and the
// regions, sorted. A section that is not a profile (sso-session, services)
// adds nothing.
func parseAWSConfig(r io.Reader) (profiles, regions []string) {
	sc := bufio.NewScanner(r)
	inProfile := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			name := profileName(strings.TrimSpace(line[1 : len(line)-1]))
			inProfile = name != ""
			if inProfile && !slices.Contains(profiles, name) {
				profiles = append(profiles, name)
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || !inProfile || strings.TrimSpace(key) != "region" {
			continue
		}
		if v := strings.TrimSpace(value); regionName(v) && !slices.Contains(regions, v) {
			regions = append(regions, v)
		}
	}
	slices.Sort(regions)
	return profiles, regions
}

// profileName: the profile a section header names, or "".
func profileName(header string) string {
	name := header
	if header != "default" {
		rest, ok := strings.CutPrefix(header, "profile ")
		if !ok {
			return ""
		}
		name = strings.TrimSpace(rest)
	}
	if !sourceName(name) {
		return ""
	}
	return name
}

// sourceName: a name that can be shown and passed as a flag's value: no
// space, no control character, no "=", at most 253 bytes.
func sourceName(s string) bool {
	return s != "" && len(s) <= 253 && !strings.ContainsFunc(s, func(r rune) bool {
		return r <= ' ' || r == '=' || r == 0x7f
	})
}

// regionName: the shape of an AWS region (us-east-1, us-gov-west-1).
func regionName(s string) bool { return regionShape().MatchString(s) }

func regionShape() *regexp.Regexp { return regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d{1,2}$`) }
