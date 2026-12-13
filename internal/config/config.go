// SPDX-License-Identifier: Apache-2.0

// Package config stores the CLI's settings: the API key and API origin, in
// a 0600 JSON file in the user's config directory. The environment
// (MALBOX_API_KEY, MALBOX_API) overrides it.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// File is the stored config.
type File struct {
	APIKey string `json:"api_key,omitempty"`
	API    string `json:"api,omitempty"`
}

// Path is the config file: $MALBOX_CONFIG, else
// <user config dir>/malbox/config.json.
func Path(getenv func(string) string) (string, error) {
	if p := getenv("MALBOX_CONFIG"); p != "" {
		return p, nil
	}
	dir, err := userConfigDir(getenv)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "malbox", "config.json"), nil
}

// userConfigDir is os.UserConfigDir, but read through getenv so tests
// can point it elsewhere.
func userConfigDir(getenv func(string) string) (string, error) {
	if d := getenv("XDG_CONFIG_HOME"); d != "" {
		return d, nil
	}
	return os.UserConfigDir()
}

// Load reads the config; a missing file is an empty config.
func Load(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &File{}, nil
	}
	if err != nil {
		return nil, err
	}
	var f File
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &f, nil
}

// Save writes the config, readable by its owner only.
func Save(path string, f *File) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Source says where a setting came from.
type Source string

const (
	FromEnv     Source = "environment"
	FromFile    Source = "config file"
	FromDefault Source = "default"
	FromNone    Source = "none"
)

// Resolved is the effective settings.
type Resolved struct {
	APIKey    string
	KeySource Source
	API       string
	APISource Source
	Path      string
}

// Resolve merges the environment over the config file.
func Resolve(getenv func(string) string, defaultAPI string) (*Resolved, error) {
	path, err := Path(getenv)
	if err != nil {
		return nil, err
	}
	f, err := Load(path)
	if err != nil {
		return nil, err
	}
	r := &Resolved{Path: path, KeySource: FromNone, API: defaultAPI, APISource: FromDefault}
	switch {
	case getenv("MALBOX_API_KEY") != "":
		r.APIKey, r.KeySource = getenv("MALBOX_API_KEY"), FromEnv
	case f.APIKey != "":
		r.APIKey, r.KeySource = f.APIKey, FromFile
	}
	switch {
	case getenv("MALBOX_API") != "":
		r.API, r.APISource = getenv("MALBOX_API"), FromEnv
	case f.API != "":
		r.API, r.APISource = f.API, FromFile
	}
	return r, nil
}
