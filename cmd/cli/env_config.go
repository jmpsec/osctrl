package main

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"

	"github.com/jmpsec/osctrl/pkg/environments"
	"github.com/jmpsec/osctrl/pkg/osquery"
	"github.com/jmpsec/osctrl/pkg/types"
)

// envCacheNote warns that direct-database edits cannot invalidate the shared
// Redis environment cache (see pkg/environments/env-cache.go).
const envCacheNote = "With --db the edit cannot invalidate the shared Redis environment cache, so osctrl-api and " +
	"osctrl-tls may keep serving the old environment for up to 5 minutes (60 while the database is degraded); " +
	"API mode invalidates immediately."

// envConfigEditNote is the help Description of every command that edits an
// environment configuration section.
const envConfigEditNote = "In API mode the edit is read-modify-write: the CLI reads the whole section, " +
	"changes it and writes the whole section back. It is not atomic: a change saved by someone else " +
	"in between (for example in the UI) is overwritten. " + envQueryNote + envCacheNote

// envQueryNote says what warnQueries reports.
const envQueryNote = "Scheduled and pack queries osquery may not be able to run are saved, with a warning on stderr; " +
	"with --db only their SQL syntax is checked, not their tables and columns. "

// envImportConfigNote is the help Description of environment import-config.
const envImportConfigNote = "The file requires strict JSON without comments. Accepted sections are options, " +
	"schedule, packs, decorators, and auto_table_construction; other osquery keys (file_paths, yara, events, views) " +
	"fail validation. " + envQueryNote + envCacheNote

// envConfigSections maps a section to its field in the API config response.
var envConfigSections = map[string]func(types.EnvConfigResponse) string{
	environments.SectionOptions:    func(c types.EnvConfigResponse) string { return c.Options },
	environments.SectionSchedule:   func(c types.EnvConfigResponse) string { return c.Schedule },
	environments.SectionPacks:      func(c types.EnvConfigResponse) string { return c.Packs },
	environments.SectionDecorators: func(c types.EnvConfigResponse) string { return c.Decorators },
	environments.SectionATC:        func(c types.EnvConfigResponse) string { return c.ATC },
}

// editEnvConfigSection applies edit to one JSON configuration section of
// environment env and stores the result, in either mode. The result must be
// valid JSON. In API mode this is a GET then a whole-section PATCH: not atomic.
func editEnvConfigSection(env, section string, edit func(current string) (string, error)) error {
	get, ok := envConfigSections[section]
	if !ok {
		return fmt.Errorf("unknown configuration section %q", section)
	}
	checked := func(current string) (string, error) {
		updated, err := edit(current)
		if err == nil && !json.Valid([]byte(updated)) {
			err = fmt.Errorf("edited %s is not valid JSON", section)
		}
		if err == nil {
			err = environments.CheckTargets(section, updated)
		}
		return updated, err
	}
	if dbFlag {
		// Resolved before the edit, so a saved edit is never reported as failed.
		e, err := envs.Get(env)
		if err != nil {
			return err
		}
		if err := envs.EditSection(e.UUID, getShellUsername(), section, checked); err != nil {
			return err
		}
		// Same audit line the API handler writes for a config PATCH.
		auditlogsmgr.ConfAction(getShellUsername(), "config patch on env "+e.Name, "CLI", e.ID)
		warnQueriesDB(e.UUID, section)
		return nil
	} else if apiFlag {
		cnf, err := osctrlAPI.GetEnvConfig(env)
		if err != nil {
			return err
		}
		updated, err := checked(get(cnf))
		if err != nil {
			return err
		}
		warnings, err := osctrlAPI.PatchEnvConfigSections(env, map[string]string{section: updated})
		if err != nil {
			return err
		}
		warnQueries(warnings, section)
	}
	return nil
}

// warnQueriesDB is warnQueries for the stored configuration of environment
// uuid. The CLI has no osquery table list, so only the SQL is checked. The
// configuration is already saved, so a failed check is not an error.
func warnQueriesDB(uuid string, sections ...string) {
	e, err := envs.Get(uuid)
	if err == nil {
		var warnings []types.QueryWarning
		if warnings, err = osquery.CheckQueries(nil, e.Schedule, e.Packs, e.ATC); err == nil {
			warnQueries(warnings, sections...)
			return
		}
	}
	fmt.Fprintf(os.Stderr, "⚠️  could not check the queries: %v\n", err)
}

// warnQueries prints the warnings of the given configuration sections.
func warnQueries(warnings []types.QueryWarning, sections ...string) {
	for _, w := range warnings {
		if !slices.Contains(sections, w.Section) {
			continue
		}
		where := "scheduled query " + w.Query
		if w.Pack != "" {
			where = "pack " + w.Pack
			if w.Query != "" {
				where += ", " + w.Query
			}
		}
		fmt.Fprintf(os.Stderr, "⚠️  %s: %s\n", where, w.Problem)
	}
}
