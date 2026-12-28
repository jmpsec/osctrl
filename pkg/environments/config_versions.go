package environments

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// MaxConfigVersions is how many configuration versions an environment keeps.
// Each holds the whole configuration, so the oldest are dropped.
const MaxConfigVersions = 50

// SectionFlags is the flagfile. It is stored with the sections but is not part
// of a version: osctrl also generates it from other environment settings, and
// an old one could point nodes at a former hostname.
const SectionFlags = "flags"

// ConfigVersion is the osquery configuration of an environment after a change.
type ConfigVersion struct {
	ID            uint      `gorm:"primarykey" json:"id"`
	CreatedAt     time.Time `json:"created_at"`
	EnvironmentID uint      `gorm:"index" json:"environment_id"`
	// Username is empty for a state found already in place, not recorded when
	// it was written.
	Username string `json:"username"`
	// Changed lists the sections that differ from the version before it.
	Changed string `json:"changed"`
	// RestoredFrom is the version this one brought back, 0 for an edit.
	RestoredFrom uint   `json:"restored_from"`
	Options      string `json:"options,omitempty"`
	Schedule     string `json:"schedule,omitempty"`
	Packs        string `json:"packs,omitempty"`
	Decorators   string `json:"decorators,omitempty"`
	ATC          string `json:"atc,omitempty"`
}

// TableName keeps the table name stable and explicit.
func (ConfigVersion) TableName() string { return "environment_config_versions" }

// sections returns the content of the version by section name.
func (v ConfigVersion) sections() map[string]string {
	return map[string]string{
		SectionOptions: v.Options, SectionSchedule: v.Schedule, SectionPacks: v.Packs,
		SectionDecorators: v.Decorators, SectionATC: v.ATC,
	}
}

// OsqueryConfig returns the version as an osquery configuration file, which
// `environment import-config` accepts.
func (v ConfigVersion) OsqueryConfig() (string, error) {
	conf := map[string]json.RawMessage{}
	for section, value := range v.sections() {
		if value == "" {
			continue
		}
		if section == SectionATC {
			section = "auto_table_construction"
		}
		conf[section] = json.RawMessage(value)
	}
	out, err := json.MarshalIndent(conf, "", "  ")
	return string(out), err
}

func newConfigVersion(env TLSEnvironment) ConfigVersion {
	return ConfigVersion{
		EnvironmentID: env.ID, Options: env.Options, Schedule: env.Schedule, Packs: env.Packs,
		Decorators: env.Decorators, ATC: env.ATC,
	}
}

// changedSections names the sections whose content differs, sorted.
func changedSections(before, after map[string]string) []string {
	var out []string
	for section, value := range after {
		if before[section] != value {
			out = append(out, section)
		}
	}
	slices.Sort(out)
	return out
}

// changeSections stores the sections edit returns for environment name, records
// the resulting version for username, and refreshes the assembled
// configuration. The environment row stays locked from the read to the write,
// so two edits of it cannot overwrite each other.
func (environment *EnvManager) changeSections(name, username string, restoredFrom uint, edit func(TLSEnvironment) (map[string]string, error)) error {
	var env TLSEnvironment
	var stored string
	assembled := false // whether a section of the assembled configuration was written
	err := environment.DB.Transaction(func(tx *gorm.DB) error {
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("name = ? OR uuid = ?", name, name).First(&env).Error; err != nil {
			return fmt.Errorf("error getting environment %w", err)
		}
		sections, err := edit(env)
		if err != nil {
			return err
		}
		cols := make(map[string]any, len(sections))
		for section, value := range sections {
			if _, ok := sectionFields[section]; ok {
				assembled = true
			} else if section != SectionFlags {
				return fmt.Errorf("unknown configuration section %q", section)
			}
			if err := CheckTargets(section, value); err != nil {
				return err
			}
			cols[section] = value
		}
		if len(cols) == 0 {
			return nil
		}
		stored = strings.Join(slices.Sorted(maps.Keys(cols)), ", ")
		before := newConfigVersion(env)
		// Updates also writes the new values into env.
		if err := tx.Model(&env).Updates(cols).Error; err != nil {
			return fmt.Errorf("error updating sections %w", err)
		}
		return recordVersion(tx, before, env, username, restoredFrom)
	})
	if err != nil || !assembled {
		return err
	}
	// The sections are stored; a failure here means a stored section is
	// malformed and the assembled configuration was not rebuilt.
	if err := environment.RefreshConfiguration(env.UUID); err != nil {
		return fmt.Errorf("%s saved, but refreshing the assembled configuration failed: %w", stored, err)
	}
	return nil
}

// recordVersion stores the configuration of env as a new version. The state it
// replaces is stored first when no version holds it.
func recordVersion(tx *gorm.DB, before ConfigVersion, env TLSEnvironment, username string, restoredFrom uint) error {
	after := newConfigVersion(env)
	changed := changedSections(before.sections(), after.sections())
	if len(changed) == 0 {
		return nil
	}
	var last ConfigVersion
	err := tx.Where("environment_id = ?", env.ID).Order("id DESC").First(&last).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return fmt.Errorf("error getting last configuration version %w", err)
	}
	unrecorded := changedSections(last.sections(), before.sections())
	if last.ID == 0 || len(unrecorded) > 0 {
		if last.ID != 0 {
			before.Changed = strings.Join(unrecorded, ",")
		}
		if err := tx.Create(&before).Error; err != nil {
			return fmt.Errorf("error recording configuration version %w", err)
		}
	}
	after.Username, after.Changed, after.RestoredFrom = username, strings.Join(changed, ","), restoredFrom
	if err := tx.Create(&after).Error; err != nil {
		return fmt.Errorf("error recording configuration version %w", err)
	}
	var expired []uint
	if err := tx.Model(&ConfigVersion{}).Where("environment_id = ?", env.ID).Order("id DESC").
		Offset(MaxConfigVersions).Limit(1).Pluck("id", &expired).Error; err != nil {
		return fmt.Errorf("error getting old configuration versions %w", err)
	}
	if len(expired) > 0 {
		if err := tx.Where("environment_id = ? AND id <= ?", env.ID, expired[0]).Delete(&ConfigVersion{}).Error; err != nil {
			return fmt.Errorf("error deleting old configuration versions %w", err)
		}
	}
	return nil
}

// ConfigVersions lists the versions of an environment, newest first, without
// their content.
func (environment *EnvManager) ConfigVersions(envID uint) ([]ConfigVersion, error) {
	versions := []ConfigVersion{}
	err := environment.DB.Omit(SectionOptions, SectionSchedule, SectionPacks, SectionDecorators, SectionATC).
		Where("environment_id = ?", envID).Order("id DESC").Find(&versions).Error
	return versions, err
}

// ConfigVersion returns one version of an environment with its content.
func (environment *EnvManager) ConfigVersion(envID, id uint) (ConfigVersion, error) {
	var version ConfigVersion
	err := environment.DB.Where("environment_id = ? AND id = ?", envID, id).First(&version).Error
	return version, err
}

// RestoreConfigVersion makes a version the configuration of environment name
// again. That is recorded as a new version, so it can be undone.
func (environment *EnvManager) RestoreConfigVersion(name, username string, id uint) error {
	env, err := environment.Get(name)
	if err != nil {
		return fmt.Errorf("error getting environment %w", err)
	}
	version, err := environment.ConfigVersion(env.ID, id)
	if err != nil {
		return fmt.Errorf("error getting configuration version %w", err)
	}
	return environment.changeSections(env.UUID, username, id, func(TLSEnvironment) (map[string]string, error) {
		return version.sections(), nil
	})
}

// RestoreAuditLine is the audit entry of a restore, the same from the API and
// the CLI.
func RestoreAuditLine(id uint, envName string) string {
	return fmt.Sprintf("restore config version %d on env %s", id, envName)
}
