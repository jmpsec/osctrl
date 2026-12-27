package environments

import (
	"fmt"
	"testing"

	"github.com/jmpsec/osctrl/pkg/settings"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func versionedEnv(t *testing.T) (*EnvManager, TLSEnvironment) {
	t.Helper()
	envs := CreateEnvironment(setupTestDB(t))
	env := envs.Empty("dev", "dev.example.com")
	env.Options, env.Schedule, env.Packs, env.Decorators, env.ATC = `{"a":1}`, `{}`, `{}`, `{}`, `{}`
	require.NoError(t, envs.Create(&env))
	return envs, env
}

func sched(q string) string {
	return fmt.Sprintf(`{"q":{"query":%q,"interval":60}}`, q)
}

func TestConfigVersionsRecordEachChange(t *testing.T) {
	envs, env := versionedEnv(t)
	require.NoError(t, envs.SetSections("dev", "ana", map[string]string{SectionSchedule: sched("select 1")}))
	require.NoError(t, envs.EditSection("dev", "bob", SectionOptions, func(c string) (string, error) { return SetOption(c, "b", 2) }))
	// Saving the same content again is not a new version.
	require.NoError(t, envs.SetSections("dev", "ana", map[string]string{SectionSchedule: sched("select 1")}))

	list, err := envs.ConfigVersions(env.ID)
	require.NoError(t, err)
	require.Len(t, list, 3, "the state before the first recorded change is kept too")
	require.Equal(t, []string{"bob", "ana", ""}, []string{list[0].Username, list[1].Username, list[2].Username})
	require.Equal(t, []string{"options", "schedule", ""}, []string{list[0].Changed, list[1].Changed, list[2].Changed})
	require.Empty(t, list[0].Schedule, "the list leaves the content out")

	first, err := envs.ConfigVersion(env.ID, list[2].ID)
	require.NoError(t, err)
	require.Equal(t, `{"a":1}`, first.Options)
	require.Equal(t, `{}`, first.Schedule)
}

func TestConfigVersionsKeepUnrecordedState(t *testing.T) {
	envs, env := versionedEnv(t)
	require.NoError(t, envs.SetSections("dev", "ana", map[string]string{SectionSchedule: sched("select 1")}))
	// Written by something that records nothing, such as an older osctrl.
	require.NoError(t, envs.UpdatePacks("dev", `{"p":"/x"}`))
	require.NoError(t, envs.SetSections("dev", "ana", map[string]string{SectionPacks: `{}`}))
	list, err := envs.ConfigVersions(env.ID)
	require.NoError(t, err)
	require.Len(t, list, 4)
	require.Equal(t, "", list[1].Username)
	require.Equal(t, "packs", list[1].Changed)
	lost, err := envs.ConfigVersion(env.ID, list[1].ID)
	require.NoError(t, err)
	require.Equal(t, `{"p":"/x"}`, lost.Packs)
}

func TestRestoreConfigVersion(t *testing.T) {
	envs, env := versionedEnv(t)
	require.NoError(t, envs.SetSections("dev", "ana", map[string]string{SectionSchedule: sched("select 1")}))
	require.NoError(t, envs.SetSections("dev", "ana", map[string]string{SectionSchedule: sched("select 2"), SectionOptions: `{}`}))
	list, err := envs.ConfigVersions(env.ID)
	require.NoError(t, err)
	target := list[1].ID

	require.NoError(t, envs.RestoreConfigVersion("dev", "bob", target))
	got, err := envs.Get("dev")
	require.NoError(t, err)
	require.Equal(t, sched("select 1"), got.Schedule)
	require.Equal(t, `{"a":1}`, got.Options)
	require.Contains(t, got.Configuration, "select 1", "nodes get the restored configuration")

	// A restore is itself a version, so it can be undone.
	list, err = envs.ConfigVersions(env.ID)
	require.NoError(t, err)
	require.Len(t, list, 4)
	require.Equal(t, "bob", list[0].Username)
	require.Equal(t, target, list[0].RestoredFrom)
	require.Equal(t, "options,schedule", list[0].Changed)
}

func TestConfigVersionsStayInTheirEnvironment(t *testing.T) {
	envs, env := versionedEnv(t)
	other := envs.Empty("prod", "prod.example.com")
	require.NoError(t, envs.Create(&other))
	require.NoError(t, envs.SetSections("dev", "ana", map[string]string{SectionSchedule: sched("select 1")}))
	list, err := envs.ConfigVersions(env.ID)
	require.NoError(t, err)

	_, err = envs.ConfigVersion(other.ID, list[0].ID)
	require.ErrorIs(t, err, gorm.ErrRecordNotFound)
	require.ErrorIs(t, envs.RestoreConfigVersion("prod", "ana", list[0].ID), gorm.ErrRecordNotFound)
	got, err := envs.Get("prod")
	require.NoError(t, err)
	require.NotContains(t, got.Schedule, "select 1")

	require.NoError(t, envs.DB.AutoMigrate(&settings.SettingValue{}))
	require.NoError(t, envs.Delete("dev"))
	list, err = envs.ConfigVersions(env.ID)
	require.NoError(t, err)
	require.Empty(t, list, "versions go with their environment")
}

func TestConfigVersionsAreCapped(t *testing.T) {
	envs, env := versionedEnv(t)
	for i := range MaxConfigVersions + 5 {
		require.NoError(t, envs.SetSections("dev", "ana", map[string]string{SectionSchedule: sched(fmt.Sprintf("select %d", i))}))
	}
	list, err := envs.ConfigVersions(env.ID)
	require.NoError(t, err)
	require.Len(t, list, MaxConfigVersions)
	newest, err := envs.ConfigVersion(env.ID, list[0].ID)
	require.NoError(t, err)
	require.Equal(t, sched(fmt.Sprintf("select %d", MaxConfigVersions+4)), newest.Schedule)
}

func TestFailedEditRecordsNothing(t *testing.T) {
	envs, env := versionedEnv(t)
	require.Error(t, envs.EditSection("dev", "ana", SectionOptions, func(string) (string, error) { return "", fmt.Errorf("no") }))
	require.Error(t, envs.SetSections("dev", "ana", map[string]string{SectionSchedule: `{bad`}))
	list, err := envs.ConfigVersions(env.ID)
	require.NoError(t, err)
	require.Empty(t, list)
}
