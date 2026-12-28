package environments

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestTargetedConfiguration(t *testing.T) {
	conf := `{
		"options":{"big":12345678901234567890},
		"schedule":{
			"all":{"query":"select 1 < 2","interval":60},
			"empty":{"query":"select 1","osctrl_tags":[]},
			"web":{"query":"select 2","osctrl_tags":["web","db"]},
			"mac":{"query":"select 3","osctrl_tags":["mac"]}},
		"packs":{
			"file":"/etc/osquery/p.conf",
			"any":{"queries":{"a":{"query":"select 4"}}},
			"ir":{"osctrl_tags":["db"],"custom":1,"queries":{"b":{"query":"select 5"}}}}}`
	for name, tc := range map[string]struct {
		tags []string
		want string
	}{
		"one of the tags": {[]string{"other", "db"}, `{
			"options":{"big":12345678901234567890},
			"schedule":{"all":{"query":"select 1 < 2","interval":60},"empty":{"query":"select 1"},"web":{"query":"select 2"}},
			"packs":{"file":"/etc/osquery/p.conf","any":{"queries":{"a":{"query":"select 4"}}},"ir":{"custom":1,"queries":{"b":{"query":"select 5"}}}}}`},
		"none, and names are exact": {[]string{"WEB", "ma"}, `{
			"options":{"big":12345678901234567890},
			"schedule":{"all":{"query":"select 1 < 2","interval":60},"empty":{"query":"select 1"}},
			"packs":{"file":"/etc/osquery/p.conf","any":{"queries":{"a":{"query":"select 4"}}}}}`},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := TargetedConfiguration(conf, func() ([]string, error) { return tc.tags, nil })
			require.NoError(t, err)
			require.JSONEq(t, tc.want, got)
			require.Contains(t, got, "12345678901234567890", "numbers are not rounded")
			require.NotContains(t, got, TagsKey, "hosts do not see the tags")
		})
	}

	failed := errors.New("no database")
	_, err := TargetedConfiguration(conf, func() ([]string, error) { return nil, failed })
	require.ErrorIs(t, err, failed)

	plain := `{ "schedule": {"a":{"query":"select 1"}} }`
	got, err := TargetedConfiguration(plain, func() ([]string, error) {
		t.Fatal("the tags are only read when something is targeted")
		return nil, nil
	})
	require.NoError(t, err)
	require.Equal(t, plain, got, "nothing is targeted: served as it is")

	// Never saved like this, but if it is there it must not reach every host.
	got, err = TargetedConfiguration(`{"schedule":{"a":{"query":"select 1","osctrl_tags":"web"}}}`, func() ([]string, error) { return []string{"web"}, nil })
	require.NoError(t, err)
	require.JSONEq(t, `{"schedule":{}}`, got)
}

func TestCheckTargets(t *testing.T) {
	for _, ok := range []struct{ section, value string }{
		{SectionSchedule, `{"a":{"query":"select 1","osctrl_tags":["web"]},"b":{"query":"select 1","osctrl_tags":[]},"odd":7}`},
		{SectionPacks, `{"p":{"osctrl_tags":["web"],"queries":{"a":{"query":"select 1"}}},"f":"/p.conf","odd":7}`},
		{SectionOptions, `{"osctrl_tags":"not looked at"}`},
		{SectionSchedule, ``},
	} {
		require.NoError(t, CheckTargets(ok.section, ok.value), ok.value)
	}
	for _, bad := range []struct{ section, value, want string }{
		{SectionSchedule, `{"a":{"osctrl_tags":"web"}}`, `"a": osctrl_tags must be a list of tag names`},
		{SectionSchedule, `{"a":{"osctrl_tags":[1]}}`, "must be a list of tag names"},
		{SectionSchedule, `{"a":{"osctrl_tags":null}}`, "must be a list of tag names"},
		{SectionSchedule, `{"a":{"osctrl_tags":["web"," "]}}`, "must be a list of tag names"},
		{SectionSchedule, `{"a":{"osctrl_tag":["web"]}}`, `unknown key "osctrl_tag"`},
		{SectionSchedule, `{"a":{"OSCTRL_TAGS":["web"]}}`, `unknown key "OSCTRL_TAGS"`},
		{SectionPacks, `{"p":{"osctrl_tags":"web"}}`, "must be a list of tag names"},
		{SectionPacks, `{"p":{"queries":{"q":{"osctrl_tags":["web"]}}}}`, `"q" of pack "p": set osctrl_tags on the pack`},
	} {
		require.ErrorContains(t, CheckTargets(bad.section, bad.value), bad.want, bad.value)
		require.ErrorIs(t, CheckTargets(bad.section, bad.value), ErrTargets, bad.value)
	}
}

func TestSavedTargets(t *testing.T) {
	envs := CreateEnvironment(setupTestDB(t))
	env := TLSEnvironment{Name: "dev", UUID: "u", Options: "{}", Schedule: "{}", Packs: "{}", Decorators: "{}", ATC: "{}"}
	require.NoError(t, envs.DB.Create(&env).Error)

	require.NoError(t, envs.SetSections("dev", "alice", map[string]string{SectionSchedule: `{"a":{"query":"select 1","osctrl_tags":["web"]}}`}))
	stored, err := envs.Get("dev")
	require.NoError(t, err)
	require.Contains(t, stored.Configuration, `"osctrl_tags"`, "the assembled configuration keeps the targets for osctrl-tls")

	err = envs.SetSections("dev", "alice", map[string]string{SectionSchedule: `{"a":{"query":"select 1","osctrl_tags":"web"}}`})
	require.ErrorIs(t, err, ErrTargets)
	after, err := envs.Get("dev")
	require.NoError(t, err)
	require.Equal(t, stored.Schedule, after.Schedule)
	require.Equal(t, stored.Configuration, after.Configuration)
}

func TestReplacedQueryKeepsTargets(t *testing.T) {
	current := `{"a":{"query":"select 1","interval":60,"platform":"linux","osctrl_tags":["web"]}}`
	for name, tc := range map[string]struct {
		tags []string
		want string
	}{
		"not given": {nil, `{"a":{"query":"select 2","osctrl_tags":["web"]}}`},
		"cleared":   {[]string{}, `{"a":{"query":"select 2"}}`},
		"changed":   {[]string{"db"}, `{"a":{"query":"select 2","osctrl_tags":["db"]}}`},
	} {
		got, err := AddScheduleQueries(current, ScheduleConf{"a": {Query: "select 2", Tags: tc.tags}})
		require.NoError(t, err)
		require.JSONEq(t, tc.want, got, name)
	}
}
