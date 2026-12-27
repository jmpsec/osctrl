package environments

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigSections(t *testing.T) {
	sections, err := ConfigSections([]byte(`{
		"decorators": {"load": ["SELECT 1;"]},
		"schedule": {"q": {"query": "SELECT 2 FROM users WHERE uid < 1000;", "interval": 60, "snapshot": true, "platform": "darwin", "description": "keep"}},
		"options": {"schedule_splay_percent": 10},
		"auto_table_construction": {},
		"packs": {"local": "/etc/osquery/pack.conf"}
	}`))
	require.NoError(t, err)
	assert.Len(t, sections, 5)
	assert.Equal(t,
		"{\n  \"q\": {\n    \"query\": \"SELECT 2 FROM users WHERE uid < 1000;\",\n    \"interval\": 60,\n    \"snapshot\": true,\n    \"platform\": \"darwin\",\n    \"description\": \"keep\"\n  }\n}",
		sections[SectionSchedule],
		"preserves indentation, unmodelled keys, and unescaped SQL operators",
	)
	assert.Equal(t, "{}", sections[SectionATC])

	sections, err = ConfigSections([]byte(`{"schedule": {}}`))
	require.NoError(t, err)
	assert.Equal(t, map[string]string{SectionSchedule: "{}"}, sections)

	cases := []struct {
		name string
		conf string
		want string
	}{
		{name: "empty input", conf: ``, want: "error structuring configuration"},
		{name: "array root", conf: `[]`, want: "error structuring configuration"},
		{name: "null root", conf: `null`, want: "error structuring configuration: expected JSON object"},
		{name: "empty object", conf: `{}`, want: "configuration has no section"},
		{name: "array section", conf: `{"schedule": []}`, want: "error structuring schedule: expected JSON object"},
		{name: "null section", conf: `{"schedule": null}`, want: "error structuring schedule: expected JSON object"},
		{name: "malformed query", conf: `{"schedule": {"q": "SELECT 1;"}}`, want: "error structuring schedule"},
		{name: "wrong casing", conf: `{"Schedule": {}}`, want: "osctrl stores no Schedule section"},
		{name: "unknown sections", conf: `{"schedule": {}, "yara": {}, "events": {}}`, want: "osctrl stores no events, yara section"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ConfigSections([]byte(tc.conf))
			assert.ErrorContains(t, err, tc.want)
		})
	}
}

func TestSetSections(t *testing.T) {
	envs := CreateEnvironment(setupTestDB(t))
	env := envs.Empty("dev", "dev.example.com")
	require.NoError(t, envs.Create(&env))
	require.NoError(t, envs.UpdateOptions(env.Name, `{"keep":true}`))
	require.NoError(t, envs.UpdateSchedule(env.Name, `{}`))
	require.NoError(t, envs.UpdatePacks(env.Name, `{}`))
	require.NoError(t, envs.UpdateATC(env.Name, `{}`))
	// Seed a corrupt decorators section to verify one batch overwrites it before refresh.
	require.NoError(t, envs.UpdateDecorators(env.Name, `[]`))

	err := envs.SetSections(env.Name, "ana", map[string]string{
		SectionSchedule:   `{"q":{"query":"SELECT 1;","interval":60}}`,
		SectionDecorators: `{"load":["SELECT 2;"]}`,
	})
	require.NoError(t, err)

	got, err := envs.Get(env.Name)
	require.NoError(t, err)
	assert.Equal(t, `{"keep":true}`, got.Options)
	assert.Contains(t, got.Configuration, "SELECT 1;")
	assert.Contains(t, got.Configuration, "SELECT 2;")

	assert.ErrorContains(t, envs.SetSections(env.Name, "ana", map[string]string{"bogus": `{}`}), "unknown configuration section")
	assert.ErrorContains(t, envs.SetSections(env.Name, "ana", map[string]string{SectionSchedule: `{bad`}), "not valid JSON")
	assert.ErrorContains(t, envs.SetSections("missing", "ana", map[string]string{SectionSchedule: `{}`}), "error getting environment")
}
