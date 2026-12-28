package environments

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestImportPack(t *testing.T) {
	// What osquery accepts in a file: comment lines and continued lines.
	file := "# from the wiki\n{\n  // linux only\n  \"platform\": \"linux\",\r\n" +
		`  "queries": {"cron": {"query": "SELECT * \` + "\n" + `FROM crontab WHERE minute < 5; -- // #", "interval": "3600", "description": "kept"}}` + "\n}"
	current := `{"other":{"queries":{}}}`
	packs, err := ImportPack(current, "ir", []byte(file), false)
	require.NoError(t, err)
	require.JSONEq(t, `{"other":{"queries":{}},"ir":{"platform":"linux","queries":{"cron":{"query":"SELECT * FROM crontab WHERE minute < 5; -- // #","interval":"3600","description":"kept"}}}}`, packs)

	out, err := ExportPack(packs, "ir")
	require.NoError(t, err)
	require.Contains(t, out, "minute < 5", "the SQL stays readable")
	again, err := ImportPack(current, "ir", []byte(out), false)
	require.NoError(t, err)
	require.Equal(t, packs, again, "an exported pack imports as it was")

	_, err = ImportPack(packs, "ir", []byte(file), false)
	require.ErrorContains(t, err, "already exists")
	replaced, err := ImportPack(packs, "ir", []byte(`{"queries":{"a":{"query":"select 1"}}}`), true)
	require.NoError(t, err)
	require.JSONEq(t, `{"other":{"queries":{}},"ir":{"queries":{"a":{"query":"select 1"}}}}`, replaced)

	for _, bad := range []string{
		``, `[]`, `null`, `{"queries":`, `{}`, `{"queries":{}}`, `{"queries":[]}`, `{"queries":{"a":1}}`,
		`{"queries":{"a":{"interval":60}}}`, `{"queries":{"a":{"query":" "}}}`, `{"schedule":{"a":{"query":"select 1"}}}`,
	} {
		_, err := ImportPack(current, "ir", []byte(bad), false)
		require.Error(t, err, bad)
	}

	_, err = ExportPack(packs, "missing")
	require.ErrorContains(t, err, "no pack")
	_, err = ExportPack(`{"f":"/etc/osquery/packs/f.conf"}`, "f")
	require.ErrorContains(t, err, "/etc/osquery/packs/f.conf")
}
