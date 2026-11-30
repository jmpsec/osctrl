package all

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jmpsec/osctrl/pkg/migrations"
)

// fingerprintSampleA and fingerprintSampleB stand in for the same model before
// and after a field was added. Their fingerprints must match because migration
// fingerprints identify a migration, not the current shape of its models.
type fingerprintSampleA struct {
	ID int64
}

type fingerprintSampleB struct {
	ID    int64
	Extra string
}

// TestAddModelsFingerprintIsIndependentOfModelFields is a regression test for
// hashing live model structs. Doing that made every already-applied migration
// change its fingerprint as soon as any shared model gained a field, which
// aborted startup with "changed after it was applied".
func TestAddModelsFingerprintIsIndependentOfModelFields(t *testing.T) {
	migrations.ResetForTests()
	addModels(1, "sample", &fingerprintSampleA{})
	require.Len(t, migrations.Registered(), 1)
	before := migrations.Registered()[0].Fingerprint
	require.NotEmpty(t, before)

	migrations.ResetForTests()
	addModels(1, "sample", &fingerprintSampleB{})
	require.Len(t, migrations.Registered(), 1)
	after := migrations.Registered()[0].Fingerprint

	require.Equal(t, before, after)
}
