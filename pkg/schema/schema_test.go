package schema

import (
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

type widget struct {
	ID   uint
	Name string
}

func TestAutoMigrateGate(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory"), &gorm.Config{})
	require.NoError(t, err)

	require.True(t, ShouldAutoMigrate(db))
	require.NoError(t, AutoMigrate(db, &widget{}))
	require.True(t, db.Migrator().HasTable(&widget{}))

	MarkMigrated(db)
	require.False(t, ShouldAutoMigrate(db))
	require.NoError(t, AutoMigrate(db, &anotherWidget{}))
	require.False(t, db.Migrator().HasTable(&anotherWidget{}))

	Forget(db)
	require.True(t, ShouldAutoMigrate(db))
	require.NoError(t, AutoMigrate(db, &anotherWidget{}))
	require.True(t, db.Migrator().HasTable(&anotherWidget{}))
}

type anotherWidget struct {
	ID uint
}
