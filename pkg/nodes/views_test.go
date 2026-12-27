package nodes

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func viewNames(t *testing.T, mgr *NodeManager, envID uint, user string) []string {
	t.Helper()
	views, err := mgr.Views(envID, user)
	require.NoError(t, err)
	names := []string{}
	for _, v := range views {
		names = append(names, fmt.Sprintf("%s shared=%t by %s", v.Name, v.Shared, v.Creator))
	}
	return names
}

func TestNodeViewsVisibility(t *testing.T) {
	_, mgr := setupArchive(t)
	_, err := mgr.SaveView(1, "alice", "servers", false, ViewFilters{Platform: "linux"})
	require.NoError(t, err)
	_, err = mgr.SaveView(1, "bob", "servers", false, ViewFilters{Platform: "windows"})
	require.NoError(t, err)
	shared, err := mgr.SaveView(1, "alice", "servers", true, ViewFilters{Status: "inactive"})
	require.NoError(t, err)
	_, err = mgr.SaveView(2, "alice", "elsewhere", true, ViewFilters{})
	require.NoError(t, err)

	require.Equal(t, []string{"servers shared=true by alice", "servers shared=false by alice"}, viewNames(t, mgr, 1, "alice"))
	require.Equal(t, []string{"servers shared=true by alice", "servers shared=false by bob"}, viewNames(t, mgr, 1, "bob"))
	require.Equal(t, []string{"servers shared=true by alice"}, viewNames(t, mgr, 1, "carol"))

	views, err := mgr.Views(1, "bob")
	require.NoError(t, err)
	_, err = mgr.View(1, views[1].ID, "alice")
	require.ErrorIs(t, err, gorm.ErrRecordNotFound, "another user's private view")
	_, err = mgr.View(2, shared.ID, "alice")
	require.ErrorIs(t, err, gorm.ErrRecordNotFound, "a view of another environment")
	got, err := mgr.View(1, shared.ID, "carol")
	require.NoError(t, err)
	require.True(t, got.Shared)

	require.NoError(t, mgr.DeleteView(shared.ID))
	require.Empty(t, viewNames(t, mgr, 1, "carol"))
}

func TestSaveViewReplacesTheSameName(t *testing.T) {
	_, mgr := setupArchive(t)
	want := ViewFilters{Status: "active", Q: "web", Sort: "hostname", Dir: "asc", Platform: "linux", Drifted: true, PageSize: 100}
	first, err := mgr.SaveView(1, "alice", " web ", true, want)
	require.NoError(t, err)
	require.Equal(t, "web", first.Name)
	require.Equal(t, want, first.Filters)
	second, err := mgr.SaveView(1, "bob", "web", true, ViewFilters{Q: "www"})
	require.NoError(t, err)
	require.Equal(t, first.ID, second.ID)
	require.Equal(t, ViewFilters{Q: "www"}, second.Filters)
	require.Equal(t, []string{"web shared=true by bob"}, viewNames(t, mgr, 1, "carol"))
}

func TestSaveViewRejectsBadInput(t *testing.T) {
	_, mgr := setupArchive(t)
	for name, f := range map[string]ViewFilters{
		"status": {Status: "gone"}, "sort": {Sort: "secret"}, "dir": {Dir: "up"}, "platform": {Platform: "amiga"},
		"search": {Q: strings.Repeat("x", 256)}, "page size": {PageSize: 501}, "negative": {PageSize: -1},
	} {
		_, err := mgr.SaveView(1, "alice", "v", false, f)
		require.ErrorIs(t, err, ErrInvalidView, name)
	}
	for _, name := range []string{"", "  ", strings.Repeat("é", 101)} {
		_, err := mgr.SaveView(1, "alice", name, false, ViewFilters{})
		require.ErrorIs(t, err, ErrInvalidView)
	}
	// An empty owner means shared, so a nameless user cannot save a private view.
	_, err := mgr.SaveView(1, "", "v", false, ViewFilters{})
	require.ErrorIs(t, err, ErrInvalidView)
	require.Empty(t, viewNames(t, mgr, 1, "alice"))
}

func TestSaveViewLimit(t *testing.T) {
	_, mgr := setupArchive(t)
	for i := range maxViews {
		_, err := mgr.SaveView(1, "alice", fmt.Sprint("v", i), false, ViewFilters{})
		require.NoError(t, err)
	}
	_, err := mgr.SaveView(1, "alice", "one more", false, ViewFilters{})
	require.ErrorIs(t, err, ErrInvalidView)
	_, err = mgr.SaveView(1, "alice", "v0", false, ViewFilters{Q: "x"})
	require.NoError(t, err, "replacing one is fine")
	_, err = mgr.SaveView(1, "bob", "v", false, ViewFilters{})
	require.NoError(t, err)
}
