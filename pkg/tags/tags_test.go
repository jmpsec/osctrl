package tags

import (
	"testing"

	"github.com/jmpsec/osctrl/pkg/nodes"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestGetTagsByNodeIDsReturnsTagsGroupedByNode(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:tags_by_node_ids?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	m := CreateTagManager(db)
	nodeA := nodes.OsqueryNode{ID: 10, EnvironmentID: 7}
	nodeB := nodes.OsqueryNode{ID: 11, EnvironmentID: 7}
	if err := m.TagNode("prod", nodeA, "alice", false, TagTypeTag, ""); err != nil {
		t.Fatalf("tag node a prod: %v", err)
	}
	if err := m.TagNode("critical", nodeA, "alice", false, TagTypeTag, ""); err != nil {
		t.Fatalf("tag node a critical: %v", err)
	}
	if err := m.TagNode("staging", nodeB, "alice", false, TagTypeTag, ""); err != nil {
		t.Fatalf("tag node b staging: %v", err)
	}

	got, err := m.GetTagsByNodeIDs([]uint{nodeA.ID, nodeB.ID})
	if err != nil {
		t.Fatalf("get tags by node ids: %v", err)
	}

	if len(got[nodeA.ID]) != 2 {
		t.Fatalf("expected two tags for node a, got %+v", got[nodeA.ID])
	}
	if got[nodeA.ID][0].Name != "critical" || got[nodeA.ID][1].Name != "prod" {
		t.Fatalf("expected node a tags sorted by name, got %+v", got[nodeA.ID])
	}
	if len(got[nodeB.ID]) != 1 || got[nodeB.ID][0].Name != "staging" {
		t.Fatalf("expected staging for node b, got %+v", got[nodeB.ID])
	}
}

func TestChangeSensitive(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:tags_change_sensitive?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	m := CreateTagManager(db)
	tag := AdminTag{Name: "secret", EnvironmentID: 7}
	if err := db.Create(&tag).Error; err != nil {
		t.Fatalf("create tag: %v", err)
	}
	for _, want := range []bool{true, false} {
		if err := m.ChangeSensitive(&tag, want); err != nil {
			t.Fatalf("change sensitive: %v", err)
		}
		var got AdminTag
		if err := db.First(&got, tag.ID).Error; err != nil {
			t.Fatalf("reload: %v", err)
		}
		if got.Sensitive != want {
			t.Fatalf("expected sensitive=%v, got %v", want, got.Sensitive)
		}
	}
}

// Deleting a tag leaves its rows behind. They must not keep a node from
// getting a new tag with the same name.
func TestTagNodeAfterTagWasRecreated(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:tag_recreated?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	m := CreateTagManager(db)
	node := nodes.OsqueryNode{ID: 10, EnvironmentID: 7}
	tag := func() {
		if err := m.TagNode("prod", node, "alice", false, TagTypeTag, ""); err != nil {
			t.Fatalf("tag node: %v", err)
		}
	}
	tag()
	if err := m.DeleteGet("prod", 7); err != nil {
		t.Fatalf("delete tag: %v", err)
	}
	tag()
	tag()
	got, err := m.GetTagsByNodeIDs([]uint{node.ID})
	if err != nil || len(got[node.ID]) != 1 {
		t.Fatalf("expected the new tag, got %+v, %v", got[node.ID], err)
	}
	if err := m.UntagNode("prod", node); err != nil {
		t.Fatalf("untag node: %v", err)
	}
	if m.IsTagged("prod", node) {
		t.Fatal("untagging left a row of the deleted tag")
	}
}
