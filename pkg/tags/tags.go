package tags

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jmpsec/osctrl/pkg/dbutil"
	"github.com/jmpsec/osctrl/pkg/nodes"
	"github.com/rs/zerolog/log"
	"gorm.io/gorm"
)

const (
	// DefaultTagIcon as default icon to use for tags
	DefaultTagIcon string = "tag"
	// DefaultAutoTagUser as default user ID to be used for auto tagging
	DefaultAutoTagUser uint = 0
	// DefaultAutocreated as default username and description for tags
	DefaultAutocreated = "Autocreated"
	// TagTypeEnv as tag type for environment name
	TagTypeEnv uint = 0
	// TagTypePlatform as tag type for node platform
	TagTypePlatform uint = 2
	// TagTypeCustom as tag type for custom tags
	TagTypeCustom uint = 4
	// TagTypeUnknown as tag type for unknown tags
	TagTypeUnknown uint = 5
	// TagTypeTag as tag type for regular tags
	TagTypeTag uint = 6
	// ActionAdd as action to add a tag
	ActionAdd string = "add"
	// ActionEdit as action to edit a tag
	ActionEdit string = "edit"
	// ActionRemove as action to remove a tag
	ActionRemove string = "remove"
	// ActionTag as action to tag a node
	ActionTag string = "tag"
	// ActionUntag as action to untag a node
	ActionUntag string = "untag"
	// TagCustomEnv as custom tag for environment name
	TagCustomEnv string = TagTypeEnvStr
	// TagCustomPlatform as custom tag for node platform
	TagCustomPlatform string = TagTypePlatformStr
	// TagCustomUnknown as custom tag for unknown tags
	TagCustomUnknown string = TagTypeUnknownStr
	// TagCustomTag as custom tag for regular tags
	TagCustomTag string = TagTypeTagStr
)

// AdminTag to hold all tags.
//
// Explicit JSON tags so /api/v1/tags responses match the SPA's snake_case
// contract. Fields are equivalent to embedding gorm.Model; we expand them
// so we can attach json tags to ID/CreatedAt/UpdatedAt/DeletedAt.
type AdminTag struct {
	ID            uint           `gorm:"primarykey" json:"id"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	DeletedAt     gorm.DeletedAt `gorm:"index" json:"-"`
	Name          string         `gorm:"index" json:"name"`
	Description   string         `json:"description"`
	Color         string         `json:"color"`
	Icon          string         `json:"icon"`
	CreatedBy     string         `json:"created_by"`
	CustomTag     string         `json:"custom_tag"`
	AutoTag       bool           `json:"auto_tag"`
	EnvironmentID uint           `json:"environment_id"`
	TagType       uint           `json:"tag_type"`
	Cohort        bool           `json:"cohort"`
	Sensitive     bool           `json:"sensitive" gorm:"not null;default:false"`
}

// AdminTagForNode to check if this tag is used for an specific node
type AdminTagForNode struct {
	Tag    AdminTag
	Tagged bool
}

// TaggedNode to hold tagged nodes
type TaggedNode struct {
	gorm.Model
	Tag        string
	AdminTagID uint
	NodeID     uint
	AutoTag    bool
	TaggedBy   string
	UserID     uint
}

// TagCounter to hold tagged node counts
type TagCounter map[uint]int

// TagManager have all tags
type TagManager struct {
	DB *gorm.DB
}

// CreateTagManager to initialize the tags struct and tables
func CreateTagManager(backend *gorm.DB) *TagManager {
	t := &TagManager{DB: backend}
	if err := Migrate(backend); err != nil {
		log.Fatal().Msgf("Failed to AutoMigrate tag tables: %v", err)
	}
	return t
}

// Get tag by name
func (m *TagManager) Get(name string, envID uint) (AdminTag, error) {
	var tag AdminTag
	if name == "" {
		return tag, fmt.Errorf("empty tag")
	}
	if envID == 0 {
		return tag, fmt.Errorf("empty environment")
	}
	if err := m.DB.Where("name = ? AND environment_id = ?", name, envID).First(&tag).Error; err != nil {
		return tag, err
	}
	return tag, nil
}

// Create new tag
func (m *TagManager) Create(tag *AdminTag) error {
	if err := m.DB.Create(&tag).Error; err != nil {
		return fmt.Errorf("Create AdminTag %w", err)
	}
	return nil
}

// New empty tag
func (m *TagManager) New(name, description, color, icon, user string, envID uint, auto bool, tagType uint, custom string) (AdminTag, error) {
	tagColor := color
	tagIcon := icon
	if tagColor == "" {
		tagColor = RandomColor()
	}
	if tagIcon == "" {
		tagIcon = DefaultTagIcon
	}
	var tagCustom string
	cohort := false
	switch tagType {
	case TagTypeEnv:
		tagCustom = TagCustomEnv
		cohort = true
	case TagTypePlatform:
		tagCustom = TagCustomPlatform
		cohort = true
	case TagTypeCustom:
		tagCustom = custom
	case TagTypeUnknown:
		tagCustom = TagCustomUnknown
	case TagTypeTag:
		tagCustom = TagCustomTag
		cohort = true
	default:
		tagCustom = TagCustomTag
		cohort = true
	}
	if !m.Exists(name) {
		return AdminTag{
			Name:          name,
			Description:   description,
			Color:         strings.ToLower(tagColor),
			Icon:          strings.ToLower(tagIcon),
			CreatedBy:     user,
			EnvironmentID: envID,
			CustomTag:     tagCustom,
			AutoTag:       auto,
			TagType:       tagType,
			Cohort:        cohort,
		}, nil
	}
	return AdminTag{}, fmt.Errorf("%s already exists", name)
}

// NewTag to create a tag and creates it without returning it
func (m *TagManager) NewTag(name, description, color, icon, user string, envID uint, auto bool, tagType uint, custom string) error {
	tag, err := m.New(name, description, color, icon, user, envID, auto, tagType, custom)
	if err != nil {
		return err
	}
	return m.Create(&tag)
}

// Exists checks if tag exists
func (m *TagManager) Exists(name string) bool {
	var results int64
	m.DB.Model(&AdminTag{}).Where("name = ?", name).Count(&results)
	return (results > 0)
}

// ExistsByEnv checks if tag exists by environment
func (m *TagManager) ExistsByEnv(name string, envID uint) bool {
	var results int64
	m.DB.Model(&AdminTag{}).Where("name = ? AND environment_id = ?", name, envID).Count(&results)
	return (results > 0)
}

// ExistsGet checks if tag exists and returns the tag
func (m *TagManager) ExistsGet(name string, envID uint) (bool, AdminTag) {
	tag, err := m.Get(name, envID)
	if err != nil {
		return false, AdminTag{}
	}
	return true, tag
}

// All get all tags
func (m *TagManager) All() ([]AdminTag, error) {
	var tags []AdminTag
	if err := m.DB.Find(&tags).Error; err != nil {
		return tags, err
	}
	return tags, nil
}

// All get all tags by environment
func (m *TagManager) GetByEnv(envID uint) ([]AdminTag, error) {
	var tags []AdminTag
	if err := m.DB.Where("environment_id = ?", envID).Find(&tags).Error; err != nil {
		return tags, err
	}
	return tags, nil
}

// DeleteGet tag by name
func (m *TagManager) DeleteGet(name string, envID uint) error {
	tag, err := m.Get(name, envID)
	if err != nil {
		return fmt.Errorf("error getting tag %w", err)
	}
	if err := m.DB.Unscoped().Delete(&tag).Error; err != nil {
		return fmt.Errorf("delete %w", err)
	}
	return nil
}

// Delete tag by name
func (m *TagManager) Delete(tag *AdminTag) error {
	if err := m.DB.Unscoped().Delete(tag).Error; err != nil {
		return fmt.Errorf("delete %w", err)
	}
	return nil
}

// ChangeGetDescription to update description for a tag
func (m *TagManager) ChangeGetDescription(name, description string, envID uint) error {
	tag, err := m.Get(name, envID)
	if err != nil {
		return fmt.Errorf("error getting tag %w", err)
	}
	if description != tag.Description {
		if err := m.DB.Model(&tag).Update("description", description).Error; err != nil {
			return fmt.Errorf("update %w", err)
		}
	}
	return nil
}

// ChangeDescription to update description for a tag
func (m *TagManager) ChangeDescription(tag *AdminTag, desc string) error {
	if desc != tag.Description {
		if err := m.DB.Model(tag).Update("description", desc).Error; err != nil {
			return fmt.Errorf("update %w", err)
		}
	}
	return nil
}

// ChangeGetColor to update color for a tag
func (m *TagManager) ChangeGetColor(name, color string, envID uint) error {
	tag, err := m.Get(name, envID)
	if err != nil {
		return fmt.Errorf("error getting tag %w", err)
	}
	if color != tag.Color {
		if err := m.DB.Model(&tag).Update("color", color).Error; err != nil {
			return fmt.Errorf("update %w", err)
		}
	}
	return nil
}

// ChangeColor to update color for a tag
func (m *TagManager) ChangeColor(tag *AdminTag, color string) error {
	if color != tag.Color {
		if err := m.DB.Model(tag).Update("color", color).Error; err != nil {
			return fmt.Errorf("update %w", err)
		}
	}
	return nil
}

// ChangeSensitive to update the sensitive flag for a tag
func (m *TagManager) ChangeSensitive(tag *AdminTag, sensitive bool) error {
	if sensitive != tag.Sensitive {
		if err := m.DB.Model(tag).Update("sensitive", sensitive).Error; err != nil {
			return fmt.Errorf("update %w", err)
		}
	}
	return nil
}

// ChangeGetIcon to update icon for a tag
func (m *TagManager) ChangeGetIcon(name, icon string, envID uint) error {
	tag, err := m.Get(name, envID)
	if err != nil {
		return fmt.Errorf("error getting tag %w", err)
	}
	if icon != tag.Icon {
		if err := m.DB.Model(&tag).Update("icon", icon).Error; err != nil {
			return fmt.Errorf("update %w", err)
		}
	}
	return nil
}

// ChangeIcon to update icon for a tag
func (m *TagManager) ChangeIcon(tag *AdminTag, icon string) error {
	if icon != tag.Icon {
		if err := m.DB.Model(tag).Update("icon", icon).Error; err != nil {
			return fmt.Errorf("update %w", err)
		}
	}
	return nil
}

// ChangeGetTagType to update tag type for a tag
func (m *TagManager) ChangeGetTagType(name string, tagType uint, envID uint) error {
	tag, err := m.Get(name, envID)
	if err != nil {
		return fmt.Errorf("error getting tag %w", err)
	}
	if tagType != tag.TagType {
		if err := m.DB.Model(&tag).Update("tag_type", tagType).Error; err != nil {
			return fmt.Errorf("update %w", err)
		}
	}
	return nil
}

// ChangeCustom to update custom value for a tag
func (m *TagManager) ChangeCustom(tag *AdminTag, custom string) error {
	if custom != tag.CustomTag {
		if err := m.DB.Model(tag).Update("custom_tag", custom).Error; err != nil {
			return fmt.Errorf("update %w", err)
		}
	}
	return nil
}

// ChangeGetCustom to update custom value for a tag
func (m *TagManager) ChangeGetCustom(name string, custom string, envID uint) error {
	tag, err := m.Get(name, envID)
	if err != nil {
		return fmt.Errorf("error getting tag %w", err)
	}
	if custom != tag.CustomTag {
		if err := m.DB.Model(tag).Update("custom_tag", custom).Error; err != nil {
			return fmt.Errorf("update %w", err)
		}
	}
	return nil
}

// ChangeTagType to update tag type for a tag
func (m *TagManager) ChangeTagType(tag *AdminTag, tagType uint) error {
	if tagType != tag.TagType {
		if err := m.DB.Model(tag).Update("tag_type", tagType).Error; err != nil {
			return fmt.Errorf("update %w", err)
		}
	}
	return nil
}

// ChangeGetEnvironment to update environment for a tag
func (m *TagManager) ChangeGetEnvironment(name string, envID uint) error {
	tag, err := m.Get(name, envID)
	if err != nil {
		return fmt.Errorf("error getting tag %w", err)
	}
	if envID != tag.EnvironmentID {
		if err := m.DB.Model(&tag).Update("environment_id", envID).Error; err != nil {
			return fmt.Errorf("update %w", err)
		}
	}
	return nil
}

// ChangeEnvironment to update environment for a tag
func (m *TagManager) ChangeEnvironment(tag *AdminTag, envID uint) error {
	if envID != tag.EnvironmentID {
		if err := m.DB.Model(tag).Update("environment_id", envID).Error; err != nil {
			return fmt.Errorf("update %w", err)
		}
	}
	return nil
}

// AutoTagNode to automatically tag a node based on multiple fields
func (m *TagManager) AutoTagNode(env string, node nodes.OsqueryNode, user string) error {
	l := []string{env, node.Platform}
	return m.TagNodeMulti(l, node, user, true, "")
}

// TagNodeMulti to tag a node with multiple tags
// TODO use the correct user_id
func (m *TagManager) TagNodeMulti(tags []string, node nodes.OsqueryNode, user string, auto bool, custom string) error {
	for i, t := range tags {
		if err := m.TagNode(t, node, user, auto, uint(i), custom); err != nil {
			return err
		}
	}
	return nil
}

// TagNode to tag a node, tag is created if does not exist
// TODO use the correct user_id
func (m *TagManager) TagNode(name string, node nodes.OsqueryNode, user string, auto bool, tagType uint, custom string) error {
	if len(name) == 0 {
		return fmt.Errorf("empty tag")
	}
	check, tag := m.ExistsGet(name, node.EnvironmentID)
	if !check {
		newTag := AdminTag{
			Name:          name,
			Description:   DefaultAutocreated,
			Color:         RandomColor(),
			Icon:          DefaultTagIcon,
			CreatedBy:     user,
			AutoTag:       auto,
			EnvironmentID: node.EnvironmentID,
			TagType:       tagType,
			CustomTag:     SetCustomTag(tagType, custom),
		}
		if err := m.Create(&newTag); err != nil {
			return fmt.Errorf("error creating tag %w", err)
		}
		tag = newTag
	}
	if m.IsTagged(tag.Name, node) {
		// The row may belong to a deleted tag that had this name.
		stale := m.DB.Unscoped().
			Where("tag = ? AND node_id = ? AND admin_tag_id NOT IN (?)", tag.Name, node.ID, m.DB.Model(&AdminTag{}).Select("id")).
			Delete(&TaggedNode{})
		if stale.Error != nil {
			return fmt.Errorf("error removing rows of a deleted tag %w", stale.Error)
		}
		// Idempotent: tagging an already-tagged node is not an error.
		// This makes batch-tagging safe — the frontend can tag all selected
		// nodes without checking which are already tagged.
		if stale.RowsAffected == 0 || m.IsTagged(tag.Name, node) {
			return nil
		}
	}
	tagged := TaggedNode{
		Tag:        tag.Name,
		AdminTagID: tag.ID,
		NodeID:     node.ID,
		AutoTag:    auto,
		UserID:     DefaultAutoTagUser,
		TaggedBy:   user,
	}
	if err := m.DB.Create(&tagged).Error; err != nil {
		return fmt.Errorf("error tagging node %w", err)
	}
	return nil
}

// TaggedBy returns the names of the node's tags applied by the given tagger.
func (m *TagManager) TaggedBy(nodeID uint, by string) ([]string, error) {
	var names []string
	err := m.DB.Model(&TaggedNode{}).Where("node_id = ? AND tagged_by = ?", nodeID, by).Pluck("tag", &names).Error
	return names, err
}

// IsTagged to check if a node is already tagged
func (m *TagManager) IsTagged(name string, node nodes.OsqueryNode) bool {
	return m.IsTaggedID(name, node.ID)
}

// IsTaggedID to check if a node is already tagged by node ID
func (m *TagManager) IsTaggedID(name string, nodeID uint) bool {
	var results int64
	if name == "" {
		return true
	}
	m.DB.Model(&TaggedNode{}).Where("tag = ? AND node_id = ?", name, nodeID).Count(&results)
	return (results > 0)
}

// UntagNode to untag a node
func (m *TagManager) UntagNode(name string, node nodes.OsqueryNode) error {
	if !m.Exists(name) {
		return fmt.Errorf("tag does not exist")
	}
	var tagged TaggedNode
	if err := m.DB.Where("tag = ? AND node_id = ?", name, node.ID).First(&tagged).Error; err != nil {
		return fmt.Errorf("TaggedNode %w", err)
	}
	if err := m.DB.Unscoped().Delete(&tagged).Error; err != nil {
		return fmt.Errorf("Delete %w", err)
	}
	return nil
}

// GetTags to retrieve the tags of a given node
func (m *TagManager) GetTags(node nodes.OsqueryNode) ([]AdminTag, error) {
	var tags []AdminTag
	var tagged []TaggedNode
	if err := m.DB.Where("node_id = ?", node.ID).Find(&tagged).Error; err != nil {
		return tags, err
	}
	for _, t := range tagged {
		if t.Tag == "" {
			continue
		}
		tag, err := m.Get(t.Tag, node.EnvironmentID)
		if err != nil {
			continue
		}
		tags = append(tags, tag)
	}
	return tags, nil
}

// GetTagsByNodeIDs retrieves tags for multiple nodes with two DB queries and
// groups them by node ID for paginated node-list projection.
func (m *TagManager) GetTagsByNodeIDs(nodeIDs []uint) (map[uint][]AdminTag, error) {
	out := make(map[uint][]AdminTag, len(nodeIDs))
	if len(nodeIDs) == 0 {
		return out, nil
	}
	var tagged []TaggedNode
	if err := m.DB.Where("node_id IN ?", nodeIDs).Find(&tagged).Error; err != nil {
		return out, err
	}
	if len(tagged) == 0 {
		return out, nil
	}
	tagIDs := make([]uint, 0, len(tagged))
	seen := make(map[uint]struct{}, len(tagged))
	for _, t := range tagged {
		if t.AdminTagID == 0 {
			continue
		}
		if _, ok := seen[t.AdminTagID]; ok {
			continue
		}
		seen[t.AdminTagID] = struct{}{}
		tagIDs = append(tagIDs, t.AdminTagID)
	}
	if len(tagIDs) == 0 {
		return out, nil
	}
	var adminTags []AdminTag
	if err := m.DB.Where("id IN ?", tagIDs).Find(&adminTags).Error; err != nil {
		return out, err
	}
	byID := make(map[uint]AdminTag, len(adminTags))
	for _, tag := range adminTags {
		byID[tag.ID] = tag
	}
	for _, t := range tagged {
		tag, ok := byID[t.AdminTagID]
		if !ok {
			continue
		}
		out[t.NodeID] = append(out[t.NodeID], tag)
	}
	for nodeID := range out {
		sort.Slice(out[nodeID], func(i, j int) bool {
			return out[nodeID][i].Name < out[nodeID][j].Name
		})
	}
	return out, nil
}

// NamesByNodeID returns the names of the node's tags.
func (m *TagManager) NamesByNodeID(nodeID uint) ([]string, error) {
	byNode, err := m.GetTagsByNodeIDs([]uint{nodeID})
	if err != nil {
		return nil, err
	}
	var names []string
	for _, tag := range byNode[nodeID] {
		names = append(names, tag.Name)
	}
	return names, nil
}

// GetTagsByTypeEnv to retrieve the tags of a given type and environment
func (m *TagManager) GetTagsByTypeEnv(tagType []uint, envID uint) ([]AdminTag, error) {
	var tags []AdminTag
	if err := m.DB.Where("tag_type IN ? AND environment_id = ?", tagType, envID).Find(&tags).Error; err != nil {
		return tags, err
	}
	return tags, nil
}

// GetNodeTags to decorate tags for a given node
func (m *TagManager) GetNodeTags(tagged []AdminTag) ([]AdminTagForNode, error) {
	var tags []AdminTag
	var forNode []AdminTagForNode
	tags, err := m.All()
	if err != nil {
		return forNode, err
	}
	for _, t := range tags {
		ttt := false
		for _, _t := range tagged {
			if _t.Name == t.Name {
				ttt = true
				break
			}
		}
		forNode = append(forNode, AdminTagForNode{Tag: t, Tagged: ttt})
	}
	return forNode, nil
}

// GetTaggedNodes to retrieve tagged nodes with a given tag name and environment
func (m *TagManager) GetTaggedNodes(tag AdminTag) ([]TaggedNode, error) {
	var tagged []TaggedNode
	if err := m.DB.Where("admin_tag_id = ?", tag.ID).Find(&tagged).Error; err != nil {
		return tagged, err
	}
	return tagged, nil
}

// CountTaggedNodes to count tagged nodes for a given list of tags
func (m *TagManager) CountTaggedNodes(tags []AdminTag) (TagCounter, error) {
	tagCounter := make(TagCounter)
	if len(tags) == 0 {
		return tagCounter, nil
	}
	// Collect tag IDs
	tagIDs := make([]uint, len(tags))
	for i, t := range tags {
		tagIDs[i] = t.ID
	}
	// Result struct for query
	type result struct {
		AdminTagID uint
		Count      int
	}
	var results []result
	// Grouped count query
	if err := m.DB.
		Model(&TaggedNode{}).
		Select("admin_tag_id, COUNT(*) as count").
		Where("admin_tag_id IN ?", tagIDs).
		Group("admin_tag_id").
		Scan(&results).Error; err != nil {
		return tagCounter, err
	}
	// Populate TagCounter from results
	for _, r := range results {
		tagCounter[r.AdminTagID] = r.Count
	}
	// Ensure all tags are present in the map (with zero if not found)
	for _, id := range tagIDs {
		if _, ok := tagCounter[id]; !ok {
			tagCounter[id] = 0
		}
	}
	return tagCounter, nil
}

// Indexes are the secondary indexes for tagged_nodes, created by
// dbutil.EnsureIndexes: every node list loads the tags of its page by node,
// and the tags page counts nodes per tag.
func Indexes() []dbutil.Index {
	return []dbutil.Index{
		{Model: &TaggedNode{}, Name: "idx_tagged_nodes_node_id", Columns: []string{"node_id"}},
		{Model: &TaggedNode{}, Name: "idx_tagged_nodes_admin_tag_id", Columns: []string{"admin_tag_id"}},
	}
}
