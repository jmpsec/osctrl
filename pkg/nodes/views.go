package nodes

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// maxViews is how many views a user, or the shared list, can have in an environment.
const maxViews = 100

// ErrInvalidView is why a view was not saved.
var ErrInvalidView = errors.New("invalid view")

// ViewFilters are the parameters of the paginated node list that a view keeps.
type ViewFilters struct {
	Status   string `json:"status,omitempty" enums:"all,active,inactive"`
	Q        string `json:"q,omitempty" maxLength:"255"`
	Sort     string `json:"sort,omitempty" enums:"uuid,hostname,localname,ip,platform,version,osquery,lastseen,firstseen"`
	Dir      string `json:"dir,omitempty" enums:"asc,desc"`
	Platform string `json:"platform,omitempty" enums:"linux,darwin,windows,other"`
	Drifted  bool   `json:"drifted,omitempty"`
	PageSize int    `json:"page_size,omitempty" minimum:"0" maximum:"500"`
}

// NodeView is a named set of node list filters in an environment. It holds no
// nodes: whoever opens it gets the nodes they can see.
type NodeView struct {
	ID            uint `gorm:"primaryKey" json:"id"`
	EnvironmentID uint `gorm:"uniqueIndex:idx_node_views_name,priority:1" json:"-"`
	// Owner is the only user who sees the view; empty is shared with everyone
	// who can list the nodes of the environment.
	Owner     string      `gorm:"size:255;uniqueIndex:idx_node_views_name,priority:2" json:"-"`
	Name      string      `gorm:"size:100;uniqueIndex:idx_node_views_name,priority:3" json:"name"`
	Shared    bool        `gorm:"-" json:"shared"`
	Creator   string      `json:"creator"`
	Filters   ViewFilters `gorm:"serializer:json;type:text" json:"filters"`
	UpdatedAt time.Time   `json:"updated_at"`
}

// AfterFind fills Shared.
func (v *NodeView) AfterFind(*gorm.DB) error {
	v.Shared = v.Owner == ""
	return nil
}

func (f ViewFilters) validate() error {
	oneOf := func(field, value string, allowed ...string) error {
		if value != "" && !slices.Contains(allowed, value) {
			return fmt.Errorf("%w: unknown %s %q", ErrInvalidView, field, value)
		}
		return nil
	}
	if err := errors.Join(
		oneOf("status", f.Status, "all", "active", "inactive"),
		oneOf("dir", f.Dir, "asc", "desc"),
		oneOf("platform", f.Platform, "linux", "darwin", "windows", "other"),
	); err != nil {
		return err
	}
	if _, ok := SortableColumns[f.Sort]; f.Sort != "" && !ok {
		return fmt.Errorf("%w: unknown sort %q", ErrInvalidView, f.Sort)
	}
	if utf8.RuneCountInString(f.Q) > 255 {
		return fmt.Errorf("%w: the search is longer than 255 characters", ErrInvalidView)
	}
	if f.PageSize < 0 || f.PageSize > 500 {
		return fmt.Errorf("%w: page_size must be between 0 and 500", ErrInvalidView)
	}
	return nil
}

// visibleViews selects the shared views of an environment and the user's own.
func (n *NodeManager) visibleViews(envID uint, user string) *gorm.DB {
	return n.DB.Where("environment_id = ? AND owner IN ?", envID, []string{"", user})
}

// Views returns the views a user sees in an environment, shared ones first.
func (n *NodeManager) Views(envID uint, user string) ([]NodeView, error) {
	views := []NodeView{}
	err := n.visibleViews(envID, user).Order("owner, name").Find(&views).Error
	return views, err
}

// View returns a view the user sees in an environment.
func (n *NodeManager) View(envID, id uint, user string) (NodeView, error) {
	var view NodeView
	err := n.visibleViews(envID, user).Where("id = ?", id).First(&view).Error
	return view, err
}

// SaveView creates a view, or replaces the one with that name among the shared
// views or the user's own.
func (n *NodeManager) SaveView(envID uint, user, name string, shared bool, filters ViewFilters) (NodeView, error) {
	view := NodeView{EnvironmentID: envID, Owner: user, Name: strings.TrimSpace(name), Creator: user, Filters: filters}
	if view.Name == "" || utf8.RuneCountInString(view.Name) > 100 {
		return view, fmt.Errorf("%w: the name must have 1 to 100 characters", ErrInvalidView)
	}
	if user == "" {
		return view, fmt.Errorf("%w: no user", ErrInvalidView)
	}
	if err := filters.validate(); err != nil {
		return view, err
	}
	if shared {
		view.Owner = ""
	}
	var others int64
	if err := n.DB.Model(&NodeView{}).Where("environment_id = ? AND owner = ? AND name <> ?", envID, view.Owner, view.Name).
		Count(&others).Error; err != nil {
		return view, err
	}
	if others >= maxViews {
		return view, fmt.Errorf("%w: there are already %d views, delete one first", ErrInvalidView, maxViews)
	}
	if err := n.DB.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "environment_id"}, {Name: "owner"}, {Name: "name"}},
		DoUpdates: clause.AssignmentColumns([]string{"creator", "filters", "updated_at"}),
	}).Create(&view).Error; err != nil {
		return view, err
	}
	// The ID that Create reports for a replaced row depends on the database.
	var saved NodeView
	err := n.DB.Where("environment_id = ? AND owner = ? AND name = ?", envID, view.Owner, view.Name).First(&saved).Error
	return saved, err
}

// DeleteView deletes a view. Whether the user may is up to the caller.
func (n *NodeManager) DeleteView(id uint) error {
	return n.DB.Delete(&NodeView{}, id).Error
}
