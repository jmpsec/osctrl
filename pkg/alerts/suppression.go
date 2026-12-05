package alerts

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jmpsec/osctrl/pkg/events"
	"github.com/jmpsec/osctrl/pkg/tags"
	"gorm.io/gorm"
)

// suppression.go — acknowledgement, silence, and maintenance-window
// workflows.
//
// The dispatch worker consults ActiveSuppression before the cooldown claim:
// a silenced or acknowledged hit must not consume the cooldown window and
// must not reach any channel. Because the lookup reads the shared database,
// a silence created through one API replica applies to every TLS replica
// immediately.
//
// Suppressions are additive rows: an acknowledgement is tied to one rule (and
// optionally a node/entity), while a silence can cover a whole environment or
// a future window. Expired rows are retained, so an expiry always leaves an
// audit trail.

var (
	// ErrSilenceNotFound is returned by silence Get/Delete.
	ErrSilenceNotFound = errors.New("alert silence not found")
	// ErrAcknowledgementNotFound is returned by acknowledgement Get/Delete.
	ErrAcknowledgementNotFound = errors.New("alert acknowledgement not found")
	// ErrInvalidSilence wraps every ValidateSilence failure.
	ErrInvalidSilence = errors.New("invalid alert silence")
	// ErrInvalidAcknowledgement wraps every ValidateAcknowledgement failure.
	ErrInvalidAcknowledgement = errors.New("invalid alert acknowledgement")
)

// maxSuppressionEntityLen bounds the entity column.
const maxSuppressionEntityLen = 256

// tagScopeSQL narrows a silence to nodes carrying its tag. It joins
// admin_tags because deleting a tag removes its row but leaves its
// tagged_nodes rows behind: a silence naming a deleted tag must match
// nothing rather than keep muting the nodes that carried it. osquery_nodes
// resolves the hit's UUID to the internal ID tagged_nodes uses.
const tagScopeSQL = "(tag_id = 0 OR EXISTS (" +
	"SELECT 1 FROM tagged_nodes tn " +
	"INNER JOIN admin_tags t ON t.id = tn.admin_tag_id " +
	"INNER JOIN osquery_nodes n ON n.id = tn.node_id " +
	"WHERE tn.admin_tag_id = alert_silences.tag_id AND tn.deleted_at IS NULL " +
	"AND n.deleted_at IS NULL AND n.uuid = ?))"

// Suppression describes why a hit was muted.
type Suppression struct {
	// Kind is HistoryOutcomeAcknowledged or HistoryOutcomeSilenced.
	Kind      string
	ID        uint
	Owner     string
	Reason    string
	ExpiresAt time.Time
}

// ValidateSilence checks the operator-facing fields of a silence before it is
// stored. Validation is pure; CreateSilence fills defaults first.
func ValidateSilence(s AlertSilence, now time.Time) error {
	if err := validateSuppressionScope(s.Owner, s.NodeUUID, s.Entity); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidSilence, err)
	}
	if strings.TrimSpace(s.Reason) == "" {
		return fmt.Errorf("%w: reason is required", ErrInvalidSilence)
	}
	if s.StartsAt.IsZero() {
		return fmt.Errorf("%w: start time is required", ErrInvalidSilence)
	}
	if s.EndsAt.IsZero() {
		return fmt.Errorf("%w: end time is required", ErrInvalidSilence)
	}
	if !s.EndsAt.After(s.StartsAt) {
		return fmt.Errorf("%w: end time must be after start time", ErrInvalidSilence)
	}
	if !s.EndsAt.After(now) {
		return fmt.Errorf("%w: end time must be in the future", ErrInvalidSilence)
	}
	return nil
}

// ValidateAcknowledgement checks the operator-facing fields of an
// acknowledgement before it is stored.
func ValidateAcknowledgement(a AlertAcknowledgement, now time.Time) error {
	if err := validateSuppressionScope(a.Owner, a.NodeUUID, a.Entity); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidAcknowledgement, err)
	}
	if a.RuleID == 0 {
		return fmt.Errorf("%w: rule id is required", ErrInvalidAcknowledgement)
	}
	if a.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: expiry is required", ErrInvalidAcknowledgement)
	}
	if !a.ExpiresAt.After(now) {
		return fmt.Errorf("%w: expiry must be in the future", ErrInvalidAcknowledgement)
	}
	return nil
}

func validateSuppressionScope(owner, nodeUUID, entity string) error {
	if strings.TrimSpace(owner) == "" {
		return errors.New("owner is required")
	}
	if len(strings.TrimSpace(nodeUUID)) > MaxNodeUUIDLen {
		return fmt.Errorf("node_uuid exceeds %d characters", MaxNodeUUIDLen)
	}
	if len(strings.TrimSpace(entity)) > maxSuppressionEntityLen {
		return fmt.Errorf("entity exceeds %d characters", maxSuppressionEntityLen)
	}
	return nil
}

// ─────────────────────────────── silences ───────────────────────────────

// CreateSilence stores a silence/maintenance window. StartsAt defaults to now.
func (m *Manager) CreateSilence(s AlertSilence) (AlertSilence, error) {
	s.Owner = strings.TrimSpace(s.Owner)
	s.Reason = strings.TrimSpace(s.Reason)
	s.NodeUUID = strings.TrimSpace(s.NodeUUID)
	s.Entity = strings.TrimSpace(s.Entity)
	now := time.Now().UTC()
	if s.StartsAt.IsZero() {
		s.StartsAt = now
	}
	s.StartsAt = s.StartsAt.UTC()
	s.EndsAt = s.EndsAt.UTC()
	if err := ValidateSilence(s, now); err != nil {
		return AlertSilence{}, err
	}
	if s.TagID != 0 {
		exists, err := m.tagExists(s.TagID)
		if err != nil {
			return AlertSilence{}, fmt.Errorf("create alert silence: %w", err)
		}
		if !exists {
			return AlertSilence{}, fmt.Errorf("%w: tag %d does not exist", ErrInvalidSilence, s.TagID)
		}
	}
	row := s
	row.ID = 0
	if err := m.DB.Create(&row).Error; err != nil {
		return AlertSilence{}, fmt.Errorf("create alert silence: %w", err)
	}
	m.publishAlertChange(row.EnvironmentID, events.ChangeSuppressions)
	return row, nil
}

// tagExists reports whether id is a tag that exists now. Deleting a tag
// removes its row, so an unknown or deleted ID is simply absent.
func (m *Manager) tagExists(id uint) (bool, error) {
	var n int64
	err := m.DB.Model(&tags.AdminTag{}).Where("id = ?", id).Count(&n).Error
	return n > 0, err
}

// TagNames resolves tag IDs to names in one query, so a silence's tag scope
// can be shown as a name. A deleted tag is left out: callers fall back to
// the ID.
func (m *Manager) TagNames(ids []uint) (map[uint]string, error) {
	names := make(map[uint]string, len(ids))
	if len(ids) == 0 {
		return names, nil
	}
	var rows []tags.AdminTag
	if err := m.DB.Select("id", "name").Where("id IN ?", ids).Find(&rows).Error; err != nil {
		return nil, err
	}
	for _, t := range rows {
		names[t.ID] = t.Name
	}
	return names, nil
}

// GetSilence retrieves one silence by ID.
func (m *Manager) GetSilence(id uint) (AlertSilence, error) {
	var row AlertSilence
	if err := m.DB.First(&row, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return AlertSilence{}, ErrSilenceNotFound
		}
		return AlertSilence{}, err
	}
	return row, nil
}

// ListSilences returns silences, optionally scoped to one environment.
func (m *Manager) ListSilences(envID *uint) ([]AlertSilence, error) {
	q := m.DB.Order("ends_at DESC")
	if envID != nil {
		q = q.Where("environment_id = ?", *envID)
	}
	var rows []AlertSilence
	if err := q.Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

// DeleteSilence soft-deletes a silence, revoking it early while keeping the row
// for audit.
func (m *Manager) DeleteSilence(id uint) error {
	row, err := m.GetSilence(id)
	if err != nil {
		return err
	}
	res := m.DB.Delete(&AlertSilence{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrSilenceNotFound
	}
	m.publishAlertChange(row.EnvironmentID, events.ChangeSuppressions)
	return nil
}

// ─────────────────────────── acknowledgements ───────────────────────────

// CreateAcknowledgement stores an acknowledgement.
func (m *Manager) CreateAcknowledgement(a AlertAcknowledgement) (AlertAcknowledgement, error) {
	a.Owner = strings.TrimSpace(a.Owner)
	a.Note = strings.TrimSpace(a.Note)
	a.NodeUUID = strings.TrimSpace(a.NodeUUID)
	a.Entity = strings.TrimSpace(a.Entity)
	a.ExpiresAt = a.ExpiresAt.UTC()
	now := time.Now().UTC()
	if err := ValidateAcknowledgement(a, now); err != nil {
		return AlertAcknowledgement{}, err
	}
	row := a
	row.ID = 0
	if err := m.DB.Create(&row).Error; err != nil {
		return AlertAcknowledgement{}, fmt.Errorf("create alert acknowledgement: %w", err)
	}
	m.publishAlertChange(row.EnvironmentID, events.ChangeSuppressions)
	return row, nil
}

// GetAcknowledgement retrieves one acknowledgement by ID.
func (m *Manager) GetAcknowledgement(id uint) (AlertAcknowledgement, error) {
	var row AlertAcknowledgement
	if err := m.DB.First(&row, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return AlertAcknowledgement{}, ErrAcknowledgementNotFound
		}
		return AlertAcknowledgement{}, err
	}
	return row, nil
}

// ListAcknowledgements returns acknowledgements, optionally env-scoped.
func (m *Manager) ListAcknowledgements(envID *uint) ([]AlertAcknowledgement, error) {
	q := m.DB.Order("expires_at DESC")
	if envID != nil {
		q = q.Where("environment_id = ?", *envID)
	}
	var rows []AlertAcknowledgement
	if err := q.Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

// DeleteAcknowledgement soft-deletes an acknowledgement, clearing it early
// while keeping the row for audit.
func (m *Manager) DeleteAcknowledgement(id uint) error {
	row, err := m.GetAcknowledgement(id)
	if err != nil {
		return err
	}
	res := m.DB.Delete(&AlertAcknowledgement{}, id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrAcknowledgementNotFound
	}
	m.publishAlertChange(row.EnvironmentID, events.ChangeSuppressions)
	return nil
}

// ─────────────────────────────── matching ───────────────────────────────

// ActiveSuppression reports the acknowledgement or silence that currently
// mutes a hit, or nil when the hit should dispatch. Acknowledgements are
// checked first because they are the more specific operator attestation.
func (m *Manager) ActiveSuppression(h Hit, now time.Time) (*Suppression, error) {
	if m == nil {
		return nil, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	var acks []AlertAcknowledgement
	err := m.DB.
		Where("rule_id = ?", h.RuleID).
		Where("expires_at > ?", now).
		Where("(environment_id = 0 OR environment_id = ?)", h.EnvironmentID).
		Where("(node_uuid = '' OR node_uuid = ?)", h.NodeUUID).
		Where("(entity = '' OR entity = ?)", h.Entity).
		Order("expires_at DESC").
		Limit(1).
		Find(&acks).Error
	if err != nil {
		return nil, fmt.Errorf("check alert acknowledgements: %w", err)
	}
	if len(acks) > 0 {
		ack := acks[0]
		return &Suppression{
			Kind:      HistoryOutcomeAcknowledged,
			ID:        ack.ID,
			Owner:     ack.Owner,
			Reason:    ack.Note,
			ExpiresAt: ack.ExpiresAt,
		}, nil
	}

	var silences []AlertSilence
	err = m.DB.
		Where("starts_at <= ? AND ends_at > ?", now, now).
		Where("(environment_id = 0 OR environment_id = ?)", h.EnvironmentID).
		Where("(rule_id = 0 OR rule_id = ?)", h.RuleID).
		Where("(node_uuid = '' OR node_uuid = ?)", h.NodeUUID).
		Where("(entity = '' OR entity = ?)", h.Entity).
		Where(tagScopeSQL, h.NodeUUID).
		Order("ends_at ASC").
		Limit(1).
		Find(&silences).Error
	if err != nil {
		return nil, fmt.Errorf("check alert silences: %w", err)
	}
	if len(silences) > 0 {
		silence := silences[0]
		return &Suppression{
			Kind:      HistoryOutcomeSilenced,
			ID:        silence.ID,
			Owner:     silence.Owner,
			Reason:    silence.Reason,
			ExpiresAt: silence.EndsAt,
		}, nil
	}
	return nil, nil
}
