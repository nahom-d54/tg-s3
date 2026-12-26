package core

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/nahom-d54/tg-s3/internal/storage/backend"
)

// DeleteChunkLocators deletes backend documents for the locators. Missing
// documents are treated as already deleted; all locators are attempted and
// errors are joined.
func (s *Service) DeleteChunkLocators(ctx context.Context, locators []ChunkLocator) error {
	var errs []error
	for _, l := range locators {
		if l.Backend != s.BackendName {
			errs = append(errs, fmt.Errorf("chunk locator backend %q is not configured (server backend %q)", l.Backend, s.BackendName))
			continue
		}
		err := s.Backend.DeleteObject(ctx, backend.Reference{
			Channel:    l.ChannelRef,
			AccountRef: l.ChannelAccountRef,
			Metadata:   l.ChannelMetadata,
			Object:     l.BackendObjectRef,
			Size:       l.StoredSize,
		})
		if err != nil && !errors.Is(err, backend.ErrNotFound) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// DeleteObjectData physically deletes a non-live object's chunks and marks the
// object DELETED. It refuses to touch live (AVAILABLE/DEGRADED) objects.
func (s *Service) DeleteObjectData(ctx context.Context, objectID uuid.UUID) error {
	obj, err := s.loadObjectByID(ctx, s.DB, objectID, false)
	if errors.Is(err, ErrObjectNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	switch obj.Status {
	case "AVAILABLE", "DEGRADED":
		return fmt.Errorf("refusing to delete live object %s in status %s", objectID, obj.Status)
	case "DELETED":
		return nil
	}
	chunks, err := loadChunks(ctx, s.DB, objectID)
	if err != nil {
		return err
	}
	locators := make([]ChunkLocator, 0, len(chunks))
	for _, c := range chunks {
		locators = append(locators, c.locator())
	}
	if err := s.DeleteChunkLocators(ctx, locators); err != nil {
		return fmt.Errorf("delete object %s chunks: %w", objectID, err)
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM object_chunks WHERE object_id = $1`, objectID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE objects SET status = 'DELETED', deleted_at = COALESCE(deleted_at, now()), updated_at = now()
		WHERE id = $1 AND status NOT IN ('AVAILABLE', 'DEGRADED')`, objectID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// CleanupUploadSession deletes all part chunks for an aborted/expired session
// and removes the part/staging rows. Completed sessions have no parts left and
// are skipped.
func (s *Service) CleanupUploadSession(ctx context.Context, sessionID uuid.UUID) error {
	var status string
	err := s.DB.QueryRow(ctx, `SELECT status FROM upload_sessions WHERE id = $1`, sessionID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if status != "ABORTED" && status != "EXPIRED" {
		return nil
	}
	rows, err := s.DB.Query(ctx, `
		SELECT p.id FROM upload_parts p WHERE p.upload_session_id = $1`, sessionID)
	if err != nil {
		return err
	}
	var partIDs []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		partIDs = append(partIDs, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	var locators []ChunkLocator
	for _, partID := range partIDs {
		partLocs, err := loadPartLocators(ctx, s.DB, partID)
		if err != nil {
			return err
		}
		locators = append(locators, partLocs...)
	}
	if err := s.DeleteChunkLocators(ctx, locators); err != nil {
		return fmt.Errorf("cleanup upload session %s chunks: %w", sessionID, err)
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM upload_parts WHERE upload_session_id = $1`, sessionID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE upload_sessions SET updated_at = now() WHERE id = $1`, sessionID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// DeleteChunkRefsPayload is the job payload for TypeDeleteChunkRefs.
type DeleteChunkRefsPayload struct {
	Chunks []ChunkLocator `json:"chunks"`
}
