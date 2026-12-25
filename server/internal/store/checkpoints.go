package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// Checkpoint is a named position in a vault's log (DESIGN.md §4.5). While it
// exists, GC keeps the content every path had at that position. The name is
// ciphertext; the id is chosen by the client, which binds it into the name.
type Checkpoint struct {
	ID        string `json:"id"`
	Seq       int64  `json:"seq"`
	NameEnc   []byte `json:"name_enc"`
	DeviceID  string `json:"device_id"`
	CreatedAt int64  `json:"created_at"`
}

// MaxCheckpoints bounds what one vault can hold back from GC, and the list.
const MaxCheckpoints = 100

// CreateCheckpoint names the vault's current position. Every version it needs
// is a head at this moment, so nothing can already be missing.
func (s *Store) CreateCheckpoint(ctx context.Context, vault string, by Actor, id string, nameEnc []byte) (*Checkpoint, error) {
	if !ValidHexID(id) {
		return nil, fmt.Errorf("%w: bad checkpoint id", ErrBadRequest)
	}
	if len(nameEnc) == 0 || len(nameEnc) > MaxOpaque {
		return nil, fmt.Errorf("%w: bad name_enc", ErrBadRequest)
	}
	c := &Checkpoint{ID: id, NameEnc: nameEnc, DeviceID: by.Device, CreatedAt: now()}
	err := s.writeTx(ctx, func(tx *sql.Tx) error {
		if err := s.actorLiveTx(ctx, tx, vault, by); err != nil {
			return err
		}
		var total, same int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(CASE WHEN id=? THEN 1 END) FROM checkpoints WHERE vault_id=?`, id, vault).Scan(&total, &same); err != nil {
			return err
		}
		if same > 0 {
			return fmt.Errorf("%w: checkpoint exists", ErrConflict)
		}
		if total >= MaxCheckpoints {
			return fmt.Errorf("%w: too many checkpoints (at most %d); delete one first", ErrBadRequest, MaxCheckpoints)
		}
		if err := tx.QueryRowContext(ctx, `SELECT seq FROM vaults WHERE id=?`, vault).Scan(&c.Seq); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO checkpoints(vault_id, id, seq, name_enc, device_id, created_at) VALUES(?,?,?,?,?,?)`,
			vault, c.ID, c.Seq, c.NameEnc, c.DeviceID, c.CreatedAt)
		return err
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// ListCheckpoints returns a vault's checkpoints, newest first.
func (s *Store) ListCheckpoints(ctx context.Context, vault string) ([]Checkpoint, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, seq, name_enc, device_id, created_at FROM checkpoints WHERE vault_id=? ORDER BY created_at DESC, seq DESC`, vault)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Checkpoint{}
	for rows.Next() {
		var c Checkpoint
		if err := rows.Scan(&c.ID, &c.Seq, &c.NameEnc, &c.DeviceID, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteCheckpoint forgets a checkpoint. Versions only it was keeping go at
// the next sweep.
func (s *Store) DeleteCheckpoint(ctx context.Context, vault string, by Actor, id string) error {
	return s.writeTx(ctx, func(tx *sql.Tx) error {
		if err := s.actorLiveTx(ctx, tx, vault, by); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM checkpoints WHERE vault_id=? AND id=?`, vault, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("%w: no such checkpoint", ErrNotFound)
		}
		return nil
	})
}

// RestoreCheckpoint is Restore to a checkpoint's exact position in the log.
func (s *Store) RestoreCheckpoint(ctx context.Context, vault string, by Actor, id string) (emitted int, skipped []string, err error) {
	return s.restore(ctx, vault, by, func(tx *sql.Tx) (string, int64, error) {
		var seq int64
		err := tx.QueryRowContext(ctx, `SELECT seq FROM checkpoints WHERE vault_id=? AND id=?`, vault, id).Scan(&seq)
		if errors.Is(err, sql.ErrNoRows) {
			err = fmt.Errorf("%w: no such checkpoint", ErrNotFound)
		}
		return `p.seq<=?`, seq, err
	})
}
