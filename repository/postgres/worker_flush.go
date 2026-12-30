// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// flushBatchTx sends the jobs in one transaction as one pipelined batch,
// without savepoints, and reports whether it committed and published their
// results. When any job
// fails, or the commit does, nothing is published and the caller runs the
// batch again with savepoints. Jobs only scan into their own variables, so
// running a job again replaces what the first run scanned.
func (w *Worker) flushBatchTx(ctx context.Context, items []job) bool {
	ok := false
	_ = w.pool.AcquireFunc(ctx, func(conn *pgxpool.Conn) error {
		sctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()

		tx, err := conn.Begin(sctx)
		if err != nil {
			return err
		}

		defer func() { _ = tx.Rollback(sctx) }()

		results := make([]error, len(items))
		batch := &pgx.Batch{}
		if relaxedBatch(items) {
			batch.Queue(relaxedCommitText)
		}
		for i, item := range items {
			if err := item.GetCtx().Err(); err != nil {
				results[i] = err
				continue
			}

			item.Queue(batch)
		}
		if batch.Len() > 0 {
			if err := tx.SendBatch(sctx, batch).Close(); err != nil {
				return err
			}
		}
		if err := tx.Commit(sctx); err != nil {
			return err
		}

		ok = true
		for i, item := range items {
			item.Done() <- results[i]
			close(item.Done())
		}

		return nil
	})

	return ok
}

func (w *Worker) flushBatchTxSavepoints(ctx context.Context, items []job) error {
	return w.pool.AcquireFunc(ctx, func(conn *pgxpool.Conn) error {
		sctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()

		tx, err := conn.Begin(sctx)
		if err != nil {
			return err
		}

		defer func() { _ = tx.Rollback(sctx) }()

		if relaxedBatch(items) {
			if _, err := tx.Exec(sctx, relaxedCommitText); err != nil {
				return err
			}
		}

		const sp = "sp_job"
		// Record per-job outcome; don't publish yet
		results := make([]error, len(items))
		for i, item := range items {
			jctx := item.GetCtx()

			if err := jctx.Err(); err != nil {
				results[i] = err
				continue
			}

			if _, err := tx.Exec(jctx, "SAVEPOINT "+sp); err != nil {
				results[i] = wrapPgErr("savepoint", err)
				continue
			}

			runErr := item.RunTx(tx)
			if runErr != nil {
				if _, rbErr := tx.Exec(jctx, "ROLLBACK TO SAVEPOINT "+sp); rbErr != nil {
					rbErr = wrapPgErr("rollback to savepoint", rbErr)
					// tx is likely unusable; fail remaining jobs and abort
					fErr := fmt.Errorf("job error: %v; rollback-to-savepoint failed: %w", runErr, rbErr)
					for k := i; k < len(items); k++ {
						results[k] = fErr
					}

					// We'll fall through to COMMIT (which should fail)
					break
				}
			}
			// In PG, RELEASE after ROLLBACK TO is OK, but if RELEASE fails the tx may be unhealthy
			if _, relErr := tx.Exec(jctx, "RELEASE SAVEPOINT "+sp); relErr != nil && runErr == nil {
				runErr = wrapPgErr("release savepoint", relErr)
			}

			results[i] = runErr
		}

		commitErr := tx.Commit(sctx)
		if commitErr != nil {
			commitErr = wrapPgErr("commit", commitErr)
		}

		// Publish results *after* commit decision
		for i, item := range items {
			errToSend := results[i]

			// If commit failed, any previously-successful job must be marked failed
			if commitErr != nil && errToSend == nil {
				errToSend = commitErr
			}

			// Always send exactly one result per job
			item.Done() <- errToSend
			close(item.Done())
		}

		// worker-level return value will be nil, since job errors were returned
		return nil
	})
}

func errToJobs(err error, items []job) {
	for _, item := range items {
		select {
		case <-item.GetCtx().Done():
			item.Done() <- errors.New("context expired")
		default:
			item.Done() <- err
		}

		close(item.Done())
	}
}
