package audit

// Deferred appends. AppendWith returns once its record is on disk, so a
// caller that writes two records for one operation waits for two fsyncs.
// AppendDeferred returns once its record is written, in chain order, to
// the file, and leaves the fsync to the log's flusher: a goroutine that
// fsyncs whatever was written as soon as it is woken, through the same
// group commit as AppendWith. An AppendWith that runs meanwhile covers the
// deferred records before it too, so deferred records usually ride along
// with the next durable append's fsync instead of costing one of their own.
//
// What a failure loses:
//
//   - The process dies (SIGKILL, a panic, OOM): nothing. The record is in
//     the kernel's page cache once write returns, and reaches the disk
//     without the process.
//   - The machine loses power or the kernel crashes: the records written
//     since the last fsync, normally at most one fsync's time, well under
//     a millisecond. The chain stays valid: Open cuts a torn final line,
//     and the records before it verify.
//   - The fsync fails: the log is broken, as after a failed AppendWith
//     fsync. Options.OnSyncError is told, and every later append fails
//     with ErrBroken, so a caller that needs durable records stops.

// AppendDeferred writes one record like AppendWith and returns once it is
// written to the file, before it is fsynced. The flusher fsyncs it soon
// after; Flush waits for that.
func (l *Log) AppendDeferred(event string, env Envelope, data any) error {
	if err := l.check(event, env, data); err != nil {
		return err
	}
	if _, err := l.write(event, env, data); err != nil {
		return err
	}
	l.flushOnce.Do(l.startFlusher)
	select {
	case l.flushC <- struct{}{}:
	default:
		// A wake-up is already pending, and the fsync it starts covers
		// this record too: it reads the file's end when it runs.
	}
	return nil
}

// Flush returns once every record written so far, by AppendDeferred or
// any other append, is on disk.
func (l *Log) Flush() error {
	l.mu.Lock()
	end := l.base + l.size
	l.mu.Unlock()
	return l.syncTo(end)
}

func (l *Log) startFlusher() {
	l.flushC = make(chan struct{}, 1)
	l.flushStop, l.flushDone = make(chan struct{}), make(chan struct{})
	go l.flushLoop()
}

func (l *Log) flushLoop() {
	defer close(l.flushDone)
	for {
		select {
		case <-l.flushC:
			if err := l.Flush(); err != nil && l.onSyncError != nil {
				l.onSyncError(err)
			}
		case <-l.flushStop:
			return
		}
	}
}

// stopFlusher stops the flusher, if one started, and fsyncs what it had
// not yet. Close calls it once.
func (l *Log) stopFlusher() error {
	started := true
	l.flushOnce.Do(func() { started = false })
	if !started {
		return nil
	}
	close(l.flushStop)
	<-l.flushDone
	return l.Flush()
}
