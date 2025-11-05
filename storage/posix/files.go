// Copyright 2024 The Tessera authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package posix

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tessera/api"
	"github.com/transparency-dev/tessera/api/layout"
	"github.com/transparency-dev/tessera/internal/fetcher"
	"github.com/transparency-dev/tessera/internal/migrate"
	"github.com/transparency-dev/tessera/internal/parse"
	storage "github.com/transparency-dev/tessera/storage/internal"
	"go.opentelemetry.io/otel/metric"
	"k8s.io/klog/v2"
)

const (
	// compatibilityVersion is the required version of the log state directory.
	// This should be bumped whenever a change is made that would break compatibility with old versions.
	// When this is bumped, ensure that the version file is only written when a new log is being
	// created. Currently, this version is written whenever it is missing in order to upgrade logs
	// that were created before we introduced this.
	compatibilityVersion = 1

	// stateDir holds any private (but not secret) internal state needed to maintain/operate the log.
	stateDir = ".state"
	// gcStateFile contains the state of the garbage collection operations.
	gcStateFile = "gcState"
	// gcStateLock must be held when performing GC operations and updating the gcState file.
	gcStateLock = gcStateFile + ".lock"
	// publishLock must be held when checking/updating the published checkpoint.
	publishLock = "publish.lock"
	// treeStateFile contains the integrated (but not necessarily published) state of the tree.
	treeStateFile = "treeState"
	// treeStateLock must be held when integrating entries into the tree or writing to the treeState file.
	treeStateLock = treeStateFile + ".lock"

	minCheckpointInterval = time.Millisecond * 100

	// maxEntryLen is the maximum size in bytes for a single entry's data payload
	// that can be encoded in a tlog-tiles EntryBundle. Entries are length-prefixed
	// with a 16-bit big-endian value, so the maximum is 65535 bytes.
	maxEntryLen = 65535
)

// Storage implements storage functions for a POSIX filesystem.
// It leverages the POSIX atomic operations where needed.
type Storage struct {
	mu  sync.Mutex
	cfg Config
}

// appender implements the Tessera append lifecycle.
type appender struct {
	s          *Storage
	logStorage *logResourceStorage
	queue      *storage.Queue

	curSize uint64
	newCP   func(context.Context, uint64, []byte) ([]byte, error) // May be nil for mirrored logs.

	cpUpdated chan struct{}
}

// logResourceStorage knows how to read and write tiled log resources via a
// POSIX storage instance
type logResourceStorage struct {
	s           *Storage
	entriesPath func(uint64, uint8) string
}

// NewTreeFunc is the signature of a function which receives information about newly integrated trees.
type NewTreeFunc func(size uint64, root []byte) error

type Config struct {
	// HTTPClient will be used for outgoing HTTP requests. If unset, Tessera will use the net/http DefaultClient.
	HTTPClient *http.Client

	// Path is the path to a directory in which the log should be stored.
	Path string
}

// New creates a new POSIX storage.
func New(ctx context.Context, cfg Config) (tessera.Driver, error) {
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = http.DefaultClient
	}

	return &Storage{
		cfg: cfg,
	}, nil
}

func (s *Storage) Appender(ctx context.Context, opts *tessera.AppendOptions) (*tessera.Appender, tessera.LogReader, error) {
	logStorage := &logResourceStorage{
		s:           s,
		entriesPath: opts.EntriesPath(),
	}

	a, lr, err := s.newAppender(ctx, logStorage, opts)
	if err != nil {
		return nil, nil, err
	}

	return &tessera.Appender{
		Add: a.Add,
	}, lr, nil
}

func (s *Storage) newAppender(ctx context.Context, o *logResourceStorage, opts *tessera.AppendOptions) (*appender, tessera.LogReader, error) {
	if opts.CheckpointInterval() < minCheckpointInterval {
		return nil, nil, fmt.Errorf("requested CheckpointInterval (%v) is less than minimum permitted %v", opts.CheckpointInterval(), minCheckpointInterval)
	}

	a := &appender{
		s:          s,
		logStorage: o,
		cpUpdated:  make(chan struct{}),
		newCP:      opts.CheckpointPublisher(o, s.cfg.HTTPClient),
	}
	if err := a.initialise(ctx); err != nil {
		return nil, nil, err
	}
	a.queue = storage.NewQueue(ctx, opts.BatchMaxAge(), opts.BatchMaxSize(), a.sequenceBatch)

	go func(ctx context.Context, i time.Duration) {
		for {
			select {
			case <-ctx.Done():
				return
			case <-a.cpUpdated:
			case <-time.After(i):
			}
			if err := a.publishCheckpoint(ctx, i); err != nil {
				klog.Warningf("publishCheckpoint: %v", err)
			}
		}
	}(ctx, opts.CheckpointInterval())
	if i := opts.GarbageCollectionInterval(); i > 0 {
		go a.garbageCollectorJob(ctx, i)
	}

	return a, a.logStorage, nil
}

// lockFile creates/opens a lock file at the specified path, and flocks it.
// Once locked, the caller perform whatever operations are necessary, before
// calling the returned function to unlock it.
//
// Note that a) this is advisory, and b) should use an non-API specified file
// (e.g. <something>.lock>) to avoid inherent brittleness of the `fcntrl` API
// (*any* `Close` operation on this file (even if it's a different FD) from
// this PID, or overwriting of the file by *any* process breaks the lock.)
func (s *Storage) lockFile(ctx context.Context, p string) (func() error, error) {
	now := time.Now()

	p = filepath.Join(s.cfg.Path, stateDir, p)
	f, err := os.OpenFile(p, syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC, filePerm)
	if err != nil {
		return nil, err
	}

	flockT := syscall.Flock_t{
		Type:   syscall.F_WRLCK,
		Whence: io.SeekStart,
		Start:  0,
		Len:    0,
	}
	// Keep trying until we manage to get an answer without being interrupted.
	for {
		if err := syscall.FcntlFlock(f.Fd(), syscall.F_SETLKW, &flockT); err != syscall.EINTR {
			if err == nil {
				posixOpsHistogram.Record(ctx, time.Since(now).Milliseconds(), metric.WithAttributes(opNameKey.String(fmt.Sprintf("lock-%s", p))))
			}
			return f.Close, err
		}
	}

}

// Add takes an entry and queues it for inclusion in the log.
// Upon placing the entry in an in-memory queue to be sequenced, it returns a future that will
// evaluate to either the sequence number assigned to this entry, or an error.
// This future is made available when the entry is queued. Any further calls to Add after
// this returns will guarantee that the later entry appears later in the log than any
// earlier entries. Concurrent calls to Add are supported, but the order they are queued and
// thus included in the log is non-deterministic.
//
// If the future resolves to a non-error state then it means that the entry is both
// sequenced and integrated into the log. This means that a checkpoint will be available
// that commits to this entry.
//
// It is recommended that the caller keeps the process running until all futures returned
// by this method have successfully evaluated. Terminating earlier than this will likely
// mean that some of the entries added are not committed to by a checkpoint, and thus are
// not considered to be in the log.
func (a *appender) Add(ctx context.Context, e *tessera.Entry) tessera.IndexFuture {
	return a.queue.Add(ctx, e)
}

func (l *logResourceStorage) ReadCheckpoint(_ context.Context) ([]byte, error) {
	r, err := os.ReadFile(filepath.Join(l.s.cfg.Path, layout.CheckpointPath))
	if errors.Is(err, fs.ErrNotExist) {
		return r, os.ErrNotExist
	}
	return r, err
}

// ReadEntryBundle retrieves the Nth entries bundle for a log of the given size.
func (l *logResourceStorage) ReadEntryBundle(ctx context.Context, index uint64, p uint8) ([]byte, error) {
	return fetcher.PartialOrFullResource(ctx, p, func(ctx context.Context, p uint8) ([]byte, error) {
		// Prefer full bundle if it exists, even when a partial p was requested.
		// This avoids races where a partial still exists alongside a newer full.
		fullPath := filepath.Join(l.s.cfg.Path, l.entriesPath(index, 0))
		partPath := filepath.Join(l.s.cfg.Path, l.entriesPath(index, p))
		path := partPath
		if p > 0 {
			if fi, err := os.Stat(fullPath); err == nil && fi.Mode().IsRegular() {
				path = fullPath
			}
		}

		klog.Infof("ReadEntryBundle: attempting index=%d p=%d path=%s", index, p, strings.TrimPrefix(path, l.s.cfg.Path+string(os.PathSeparator)))

		// Parse-gated fence: ensure the content parses as a valid EntryBundle.
		// Retry briefly with exponential backoff to dodge transient visibility quirks.
		readCoherent := func(pth string) ([]byte, error) {
			f, err := os.Open(pth)
			if err != nil {
				return nil, err
			}
			defer f.Close()
			fi, err := f.Stat()
			if err != nil {
				return nil, err
			}
			sz := fi.Size()
			klog.Infof("ReadEntryBundle.readCoherent: stat %s: size %d", strings.TrimPrefix(pth, l.s.cfg.Path+string(os.PathSeparator)), sz)
			if sz < 0 {
				return nil, fmt.Errorf("negative size for %s", pth)
			}
			b := make([]byte, sz)
			n, err := io.ReadFull(f, b)
			if err != nil {
				return nil, fmt.Errorf("short read %s: got %d want %d: %w", pth, n, sz, err)
			}
			return b, nil
		}

		var lastErr error
		for attempt := 0; attempt < 8; attempt++ {
			b, err := readCoherent(path)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return nil, os.ErrNotExist
				}
				lastErr = err
			} else {
				var eb api.EntryBundle
				pe := eb.UnmarshalText(b)
				if pe == nil {
					// Success
					if klog.V(2).Enabled() {
						klog.Infof("ReadEntryBundle: ok index=%d p=%d path=%s len=%d", index, p, strings.TrimPrefix(path, l.s.cfg.Path+string(os.PathSeparator)), len(b))
					}
					return b, nil
				}
				// Parse failed; treat as transient and retry, but do not attempt to salvage.
				lastErr = fmt.Errorf("bundle parse failed for %s (len %d): %w", strings.TrimPrefix(path, l.s.cfg.Path+string(os.PathSeparator)), len(b), pe)
			}
			// Optional fallback: if we picked partial and it failed, try full once.
			if p > 0 && path == partPath {
				if fi, err := os.Stat(fullPath); err == nil && fi.Mode().IsRegular() {
					path = fullPath
					continue
				}
			}
			// Backoff: 10,20,40,... up to 160ms
			time.Sleep(time.Duration(10*(1<<attempt)) * time.Millisecond)
		}
		return nil, lastErr
	})
}

func (l *logResourceStorage) ReadTile(ctx context.Context, level, index uint64, p uint8) ([]byte, error) {
	return fetcher.PartialOrFullResource(ctx, p, func(ctx context.Context, p uint8) ([]byte, error) {
		return os.ReadFile(filepath.Join(l.s.cfg.Path, layout.TilePath(level, index, p)))
	})
}

func (l *logResourceStorage) IntegratedSize(ctx context.Context) (uint64, error) {
	size, _, err := l.s.readTreeState(ctx)
	return size, err
}

func (l *logResourceStorage) NextIndex(ctx context.Context) (uint64, error) {
	return l.IntegratedSize(ctx)
}

// sequenceBatch writes the entries from the provided batch into the entry bundle files of the log.
//
// This func starts filling entries bundles at the next available slot in the log, ensuring that the
// sequenced entries are contiguous from the zeroth entry (i.e left-hand dense).
// We try to minimise the number of partially complete entry bundles by writing entries in chunks rather
// than one-by-one.
func (a *appender) sequenceBatch(ctx context.Context, entries []*tessera.Entry) error {
	// Double locking:
	// - The mutex `Lock()` ensures that multiple concurrent calls to this function within a task are serialised.
	// - The POSIX `lockFile()` ensures that distinct tasks are serialised.
	a.s.mu.Lock()
	unlock, err := a.s.lockFile(ctx, treeStateLock)
	if err != nil {
		panic(err)
	}
	defer func() {
		if err := unlock(); err != nil {
			panic(err)
		}
		a.s.mu.Unlock()
	}()

	size, _, err := a.s.readTreeState(ctx)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		size = 0
	}
	a.curSize = size
	klog.V(1).Infof("Sequencing from %d", a.curSize)

	if len(entries) == 0 {
		return nil
	}
	seq := a.curSize
	bundleIndex, entriesInBundle := seq/layout.EntryBundleWidth, seq%layout.EntryBundleWidth

	// Create a function to handle writing, which will be called for full and partial bundles.
	writeBundle := func(bundleIndex uint64, partialSize uint8, data []byte) error {
		return a.logStorage.writeBundle(ctx, bundleIndex, partialSize, data)
	}

	// Buffer for the current bundle being built.
	currTile := &bytes.Buffer{}

	if entriesInBundle > 0 {
		// If the latest bundle is partial, we need to read the data it contains.
		part, err := a.logStorage.ReadEntryBundle(ctx, bundleIndex, uint8(a.curSize%layout.EntryBundleWidth))
		if err != nil {
			return err
		}
		klog.Infof("sequenceBatch: read partial bundle, size: %d", len(part))
		if _, err := currTile.Write(part); err != nil {
			return fmt.Errorf("failed to write partial bundle into buffer: %v", err)
		}
		klog.Infof("sequenceBatch: currTile size after adding partial: %d", currTile.Len())
	}

	leafHashes := make([][]byte, 0, len(entries))
	// Add new entries to the bundle
	for i, e := range entries {
		// Enforce tlog-tiles bundle format limit: single entry payloads are length-prefixed with uint16.
		if dl := len(e.Data()); dl > maxEntryLen {
			return fmt.Errorf("entry %d data too large: %d > %d (16-bit length limit)", seq+uint64(i), dl, maxEntryLen)
		}
		klog.Infof("Dumping entry %d: %+v", seq+uint64(i), e)
		bundleData := e.MarshalBundleData(seq + uint64(i))
		klog.Infof("sequenceBatch: appending entry %d, size %d, total buffer size %d", seq+uint64(i), len(bundleData), currTile.Len()+len(bundleData))
		if _, err := currTile.Write(bundleData); err != nil {
			return fmt.Errorf("failed to write entry %d to currTile: %v", i, err)
		}
		leafHashes = append(leafHashes, e.LeafHash())

		entriesInBundle++
		if entriesInBundle == layout.EntryBundleWidth {
			// This bundle is full. Write it out and start a new one.
			// Pass a copy of the bytes to prevent race conditions.
			bundleBytes := append([]byte(nil), currTile.Bytes()...)
			klog.Infof("sequenceBatch: writing FULL bundle, index %d, size: %d", bundleIndex, len(bundleBytes))
			if err := writeBundle(bundleIndex, 0, bundleBytes); err != nil {
				return err
			}
			bundleIndex++
			entriesInBundle = 0
			currTile.Reset() // Reset for the next bundle.
		}
	}
	// If we have a partial bundle remaining, write it out.
	if entriesInBundle > 0 {
		if entriesInBundle > layout.EntryBundleWidth {
			return fmt.Errorf("logic error: entriesInBundle(%d) > max bundle size %d", entriesInBundle, layout.EntryBundleWidth)
		}
		// Pass a copy of the bytes.
		bundleBytes := append([]byte(nil), currTile.Bytes()...)
		klog.Infof("sequenceBatch: writing FINAL partial bundle, index %d, p: %d, size: %d", bundleIndex, entriesInBundle, len(bundleBytes))
		if err := writeBundle(bundleIndex, uint8(entriesInBundle), bundleBytes); err != nil {
			return err
		}
	}

	// For simplicity, in-line the integration of these new entries into the Merkle structure too.
	// If this is broken out into an async process, we'll need to update the implementation of NextIndex, too.
	newSize, newRoot, err := doIntegrate(ctx, seq, leafHashes, a.logStorage)
	if err != nil {
		klog.Errorf("Integrate failed: %v", err)
		return err
	}
	if err := a.s.writeTreeState(ctx, newSize, newRoot); err != nil {
		return fmt.Errorf("failed to write new tree state: %v", err)
	}
	// Notify that we know for sure there's a new checkpoint, but don't block if there's already
	// an outstanding notification in the channel.
	select {
	case a.cpUpdated <- struct{}{}:
	default:
	}
	return nil
}

// doIntegrate handles integrating new leaf hashes into the log, and returns the new state.
func doIntegrate(ctx context.Context, fromSeq uint64, leafHashes [][]byte, ls *logResourceStorage) (uint64, []byte, error) {
	getTiles := func(ctx context.Context, tileIDs []storage.TileID, treeSize uint64) ([]*api.HashTile, error) {
		n, err := ls.readTiles(ctx, tileIDs, treeSize)
		if err != nil {
			return nil, fmt.Errorf("getTiles: %w", err)
		}
		return n, nil
	}

	newSize, newRoot, tiles, err := storage.Integrate(ctx, getTiles, fromSeq, leafHashes)
	if err != nil {
		klog.Errorf("Integrate: %v", err)
		return 0, nil, fmt.Errorf("error in Integrate: %v", err)
	}
	for k, v := range tiles {
		if err := ls.storeTile(ctx, uint64(k.Level), k.Index, newSize, v); err != nil {
			return 0, nil, fmt.Errorf("failed to set tile(%v): %v", k, err)
		}
	}

	klog.V(1).Infof("New tree: %d, %x", newSize, newRoot)

	return newSize, newRoot, nil
}

func (lrs *logResourceStorage) readTiles(ctx context.Context, tileIDs []storage.TileID, treeSize uint64) ([]*api.HashTile, error) {
	r := make([]*api.HashTile, 0, len(tileIDs))
	for _, id := range tileIDs {
		t, err := lrs.readTile(ctx, id.Level, id.Index, layout.PartialTileSize(id.Level, id.Index, treeSize))
		if err != nil {
			return nil, err
		}
		r = append(r, t)
	}
	return r, nil
}

// readTile returns the parsed tile at the given tile-level and tile-index.
// If no complete tile exists at that location, it will attempt to find a
// partial tile for the given tree size at that location.
func (lrs *logResourceStorage) readTile(ctx context.Context, level, index uint64, p uint8) (*api.HashTile, error) {
	now := time.Now()
	// Retry on transient parse errors which can occur if a reader observes
	// a just-published tile before all bytes are coherently visible across layers.
	// This is defensive against overlayfs/devcontainer quirks.
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		t, err := lrs.ReadTile(ctx, level, index, p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				// We'll signal to higher levels that it wasn't found by returning a nil for this tile.
				return nil, nil
			}
			return nil, err
		}

		var tile api.HashTile
		if err := tile.UnmarshalText(t); err != nil {
			lastErr = err
			// Exponential backoff: 10ms,20ms,40ms,80ms
			if attempt < 4 {
				time.Sleep(time.Duration(10*(1<<attempt)) * time.Millisecond)
				continue
			}
			return nil, fmt.Errorf("failed to parse tile after retries: %w", err)
		}

		posixOpsHistogram.Record(ctx, time.Since(now).Milliseconds(), metric.WithAttributes(opNameKey.String("readTile")))
		return &tile, nil
	}
	// Should be unreachable, but keep a clear return.
	return nil, fmt.Errorf("failed to read tile: %v", lastErr)
}

// storeTile writes a tile out to disk.
// Fully populated tiles are stored at the path corresponding to the level &
// index parameters, partially populated (i.e. right-hand edge) tiles are
// stored with a .xx suffix where xx is the number of "tile leaves" in hex.
func (lrs *logResourceStorage) storeTile(ctx context.Context, level, index, logSize uint64, tile *api.HashTile) error {
	tileSize := uint64(len(tile.Nodes))
	klog.V(2).Infof("StoreTile: level %d index %x ts: %x", level, index, tileSize)
	if tileSize == 0 || tileSize > layout.TileWidth {
		return fmt.Errorf("tileSize %d must be > 0 and <= %d", tileSize, layout.TileWidth)
	}
	t, err := tile.MarshalText()
	if err != nil {
		return fmt.Errorf("failed to marshal tile: %w", err)
	}

	return lrs.writeTile(ctx, level, index, layout.PartialTileSize(level, index, logSize), t)
}

func (lrs *logResourceStorage) writeTile(ctx context.Context, level, index uint64, partial uint8, t []byte) error {
	now := time.Now()

	tPath := layout.TilePath(level, index, partial)

	if err := lrs.s.createOverwrite(tPath, t); err != nil {
		return err
	}

	// Ensure the tile write is durably persisted before it can be observed by readers.
	// This mirrors the bundle sync path: fsync the file and its parent directory.
	absTilePath := filepath.Join(lrs.s.cfg.Path, tPath)
	if f, err := os.Open(absTilePath); err != nil {
		return fmt.Errorf("failed to open tile for sync: %w", err)
	} else {
		if err := f.Sync(); err != nil {
			return fmt.Errorf("failed to sync tile: %w", err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("failed to close synced tile: %w", err)
		}
	}
	if parentDir, err := os.Open(filepath.Dir(absTilePath)); err != nil {
		return fmt.Errorf("failed to open tile parent dir for sync: %w", err)
	} else {
		if err := parentDir.Sync(); err != nil {
			return fmt.Errorf("failed to sync tile parent dir: %w", err)
		}
		if err := parentDir.Close(); err != nil {
			return fmt.Errorf("failed to close synced tile parent dir: %w", err)
		}
	}

	if partial == 0 {
		// Use absolute paths when globbing and relinking to avoid CWD issues.
		partials, err := filepath.Glob(fmt.Sprintf("%s.p/*", absTilePath))
		if err != nil {
			return fmt.Errorf("failed to list partial tiles for clean up; %w", err)
		}
		// Clean up old partial tiles by symlinking them to the new full tile.
		for _, p := range partials {
			klog.V(2).Infof("relink partial %s to %s", p, tPath)
			// We have to do a little dance here to get POSIX atomicity:
			// 1. Create a new temporary symlink to the full tile
			// 2. Rename the temporary symlink over the top of the old partial tile
			tmp := fmt.Sprintf("%s.link", absTilePath)
			_ = os.Remove(tmp)
			// Create symlink pointing to the absolute full-tile path
			if err := os.Symlink(absTilePath, tmp); err != nil {
				return fmt.Errorf("failed to create temp link to full tile: %w", err)
			}
			if err := os.Rename(tmp, p); err != nil {
				return fmt.Errorf("failed to rename temp link over partial tile: %w", err)
			}
		}

		// Fsync the directory containing the partial symlinks after renames, so the updates are durable.
		partialDir := fmt.Sprintf("%s.p", absTilePath)
		if info, err := os.Stat(partialDir); err == nil && info.IsDir() {
			if d, err := os.Open(partialDir); err == nil {
				if err := d.Sync(); err != nil {
					return fmt.Errorf("failed to sync partial tile directory: %w", err)
				}
				if err := d.Close(); err != nil {
					return fmt.Errorf("failed to close synced partial tile directory: %w", err)
				}
			} else {
				return fmt.Errorf("failed to open partial tile directory for sync: %w", err)
			}
		}
	}

	posixOpsHistogram.Record(ctx, time.Since(now).Milliseconds(), metric.WithAttributes(opNameKey.String("writeTile")))
	return nil
}

// writeBundle takes care of writing out the serialised entry bundle file.
func (lrs *logResourceStorage) writeBundle(_ context.Context, index uint64, partial uint8, bundle []byte) error {
	bf := lrs.entriesPath(index, partial)
	absBF := filepath.Join(lrs.s.cfg.Path, bf)

	var absVer string
	var verName string
	var lastErr error

	// Retry loop to combat filesystem corruption on write.
	for attempt := 0; attempt < 10; attempt++ {
		// Versioned publish: write to an immutable versioned file.
		verName = fmt.Sprintf("%s.v%d", bf, time.Now().UnixNano())
		absVer = filepath.Join(lrs.s.cfg.Path, verName)

		klog.Infof("writeBundle: writing index=%d p=%d len=%d to %s (attempt %d)", index, partial, len(bundle), verName, attempt)
		// Write the versioned content durably.
		if err := lrs.s.createOverwrite(verName, bundle); err != nil {
			if !errors.Is(err, os.ErrExist) {
				return err // A non-existence error is unexpected here, but return if it happens.
			}
		}

		// Validate the just-written bytes parse as an EntryBundle before publishing.
		b, err := os.ReadFile(absVer)
		if err != nil {
			lastErr = fmt.Errorf("post-write open versioned bundle failed: %w", err)
			klog.Warningf("writeBundle attempt %d failed to read back %s: %v", attempt, verName, err)
			time.Sleep(10 * time.Millisecond)
			continue
		}

		// Check for corruption before attempting to parse.
		if !bytes.Equal(bundle, b) {
			klog.Warningf("writeBundle attempt %d CORRUPTION DETECTED for %s", attempt, verName)
			klog.Warningf("  - Wrote %d bytes, but read back %d bytes", len(bundle), len(b))
			// Log prefixes to see what's going on.
			writePrefix := bundle
			if len(writePrefix) > 32 {
				writePrefix = writePrefix[:32]
			}
			readPrefix := b
			if len(readPrefix) > 32 {
				readPrefix = readPrefix[:32]
			}
			klog.Warningf("  - Wrote prefix: %x", writePrefix)
			klog.Warningf("  - Read prefix:  %x", readPrefix)
		}

		var eb api.EntryBundle
		if pe := eb.UnmarshalText(b); pe != nil {
			lastErr = fmt.Errorf("post-write bundle parse failed for %s (read %d bytes): %w", verName, len(b), pe)
			klog.Warningf("writeBundle attempt %d failed to parse %s: %v", attempt, verName, lastErr)
			time.Sleep(10 * time.Millisecond)
			continue
		}

		// Success!
		lastErr = nil
		break
	}

	if lastErr != nil {
		return fmt.Errorf("writeBundle failed after multiple attempts: %w", lastErr)
	}

	// Publish by swapping a symlink at the canonical path.
	tmpLink := absBF + ".link"
	_ = os.Remove(tmpLink)
	if err := os.Symlink(absVer, tmpLink); err != nil {
		return fmt.Errorf("failed to create temp link for bundle: %w", err)
	}
	if err := os.Rename(tmpLink, absBF); err != nil {
		return fmt.Errorf("failed to rename temp link over bundle path: %w", err)
	}
	// Fsync the directory to persist the link swap.
	if d, err := os.Open(filepath.Dir(absBF)); err == nil {
		if err := d.Sync(); err != nil {
			_ = d.Close()
			return fmt.Errorf("failed to sync bundle directory: %w", err)
		}
		if err := d.Close(); err != nil {
			return fmt.Errorf("failed to close synced bundle directory: %w", err)
		}
	} else {
		return fmt.Errorf("failed to open bundle directory for sync: %w", err)
	}

	// This verification fence is now less critical due to the write-verify loop above,
	// but we'll keep it as a final sanity check against symlink resolution issues.
	{
		var lastErr error
		var prevStatSz int64 = -1
		var prevReadSz int = -1
		for attempt := 0; attempt < 50; attempt++ { // backoff-capped
			fi, statErr := os.Stat(absBF)
			var statSz int64 = -1
			if statErr == nil {
				statSz = fi.Size()
			}
			b, err := os.ReadFile(absBF)
			readSz := len(b)
			if err != nil {
				lastErr = fmt.Errorf("post-write bundle read failed: %w", err)
				klog.V(1).Infof("writeBundle verify[%d]: stat=%d readErr=%v prevStat=%d prevRead=%d", attempt, statSz, err, prevStatSz, prevReadSz)
			} else if int64(readSz) != statSz || readSz != len(bundle) || !bytes.Equal(b, bundle) {
				// Mismatch; record and retry
				lastErr = fmt.Errorf("post-write bundle mismatch: stat=%d read=%d want=%d", statSz, readSz, len(bundle))
				klog.V(1).Infof("writeBundle verify[%d]: stat=%d read=%d want=%d (prev stat=%d read=%d)", attempt, statSz, readSz, len(bundle), prevStatSz, prevReadSz)
			} else {
				// Success: content matches what we wrote; publication is coherent.
				lastErr = nil
				klog.V(2).Infof("writeBundle verify[%d]: OK stat=%d read=%d", attempt, statSz, readSz)
				break
			}

			prevStatSz, prevReadSz = statSz, readSz
			// Backoff: 10ms, 20ms, 40ms ... cap at 1s
			if lastErr != nil {
				backoff := time.Duration(10*(1<<attempt)) * time.Millisecond
				if backoff > time.Second {
					backoff = time.Second
				}
				time.Sleep(backoff)
			} else {
				break
			}
		}
		if lastErr != nil {
			return lastErr
		}
	}

	return nil
}

// initialise ensures that the storage location is valid by loading the checkpoint from this location, or
// creating a zero-sized one if it doesn't already exist.
func (a *appender) initialise(ctx context.Context) error {
	// Idempotent: If folder exists, nothing happens.
	if err := mkdirAll(filepath.Join(a.s.cfg.Path, stateDir), dirPerm); err != nil {
		return fmt.Errorf("failed to create log directory: %q", err)
	}
	// Double locking:
	// - The mutex `Lock()` ensures that multiple concurrent calls to this function within a task are serialised.
	// - The POSIX `lockFile()` ensures that distinct tasks are serialised.
	a.s.mu.Lock()
	unlock, err := a.s.lockFile(ctx, treeStateLock)
	if err != nil {
		panic(err)
	}
	defer func() {
		if err := unlock(); err != nil {
			panic(err)
		}
		a.s.mu.Unlock()
	}()

	if err := a.s.ensureVersion(compatibilityVersion); err != nil {
		return err
	}
	curSize, _, err := a.s.readTreeState(ctx)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("failed to load checkpoint for log: %v", err)
		}
		// Create the directory structure and write out an empty checkpoint
		klog.Infof("Initializing directory for POSIX log at %q (this should only happen ONCE per log!)", a.s.cfg.Path)
		if err := a.s.writeTreeState(ctx, 0, rfc6962.DefaultHasher.EmptyRoot()); err != nil {
			return fmt.Errorf("failed to write tree-state checkpoint: %v", err)
		}
		if a.newCP != nil {
			if err := a.publishCheckpoint(ctx, 0); err != nil {
				return fmt.Errorf("failed to publish checkpoint: %v", err)
			}
		}
		return nil
	}
	a.curSize = curSize

	// Self-heal: if the current size implies a partial bundle, verify it parses.
	// If it does not, roll back to the previous full-bundle boundary and remove
	// the corrupt partials so sequencing can proceed from a consistent state.
	if rem := a.curSize % layout.EntryBundleWidth; rem > 0 {
		bIdx := a.curSize / layout.EntryBundleWidth
		if _, err := a.logStorage.ReadEntryBundle(ctx, bIdx, uint8(rem)); err != nil {
			// Do not attempt unsafe automatic rollback here because we cannot
			// recompute a correct Merkle root for the reduced size without
			// re-hashing entries. Surface a clear error so the operator can
			// clean or repair the store.
			return fmt.Errorf("detected corrupt partial bundle %03d.p/%d at initialise: %w", bIdx, rem, err)
		}
	}

	return nil
}

type treeState struct {
	Size uint64 `json:"size"`
	Root []byte `json:"root"`
}

// ensureVersion will fail if the compatibility version stored in the state directory
// is not the expected version. If no file exists, then it is created with the expected version.
func (s *Storage) ensureVersion(version uint16) error {
	versionFile := filepath.Join(stateDir, "version")

	if _, err := s.stat(versionFile); errors.Is(err, os.ErrNotExist) {
		klog.V(1).Infof("No version file exists, creating")
		data := fmt.Appendf(nil, "%d", version)
		if err := s.createExclusive(versionFile, data); err != nil {
			return fmt.Errorf("failed to create version file: %v", err)
		}
		return nil
	} else if err != nil {
		return fmt.Errorf("stat(%s): %v", versionFile, err)
	}

	data, err := s.readAll(versionFile)
	if err != nil {
		return fmt.Errorf("failed to read version file: %v", err)
	}
	parsed, err := strconv.ParseUint(string(data), 10, 16)
	if err != nil {
		return fmt.Errorf("failed to parse version: %v", err)
	}
	if got, want := uint16(parsed), version; got != want {
		return fmt.Errorf("wanted version %d but found %d", want, got)
	}
	return nil
}

// writeTreeState stores the current tree size and root hash on disk.
func (s *Storage) writeTreeState(ctx context.Context, size uint64, root []byte) error {
	now := time.Now()

	raw, err := json.Marshal(treeState{Size: size, Root: root})
	if err != nil {
		return fmt.Errorf("error in Marshal: %v", err)
	}

	if err := s.createOverwrite(filepath.Join(stateDir, treeStateFile), raw); err != nil {
		return fmt.Errorf("failed to create/overwrite private tree state file: %w", err)
	}

	posixOpsHistogram.Record(ctx, time.Since(now).Milliseconds(), metric.WithAttributes(opNameKey.String("writeTreeState")))
	return nil
}

// readTreeState reads and returns the currently stored tree state.
func (s *Storage) readTreeState(ctx context.Context) (uint64, []byte, error) {
	now := time.Now()

	p := filepath.Join(s.cfg.Path, stateDir, treeStateFile)
	raw, err := os.ReadFile(p)
	if err != nil {
		return 0, nil, fmt.Errorf("error in ReadFile(%q): %w", p, err)
	}
	ts := &treeState{}
	if err := json.Unmarshal(raw, ts); err != nil {
		return 0, nil, fmt.Errorf("error in Unmarshal: %v", err)
	}

	posixOpsHistogram.Record(ctx, time.Since(now).Milliseconds(), metric.WithAttributes(opNameKey.String("readTreeState")))
	return ts.Size, ts.Root, nil
}

// publishCheckpoint checks whether the currently published checkpoint (if any) is more than
// minStaleness old, and, if so, creates and published a fresh checkpoint from the current
// stored tree state.
func (a *appender) publishCheckpoint(ctx context.Context, minStaleness time.Duration) error {
	now := time.Now()

	// Lock the destination "published" checkpoint location:
	unlock, err := a.s.lockFile(ctx, publishLock)
	if err != nil {
		return fmt.Errorf("lockFile(%s): %v", publishLock, err)
	}
	defer func() {
		if err := unlock(); err != nil {
			klog.Warningf("unlock(%s): %v", publishLock, err)
		}
	}()

	info, err := a.s.stat(layout.CheckpointPath)
	if errors.Is(err, os.ErrNotExist) {
		klog.V(1).Infof("No checkpoint exists, publishing")
	} else if err != nil {
		return fmt.Errorf("stat(%s): %v", layout.CheckpointPath, err)
	} else {
		if d := time.Since(info.ModTime()); d < minStaleness {
			klog.V(1).Infof("publishCheckpoint: skipping publish because previous checkpoint published %v ago, less than %v", d, minStaleness)
			return nil
		}
	}
	// Also lock the tree state to serialize with integration. This guarantees that
	// the tree size/root we read corresponds to bundles that are fully written.
	unlockTree, err := a.s.lockFile(ctx, treeStateLock)
	if err != nil {
		return fmt.Errorf("lockFile(%s): %v", treeStateLock, err)
	}
	defer func() {
		if err := unlockTree(); err != nil {
			klog.Warningf("unlock(%s): %v", treeStateLock, err)
		}
	}()

	size, root, err := a.s.readTreeState(ctx)
	if err != nil {
		return fmt.Errorf("readTreeState: %v", err)
	}

	// If an identical checkpoint is already published, skip to avoid noisy re-publishes.
	if cp, err := a.logStorage.ReadCheckpoint(ctx); err == nil {
		if _, pubSize, pubRoot, err := parse.CheckpointUnsafe(cp); err == nil {
			if pubSize == size && bytes.Equal(pubRoot, root) {
				// klog.V(2).Infof("publishCheckpoint: unchanged (size=%d), skipping", size)
				posixOpsHistogram.Record(ctx, time.Since(now).Milliseconds(), metric.WithAttributes(opNameKey.String("publishCheckpoint-skip-unchanged")))
				return nil
			}
		}
	}

	// With treeStateLock held, sequencing cannot be in progress; sequenceBatch writes bundles
	// before updating treeState, so the stored size implies bundles are durable. No additional
	// parse fence is needed here.
	cpRaw, err := a.newCP(ctx, size, root)
	if err != nil {
		return fmt.Errorf("newCP: %v", err)
	}

	if err := a.s.createOverwrite(layout.CheckpointPath, cpRaw); err != nil {
		return fmt.Errorf("createOverwrite(%s): %v", layout.CheckpointPath, err)
	}

	klog.V(2).Infof("Published latest checkpoint: %d, %x", size, root)

	posixOpsHistogram.Record(ctx, time.Since(now).Milliseconds(), metric.WithAttributes(opNameKey.String("publishCheckpoint")))

	return nil
}

// garbageCollectorJob is a long-running function which handles the removal of obsolete partial tiles
// and entry bundles.
// Blocks until ctx is done.
func (a *appender) garbageCollectorJob(ctx context.Context, i time.Duration) {
	t := time.NewTicker(i)
	defer t.Stop()

	// Entirely arbitrary number.
	maxBundlesPerRun := uint(100)

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}

		// Figure out the size of the latest published checkpoint - we can't be removing partial tiles implied by
		// that checkpoint just because we've done an integration and know about a larger (but as yet unpublished)
		// checkpoint!
		cp, err := a.logStorage.ReadCheckpoint(ctx)
		if err != nil {
			klog.Warningf("Failed to get published checkpoint: %v", err)
			continue
		}
		_, pubSize, _, err := parse.CheckpointUnsafe(cp)
		if err != nil {
			klog.Warningf("Failed to parse published checkpoint: %v", err)
			continue
		}

		if err := a.s.garbageCollect(ctx, pubSize, maxBundlesPerRun); err != nil {
			klog.Warningf("GarbageCollect failed: %v", err)
			continue
		}
	}
}

// gcState represents a snapshot of how much of the log tree has been garbage collected.
// This state structure is serialized into a private (but not sensitive) file in the log's .state directory.
type gcState struct {
	FromSize uint64 `json:"fromSize"`
}

// writeGCState stores the high water mark below which garbage collection has successfully completed.
func (s *Storage) writeGCState(size uint64) error {
	raw, err := json.Marshal(gcState{FromSize: size})
	if err != nil {
		return fmt.Errorf("error in Marshal: %v", err)
	}

	if err := s.createOverwrite(filepath.Join(stateDir, gcStateFile), raw); err != nil {
		return fmt.Errorf("failed to create/overwrite private GC state file: %w", err)
	}
	return nil
}

// readGCState reads and returns the currently stored GC state, if any.
//
// If no GC state is stored, no GC run has completed successfully, so zero is returned to indicate
// that GC should start from the beginning of the log.
func (s *Storage) readGCState() (uint64, error) {
	p := filepath.Join(s.cfg.Path, stateDir, gcStateFile)
	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// gcState file doesn't exist yet - we've probably just not completed a GC run before so start from index 0.
			return 0, nil
		}
		return 0, fmt.Errorf("error in ReadFile(%q): %w", p, err)
	}
	gs := &gcState{}
	if err := json.Unmarshal(raw, gs); err != nil {
		return 0, fmt.Errorf("error in Unmarshal: %v", err)
	}
	return gs.FromSize, nil
}

func (s *Storage) garbageCollect(ctx context.Context, treeSize uint64, maxBundles uint) error {
	// Lock the gc location:
	unlock, err := s.lockFile(ctx, gcStateLock)
	if err != nil {
		return fmt.Errorf("lockFile(%s): %v", gcStateLock, err)
	}
	defer func() {
		if err := unlock(); err != nil {
			klog.Warningf("unlock(%s): %v", gcStateLock, err)
		}
	}()

	fromSize, err := s.readGCState()
	if err != nil {
		return fmt.Errorf("readGCState: %v", err)
	}

	if fromSize == treeSize {
		// Nothing to do, nothing done.
		return nil
	}

	d := uint(0)
	// GC the tree in "vertical" chunks defined by entry bundles.
	for ri := range layout.Range(fromSize, treeSize-fromSize, treeSize) {
		// Only known-full bundles are in-scope for for GC, so exit if the current bundle is partial or
		// we've reached our limit of chunks.
		if ri.Partial > 0 || d > maxBundles {
			break
		}

		// GC any partial versions of the entry bundle itself and the tile which sits immediately above it.
		if err := s.removeDirAll(layout.EntriesPath(ri.Index, 0) + ".p/"); err != nil {
			return err
		}
		if err := s.removeDirAll(layout.TilePath(0, ri.Index, 0) + ".p/"); err != nil {
			return err
		}
		fromSize += uint64(ri.N)
		d++

		// Now consider (only) the part of the tree which sits above the bundle.
		// We'll walk up the parent tiles for as a long as we're tracing the right-hand
		// edge of a perfect subtree.
		// This gives the property we'll only visit each parent tile once, rather than up to 256 times.
		pL, pIdx := uint64(0), ri.Index
		for isLastLeafInParent(pIdx) {
			// Move our coordinates up to the parent
			pL, pIdx = pL+1, pIdx>>layout.TileHeight
			// GC any partial versions of the parent tile.
			if err := s.removeDirAll(layout.TilePath(pL, pIdx, 0) + ".p/"); err != nil {
				return err
			}

		}
	}
	if err := s.writeGCState(fromSize); err != nil {
		return fmt.Errorf("writeGCState: %v", err)
	}
	return nil
}

// isLastLeafInParent returns true if a tile with the provided index is the final child node of a
// (hypothetical) full parent tile.
func isLastLeafInParent(i uint64) bool {
	return i%layout.TileWidth == layout.TileWidth-1
}

// createExclusive atomically creates a file at the given path, relative to the root of the log, containing the provided data.
//
// It will error if a file already exists at the specified location, or it's unable to fully write the
// data & close the file.
func (s *Storage) createExclusive(p string, d []byte) error {
	return createEx(filepath.Join(s.cfg.Path, p), d)
}

// createOverwrite atomically creates or overwrites a file at the given path with the provided data.
func (s *Storage) createOverwrite(p string, d []byte) error {
	return overwrite(filepath.Join(s.cfg.Path, p), d)
}

func (s *Storage) readAll(p string) ([]byte, error) {
	p = filepath.Join(s.cfg.Path, p)
	return os.ReadFile(p)

}

// stat returns os.Stat info for the speficied file relative to the log root.
func (s *Storage) stat(p string) (os.FileInfo, error) {
	p = filepath.Join(s.cfg.Path, p)
	return os.Stat(p)
}

// removeDirAll removes the named directory and anything it contains.
// The provided path is interpreted relative to the log root.
func (s *Storage) removeDirAll(p string) error {
	p = filepath.Join(s.cfg.Path, p)
	klog.V(3).Infof("rm %s", p)
	if err := os.RemoveAll(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// MigrationWriter creates a new POSIX storage for the MigrationTarget lifecycle mode.
func (s *Storage) MigrationWriter(ctx context.Context, opts *tessera.MigrationOptions) (migrate.MigrationWriter, tessera.LogReader, error) {
	r := &MigrationStorage{
		s: s,
		logStorage: &logResourceStorage{
			entriesPath: opts.EntriesPath(),
			s:           s,
		},
		bundleHasher: opts.LeafHasher(),
	}
	if err := r.initialise(ctx); err != nil {
		return nil, nil, err
	}
	return r, r.logStorage, nil
}

// MigrationStorgage implements the tessera.MigrationTarget lifecycle contract.
type MigrationStorage struct {
	s            *Storage
	logStorage   *logResourceStorage
	bundleHasher func(entryBundle []byte) ([][]byte, error)
	curSize      uint64
}

var _ migrate.MigrationWriter = &MigrationStorage{}

func (m *MigrationStorage) AwaitIntegration(ctx context.Context, sourceSize uint64) ([]byte, error) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.C:
		}
		if err := m.buildTree(ctx, sourceSize); err != nil {
			klog.Warningf("buildTree: %v", err)
		}
		s, r, err := m.s.readTreeState(ctx)
		if err != nil {
			klog.Warningf("readTreeState: %v", err)
		}
		if s == sourceSize {
			return r, nil
		}
	}
}

func (m *MigrationStorage) initialise(ctx context.Context) error {
	// Idempotent: If folder exists, nothing happens.
	if err := mkdirAll(filepath.Join(m.s.cfg.Path, stateDir), dirPerm); err != nil {
		return fmt.Errorf("failed to create log directory: %q", err)
	}
	// Double locking:
	// - The mutex `Lock()` ensures that multiple concurrent calls to this function within a task are serialised.
	// - The POSIX `lockFile()` ensures that distinct tasks are serialised.
	m.s.mu.Lock()
	unlock, err := m.s.lockFile(ctx, treeStateLock)
	if err != nil {
		panic(err)
	}
	defer func() {
		if err := unlock(); err != nil {
			panic(err)
		}
		m.s.mu.Unlock()
	}()

	if err := m.s.ensureVersion(compatibilityVersion); err != nil {
		return err
	}
	curSize, _, err := m.s.readTreeState(ctx)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("failed to load checkpoint for log: %v", err)
		}
		// Create the directory structure and write out an empty checkpoint
		klog.Infof("Initializing directory for POSIX log at %q (this should only happen ONCE per log!)", m.s.cfg.Path)
		if err := m.s.writeTreeState(ctx, 0, rfc6962.DefaultHasher.EmptyRoot()); err != nil {
			return fmt.Errorf("failed to write tree-state checkpoint: %v", err)
		}
		return nil
	}
	m.curSize = curSize

	return nil
}

func (m *MigrationStorage) SetEntryBundle(ctx context.Context, index uint64, partial uint8, bundle []byte) error {
	return m.logStorage.writeBundle(ctx, index, partial, bundle)
}

func (m *MigrationStorage) IntegratedSize(ctx context.Context) (uint64, error) {
	sz, _, err := m.s.readTreeState(ctx)
	return sz, err
}

func (m *MigrationStorage) buildTree(ctx context.Context, targetSize uint64) error {
	// Double locking:
	// - The mutex `Lock()` ensures that multiple concurrent calls to this function within a task are serialised.
	// - The POSIX `lockFile()` ensures that distinct tasks are serialised.
	m.s.mu.Lock()
	unlock, err := m.s.lockFile(ctx, treeStateLock)
	if err != nil {
		panic(err)
	}
	defer func() {
		if err := unlock(); err != nil {
			panic(err)
		}
		m.s.mu.Unlock()
	}()

	size, _, err := m.s.readTreeState(ctx)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		size = 0
	}
	m.curSize = size
	klog.V(1).Infof("Building from %d", m.curSize)

	lh, err := m.fetchLeafHashes(ctx, size, targetSize, targetSize)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// We just don't have the bundle yet.
			// Bail quietly and the caller can retry.
			klog.V(1).Infof("fetchLeafHashes(%d, %d): %v", size, targetSize, err)
			return nil
		}
		return fmt.Errorf("fetchLeafHashes(%d, %d): %v", size, targetSize, err)
	}

	newSize, newRoot, err := doIntegrate(ctx, size, lh, m.logStorage)
	if err != nil {
		return fmt.Errorf("doIntegrate(%d, ...): %v", size, err)
	}
	if err := m.s.writeTreeState(ctx, newSize, newRoot); err != nil {
		return fmt.Errorf("failed to write new tree state: %v", err)
	}

	return nil
}

func (m *MigrationStorage) fetchLeafHashes(ctx context.Context, from, to, sourceSize uint64) ([][]byte, error) {
	const maxBundles = 300

	lh := make([][]byte, 0, maxBundles)
	n := 0
	for ri := range layout.Range(from, to, sourceSize) {
		b, err := m.logStorage.ReadEntryBundle(ctx, ri.Index, ri.Partial)
		if err != nil {
			return nil, fmt.Errorf("ReadEntryBundle(%d.%d): %w", ri.Index, ri.Partial, err)
		}

		bh, err := m.bundleHasher(b)
		if err != nil {
			return nil, fmt.Errorf("bundleHasherFunc for bundle index %d: %v", ri.Index, err)
		}
		lh = append(lh, bh[ri.First:ri.First+ri.N]...)
		n++
		if n >= maxBundles {
			break
		}
	}
	return lh, nil
}
