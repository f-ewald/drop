package main

import (
	"errors"
	"image"
	"image/color"
	_ "image/gif" // registers the decoder
	"image/jpeg"
	_ "image/png"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/image/draw"
)

// Thumbnails are this many pixels on their longer side: twice the 48px they
// are shown at, for high-DPI screens.
const thumbSize = 96

// maxThumbPixels refuses to decode anything bigger (a 100 MB PNG can claim
// gigapixels; decoding it would take that many times 4 bytes of memory).
const maxThumbPixels = 60_000_000

var thumbTypes = map[string]bool{"image/jpeg": true, "image/png": true, "image/gif": true}

// thumbMu runs one decode at a time, so a page of fresh thumbnails can't stack
// up several full-size images in memory at once.
var thumbMu sync.Mutex

func (a *app) thumbPath(id string) string { return filepath.Join(a.cfg.dataDir, "thumbs", id+".jpg") }

// handleThumb serves a small JPEG of a stored JPEG/PNG/GIF, made on first
// request and cached on disk next to the uploads.
func (a *app) handleThumb(w http.ResponseWriter, r *http.Request) {
	m, ok := a.lookup(r.PathValue("id"))
	if !ok || !thumbTypes[m.ContentType] {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	path := a.thumbPath(m.ID)
	if _, err := os.Stat(path); err != nil {
		if err := a.makeThumb(m.ID, path); err != nil {
			slog.Warn("thumbnail", "id", m.ID, "err", err)
			writeErr(w, http.StatusUnprocessableEntity, "no thumbnail")
			return
		}
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=86400") // the bytes behind an id never change
	http.ServeFile(w, r, path)
}

func (a *app) makeThumb(id, path string) error {
	thumbMu.Lock()
	defer thumbMu.Unlock()
	if _, err := os.Stat(path); err == nil {
		return nil // made while we waited
	}
	f, err := os.Open(a.filePath(id))
	if err != nil {
		return err
	}
	defer f.Close()
	cfg, _, err := image.DecodeConfig(f)
	if err != nil {
		return err
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width*cfg.Height > maxThumbPixels {
		return errors.New("image too large to thumbnail")
	}
	if _, err := f.Seek(0, 0); err != nil {
		return err
	}
	src, _, err := image.Decode(f) // a GIF decodes to its first frame
	if err != nil {
		return err
	}
	b := src.Bounds()
	w, h := thumbSize, thumbSize
	if b.Dx() > b.Dy() {
		h = max(1, thumbSize*b.Dy()/b.Dx())
	} else {
		w = max(1, thumbSize*b.Dx()/b.Dy())
	}
	if b.Dx() <= w && b.Dy() <= h {
		w, h = b.Dx(), b.Dy() // never upscale
	}
	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	draw.Draw(dst, dst.Bounds(), image.NewUniform(color.White), image.Point{}, draw.Src) // JPEG has no alpha
	draw.CatmullRom.Scale(dst, dst.Bounds(), src, b, draw.Over, nil)

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "thumb-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after the rename
	if err := jpeg.Encode(tmp, dst, &jpeg.Options{Quality: 82}); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
